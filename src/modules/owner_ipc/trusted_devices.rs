//! Desktop management only. A renderer cannot supply verification flags,
//! receive secrets or start a background responder. Reviews die on lock.
use super::protocol::{
    confirmation_required, error_body, manual_confirmation, required_string, vault_error,
};
use super::relay::{TouchIdScan, prompt_text, touch_id_scan};
use crate::cli::{
    DeviceCommand,
    devices::{Outcome, finish, reason, run},
};
use crate::cloud::{
    CloudError,
    devices::{Approval, Confirm},
};
use crate::core::{
    Vault,
    relay::{CriticalConfirmation, RelayTouchIdApproval},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

static REVIEW: Mutex<Option<(String, Approval)>> = Mutex::new(None);

pub(super) fn clear() {
    if let Ok(mut held) = REVIEW.lock() {
        *held = None;
    }
}

fn denied() -> Value {
    error_body("device_review_expired", "Review this device again.")
}

fn failure(err: CloudError) -> Value {
    let code = reason(&err);
    let message = match code {
        "unlock_required" => "Unlock the vault and try again.",
        "sign_in_required" => "Sign in to Cloud Sync.",
        "trusted_devices_disabled" => "Trusted devices are off on this server.",
        "registered_owner_required" => "Set up a Cloud Relay owner first.",
        "device enrollment required" => "Request access on this device first.",
        "device comparison failed" => "The code does not match. Check both devices.",
        "device_offline_or_unconfirmed" => "Cloud did not confirm. Refresh before trying again.",
        "relay critical passphrase not enrolled" => "Set an approval passphrase in Cloud Relay.",
        "relay critical passphrase rejected" => "Incorrect approval passphrase. Review again.",
        "owner confirmation failed" => "Incorrect master password. Review again.",
        "confirmed use also requires request permission" => {
            "Select Request access for restricted or critical use."
        }
        "critical credentials allow owner HTTPS use only" => {
            "For critical access, use an HTTPS credential and turn off Keep an encrypted copy."
        }
        "device_delivery_unconfirmed" => {
            "Delivery is uncertain. Check the provider before making a new request."
        }
        _ => "Access denied. Check the device, scope and current permissions.",
    };
    error_body(code, message)
}

fn action(params: &Value) -> Result<DeviceCommand, Value> {
    let invalid = || error_body("invalid_input", "Invalid device management request.");
    if params.as_object().is_none_or(|obj| obj.len() != 1) {
        return Err(invalid());
    }
    let fields = params["command"].as_object().ok_or_else(invalid)?;
    let command = DeviceCommand::deserialize(&params["command"]).map_err(|_| invalid())?;
    // Serde otherwise ignores additional fields on internally tagged unit variants.
    if matches!(
        command,
        DeviceCommand::List | DeviceCommand::Status | DeviceCommand::Forget
    ) && fields.len() != 1
    {
        return Err(invalid());
    }
    match command {
        DeviceCommand::Enroll { .. }
        | DeviceCommand::List
        | DeviceCommand::Status
        | DeviceCommand::Approve { .. }
        | DeviceCommand::Rotate { .. }
        | DeviceCommand::Resume { .. }
        | DeviceCommand::Revoke { .. }
        | DeviceCommand::Cancel { .. }
        | DeviceCommand::Forget
        | DeviceCommand::Respond { .. }
        | DeviceCommand::Deny { .. }
        | DeviceCommand::Request { .. }
        | DeviceCommand::Fill { .. } => Ok(command),
        DeviceCommand::Serve { .. } | DeviceCommand::Get { .. } | DeviceCommand::Recover { .. } => {
            Err(invalid())
        }
    }
}

/// Do not consume a review or hold its mutex during the system prompt. A
/// decline leaves the same handle available for a fresh password attempt.
fn scan_review(
    params: &Value,
    scan: Option<TouchIdScan>,
) -> Result<Option<RelayTouchIdApproval>, Value> {
    if params.get("review_id").is_none()
        || params.get("cancel").is_some()
        || manual_confirmation(params)?.is_some()
    {
        return Ok(None);
    }
    let id = required_string(params, "review_id")?;
    if params.as_object().is_none_or(|p| p.len() != 1) {
        return Err(denied());
    }
    let scan = scan.ok_or_else(confirmation_required)?;
    let summary = {
        let held = REVIEW.lock().map_err(|_| denied())?;
        let (_, review) = held
            .as_ref()
            .filter(|(key, review)| *key == id && review.current())
            .ok_or_else(denied)?;
        review.summary()
    };
    let device = summary["id"].as_str().ok_or_else(denied)?;
    let label = prompt_text(summary["scope"]["label"].as_str().ok_or_else(denied)?);
    let reason = match (summary["credential"].as_str(), summary["target"].as_str()) {
        (Some(key), Some(target)) => format!(
            "Allow {label} to use {} once on {}",
            prompt_text(key),
            prompt_text(target)
        ),
        _ => format!(
            "Approve device access for {label} in {}",
            prompt_text(summary["scope"]["project"].as_str().ok_or_else(denied)?)
        ),
    };
    let vault = Vault::open_with_session().map_err(vault_error)?;
    vault
        .relay_touch_id_for(device, summary.to_string())
        .and_then(|request| request.scan(|| scan(&vault, &reason)))
        .map(Some)
        .map_err(vault_error)
}

async fn manage(params: &Value, scanned: Option<&RelayTouchIdApproval>) -> Result<Value, Value> {
    if params.get("review_id").is_some() {
        let id = required_string(params, "review_id")?;
        let cancel = params["cancel"] == true;
        let fields = params.as_object().ok_or_else(denied)?;
        if fields.len() != if scanned.is_some() { 1 } else { 2 }
            || (fields.contains_key("cancel") && !cancel)
        {
            return Err(denied());
        }
        let review = {
            let mut held = REVIEW.lock().map_err(|_| denied())?;
            if held.as_ref().is_none_or(|(key, _)| *key != id) {
                return Err(denied());
            }
            held.take().ok_or_else(denied)?.1
        };
        if cancel {
            return Ok(json!({"cancelled":true}));
        }
        if !review.current() {
            return Err(denied());
        }
        let confirmation = manual_confirmation(params)?
            .or_else(|| scanned.map(CriticalConfirmation::TouchId))
            .ok_or_else(confirmation_required)?;
        return finish(review, Confirm::Desktop(confirmation))
            .await
            .map_err(failure);
    }
    match run(action(params)?).await.map_err(failure)? {
        Outcome::Complete(done) => Ok(done),
        Outcome::Review(review) => {
            let id = uuid::Uuid::new_v4().to_string();
            let view = json!({"review_id":id, "review":review.summary()});
            *REVIEW.lock().map_err(|_| denied())? = Some((id, review));
            Ok(view)
        }
    }
}

pub(super) fn dispatch(params: &Value) -> Result<Value, Value> {
    dispatch_with(params, touch_id_scan())
}

pub(super) fn dispatch_with(params: &Value, scan: Option<TouchIdScan>) -> Result<Value, Value> {
    let started = Instant::now();
    let scanned = scan_review(params, scan)?;
    // Leave time for the IPC reply even after a slow scan.
    let budget = Duration::from_secs(27)
        .saturating_sub(started.elapsed())
        .min(Duration::from_secs(15));
    if budget.is_zero() {
        return Err(denied());
    }
    // Owner IPC already runs blocking handlers. Isolate its runtime so no
    // Tokio worker tries to drive another runtime on the same thread.
    std::thread::scope(|s| {
        s.spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| denied())?;
            runtime.block_on(async {
                tokio::time::timeout(budget, manage(params, scanned.as_ref()))
                    .await
                    .map_err(|_| {
                        error_body(
                            "device_timeout",
                            "No confirmation. Refresh before trying again.",
                        )
                    })?
            })
        })
        .join()
        .map_err(|_| denied())?
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn renderer_cannot_execute_or_verify_itself() {
        for command in [
            json!({"action":"reveal","grant":"test"}),
            json!({"action":"copy","grant":"test"}),
            json!({"action":"get","grant":"test","url":"https://example.test"}),
            json!({"action":"serve","for_seconds":42}),
            json!({"action":"recover","files":["untrusted.wkcred"]}),
            json!({"action":"approve","id":"test","compare":"test","grant":[],"seconds":60,"approved":true}),
            json!({"action":"respond","id":"test","sequence":1,"present":true}),
            json!({"action":"list","owner":true}),
        ] {
            assert!(action(&json!({"command":command})).is_err());
        }
        let direct = super::super::dispatch::handle_request(json!({
            "id":"test","method":"critical_secret","params":{"action":"reveal","verified":true}
        }));
        assert!(direct["ok"] == false && direct.get("result").is_none());
        assert!(action(&json!({"command":{"action":"list"}})).is_ok());
        assert!(
            action(&json!({"command":{"action":"status"},"approval_passphrase":"fixture"}))
                .is_err()
        );
    }
}
