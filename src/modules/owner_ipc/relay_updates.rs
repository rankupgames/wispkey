//! Owner decisions on machine updates, and this device's own opt-in reports.
//!
//! Cloud names an update; only the owner can authorize it. A decision must
//! repeat the exact machine, versions, platform, digest and expiry shown. An
//! authorization also needs Touch ID or the approval passphrase.

use super::{
    CriticalConfirmation, Job, OwnerBinding, RelayError, TouchIdScan, Value, Vault, VaultError,
    current_binding, enqueue, error_body, json, network_code, now_ms, prompt_text, relay_error,
    required_string, stage, touch_id_scan, vault_error, verified_owner,
};
use crate::cloud::machine::{REPORT_INTERVAL, ReportScope, Reporter};
use crate::cloud::relay::RequestedUpdate;
use crate::core::relay::{RelayUpdate, UpdateMachine};

pub(super) struct StagedUpdate {
    requested: RequestedUpdate,
    /// A decision waits for Cloud.
    sending: bool,
}

pub(crate) fn list_updates() -> Result<Value, Value> {
    Vault::open_with_session().map_err(vault_error)?;
    let mut stage = stage()?;
    let now = now_ms();
    stage
        .updates
        .retain(|_, staged| staged.requested.update.expires_at > now);
    let updates: Vec<Value> = stage
        .updates
        .values()
        .map(|staged| {
            let update = &staged.requested.update;
            json!({
                "id": update.id,
                "machine": staged.requested.machine_name.as_deref().map(prompt_text),
                "machine_id": update.machine_id,
                "from_version": update.from_version,
                "version": update.version,
                "platform": update.platform,
                "sha256": update.sha256,
                "expires_at": update.expires_at,
                "sending": staged.sending,
            })
        })
        .collect();
    Ok(json!({ "updates": updates }))
}

pub(crate) fn decide_update(params: &Value) -> Result<Value, Value> {
    decide_update_with(params, touch_id_scan())
}

pub(super) fn decide_update_with(
    params: &Value,
    scan: Option<TouchIdScan>,
) -> Result<Value, Value> {
    let allow = match required_string(params, "decision")?.as_str() {
        "allow" => true,
        "deny" => false,
        _ => return Err(error_body("invalid_input", "decision is not supported")),
    };
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let (epoch, binding, update) = decidable(params)?;
    let authorization = if allow {
        let passphrase = params.get("approval_passphrase").and_then(Value::as_str);
        let touch_id = match (passphrase, scan) {
            (None, Some(scan)) => {
                let reason = format!(
                    "Update {} from {} to {}",
                    prompt_text(&update.machine_id),
                    update.from_version,
                    update.version
                );
                Some(
                    vault
                        .relay_touch_id_update(&binding.account, &update)
                        .and_then(|request| request.scan(|| scan(&vault, &reason)))
                        .map_err(relay_error)?,
                )
            }
            _ => None,
        };
        let confirmation = match (&touch_id, passphrase.filter(|value| !value.is_empty())) {
            (Some(approval), _) => CriticalConfirmation::TouchId(approval),
            (None, Some(passphrase)) => CriticalConfirmation::Passphrase(passphrase),
            (None, None) => {
                return Err(error_body(
                    "invalid_input",
                    "approval_passphrase is required",
                ));
            }
        };
        let signer = super::VaultOwnerSigner::load().map_err(relay_error)?;
        Some(
            vault
                .relay_sign_update(
                    &signer.signing_public_key,
                    &binding.account,
                    &update,
                    confirmation,
                    now_ms(),
                )
                .map_err(relay_error)?,
        )
    } else {
        None
    };
    // A lock, transfer or new decision during the confirmation wins.
    let (current_epoch, current, _) = decidable(params)?;
    if (current_epoch, &current) != (epoch, &binding) {
        return Err(error_body("unavailable", "relay owner binding changed"));
    }
    let mut stage = stage()?;
    if stage.epoch != epoch {
        return Err(error_body("unavailable", "relay owner binding changed"));
    }
    let staged = stage
        .updates
        .get_mut(&update.id)
        .filter(|staged| !staged.sending && staged.requested.update == update)
        .ok_or_else(|| error_body("not_found", "update is no longer pending"))?;
    let event = if allow {
        "RelayUpdateAuthorized"
    } else {
        "RelayUpdateDenied"
    };
    record(&vault, event, !allow)
        .map_err(|_| error_body("unavailable", "could not record the decision"))?;
    enqueue(Job::UpdateDecision {
        epoch,
        update,
        authorization,
    })?;
    staged.sending = true;
    Ok(json!({ "accepted": true }))
}

fn record(vault: &Vault, event: &str, denied: bool) -> Result<(), VaultError> {
    crate::audit::try_log_event(
        vault.db(),
        event,
        None,
        None,
        None,
        None,
        None,
        None,
        denied,
        None,
        None,
    )?;
    Ok(())
}

/// Finds the staged update that matches every field of the decision.
fn decidable(params: &Value) -> Result<(u64, OwnerBinding, RelayUpdate), Value> {
    let stage = stage()?;
    if stage.releases_fenced() {
        return Err(error_body("busy", "ownership transfer is in progress"));
    }
    let binding = stage
        .owner
        .clone()
        .ok_or_else(|| error_body("unavailable", "relay owner is not connected"))?;
    let shown = RelayUpdate {
        id: required_string(params, "id")?,
        generation: binding.generation,
        machine_id: required_string(params, "machine_id")?,
        from_version: required_string(params, "from_version")?,
        version: required_string(params, "version")?,
        platform: required_string(params, "platform")?,
        sha256: required_string(params, "sha256")?,
        expires_at: params
            .get("expires_at")
            .and_then(Value::as_u64)
            .ok_or_else(|| error_body("invalid_input", "expires_at is required"))?,
    };
    let staged = stage
        .updates
        .get(&shown.id)
        .filter(|staged| staged.requested.update.expires_at > now_ms())
        .ok_or_else(|| error_body("not_found", "update is no longer pending"))?;
    if staged.requested.update != shown {
        return Err(error_body(
            "conflict",
            "the update changed; review it again",
        ));
    }
    if staged.sending {
        return Err(error_body("busy", "the decision is being sent"));
    }
    Ok((stage.epoch, binding, shown))
}

/// Sends one decision. A failure keeps the update for a new owner decision.
pub(super) async fn send_decision(
    epoch: u64,
    update: &RelayUpdate,
    authorization: Option<[u8; 64]>,
) {
    let Some((_, binding)) = current_binding().filter(|(current, _)| *current == epoch) else {
        return;
    };
    let result = match verified_owner(&binding).await {
        Ok((client, signer)) => client
            .decide_update(update, authorization.as_ref(), &signer)
            .await
            .map_err(|error| {
                let ended = matches!(
                    &error,
                    RelayError::Rejected {
                        status: 404 | 409,
                        ..
                    }
                );
                (network_code(error), ended)
            }),
        Err(code) => Err((code, false)),
    };
    finish_decision(epoch, &update.id, result);
}

fn finish_decision(epoch: u64, id: &str, result: Result<(), (&'static str, bool)>) {
    if let Err((code, _)) = result {
        tracing::warn!(code, "could not confirm an update decision");
    }
    let Ok(mut stage) = stage() else { return };
    if stage.epoch != epoch {
        return;
    }
    if matches!(result, Ok(()) | Err((_, true))) {
        stage.updates.remove(id);
    } else if let Some(staged) = stage.updates.get_mut(id) {
        staged.sending = false;
    }
}

/// Replaces the list from Cloud. An unchanged update keeps its decision state.
fn apply_requested(epoch: u64, requested: Vec<RequestedUpdate>) {
    let Ok(mut stage) = stage() else { return };
    if stage.epoch != epoch || stage.releases_fenced() {
        return;
    }
    let mut previous = std::mem::take(&mut stage.updates);
    stage.updates = requested
        .into_iter()
        .map(|requested| {
            let sending = previous.remove(&requested.update.id).is_some_and(|staged| {
                staged.sending && staged.requested.update == requested.update
            });
            (
                requested.update.id.clone(),
                StagedUpdate { requested, sending },
            )
        })
        .collect();
}

/// Reports this device and reads requested updates while the owner is
/// connected, unlocked and opted in.
pub(crate) async fn run_reports() {
    let mut reporter = Reporter::default();
    let mut tick = tokio::time::interval(REPORT_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if let Err(code) = report_once(&mut reporter).await {
            tracing::warn!(code, "machine report was not confirmed");
        }
    }
}

async fn report_once(reporter: &mut Reporter) -> Result<(), &'static str> {
    let Some((epoch, binding)) = current_binding() else {
        return Ok(());
    };
    let Some(scope) = ReportScope::load(&binding.account) else {
        return Ok(());
    };
    let (client, signer) = verified_owner(&binding).await?;
    let requested = client
        .requested_updates(binding.generation, &signer)
        .await
        .map_err(network_code)?;
    apply_requested(epoch, requested);
    reporter.bind(&binding.account, binding.generation, &signer.device_id);
    let report = reporter
        .owner_report(&scope, &signer.device_id, &binding.account)
        .await
        .ok_or("locked")?;
    let reply = client
        .report_owner(binding.generation, report, &signer)
        .await
        .map_err(network_code)?;
    if current_binding() != Some((epoch, binding.clone())) {
        return Err("owner_changed");
    }
    reporter.owner_projects(&scope, &binding.account, &reply.projects);
    let machine = UpdateMachine {
        account: &binding.account,
        generation: binding.generation,
        owner_key: &signer.signing_public_key,
        machine_id: &signer.device_id,
        version: env!("CARGO_PKG_VERSION"),
        platform: scope.platform(),
    };
    reporter.delivered(reply.update, &machine).await;
    Ok(())
}

#[cfg(test)]
#[path = "relay_update_tests.rs"]
mod tests;
