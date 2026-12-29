//! Trusted devices use the existing Cloud sign-in and owner approval passphrase.
//! Never accept a confirmation through argv, an environment variable or a file.
use super::shared::{json_output, print_json};
use crate::cloud::{CloudError, CloudResult, devices};
use crate::core::{
    Vault, VaultError,
    relay::trusted::{GrantSpec, Rights, Scope, audit_refusal},
    resolve_active_project,
};
use serde_json::{Value, json};
use std::io::IsTerminal;
use zeroize::Zeroizing;

#[derive(clap::Subcommand, serde::Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub enum DeviceCommand {
    /// Request access to one partition in the active project. Compare the code in person.
    Enroll {
        #[arg(long)]
        label: String,
        #[arg(long)]
        partition: String,
        /// Comma-separated ceiling. Choose discover, replicate, request and/or use.
        #[arg(long)]
        allow: String,
    },
    /// Check enrollment and synchronize approved encrypted records on this device
    Status,
    /// Review devices and waiting requests on the registered owner
    List,
    /// Approve the compared request on the owner. Repeat --grant for each credential.
    Approve {
        id: String,
        #[arg(long)]
        compare: String,
        #[arg(long, value_names = ["NAME","TARGET","PERMISSIONS"], num_args = 3, required = true, action=clap::ArgAction::Append)]
        grant: Vec<String>,
        #[arg(long, default_value_t = 3600, value_parser = clap::value_parser!(u32).range(1..=604800))]
        seconds: u32,
    },
    /// Replace all grants with new keys on the owner, keeping the original expiry
    Rotate {
        id: String,
        #[arg(long, value_names = ["NAME","TARGET","PERMISSIONS"], num_args = 3, required = true, action=clap::ArgAction::Append)]
        grant: Vec<String>,
    },
    /// Finish an interrupted approval or rotation without creating another grant
    Resume { id: String },
    /// Cancel this device's pending enrollment, or specify a pending ID on the owner
    Cancel { id: Option<String> },
    /// Remove a device on the owner and stop future delivery
    Revoke { id: String },
    /// Remove only this vault's device keys and encrypted copies, including while offline
    Forget,
    /// Restore selected .wkcred exports offline into a new, empty replacement vault
    #[serde(skip)]
    Recover {
        #[arg(required = true, num_args = 1..=16)]
        files: Vec<String>,
        #[arg(long)]
        bundle_passphrase_file: Option<String>,
    },
    /// Ask the owner for a grant change. Does not release a key.
    Request {
        grant: String,
        target: String,
        #[arg(long)]
        browser: bool,
    },
    /// Answer one request. Restricted and critical use require fresh owner confirmation.
    Respond {
        id: String,
        #[arg(long)]
        sequence: u64,
    },
    /// Refuse this exact use request and discard any uncollected response
    Deny {
        id: String,
        #[arg(long)]
        sequence: u64,
    },
    /// Answer routine requests only, in the foreground, until the time limit or a lock
    Serve {
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=3600))]
        for_seconds: u64,
    },
    /// Request one approved HTTPS GET. Critical requests run on the owner. Returns only status.
    Get { grant: String, url: String },
    /// Queue one native, OS-confirmed login fill for the exact approved origin
    Fill { grant: String, origin: String },
}

fn selections(fields: Vec<String>) -> CloudResult<Vec<GrantSpec>> {
    if fields.is_empty() || !fields.len().is_multiple_of(3) || fields.len() > 48 {
        return Err(CloudError::ApiError("invalid_device_selections".into()));
    }
    fields
        .as_chunks::<3>()
        .0
        .iter()
        .map(|g| {
            Ok(GrantSpec {
                name: g[0].clone(),
                target: g[1].clone(),
                permissions: Rights::parse(&g[2])?,
            })
        })
        .collect()
}

pub(crate) enum Outcome {
    Complete(Value),
    Review(devices::Approval),
}

pub(crate) async fn run(command: DeviceCommand) -> CloudResult<Outcome> {
    use DeviceCommand::*;
    let vault = Vault::open_with_session()?;
    let audit = match &command {
        Approve { id, .. } => Some((Some(id.clone()), "approve")),
        Rotate { id, .. } => Some((Some(id.clone()), "rotate")),
        Resume { id } => Some((Some(id.clone()), "resume")),
        Respond { id, .. } => Some((Some(id.clone()), "respond")),
        Request { .. } => Some((None, "request")),
        Fill { .. } => Some((None, "queue-fill")),
        Get { .. } => Some((None, "https-get")),
        _ => None,
    };
    let result = execute(&vault, command).await;
    if let (Err(error), Some((device, action))) = (&result, audit) {
        audit_refusal(&vault, device.as_deref(), action, reason(error))?;
    }
    result
}

async fn execute(vault: &Vault, command: DeviceCommand) -> CloudResult<Outcome> {
    use DeviceCommand::*;
    if matches!(command, Forget) {
        return devices::forget(vault).map(Outcome::Complete);
    }
    if let Recover {
        files,
        bundle_passphrase_file,
    } = command
    {
        require_terminal()?;
        let phrase = Zeroizing::new(super::shared::prompt_import_bundle_passphrase(
            bundle_passphrase_file.as_deref(),
        ));
        return crate::sharing::recovery::recover(vault,&files,&phrase,&mut |review| {
            prompt_review(review,"Check the export date and policies. Enter the replacement vault password to restore only this data: ")
        }).map(Outcome::Complete);
    }
    let session = devices::Session::connect(vault).await?;
    let output = match command {
        Enroll {
            label,
            partition,
            allow,
        } => {
            session
                .enroll(Scope {
                    label,
                    project: resolve_active_project(),
                    partition,
                    permissions: Rights::parse(&allow)?,
                })
                .await
        }
        Status => session.status().await,
        List => session.list().await,
        Approve {
            id,
            compare,
            grant,
            seconds,
        } => {
            return session
                .grant(&id, Some(&compare), &selections(grant)?, seconds)
                .await
                .map(Outcome::Review);
        }
        Rotate { id, grant } => {
            return session
                .grant(&id, None, &selections(grant)?, 0)
                .await
                .map(Outcome::Review);
        }
        Resume { id } => session.resume(&id).await,
        Revoke { id } => session.revoke(&id).await,
        Cancel { id } => session.cancel(id.as_deref()).await,
        Deny { id, sequence } => session.deny(&id, sequence).await,
        Respond { id, sequence } => match session.respond(&id, sequence).await? {
            Some(approval) => return Ok(Outcome::Review(approval)),
            None => Ok(json!({"ok":true,"action":"respond"})),
        },
        Request {
            grant,
            target,
            browser,
        } => {
            session
                .ask(
                    &grant,
                    &target,
                    if browser { "browser-fill" } else { "https-get" },
                )
                .await
        }
        Serve { for_seconds } => session.serve(for_seconds).await,
        Get { grant, url } => session.get(&grant, &url).await,
        Fill { grant, origin } => session.queue_fill(&grant, &origin).await,
        Forget | Recover { .. } => unreachable!(),
    }?;
    Ok(Outcome::Complete(output))
}

pub(crate) async fn finish(
    approval: devices::Approval,
    prompt: devices::Confirm<'_>,
) -> CloudResult<Value> {
    let vault = Vault::open_with_session()?;
    let (id, action) = approval.audit_context();
    let id = id.to_owned();
    let result = async {
        devices::Session::connect(&vault)
            .await?
            .confirm(approval, prompt)
            .await
    }
    .await;
    if let Err(error) = &result {
        audit_refusal(&vault, Some(&id), action, reason(error))?;
    }
    result
}

fn require_terminal() -> CloudResult<()> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(CloudError::ApiError(
            "interactive_owner_confirmation_required".into(),
        ));
    }
    Ok(())
}

fn confirm(review: &Value) -> CloudResult<Zeroizing<String>> {
    prompt_review(
        review,
        "Confirm this exact access with the owner approval passphrase: ",
    )
}

fn prompt_review(review: &Value, prompt: &str) -> CloudResult<Zeroizing<String>> {
    require_terminal()?;
    let denied = || CloudError::ApiError("interactive_owner_confirmation_required".into());
    eprintln!(
        "{}",
        serde_json::to_string_pretty(review).map_err(|_| denied())?
    );
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|_| denied())
}

/// Only fixed reason codes reach callers. No network body or attacker-controlled label.
pub(crate) fn reason(error: &CloudError) -> &'static str {
    match error {
        CloudError::NotAuthenticated => "sign_in_required",
        CloudError::Network(_) => "device_offline_or_unconfirmed",
        CloudError::TierLimit(_) => "cloud_plan_required",
        CloudError::Vault(
            VaultError::Locked | VaultError::SessionInvalid | VaultError::SessionExpired,
        ) => "unlock_required",
        CloudError::Vault(VaultError::AuthRejected(reason)) => reason,
        CloudError::ApiError(reason) => match reason.as_str() {
            "trusted_devices_disabled" => "trusted_devices_disabled",
            "registered_owner_required" => "registered_owner_required",
            "device_state_changed" => "device_state_changed",
            "device_permission_denied" => "device_permission_denied",
            "unconfirmed_device_change" => "unconfirmed_device_change",
            "device_delivery_unconfirmed" => "device_delivery_unconfirmed",
            "interactive_owner_confirmation_required" => "interactive_owner_confirmation_required",
            "new_owner_grant_required" => "new_owner_grant_required",
            "invalid_device_selections" => "invalid_device_selections",
            _ => "device_request_denied",
        },
        _ => "device_request_denied",
    }
}

pub async fn handle_devices(command: DeviceCommand) {
    let result = match run(command).await {
        Ok(Outcome::Review(approval)) => {
            finish(approval, devices::Confirm::Terminal(confirm)).await
        }
        Ok(Outcome::Complete(view)) => Ok(view),
        Err(error) => Err(error),
    };
    match result {
        Ok(view) => print_json(view),
        Err(error) => {
            let reason = reason(&error);
            if json_output() {
                print_json(json!({"ok":false,"error":reason}));
            } else {
                eprintln!("Device access failed ({reason}).");
            }
            super::exit(1);
        }
    }
}
