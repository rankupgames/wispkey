//! Owner relay setup and approvals over owner IPC.
//!
//! Dispatch stays synchronous and serialized; Cloud sign-in, inbox reads and
//! outcome writes run in one background worker fed by a bounded queue.
//! Inbox delivery and the tray capability stay off until device pairing and
//! signed transfer are connected.

use super::protocol::{error_body, required_string, vault_error};
use crate::cloud::relay::{
    CompletionPayload, DeliveredRequest, Outcome, Owner, Presence, RelayClient, RelayError,
    VaultOwnerSigner, Write,
};
use crate::cloud::{CloudClient, CloudError, refresh_owner_relay_session};
use crate::core::access_ring::AccessRing;
use crate::core::relay::{
    CriticalConfirmation, OpenedRelayPairIntent, OpenedRelayRequest, OpenedRelayTransferIntent,
    RelayApprovalDay, RelayContext, RelayDeliveryLedger, RelayOutcome, RelayPairOutcome,
    RelayRequestStatus, RelayResolution, RelayTouchIdApproval,
};
use crate::core::{Vault, VaultError};
use crate::operations::{relay as operation_relay, ssh::SshOutcome};
use crate::policy::PolicyEngine;
use crate::proxy::relay::{
    RelayHttpReport, prepare_relay_http, relay_http_client_builder, send_relay_http,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

#[path = "relay_replacement.rs"]
mod replacement;
use replacement::ReplacementTransfer;

/// Time kept to seal and submit a reply before the request deadline.
const REPLY_RESERVE_MS: u64 = 5_000;
const MAX_STAGED: usize = 32;
const MAX_COMPLETIONS: usize = 32;
const JOB_QUEUE: usize = 4;
/// Envelope kind byte of a sealed pair intent; see `core::relay::pairing`.
const PAIR_ENVELOPE_KIND: u8 = 3;
/// Envelope kind byte of a sealed transfer intent; see `core::relay::transfer`.
const TRANSFER_ENVELOPE_KIND: u8 = 5;
const INBOX_POLL: std::time::Duration = std::time::Duration::from_secs(5);
const SIGN_IN_REFRESH_CHECK: std::time::Duration = std::time::Duration::from_secs(60);
const SIGN_IN_REFRESH_LEAD_SECONDS: i64 = 5 * 60;

static STAGE: OnceLock<Mutex<Stage>> = OnceLock::new();
static JOBS: Mutex<Option<mpsc::Sender<Job>>> = Mutex::new(None);

/// Cloud account and owner generation verified for this device.
#[derive(Clone, Debug, PartialEq, Eq)]
struct OwnerBinding {
    origin: String,
    account: String,
    generation: u64,
}

/// A signed request waiting for the owner. It exists only in memory.
struct Staged {
    opened: OpenedRelayRequest,
    request_id: uuid::Uuid,
    generation: u64,
    revision: u64,
    ring: AccessRing,
    agent: String,
    device: String,
    operation: Option<operation_relay::ApprovedTarget>,
    import_session: Option<String>,
}

impl Staged {
    fn destination(&self) -> String {
        let target = &self.opened.request().target;
        self.operation.as_ref().map_or_else(
            || target.clone(),
            |operation| format!("{target} on {}", operation.destination()),
        )
    }
}

/// A signed pair intent waiting for the owner to compare the code.
struct StagedPairing {
    intent: OpenedRelayPairIntent,
    request_id: uuid::Uuid,
    generation: u64,
    revision: u64,
    enrollment_project: Option<String>,
}

/// A signed transfer intent waiting for the owner to compare the code.
/// It is bound to the session that staged it.
struct StagedTransfer {
    intent: OpenedRelayTransferIntent,
    request_id: uuid::Uuid,
    generation: u64,
    revision: u64,
    session_issued_at: DateTime<Utc>,
}

struct Unavailable {
    credential: String,
    reason: &'static str,
}

/// An outcome to write once. Ambiguous writes are dropped, never retried.
#[derive(Debug)]
struct Completion {
    request_id: uuid::Uuid,
    generation: u64,
    revision: u64,
    outcome: Outcome,
    sealed: Option<Vec<u8>>,
    enrollment_project: Option<String>,
    created_pairing: Option<String>,
}

impl Completion {
    // A refused initial grant must not leave local access. Existing pairings
    // survive a refused renewal. A lost response is not proof of rejection.
    fn rejected_pairing(&self, error: &RelayError) -> Option<&str> {
        match error {
            RelayError::Rejected { status: 409, code }
                if matches!(
                    code.as_str(),
                    "enrollment_unavailable"
                        | "device_key_in_use"
                        | "device_key_revoked"
                        | "machine_limit_reached"
                        | "request_not_completable"
                ) =>
            {
                self.created_pairing.as_deref()
            }
            _ => None,
        }
    }

    fn handle_rejection(&self, epoch: u64, error: &RelayError) {
        if let Some(id) = self.rejected_pairing(error)
            && Vault::open_with_session()
                .and_then(|vault| match error {
                    RelayError::Rejected { code, .. } if code == "device_key_revoked" => {
                        vault.relay_revoke_pairing(id)
                    }
                    _ => vault.relay_rollback_enrollment(id),
                })
                .is_err()
        {
            tracing::error!("could not roll back a rejected relay pairing");
        }
        // A refused renewal still needs a notice, even though its original grant survives.
        if self.enrollment_project.is_none() || self.outcome != Outcome::Released {
            return;
        }
        let RelayError::Rejected { status: 409, code } = error else {
            return;
        };
        let reason = match code.as_str() {
            "machine_limit_reached" => "machine_limit_reached",
            "request_not_completable" => "request_not_completable",
            _ => return,
        };
        if let Ok(mut stage) = stage()
            && stage.epoch == epoch
            && stage.unavailable.len() < MAX_STAGED
        {
            stage.unavailable.insert(
                self.request_id.to_string(),
                Unavailable {
                    credential: "Device pairing".into(),
                    reason,
                },
            );
        }
    }
}

#[derive(Default)]
struct Stage {
    /// Increments on every clear so stale background work cannot write state.
    epoch: u64,
    owner: Option<OwnerBinding>,
    sign_in_running: bool,
    sign_in_failure: Option<&'static str>,
    attention_id: Option<uuid::Uuid>,
    pairing_wake: Option<PairingWake>,
    approvals: BTreeMap<String, Staged>,
    approval_day: Option<Arc<RelayApprovalDay>>,
    pairings: BTreeMap<String, StagedPairing>,
    unavailable: BTreeMap<String, Unavailable>,
    completions: VecDeque<Completion>,
    releases: VecDeque<Staged>,
    /// At most one transfer intent, keyed by Cloud request id.
    transfer: Option<(String, StagedTransfer)>,
    replacement: Option<Arc<ReplacementTransfer>>,
    replacement_running: bool,
    /// The worker is executing a release; transfer waits for it.
    release_in_flight: bool,
    /// The owner signed a transfer offer for this binding. A lock does not
    /// withdraw a proof the replacement may already have received.
    transfer_fence: Option<OwnerBinding>,
}

struct PairingWake {
    origin: String,
    account: String,
    observed_at: std::time::Instant,
}

impl Stage {
    fn owner_authenticated(&self, session: &crate::cloud::RelayStatus) -> bool {
        session.authenticated
            && self.owner.as_ref().is_some_and(|owner| {
                session.account_id.as_deref() == Some(owner.account.as_str())
                    && session.api_origin.as_deref() == Some(owner.origin.as_str())
            })
    }

    fn releases_fenced(&self) -> bool {
        self.owner.is_some() && self.owner == self.transfer_fence
    }
}

enum Job {
    SignIn {
        epoch: u64,
        session_issued_at: DateTime<Utc>,
    },
    Transfer {
        epoch: u64,
        replacement: Arc<ReplacementTransfer>,
        sealed: String,
    },
    Drain,
}

fn stage() -> Result<MutexGuard<'static, Stage>, Value> {
    STAGE
        .get_or_init(|| Mutex::new(Stage::default()))
        .lock()
        .map_err(|_| error_body("unavailable", "relay is unavailable; restart the desktop"))
}

/// Reports whether the owner tray has a decision to show.
pub(super) fn approval_attention() -> Result<Option<uuid::Uuid>, Value> {
    let mut stage = stage()?;
    expire_staged(&mut stage, now_ms());
    if stage.approvals.is_empty() && stage.pairings.is_empty() && stage.transfer.is_none() {
        return Ok(None);
    }
    Ok(stage.attention_id)
}

pub(super) fn pairing_waiting() -> bool {
    let Ok(status) = crate::cloud::relay_status() else {
        return false;
    };
    status.authenticated
        && stage().is_ok_and(|stage| {
            stage.pairing_wake.as_ref().is_some_and(|wake| {
                wake.observed_at.elapsed() <= INBOX_POLL * 3
                    && status.api_origin.as_deref() == Some(wake.origin.as_str())
                    && status.account_id.as_deref() == Some(wake.account.as_str())
            })
        })
}

/// Report owner state without unlocking the vault or returning account details.
pub(super) fn owner_state() -> Result<&'static str, Value> {
    let (session, expired) = crate::cloud::relay_status_with_expiry()
        .map_err(|_| error_body("unavailable", "relay status unavailable"))?;
    let stage = stage()?;
    Ok(if stage.sign_in_running {
        "signing_in"
    } else if expired {
        "expired"
    } else if !session.authenticated {
        "signed_out"
    } else if stage.replacement.is_some() {
        "replacement"
    } else if stage.owner_authenticated(&session) {
        "connected"
    } else {
        "disconnected"
    })
}

/// Shows an expiry prompt for a device that has set up Cloud Relay.
pub(super) fn owner_session_expired(vault: &Vault) -> bool {
    crate::cloud::relay_status_with_expiry().is_ok_and(|(_, expired)| expired)
        && (vault.has_relay_device() || vault.relay_critical_passphrase_set().is_ok_and(|set| set))
}

/// Drops staged requests, pending outcomes and the owner binding.
pub(super) fn clear_relay() {
    if let Ok(mut stage) = stage() {
        let epoch = stage.epoch.wrapping_add(1);
        let sign_in_running = stage.sign_in_running;
        let release_in_flight = stage.release_in_flight;
        let transfer_fence = stage.transfer_fence.take();
        let pairing_wake = stage.pairing_wake.take();
        *stage = Stage {
            epoch,
            sign_in_running,
            release_in_flight,
            transfer_fence,
            pairing_wake,
            ..Stage::default()
        };
    }
}

/// Clears relay state when the session ends and expires stale approvals.
pub(super) fn expire_relay() {
    let session_ended = Vault::session_metadata().is_err();
    let Ok(mut stage) = stage() else { return };
    if session_ended {
        if stage.owner.is_some()
            || stage.sign_in_failure.is_some()
            || !stage.approvals.is_empty()
            || !stage.pairings.is_empty()
            || !stage.unavailable.is_empty()
            || stage.transfer.is_some()
            || stage.replacement.is_some()
            || stage.replacement_running
        {
            drop(stage);
            clear_relay();
        }
        return;
    }
    expire_staged(&mut stage, now_ms());
}

fn expire_staged(stage: &mut Stage, now_ms: u64) {
    if stage
        .approval_day
        .as_ref()
        .is_some_and(|day| day.expired(Utc::now()))
    {
        stage.approval_day = None;
    }
    // Cloud expires the request; an expired intent is never approvable.
    stage
        .pairings
        .retain(|_, staged| staged.intent.context().expires_at_ms > now_ms);
    if stage
        .transfer
        .as_ref()
        .is_some_and(|(_, staged)| staged.intent.context().expires_at_ms <= now_ms)
    {
        stage.transfer = None;
    }
    if stage
        .replacement
        .as_ref()
        .is_some_and(|replacement| replacement.context().expires_at_ms <= now_ms)
    {
        stage.replacement = None;
    }
    let expired: Vec<String> = stage
        .approvals
        .iter()
        .filter(|(_, staged)| staged.opened.context().expires_at_ms <= now_ms)
        .map(|(id, _)| id.clone())
        .collect();
    for id in expired {
        if let Some(staged) = stage.approvals.remove(&id)
            && stage.unavailable.len() < MAX_STAGED
        {
            stage.unavailable.insert(
                id,
                Unavailable {
                    credential: staged.opened.request().credential.clone(),
                    reason: "expired",
                },
            );
        }
    }
}

pub(super) fn status() -> Result<Value, Value> {
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let approval_passphrase_set = vault.relay_critical_passphrase_set().map_err(vault_error)?;
    let (session, expired) = crate::cloud::relay_status_with_expiry()
        .map_err(|_| error_body("unavailable", "relay sign-in state is unavailable"))?;
    let mut stage = stage()?;
    expire_staged(&mut stage, now_ms());
    if let Some(message) = stage.sign_in_failure {
        return Err(error_body("relay_sign_in_failed", message));
    }
    let owner_signed_in = stage.owner_authenticated(&session);
    let approval_day_expires_at = if owner_signed_in {
        active_approval_day(&vault, &stage, Utc::now())
            .map_err(relay_error)?
            .map(|(_, expires_at)| expires_at.to_rfc3339())
    } else {
        None
    };
    let transfer = match &stage.transfer {
        Some((id, staged)) if owner_signed_in => json!({
            "id": id,
            "stage": "confirm",
            "from": staged.intent.owner().device_id,
            "to": staged.intent.replacement().device_id,
            "code": staged.intent.comparison_code(),
        }),
        _ => stage
            .replacement
            .as_ref()
            .filter(|replacement| {
                session.authenticated
                    && session.api_origin.as_deref() == Some(replacement.origin())
                    && session.account_id.as_deref() == Some(replacement.context().account.as_str())
            })
            .map_or(Value::Null, |replacement| replacement.preview()),
    };
    Ok(json!({
        "approval_passphrase_set": approval_passphrase_set,
        "owner_signed_in": owner_signed_in,
        "relay_session_expired": expired,
        "approval_day_expires_at": approval_day_expires_at,
        "transfer": transfer,
    }))
}

pub(super) fn list_approvals() -> Result<Value, Value> {
    Vault::open_with_session().map_err(vault_error)?;
    let mut stage = stage()?;
    expire_staged(&mut stage, now_ms());
    let pairings = stage.pairings.iter().map(|(id, staged)| {
        let intent = &staged.intent;
        let device = if staged.enrollment_project.is_some() {
            intent.label().to_owned()
        } else {
            format!("{} · {}", intent.label(), intent.project())
        };
        json!({
            "id": id,
            "tier": "device",
            "device": device,
            "project": staged.enrollment_project,
            "code": intent.comparison_code(),
            "headless": staged.enrollment_project.is_some(),
        })
    });
    let approvals: Vec<Value> = pairings
        .chain(stage.approvals.iter().map(|(id, staged)| {
            let request = staged.opened.request();
            if let Some(keys) = staged.opened.import_keys() {
                return json!({
                    "id": id, "tier": "import", "device": staged.device, "agent": staged.agent,
                    "project": request.project, "keys": keys,
                });
            }
            json!({
                "id": id,
                "tier": match &staged.operation {
                    Some(operation) if operation.needs_passphrase() => "critical_operation",
                    Some(_) => "operation",
                    None if request.is_api() && staged.ring == AccessRing::Critical => "critical_operation",
                    None if request.is_api() => "operation",
                    None => staged.ring.as_str(),
                },
                "credential": request.credential,
                "agent": staged.agent,
                "device": staged.device,
                "action": request.action,
                "destination": staged.destination(),
            })
        }))
        .collect();
    let unavailable: Vec<Value> = stage
        .unavailable
        .iter()
        .map(|(id, entry)| json!({ "id": id, "credential": entry.credential, "reason": entry.reason }))
        .collect();
    Ok(json!({ "approvals": approvals, "unavailable": unavailable }))
}

pub(super) fn set_approval_passphrase(params: &Value) -> Result<Value, Value> {
    let passphrase = Zeroizing::new(required_string(params, "approval_passphrase")?);
    let confirm = Zeroizing::new(required_string(params, "confirm_approval_passphrase")?);
    if passphrase.as_str() != confirm.as_str() {
        return Err(error_body(
            "invalid_input",
            "approval passphrases do not match",
        ));
    }
    let vault = Vault::open_with_session().map_err(vault_error)?;
    if vault.relay_critical_passphrase_set().map_err(vault_error)? {
        return Err(error_body(
            "unsupported",
            "approval passphrase is already set; changing it needs the current passphrase",
        ));
    }
    vault
        .relay_set_critical_passphrase(None, &passphrase)
        .map_err(relay_error)?;
    Ok(json!({ "accepted": true }))
}

/// Queues Cloud sign-in and owner claim in the background worker.
pub(super) fn owner_sign_in() -> Result<Value, Value> {
    let vault = Vault::open_with_session().map_err(vault_error)?;
    if !vault.relay_critical_passphrase_set().map_err(vault_error)? {
        return Err(error_body(
            "invalid_input",
            "set the approval passphrase before signing in",
        ));
    }
    let mut stage = stage()?;
    if stage.sign_in_running || stage.replacement_running {
        return Err(error_body("busy", "relay sign-in is already running"));
    }
    let (session_issued_at, _) = Vault::session_metadata().map_err(vault_error)?;
    enqueue(Job::SignIn {
        epoch: stage.epoch,
        session_issued_at,
    })?;
    stage.sign_in_failure = None;
    stage.sign_in_running = true;
    Ok(json!({ "accepted": true }))
}

/// Runs one native scan that shows the given reason.
type TouchIdScan = fn(&Vault, &str) -> crate::core::Result<()>;

/// A critical approval without a passphrase uses Touch ID when the owner has
/// enabled it. The scan runs here, so a client cannot supply its result.
pub(super) fn decide_approval(params: &Value) -> Result<Value, Value> {
    #[cfg(target_os = "macos")]
    let scan =
        crate::core::touch_id::enrolled().then_some(crate::core::touch_id::approve as TouchIdScan);
    #[cfg(not(target_os = "macos"))]
    let scan = None;
    decide_approval_with(params, scan)
}

fn decide_approval_with(params: &Value, scan: Option<TouchIdScan>) -> Result<Value, Value> {
    let id = required_string(params, "id")?;
    let decision = required_string(params, "decision")?;
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let touch_id = match scan {
        Some(scan) if params.get("approval_passphrase").is_none() => {
            touch_id_approval(&vault, &id, &decision, scan)?
        }
        _ => None,
    };
    let mut stage = stage()?;
    expire_staged(&mut stage, now_ms());
    if stage.releases_fenced() {
        return Err(error_body("busy", "ownership transfer is in progress"));
    }
    if stage.pairings.contains_key(&id) {
        return decide_pairing(&vault, &mut stage, &id, &decision);
    }
    let staged = stage
        .approvals
        .get(&id)
        .ok_or_else(|| error_body("not_found", "approval is no longer pending"))?;
    if !stage.owner.as_ref().is_some_and(|owner| {
        owner.generation == staged.generation && owner.account == staged.opened.context().account
    }) {
        return Err(error_body("unavailable", "relay owner binding changed"));
    }
    if let Some(session) = &staged.import_session {
        if stage.completions.len() >= MAX_COMPLETIONS {
            return Err(error_body("busy", "relay outcome queue is full"));
        }
        let destination = match decision.as_str() {
            "deny" => None,
            "allow" => {
                super::protocol::require_destination_confirmation(params)?;
                Some((
                    required_string(params, "project")?,
                    required_string(params, "partition")?,
                ))
            }
            _ => {
                return Err(error_body(
                    "invalid_input",
                    "import requires a one-time decision",
                ));
            }
        };
        let sealed = vault
            .decide_relay_import(
                &staged.opened,
                session,
                destination
                    .as_ref()
                    .map(|(project, partition)| (project.as_str(), partition.as_str())),
            )
            .map_err(|error| match error {
                VaultError::DuplicateCredential(_) => error_body(
                    "conflict",
                    "A credential already exists. No keys were saved.",
                ),
                VaultError::ProjectNotFound(_) | VaultError::PartitionNotFound(_) => {
                    error_body("invalid_input", "Choose an existing project and partition.")
                }
                _ => error_body(
                    "unavailable",
                    "Import unavailable. Check the owner session and request.",
                ),
            })?;
        let completion = Completion {
            request_id: staged.request_id,
            generation: staged.generation,
            revision: staged.revision,
            outcome: if destination.is_some() {
                Outcome::Released
            } else {
                Outcome::Denied
            },
            sealed: Some(
                URL_SAFE_NO_PAD
                    .decode(sealed)
                    .map_err(|_| error_body("unavailable", "Check the vault before retrying."))?,
            ),
            enrollment_project: None,
            created_pairing: None,
        };
        stage.approvals.remove(&id);
        push_completion(&mut stage, completion);
        return Ok(json!({"accepted":true}));
    }
    if decision != "deny" && stage.releases.len() >= MAX_STAGED {
        return Err(error_body("busy", "relay release queue is full"));
    }
    let now = Utc::now();
    let require_confirmation = || {
        if let Some(approval) = &touch_id {
            return Ok(CriticalConfirmation::TouchId(approval));
        }
        params
            .get("approval_passphrase")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(CriticalConfirmation::Passphrase)
            .ok_or_else(|| error_body("invalid_input", "approval_passphrase is required"))
    };
    if let Some(operation) = &staged.operation {
        match decision.as_str() {
            "allow" => operation
                .recheck(&vault, &staged.opened)
                .map_err(|reason| error_body("unavailable", reason))?,
            "deny" => {}
            _ => {
                return Err(error_body(
                    "invalid_input",
                    "operation requires a one-time decision",
                ));
            }
        }
    }
    let mut day = None;
    let mut critical_confirmed = false;
    if decision == "allow_24h" && staged.ring == AccessRing::Critical {
        day = Some(
            vault
                .relay_resolve_for_day(&staged.opened, require_confirmation()?, now)
                .map_err(relay_error)?,
        );
    } else if decision == "allow" && staged.ring == AccessRing::Critical {
        vault
            .relay_resolve_critical(&staged.opened, require_confirmation()?, now)
            .map_err(relay_error)?;
        critical_confirmed = true;
    } else {
        let resolution = match (decision.as_str(), &staged.operation) {
            ("deny", _) => RelayResolution::Deny,
            ("allow", None) if staged.opened.request().is_api() => RelayResolution::AllowOperation,
            ("allow", Some(operation)) => {
                // Only a secondary credential or the SSH key can require it here.
                if operation.needs_passphrase() {
                    vault
                        .relay_confirm_critical_operation(&staged.opened, require_confirmation()?)
                        .map_err(relay_error)?;
                    critical_confirmed = true;
                }
                RelayResolution::AllowOperation
            }
            _ => return Err(error_body("invalid_input", "decision is not supported")),
        };
        vault
            .relay_resolve(&staged.opened, resolution, now)
            .map_err(relay_error)?;
    }
    if decision == "deny" {
        let completion = denied_completion(&vault, staged, now)?;
        if let Some(operation) = &staged.operation {
            operation.audit(&vault, staged.request_id, "RelaySshDenied");
        }
        stage.approvals.remove(&id);
        push_completion(&mut stage, completion);
    } else {
        let mut staged = stage
            .approvals
            .remove(&id)
            .expect("approval under stage lock");
        if let Some(operation) = &mut staged.operation {
            operation.approve_once(now, critical_confirmed);
            operation.audit(&vault, staged.request_id, "RelaySshApproved");
            if stage.releases_fenced() {
                operation.audit(&vault, staged.request_id, "RelaySshTransferFenced");
            }
        }
        push_release(&mut stage, staged);
    }
    if let Some(day) = day {
        stage.approval_day = Some(Arc::new(day));
        release_daily_pending(&vault, &mut stage, Utc::now());
    }
    Ok(json!({ "accepted": true }))
}

/// Scans for one critical request outside the stage lock, so a vault lock or
/// expiry during the scan wins. The caller rechecks the request afterwards.
fn touch_id_approval(
    vault: &Vault,
    id: &str,
    decision: &str,
    scan: TouchIdScan,
) -> Result<Option<RelayTouchIdApproval>, Value> {
    let (request, reason) = {
        let mut stage = stage()?;
        expire_staged(&mut stage, now_ms());
        let Some(staged) = stage.approvals.get(id) else {
            return Ok(None);
        };
        let critical = match (decision, &staged.operation) {
            ("allow", Some(operation)) => operation.needs_passphrase(),
            ("allow" | "allow_24h", None) => staged.ring == AccessRing::Critical,
            _ => false,
        };
        if !critical || stage.releases_fenced() || stage.releases.len() >= MAX_STAGED {
            return Ok(None);
        }
        let request = vault
            .relay_touch_id_request(&staged.opened)
            .map_err(relay_error)?;
        (request, scan_reason(staged, decision))
    };
    request
        .scan(|| scan(vault, &reason))
        .map(Some)
        .map_err(relay_error)
}

/// Names the exact request in the system prompt.
fn scan_reason(staged: &Staged, decision: &str) -> String {
    let request = staged.opened.request();
    let scope = if decision == "allow_24h" {
        "Allow paired agents for 24 hours, starting with"
    } else {
        "Approve"
    };
    format!(
        "{scope} {} for {}",
        prompt_text(&request.credential),
        prompt_text(&staged.destination())
    )
}

/// Keeps requester text on one short line and in its displayed order.
fn prompt_text(value: &str) -> String {
    const MAX: usize = 120;
    let mut visible = value.chars().filter(|character| {
        !character.is_control()
            && !matches!(
                character,
                '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
            )
    });
    let mut text: String = visible.by_ref().take(MAX).collect();
    if visible.next().is_some() {
        text.push('…');
    }
    text
}

fn active_approval_day<'a>(
    vault: &Vault,
    stage: &'a Stage,
    now: DateTime<Utc>,
) -> crate::core::Result<Option<(&'a RelayApprovalDay, DateTime<Utc>)>> {
    let (Some(owner), Some(day)) = (stage.owner.as_ref(), stage.approval_day.as_deref()) else {
        return Ok(None);
    };
    let Ok((issued_at, timeout)) = Vault::session_metadata() else {
        return Ok(None);
    };
    let deadline = day.effective_deadline(Vault::session_deadline(issued_at, timeout)?);
    if now >= deadline
        || !day.active_for(vault, &owner.account, owner.generation, issued_at, now)?
    {
        return Ok(None);
    }
    Ok(Some((day, deadline)))
}

fn release_daily_pending(vault: &Vault, stage: &mut Stage, now: DateTime<Utc>) {
    if stage.releases_fenced() {
        return;
    }
    let Ok(Some((day, _))) = active_approval_day(vault, stage, now) else {
        return;
    };
    let decisions: Vec<_> = stage
        .approvals
        .iter()
        .filter_map(|(id, staged)| {
            if staged.opened.request().requires_once() || staged.opened.is_import() {
                return None;
            }
            let result = vault
                .relay_authorize_with_day(&staged.opened, now, Some(day))
                .ok()?;
            (result.outcome != RelayOutcome::NeedsApproval).then(|| (id.clone(), result.outcome))
        })
        .take(MAX_STAGED.saturating_sub(stage.releases.len()))
        .collect();
    for (id, outcome) in decisions {
        let staged = stage
            .approvals
            .remove(&id)
            .expect("approval under stage lock");
        if outcome == RelayOutcome::Allowed {
            push_release(stage, staged);
        } else {
            let completion =
                denied_completion(vault, &staged, now).unwrap_or_else(|_| staged.failed());
            push_completion(stage, completion);
        }
    }
}

/// Pairs or denies the exact staged intent and queues the owner-signed result.
/// No credential or body is sent.
fn decide_pairing(
    vault: &Vault,
    stage: &mut Stage,
    id: &str,
    decision: &str,
) -> Result<Value, Value> {
    let staged = stage.pairings.get(id).expect("pairing under stage lock");
    let intent = &staged.intent;
    if !stage.owner.as_ref().is_some_and(|owner| {
        owner.generation == staged.generation
            && owner.account == intent.context().account
            && owner.origin == intent.origin()
    }) {
        return Err(error_body("unavailable", "relay owner binding changed"));
    }
    let now = now_ms();
    let (outcome, result) = match decision {
        "allow" => (Outcome::Released, RelayPairOutcome::Paired),
        "deny" => (Outcome::Denied, RelayPairOutcome::Denied),
        _ => return Err(error_body("invalid_input", "decision is not supported")),
    };
    let (sealed, created_pairing) = if let Some(project) = &staged.enrollment_project {
        vault.relay_decide_enrollment(intent, project, result, now)
    } else {
        if result == RelayPairOutcome::Paired {
            vault
                .relay_approve_pairing(intent, intent.project(), now)
                .map_err(relay_error)?;
        }
        vault
            .relay_seal_pair_result(intent, result, now)
            .map(|sealed| (sealed, None))
    }
    .map_err(relay_error)?;
    let sealed = URL_SAFE_NO_PAD
        .decode(sealed)
        .map_err(|_| error_body("unavailable", "relay result is invalid"))?;
    let completion = Completion {
        request_id: staged.request_id,
        generation: staged.generation,
        revision: staged.revision,
        outcome,
        sealed: Some(sealed),
        enrollment_project: staged.enrollment_project.clone(),
        created_pairing,
    };
    stage.pairings.remove(id);
    push_completion(stage, completion);
    Ok(json!({ "accepted": true }))
}

pub(super) fn remove_unavailable(params: &Value) -> Result<Value, Value> {
    let id = required_string(params, "id")?;
    Vault::open_with_session().map_err(vault_error)?;
    stage()?
        .unavailable
        .remove(&id)
        .map(|_| json!({ "accepted": true }))
        .ok_or_else(|| error_body("not_found", "request metadata is not listed"))
}

/// Verifies the passphrase locally before the replacement sends its intent.
pub(super) fn prepare_transfer(params: &Value) -> Result<Value, Value> {
    let id = required_string(params, "id")?;
    let passphrase = Zeroizing::new(required_string(params, "approval_passphrase")?);
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let (issued_at, _) = Vault::session_metadata().map_err(vault_error)?;
    let mut stage = stage()?;
    expire_staged(&mut stage, now_ms());
    let replacement = stage
        .replacement
        .as_ref()
        .filter(|replacement| {
            replacement.context().client_request_id == id
                && replacement.session_issued_at == issued_at
        })
        .cloned()
        .ok_or_else(|| error_body("not_found", "transfer is no longer pending"))?;
    if stage.replacement_running {
        return Err(error_body(
            "busy",
            "transfer is already waiting for approval",
        ));
    }
    let sealed = replacement
        .release(&vault, &passphrase)
        .map_err(relay_error)?;
    enqueue(Job::Transfer {
        epoch: stage.epoch,
        replacement,
        sealed,
    })?;
    stage.replacement_running = true;
    Ok(json!({"accepted": true}))
}

/// Owner side: after the owner compares the code, fences releases, signs the
/// Cloud transfer offer for the exact staged replacement keys and queues the
/// device-signed sealed offer. No password, vault key or credential is sent.
pub(super) fn confirm_transfer(params: &Value) -> Result<Value, Value> {
    let id = required_string(params, "id")?;
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let (session_issued_at, _) = Vault::session_metadata().map_err(vault_error)?;
    let mut stage = stage()?;
    expire_staged(&mut stage, now_ms());
    let (staged_id, staged) = stage
        .transfer
        .as_ref()
        .ok_or_else(|| error_body("not_found", "transfer is no longer pending"))?;
    if *staged_id != id {
        return Err(error_body("not_found", "transfer is no longer pending"));
    }
    let intent = &staged.intent;
    if staged.session_issued_at != session_issued_at
        || !stage.owner.as_ref().is_some_and(|owner| {
            owner.generation == staged.generation
                && owner.account == intent.context().account
                && owner.origin == intent.origin()
        })
    {
        return Err(error_body("unavailable", "relay owner binding changed"));
    }
    if stage.release_in_flight {
        return Err(error_body("busy", "a relay release is still running"));
    }
    if stage.completions.len() >= MAX_COMPLETIONS {
        return Err(error_body("busy", "the relay outcome queue is full"));
    }
    let (_, staged) = stage.transfer.take().expect("transfer under stage lock");
    fence_releases(&mut stage);
    let signed = sign_transfer(&vault, &staged);
    let (outcome, sealed, error) = match signed {
        Ok(sealed) => (Outcome::Released, Some(sealed), None),
        Err(error) => (Outcome::Failed, None, Some(error)),
    };
    // The signed offer has a shorter lifetime than ordinary outcomes.
    stage.completions.push_front(Completion {
        request_id: staged.request_id,
        generation: staged.generation,
        revision: staged.revision,
        outcome,
        sealed,
        enrollment_project: None,
        created_pairing: None,
    });
    let _ = enqueue(Job::Drain);
    error.map_or_else(|| Ok(json!({ "accepted": true })), Err)
}

/// Stops approvals and releases before the owner signs the offer. Cloud
/// settles the pending requests when the replacement claim commits.
fn fence_releases(stage: &mut Stage) {
    stage.transfer_fence = stage.owner.clone();
    stage.approvals.clear();
    stage.pairings.clear();
    stage.releases.clear();
}

/// Signs the Cloud offer with the current owner device and seals it to the
/// replacement's reply key. The caller holds no session pin.
fn sign_transfer(vault: &Vault, staged: &StagedTransfer) -> Result<Vec<u8>, Value> {
    let intent = &staged.intent;
    let offer_failed = || error_body("unavailable", "relay transfer offer failed");
    let (signing_key, encryption_key) = intent.replacement_keys().map_err(relay_error)?;
    let client = RelayClient::load().map_err(|_| error_body("unavailable", "cloud unavailable"))?;
    if client.origin() != intent.origin() {
        return Err(error_body("unavailable", "relay owner binding changed"));
    }
    let signer = VaultOwnerSigner::load().map_err(relay_error)?;
    if signer.device_id != intent.owner().device_id {
        return Err(error_body("unavailable", "relay owner binding changed"));
    }
    let offer = client
        .prepare_transfer(
            staged.generation,
            &signer,
            &intent.replacement().device_id,
            &signing_key,
            &encryption_key,
        )
        .map_err(|error| error_body("unavailable", network_code(error)))?;
    let sealed = vault
        .relay_seal_transfer_result(intent, &offer, now_ms())
        .map_err(relay_error)?;
    URL_SAFE_NO_PAD.decode(sealed).map_err(|_| offer_failed())
}

fn denied_completion(
    vault: &Vault,
    staged: &Staged,
    now: DateTime<Utc>,
) -> Result<Completion, Value> {
    sealed_completion(
        vault,
        staged,
        Outcome::Denied,
        RelayOutcome::Denied,
        None,
        now,
    )
}

fn sealed_completion(
    vault: &Vault,
    staged: &Staged,
    outcome: Outcome,
    decision: RelayOutcome,
    body: Option<&[u8]>,
    now: DateTime<Utc>,
) -> Result<Completion, Value> {
    let sealed = vault
        .relay_seal_result(&staged.opened, decision, body, ms(now))
        .map_err(relay_error)?;
    let sealed = URL_SAFE_NO_PAD
        .decode(sealed)
        .map_err(|_| error_body("unavailable", "relay result is invalid"))?;
    Ok(Completion {
        request_id: staged.request_id,
        generation: staged.generation,
        revision: staged.revision,
        outcome,
        sealed: Some(sealed),
        enrollment_project: None,
        created_pairing: None,
    })
}

fn push_release(stage: &mut Stage, staged: Staged) {
    if stage.releases_fenced() || stage.releases.len() == MAX_STAGED {
        push_completion(stage, staged.failed());
    } else {
        stage.releases.push_back(staged);
        let _ = enqueue(Job::Drain);
    }
}

fn push_completion(stage: &mut Stage, completion: Completion) {
    if stage.completions.len() >= MAX_COMPLETIONS {
        // The Cloud request expires; a dropped outcome never releases anything.
        tracing::warn!("relay outcome queue is full; outcome dropped");
        return;
    }
    stage.completions.push_back(completion);
    // A full queue already holds a drain job.
    let _ = enqueue(Job::Drain);
}

fn enqueue(job: Job) -> Result<(), Value> {
    let jobs = JOBS
        .lock()
        .map_err(|_| error_body("unavailable", "relay worker is unavailable"))?;
    let sender = jobs
        .as_ref()
        .ok_or_else(|| error_body("unavailable", "relay worker is unavailable"))?;
    sender.try_send(job).map_err(|error| match error {
        mpsc::error::TrySendError::Full(_) => error_body("busy", "relay worker is busy"),
        mpsc::error::TrySendError::Closed(_) => {
            error_body("unavailable", "relay worker is unavailable")
        }
    })
}

/// Runs relay network work until the owner server stops.
pub(super) async fn run_worker() {
    let ledger = RelayDeliveryLedger::new(Utc::now());
    let mut policy = PolicyEngine::load();
    let http = relay_http_client_builder().build().ok();
    let (sender, mut jobs) = mpsc::channel(JOB_QUEUE);
    if let Ok(mut slot) = JOBS.lock() {
        *slot = Some(sender);
    }
    let mut poll = tokio::time::interval(INBOX_POLL);
    let mut refresh = tokio::time::interval(SIGN_IN_REFRESH_CHECK);
    loop {
        tokio::select! {
            job = jobs.recv() => match job {
                Some(Job::SignIn { epoch, session_issued_at }) => {
                    finish_sign_in(epoch, sign_in(epoch, session_issued_at).await);
                }
                Some(Job::Transfer { epoch, replacement, sealed }) => {
                    finish_replacement(epoch, replacement.submit(epoch, &sealed).await);
                }
                Some(Job::Drain) => drain(&ledger, &mut policy, http.as_ref()).await,
                None => std::future::pending().await,
            },
            _ = poll.tick() => poll_inbox().await,
            _ = refresh.tick() => refresh_sign_in_if_due().await,
        }
    }
}

async fn refresh_sign_in_if_due() {
    let Ok((status, expired)) = crate::cloud::relay_status_with_expiry() else {
        return;
    };
    if !(status.authenticated || expired)
        || status.expires_at.is_none_or(|expires_at| {
            expires_at > Utc::now().timestamp() + SIGN_IN_REFRESH_LEAD_SECONDS
        })
    {
        return;
    }
    if let Err(error) = refresh_owner_relay_session().await
        && !matches!(error, CloudError::NotAuthenticated)
    {
        tracing::warn!("could not renew Cloud Relay sign-in");
    }
}

enum SignInOutcome {
    Owner {
        binding: OwnerBinding,
        releases_paused: bool,
    },
    Replacement(Arc<ReplacementTransfer>),
}

fn finish_sign_in(epoch: u64, result: Result<SignInOutcome, &'static str>) {
    let Ok(mut stage) = stage() else { return };
    stage.sign_in_running = false;
    match result {
        Ok(SignInOutcome::Owner {
            binding,
            releases_paused,
        }) if stage.epoch == epoch => {
            if stage.owner.as_ref() != Some(&binding) {
                let transfer_fence = stage
                    .transfer_fence
                    .take()
                    .filter(|fence| fence == &binding);
                *stage = Stage {
                    epoch,
                    transfer_fence,
                    ..Stage::default()
                };
            }
            if releases_paused {
                stage.transfer_fence = Some(binding.clone());
            }
            stage.owner = Some(binding);
            stage.replacement = None;
        }
        Ok(SignInOutcome::Replacement(replacement)) if stage.epoch == epoch => {
            let transfer_fence = stage.transfer_fence.take();
            *stage = Stage {
                epoch,
                transfer_fence,
                replacement: Some(replacement),
                ..Stage::default()
            };
        }
        Err(code) if stage.epoch == epoch && code != "session_changed" => {
            stage.sign_in_failure = Some(match code {
                "relay_oauth_unavailable" => {
                    "Cloud does not support relay sign-in at this address."
                }
                "relay_oauth_network" => "Could not reach Cloud for relay sign-in. Try again.",
                _ => "Could not complete Cloud relay sign-in. Try again.",
            });
            tracing::warn!(code, "relay owner sign-in failed");
        }
        _ => {}
    }
}

fn finish_replacement(epoch: u64, result: Result<OwnerBinding, &'static str>) {
    let Ok(mut stage) = stage() else { return };
    if stage.epoch != epoch {
        return;
    }
    stage.replacement_running = false;
    stage.replacement = None;
    match result {
        Ok(binding) => {
            // All queued work belonged to the previous owner generation.
            *stage = Stage {
                epoch: epoch.wrapping_add(1),
                owner: Some(binding),
                ..Stage::default()
            };
        }
        Err(code) => tracing::warn!(code, "relay owner transfer did not complete"),
    }
}

/// Cloud sign-in, local device key, then claim or verify this device as owner.
async fn sign_in(
    epoch: u64,
    session_issued_at: DateTime<Utc>,
) -> Result<SignInOutcome, &'static str> {
    ensure_current_session(epoch, session_issued_at)?;
    let signed_in = crate::cloud::relay_status()
        .map_err(|_| "sign_in_state_unavailable")?
        .authenticated;
    if !signed_in {
        CloudClient::for_relay()
            .map_err(|_| "cloud_unavailable")?
            .relay_login()
            .await
            .map_err(|error| match error {
                CloudError::ApiError(reason) if reason == "invalid_cli_oauth_configuration" => {
                    "relay_oauth_unavailable"
                }
                CloudError::Network(_) => "relay_oauth_network",
                _ => "sign_in_failed",
            })?;
    }
    ensure_current_session(epoch, session_issued_at)?;
    Vault::open_with_session()
        .and_then(|vault| vault.relay_device_ensure().map(drop))
        .map_err(|_| "locked")?;
    let signer = VaultOwnerSigner::load().map_err(|_| "device_unavailable")?;
    let client = RelayClient::load().map_err(|_| "cloud_unavailable")?;
    let lookup = client.owner().await.map_err(network_code)?;
    ensure_current_session(epoch, session_issued_at)?;
    let owner = match lookup.owner {
        Some(owner) => owner,
        None => match client
            .claim(&signer.device_id, &signer, &signer.encryption_public_key)
            .await
            .map_err(network_code)?
        {
            Write::Created(owner) | Write::Replayed(owner) => owner,
        },
    };
    if !local_owner(&owner, &signer) {
        let replacement =
            ReplacementTransfer::stage(client, lookup.account, owner, session_issued_at)?;
        ensure_current_session(epoch, session_issued_at)?;
        return Ok(SignInOutcome::Replacement(Arc::new(replacement)));
    }
    ensure_current_session(epoch, session_issued_at)?;
    let releases_paused = Vault::open_with_session()
        .and_then(|vault| {
            vault.relay_release_paused_for_transfer(&lookup.account, owner.generation)
        })
        .map_err(|_| "release_pause_unavailable")?;
    ensure_current_session(epoch, session_issued_at)?;
    Ok(SignInOutcome::Owner {
        binding: OwnerBinding {
            origin: client.origin().to_owned(),
            account: lookup.account,
            generation: owner.generation,
        },
        releases_paused,
    })
}

fn ensure_current_session(
    epoch: u64,
    session_issued_at: DateTime<Utc>,
) -> Result<(), &'static str> {
    if stage().map_err(|_| "unavailable")?.epoch != epoch
        || !Vault::session_metadata().is_ok_and(|(issued_at, _)| issued_at == session_issued_at)
    {
        return Err("session_changed");
    }
    Ok(())
}

fn network_code(error: RelayError) -> &'static str {
    match error {
        RelayError::Unconfirmed => "unconfirmed",
        RelayError::Rejected { .. } => "rejected",
        _ => "unavailable",
    }
}

fn local_owner(owner: &Owner, signer: &VaultOwnerSigner) -> bool {
    owner.device_id == signer.device_id
        && owner.signing_public_key == signer.signing_public_key
        && owner.encryption_public_key == signer.encryption_public_key
}

/// Loads a client and signer that still match the verified owner binding.
async fn verified_owner(
    binding: &OwnerBinding,
) -> Result<(RelayClient, VaultOwnerSigner), &'static str> {
    let signer = VaultOwnerSigner::load().map_err(|_| "device_unavailable")?;
    let client = RelayClient::load().map_err(|_| "cloud_unavailable")?;
    if client.origin() != binding.origin {
        return Err("owner_changed");
    }
    let lookup = client.owner().await.map_err(network_code)?;
    let owner = lookup.owner.ok_or("owner_missing")?;
    if lookup.account != binding.account
        || owner.generation != binding.generation
        || !local_owner(&owner, &signer)
    {
        return Err("owner_changed");
    }
    Ok((client, signer))
}

async fn drain(
    ledger: &RelayDeliveryLedger,
    policy: &mut PolicyEngine,
    http: Option<&reqwest::Client>,
) {
    let Some((epoch, binding)) = current_binding() else {
        return;
    };
    loop {
        let (completion, release) = {
            let Ok(mut stage) = stage() else { return };
            if stage.epoch != epoch {
                return;
            }
            let completion = stage.completions.pop_front();
            let release = if completion.is_none() {
                stage.releases.pop_front()
            } else {
                None
            };
            stage.release_in_flight = release.is_some();
            (completion, release)
        };
        let _in_flight = release.is_some().then_some(ReleaseInFlight);
        if completion.is_none() && release.is_none() {
            return;
        }
        let audit = |event| {
            if let Some(staged) = &release
                && let Some(operation) = &staged.operation
                && let Ok(vault) = Vault::open()
            {
                operation.audit(&vault, staged.request_id, event);
            }
        };
        let Ok((client, signer)) = verified_owner(&binding).await else {
            audit("RelaySshOwnerUnverified");
            tracing::warn!("relay owner unverified; outcome dropped");
            continue;
        };
        if current_binding().is_none_or(|(current, _)| current != epoch) {
            return;
        }
        let completion = match &release {
            Some(staged) => {
                if staged.generation != binding.generation
                    || staged.opened.context().account != binding.account
                {
                    audit("RelaySshOwnerChanged");
                    continue;
                }
                execute_release(
                    staged,
                    epoch,
                    ledger,
                    policy,
                    http,
                    Some((&client, &signer)),
                )
                .await
            }
            None => completion,
        };
        let Some(completion) = completion else {
            audit("RelaySshNoReply");
            continue;
        };
        if completion.generation != binding.generation {
            continue;
        }
        if let Err(error) = client
            .complete(
                completion.request_id,
                completion.generation,
                completion.revision,
                completion.outcome,
                CompletionPayload {
                    sealed: completion.sealed.as_deref(),
                    enrollment_project: completion.enrollment_project.as_deref(),
                },
                &signer,
            )
            .await
        {
            audit("RelaySshReplyUnconfirmed");
            completion.handle_rejection(epoch, &error);
            // Never retry: an unconfirmed write may already be final in Cloud.
            tracing::warn!(code = network_code(error), "relay outcome not confirmed");
        } else {
            audit("RelaySshReplyConfirmed");
        }
    }
}

async fn execute_release(
    staged: &Staged,
    epoch: u64,
    ledger: &RelayDeliveryLedger,
    policy: &mut PolicyEngine,
    http: Option<&reqwest::Client>,
    cloud: Option<(&RelayClient, &VaultOwnerSigner)>,
) -> Option<Completion> {
    let (issued_at, _) = Vault::session_metadata().ok()?;
    let session_current = || ensure_current_session(epoch, issued_at);
    let released = |body: &[u8]| {
        session_current().ok()?;
        let vault = Vault::open_with_session().ok()?;
        sealed_completion(
            &vault,
            staged,
            Outcome::Released,
            RelayOutcome::Allowed,
            Some(body),
            Utc::now(),
        )
        .ok()
    };
    if let Some(operation) = &staged.operation {
        return match operation
            .execute(&staged.opened, &staged.request_id, ledger, session_current)
            .await
        {
            SshOutcome::Succeeded => released(operation_relay::SUCCESS_BODY),
            SshOutcome::FailedChild => Some(staged.failed()),
            SshOutcome::TimedOut | SshOutcome::Canceled | SshOutcome::OutcomeUnknown => None,
        };
    }
    let Some(http) = http else {
        return Some(staged.failed());
    };
    let Ok(body) = upload_body(staged, cloud).await else {
        return Some(staged.failed());
    };
    // Cloud refuses a reply after the deadline, so a send that cannot be reported never starts.
    let send_limit = std::time::Duration::from_millis(
        staged
            .opened
            .context()
            .expires_at_ms
            .saturating_sub(now_ms() + REPLY_RESERVE_MS),
    );
    if send_limit.is_zero() {
        return Some(staged.failed());
    }
    policy.reload();
    let day = stage().ok()?.approval_day.clone();
    let prepared = Vault::open_with_session().ok().and_then(|vault| {
        prepare_relay_http(
            &vault,
            ledger,
            policy,
            &staged.opened,
            Utc::now(),
            day.as_deref(),
            body,
        )
        .ok()
    });
    let Some(prepared) = prepared else {
        return Some(staged.failed());
    };
    session_current().ok()?;
    let report = send_relay_http(prepared, http, send_limit).await;
    match report {
        RelayHttpReport::Refused { .. } => Some(staged.failed()),
        RelayHttpReport::Failed { .. } => None,
        RelayHttpReport::Delivered { .. } | RelayHttpReport::Selected { .. } => {
            released(&report.to_body())
        }
    }
}

/// Opens the reviewed upload body. Sealed chunks come only from the Cloud copy
/// bound to this delivered request and must match the signed size and digest.
async fn upload_body(
    staged: &Staged,
    cloud: Option<(&RelayClient, &VaultOwnerSigner)>,
) -> Result<Option<Zeroizing<Vec<u8>>>, ()> {
    let Some(source) = staged.opened.upload() else {
        return Ok(None);
    };
    let meta = staged
        .opened
        .request()
        .api_target()
        .ok()
        .and_then(|target| target.upload)
        .ok_or(())?;
    let mut chunks = Vec::new();
    if let Some((_, count)) = source.chunks() {
        let (client, signer) = cloud.ok_or(())?;
        for index in 0..count {
            chunks.push(
                client
                    .upload_chunk(staged.request_id, index, signer)
                    .await
                    .map_err(|_| ())?,
            );
        }
    }
    source.body(&meta, &chunks).map(Some).map_err(|_| ())
}

/// Clears `release_in_flight` when a popped release finishes or is dropped.
struct ReleaseInFlight;

impl Drop for ReleaseInFlight {
    fn drop(&mut self) {
        if let Ok(mut stage) = stage() {
            stage.release_in_flight = false;
        }
    }
}

fn current_binding() -> Option<(u64, OwnerBinding)> {
    let stage = stage().ok()?;
    stage.owner.clone().map(|owner| (stage.epoch, owner))
}

/// Restores a previously claimed owner after a restart or unlock. A saved
/// Cloud grant can never claim or replace a device without interactive setup.
async fn resume_saved_owner() -> Option<(u64, OwnerBinding, RelayClient, VaultOwnerSigner)> {
    let epoch = {
        let stage = stage().ok()?;
        if stage.sign_in_running || stage.sign_in_failure.is_some() || stage.replacement.is_some() {
            return None;
        }
        stage.epoch
    };
    let (issued_at, _) = Vault::session_metadata().ok()?;
    let client = RelayClient::load().ok()?;
    let signer = VaultOwnerSigner::load().ok()?;
    let lookup = client.owner().await.ok()?;
    let owner = lookup.owner?;
    if !local_owner(&owner, &signer) {
        return None;
    }
    let vault = Vault::open_with_session().ok()?;
    if !vault.relay_critical_passphrase_set().ok()? {
        return None;
    }
    let releases_paused = vault
        .relay_release_paused_for_transfer(&lookup.account, owner.generation)
        .ok()?;
    ensure_current_session(epoch, issued_at).ok()?;
    let binding = OwnerBinding {
        origin: client.origin().to_owned(),
        account: lookup.account,
        generation: owner.generation,
    };
    let mut stage = stage().ok()?;
    if stage.epoch != epoch || stage.sign_in_running {
        return None;
    }
    if releases_paused {
        stage.transfer_fence = Some(binding.clone());
    }
    stage.owner = Some(binding.clone());
    Some((epoch, binding, client, signer))
}

async fn poll_inbox() {
    if Vault::session_metadata().is_err() {
        let notice = poll_pairing_wake().await;
        if let Ok(mut stage) = stage() {
            stage.pairing_wake = notice;
        }
        return;
    }
    if let Ok(mut stage) = stage() {
        stage.pairing_wake = None;
    }
    let (epoch, binding, client, signer) = match current_binding() {
        Some((epoch, binding)) => {
            let Some((client, signer)) = verified_poll_owner(epoch, &binding).await else {
                return;
            };
            (epoch, binding, client, signer)
        }
        None => {
            let Some(resumed) = resume_saved_owner().await else {
                return;
            };
            resumed
        }
    };
    let Ok(inbox) = client
        .inbox(binding.generation, Presence::Unlocked, &signer)
        .await
    else {
        // Delivery may have happened; those requests expire in Cloud.
        return;
    };
    let Ok(vault) = Vault::open_with_session() else {
        return;
    };
    let Ok(mut stage) = stage() else { return };
    if stage.epoch != epoch {
        return;
    }
    let now = Utc::now();
    release_daily_pending(&vault, &mut stage, now);
    for delivered in inbox.requests {
        let staging = stage_delivered(
            &vault,
            &binding,
            inbox.generation,
            &delivered,
            now,
            stage.approval_day.as_deref(),
        );
        apply_staging(&mut stage, delivered.request.id, staging);
    }
}

async fn poll_pairing_wake() -> Option<PairingWake> {
    if !Vault::exists() {
        return None;
    }
    let client = RelayClient::load().ok()?;
    let lookup = client.owner().await.ok()?;
    if !lookup.pairing_pending {
        return None;
    }
    let owner = lookup.owner?;
    if !Vault::open()
        .ok()?
        .relay_device_matches_public(&owner.device_public())
        .ok()?
    {
        return None;
    }
    Some(PairingWake {
        origin: client.origin().to_owned(),
        account: lookup.account,
        observed_at: std::time::Instant::now(),
    })
}

async fn verified_poll_owner(
    epoch: u64,
    binding: &OwnerBinding,
) -> Option<(RelayClient, VaultOwnerSigner)> {
    match verified_owner(binding).await {
        Ok(verified) => Some(verified),
        Err("owner_changed" | "owner_missing") => {
            if let Ok(mut stage) = stage()
                && stage.epoch == epoch
            {
                *stage = Stage {
                    epoch: epoch.wrapping_add(1),
                    transfer_fence: stage.transfer_fence.take(),
                    ..Stage::default()
                };
            }
            None
        }
        Err(_) => None,
    }
}

/// What to do with one delivered request.
enum Staging {
    Approval(Box<Staged>),
    Pairing(Box<StagedPairing>),
    Transfer(Box<StagedTransfer>),
    Release(Box<Staged>),
    Unavailable(Unavailable, Completion),
    Complete(Completion),
    /// The request does not belong to this owner binding; let it expire.
    Ignore,
}

fn apply_staging(stage: &mut Stage, request_id: uuid::Uuid, staging: Staging) {
    let id = request_id.hyphenated().to_string();
    if stage.approvals.contains_key(&id) || stage.pairings.contains_key(&id) {
        return;
    }
    match staging {
        Staging::Approval(staged)
            if !stage.releases_fenced() && stage.approvals.len() < MAX_STAGED =>
        {
            if stage.approvals.insert(id, *staged).is_none() {
                stage.attention_id = Some(request_id);
            }
        }
        Staging::Approval(staged) => push_completion(stage, staged.failed()),
        Staging::Pairing(staged) if stage.pairings.len() < MAX_STAGED => {
            if stage.pairings.insert(id, *staged).is_none() {
                stage.attention_id = Some(request_id);
            }
        }
        Staging::Pairing(staged) => push_completion(
            stage,
            Completion {
                request_id: staged.request_id,
                generation: staged.generation,
                revision: staged.revision,
                outcome: Outcome::Failed,
                sealed: None,
                enrollment_project: None,
                created_pairing: None,
            },
        ),
        Staging::Transfer(staged) if stage.transfer.is_none() => {
            stage.transfer = Some((id, *staged));
            stage.attention_id = Some(request_id);
        }
        Staging::Transfer(staged) => push_completion(
            stage,
            Completion {
                request_id: staged.request_id,
                generation: staged.generation,
                revision: staged.revision,
                outcome: Outcome::Failed,
                sealed: None,
                enrollment_project: None,
                created_pairing: None,
            },
        ),
        Staging::Release(staged) => push_release(stage, *staged),
        Staging::Unavailable(entry, completion) => {
            if stage.unavailable.len() < MAX_STAGED {
                stage.unavailable.insert(id, entry);
            }
            push_completion(stage, completion);
        }
        Staging::Complete(completion) => push_completion(stage, completion),
        Staging::Ignore => {}
    }
}

impl Staged {
    fn failed(&self) -> Completion {
        Completion {
            request_id: self.request_id,
            generation: self.generation,
            revision: self.revision,
            outcome: Outcome::Failed,
            sealed: None,
            enrollment_project: None,
            created_pairing: None,
        }
    }
}

/// Opens and classifies one delivered request against the verified owner
/// binding. Routine and valid-window releases queue for worker execution.
fn stage_delivered(
    vault: &Vault,
    binding: &OwnerBinding,
    generation: u64,
    delivered: &DeliveredRequest,
    now: DateTime<Utc>,
    day: Option<&RelayApprovalDay>,
) -> Staging {
    let request = &delivered.request;
    let failure = |outcome| Completion {
        request_id: request.id,
        generation,
        revision: request.revision,
        outcome,
        sealed: None,
        enrollment_project: None,
        created_pairing: None,
    };
    if generation != binding.generation || request.owner_generation != binding.generation {
        return Staging::Ignore;
    }
    let Ok(expires_at_ms) = u64::try_from(request.expires_at) else {
        return Staging::Complete(failure(Outcome::Failed));
    };
    let context = RelayContext {
        account: binding.account.clone(),
        owner_generation: generation,
        requester_signing_key: URL_SAFE_NO_PAD.encode(delivered.requester_public_key),
        client_request_id: request.client_request_id.clone(),
        expires_at_ms,
    };
    let sealed = URL_SAFE_NO_PAD.encode(&delivered.sealed_request);
    if delivered.sealed_request.get(1) == Some(&PAIR_ENVELOPE_KIND) {
        // Only an explicit pair intent can stage a pairing; it never releases.
        return match vault.relay_open_pair_intent(&binding.origin, &context, &sealed, ms(now)) {
            Ok(intent)
                if delivered
                    .enrollment_project
                    .as_deref()
                    .is_none_or(|project| project == intent.project()) =>
            {
                Staging::Pairing(Box::new(StagedPairing {
                    intent,
                    request_id: request.id,
                    generation,
                    revision: request.revision,
                    enrollment_project: delivered.enrollment_project.clone(),
                }))
            }
            _ => Staging::Complete(failure(Outcome::Failed)),
        };
    }
    if delivered.sealed_request.get(1) == Some(&TRANSFER_ENVELOPE_KIND) {
        if delivered.enrollment_project.is_some() {
            return Staging::Complete(failure(Outcome::Failed));
        }
        // Only an explicit transfer intent can stage a transfer; the owner
        // still confirms it in the native UI.
        let opened = Vault::session_metadata().and_then(|(issued_at, _)| {
            vault
                .relay_open_transfer_intent(&binding.origin, &context, &sealed, ms(now))
                .map(|intent| (intent, issued_at))
        });
        return match opened {
            Ok((intent, session_issued_at)) => Staging::Transfer(Box::new(StagedTransfer {
                intent,
                request_id: request.id,
                generation,
                revision: request.revision,
                session_issued_at,
            })),
            Err(_) => Staging::Complete(failure(Outcome::Failed)),
        };
    }
    let Ok(opened) = vault.relay_open_request(&context, &sealed, ms(now)) else {
        return Staging::Complete(failure(Outcome::Failed));
    };
    if opened.is_import() {
        if delivered.enrollment_project.as_deref() != Some(&opened.request().project) {
            return Staging::Complete(failure(Outcome::Failed));
        }
        let (Ok(agent), Ok(session)) = (
            vault.inspect_relay_import(&opened),
            vault.import_session_revision(),
        ) else {
            return Staging::Complete(failure(Outcome::Failed));
        };
        return Staging::Approval(Box::new(Staged {
            request_id: request.id,
            generation,
            revision: request.revision,
            agent,
            device: context.requester_signing_key.chars().take(12).collect(),
            operation: None,
            ring: AccessRing::Restricted,
            opened,
            import_session: Some(session),
        }));
    }
    if opened.request().validate_delivery_input().is_err()
        || delivered
            .enrollment_project
            .as_deref()
            .is_some_and(|project| project != opened.request().project)
    {
        return Staging::Complete(failure(Outcome::Failed));
    }
    if opened.request().is_references() {
        let Ok(sealed) = vault.relay_references(&opened, now, operation_relay::references) else {
            return Staging::Complete(failure(Outcome::Failed));
        };
        let Ok(bytes) = URL_SAFE_NO_PAD.decode(sealed) else {
            return Staging::Complete(failure(Outcome::Failed));
        };
        return Staging::Complete(Completion {
            sealed: Some(bytes),
            ..failure(Outcome::Released)
        });
    }
    let view = match vault.relay_inspect(&opened, now) {
        Ok(view) => view,
        Err(VaultError::AuthRejected("credential unavailable")) => {
            let entry = Unavailable {
                credential: opened.request().credential.clone(),
                reason: "unknown_credential",
            };
            return Staging::Unavailable(entry, failure(Outcome::Failed));
        }
        Err(_) => return Staging::Complete(failure(Outcome::Failed)),
    };
    match view.status {
        RelayRequestStatus::Expired => {
            let entry = Unavailable {
                credential: view.credential,
                reason: "expired",
            };
            return Staging::Unavailable(entry, failure(Outcome::Failed));
        }
        RelayRequestStatus::Undecided | RelayRequestStatus::Pending => {}
        RelayRequestStatus::Allowed | RelayRequestStatus::Denied => {
            return Staging::Complete(failure(Outcome::Failed));
        }
    }
    let operation = if opened.request().is_ssh_operation() {
        match operation_relay::ApprovedTarget::load(vault, &view) {
            Ok(target) => Some(target),
            Err(_) => return Staging::Complete(failure(Outcome::Failed)),
        }
    } else {
        None
    };
    if matches!(view.status, RelayRequestStatus::Undecided)
        && let Some(target) = &operation
    {
        target.audit(vault, request.id, "RelaySshRequested");
    }
    let staged = Staged {
        request_id: request.id,
        generation,
        revision: request.revision,
        ring: view.ring,
        agent: view.pairing_label,
        device: view.requester_signing_key.chars().take(12).collect(),
        operation,
        import_session: None,
        opened,
    };
    match vault.relay_authorize_with_day(&staged.opened, now, day) {
        Ok(decision) if decision.outcome == RelayOutcome::Allowed => {
            Staging::Release(Box::new(staged))
        }
        Ok(decision) if decision.outcome == RelayOutcome::NeedsApproval => {
            Staging::Approval(Box::new(staged))
        }
        Ok(decision) if decision.outcome == RelayOutcome::Denied => {
            denied_completion(vault, &staged, now).map_or_else(
                |_| Staging::Complete(failure(Outcome::Failed)),
                Staging::Complete,
            )
        }
        _ => Staging::Complete(failure(Outcome::Failed)),
    }
}

fn relay_error(error: VaultError) -> Value {
    match error {
        VaultError::AuthRejected(reason) => error_body("rejected", reason),
        error => vault_error(error),
    }
}

fn ms(now: DateTime<Utc>) -> u64 {
    u64::try_from(now.timestamp_millis()).unwrap_or(u64::MAX)
}

fn now_ms() -> u64 {
    ms(Utc::now())
}

#[cfg(test)]
#[path = "relay_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "relay_transfer_acceptance.rs"]
mod transfer_acceptance;
