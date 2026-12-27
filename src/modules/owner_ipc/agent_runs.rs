//! Local, one-run reviews. The renderer can decide a public ID, but only the
//! CLI holding the independent receipt can collect the grant. Nothing pending
//! survives a lock or an owner restart.
use std::io::IsTerminal;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use ring::digest::{Digest, SHA256, digest};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::protocol::{error_body, required_string, vault_error};
use super::relay::{TouchIdScan, prompt_text, touch_id_scan};
use crate::core::agent_session::{AgentSession, RunRequest};
use crate::core::relay::CriticalConfirmation;
use crate::core::{self, Vault, VaultError};

const REVIEW_TIME: Duration = Duration::from_secs(120);
const MAX_PENDING: usize = 32;
static PENDING: Mutex<Vec<Review>> = Mutex::new(Vec::new());

struct Review {
    run: AgentSession,
    runner: String,
    session: DateTime<Utc>,
    deadline: Instant,
    receipt: Digest,
    confirmed: Option<Zeroizing<String>>,
}

fn pending(vault: &Vault) -> Result<MutexGuard<'static, Vec<Review>>, Value> {
    let mut queue = PENDING
        .lock()
        .map_err(|_| error_body("unavailable", "Agent reviews unavailable"))?;
    let now = Utc::now().timestamp();
    queue.retain(|item| {
        Some(item.session) == vault.session_issued_at()
            && item.deadline > Instant::now()
            && item.run.expires > now
    });
    Ok(queue)
}

fn stale() -> Value {
    error_body(
        "not_found",
        "Agent run denied, expired or no longer pending",
    )
}

pub(super) fn clear() {
    if let Ok(mut pending) = PENDING.lock() {
        pending.clear();
    }
}

pub(super) fn attention(vault: &Vault) -> Result<Option<String>, Value> {
    Ok(pending(vault)?
        .iter()
        .find(|item| item.confirmed.is_none())
        .map(|item| item.run.id.clone()))
}

pub(super) fn request(params: &Value) -> Result<Value, Value> {
    let request: RunRequest = serde_json::from_value(params.clone())
        .map_err(|_| error_body("invalid_input", "Invalid agent run request"))?;
    let vault = Vault::open_with_session().map_err(vault_error)?;
    if !vault.relay_critical_passphrase_set().map_err(vault_error)? {
        return Err(error_body(
            "setup_required",
            "Set an approval passphrase in Owner approvals first",
        ));
    }
    let (runner, scope, seconds) = request.resolve(&vault).map_err(vault_error)?;
    let (run, runner) = vault
        .prepare_run(&runner, scope, seconds)
        .map_err(vault_error)?;
    let receipt = Zeroizing::new(core::random::alphanumeric(48, false).map_err(vault_error)?);
    let mut queue = pending(&vault)?;
    if queue.len() >= MAX_PENDING {
        return Err(error_body("busy", "Agent review queue is full"));
    }
    let response = json!({"id":run.id,"receipt":receipt.as_str()});
    queue.push(Review {
        run,
        runner,
        session: vault.session_issued_at().ok_or_else(stale)?,
        deadline: Instant::now() + REVIEW_TIME,
        receipt: digest(&SHA256, receipt.as_bytes()),
        confirmed: None,
    });
    Ok(response)
}

pub(super) fn collect(params: &Value) -> Result<Value, Value> {
    let receipt = params["receipt"]
        .as_str()
        .filter(|s| s.len() == 48)
        .ok_or_else(stale)?;
    let expected = digest(&SHA256, receipt.as_bytes());
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let (review, confirmed) = {
        let mut queue = pending(&vault)?;
        let index = queue
            .iter()
            .position(|r| r.receipt.as_ref() == expected.as_ref())
            .ok_or_else(stale)?;
        let Some(confirmed) = queue[index].confirmed.take() else {
            return Ok(json!({"pending":true}));
        };
        (queue.remove(index), confirmed)
    };
    // Consume the receipt before issuance. An uncertain reply is never retried.
    let (run, secret) = vault
        .issue_approved_run(review.run, review.session, &confirmed)
        .map_err(vault_error)?;
    Ok(json!({"session":run,"capability":format!("{}.{}",run.id,secret)}))
}

fn metadata(run: &AgentSession, runner: &str, state: &str) -> Value {
    let scope = &run.scope;
    json!({
        "id":run.id, "state":state, "runner":runner, "runner_id":run.runner,
        "project":scope.bundle.project, "partition":scope.bundle.partition,
        "bundle":scope.bundle.name, "alternative":scope.alternative,
        "method":scope.method, "origin":scope.origin, "expires":run.expires,
    })
}

pub(super) fn list() -> Result<Value, Value> {
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let mut runs = Vec::new();
    for review in pending(&vault)?.iter() {
        let state = if review.confirmed.is_some() {
            "starting"
        } else {
            "pending"
        };
        runs.push(metadata(&review.run, &review.runner, state));
    }
    for (run, runner) in vault.unexpired_runs().map_err(vault_error)? {
        let state = if run.revoked { "revoked" } else { "active" };
        runs.push(metadata(&run, &runner, state));
    }
    Ok(json!({"runs":runs}))
}

pub(super) fn revoke(params: &Value) -> Result<Value, Value> {
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let run = vault
        .revoke_run(&required_string(params, "id")?)
        .map_err(vault_error)?;
    Ok(json!({"id":run.id,"state":"revoked"}))
}

pub(super) fn decide(params: &Value) -> Result<Value, Value> {
    decide_with(params, touch_id_scan())
}

fn decide_with(params: &Value, scan: Option<TouchIdScan>) -> Result<Value, Value> {
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let id = required_string(params, "id")?;
    let (run, runner) = {
        let mut queue = pending(&vault)?;
        let index = queue
            .iter()
            .position(|r| r.run.id == id && r.confirmed.is_none())
            .ok_or_else(stale)?;
        match params["decision"].as_str() {
            Some("deny") => {
                let review = queue.remove(index);
                review
                    .run
                    .audit(&vault, "AgentRunDenied", true)
                    .map_err(vault_error)?;
                return Ok(json!({"id":id, "state":"denied"}));
            }
            Some("allow") => (queue[index].run.clone(), queue[index].runner.clone()),
            _ => return Err(error_body("invalid_input", "Choose Allow or Deny")),
        }
    };
    // Never hold the queue mutex during a scan or password verification.
    let binding = serde_json::to_string(&run).map_err(|_| stale())?;
    let proof;
    let confirmation = match (params.get("approval_passphrase"), scan) {
        (None, Some(scan)) => {
            let reason = format!(
                "Allow {} to use {} / {} for {} on {}",
                prompt_text(&runner),
                prompt_text(&run.scope.bundle.project),
                prompt_text(&run.scope.bundle.name),
                run.scope.method,
                prompt_text(&run.scope.origin)
            );
            proof = vault
                .relay_touch_id_for(&id, binding.clone())
                .and_then(|request| request.scan(|| scan(&vault, &reason)))
                .map_err(vault_error)?;
            CriticalConfirmation::TouchId(&proof)
        }
        (Some(Value::String(passphrase)), _) if !passphrase.is_empty() => {
            CriticalConfirmation::Passphrase(passphrase)
        }
        _ => {
            return Err(error_body(
                "invalid_input",
                "An approval passphrase is required",
            ));
        }
    };
    let confirmed = vault
        .relay_verify_confirmation_for(&id, &binding, confirmation)
        .map_err(|_| {
            error_body(
                "rejected",
                "Approval failed. Check the passphrase or try again.",
            )
        })?;
    // A scan can outlive lock and unlock. An old handle must never invalidate
    // reviews staged during a replacement session.
    if Vault::session_metadata().map_err(vault_error)?.0
        != vault.session_issued_at().ok_or_else(stale)?
    {
        return Err(stale());
    }
    let mut queue = pending(&vault)?;
    let review = queue
        .iter_mut()
        .find(|r| r.run.id == id && r.confirmed.is_none())
        .ok_or_else(stale)?;
    review.confirmed = Some(Zeroizing::new(confirmed));
    Ok(json!({"id":id,"state":"starting"}))
}

/// The IPC listener serves one request at a time. Release the connection while
/// the owner reviews the request so that decisions and locks can still run.
pub(crate) async fn request_approval(request: RunRequest) -> core::Result<Value> {
    const INVALID: VaultError = VaultError::AuthRejected("invalid agent approval response");
    const UNAVAILABLE: VaultError =
        VaultError::AuthRejected("local owner unavailable; check the desktop and vault");
    async fn call(method: &str, params: Value) -> core::Result<Value> {
        let mut response = super::call(
            &super::socket_path(),
            json!({"method":method, "params":params}),
        )
        .await
        .map_err(|_| UNAVAILABLE)?;
        if response["ok"] != true {
            return Err(VaultError::AuthRejected(
                match response["error"]["code"].as_str() {
                    Some("setup_required") => {
                        "set an approval passphrase in Settings > Owner approvals first"
                    }
                    Some("locked") => "unlock the owner vault first",
                    Some("busy") => "agent review queue is full",
                    Some("not_found") => "agent run denied, expired or no longer pending",
                    _ => "agent run unavailable; check the owner, runner and bundle scope",
                },
            ));
        }
        Ok(response["result"].take())
    }
    let review = async {
        // Check the advertised owner and protocol before sending the run scope.
        if !super::is_live().await {
            return Err(UNAVAILABLE);
        }
        let mut started = call("agent_run_request", json!(request)).await?;
        let receipt = match started["receipt"].take() {
            Value::String(s) if s.len() == 48 => Zeroizing::new(s),
            _ => return Err(INVALID),
        };
        let id = started["id"]
            .as_str()
            .filter(|id| uuid::Uuid::parse_str(id).is_ok_and(|parsed| parsed.to_string() == *id))
            .ok_or(INVALID)?;
        if std::io::stderr().is_terminal() {
            eprintln!(
                "Review run {} in Settings > Vault > Agent runs within two minutes.",
                &id[..8]
            );
        }
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let result = call("agent_run_collect", json!({"receipt":receipt.as_str()})).await?;
            if result["pending"] == true {
                continue;
            }
            if result["session"]["id"] != id
                || !result["capability"].as_str().is_some_and(|s| {
                    s.split_once('.')
                        .is_some_and(|(run, secret)| run == id && secret.len() == 48)
                })
            {
                return Err(INVALID);
            }
            return Ok(json!({"session":result["session"],"capability":result["capability"]}));
        }
    };
    tokio::time::timeout(REVIEW_TIME + Duration::from_secs(5), review)
        .await
        .map_err(|_| {
            VaultError::AuthRejected("agent approval timed out; check the run before retrying")
        })?
}

#[cfg(test)]
#[path = "agent_run_tests.rs"]
mod tests;
