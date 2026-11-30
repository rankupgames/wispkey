//! Session-bound tray decisions for single-use local stdin injection.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use ring::hmac;
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::protocol::{error_body, required_string, vault_error};
use crate::core::{Vault, access_ring::AccessRing};

const TTL: Duration = Duration::from_secs(120);
pub(super) const WINDOW_MINUTES: i64 = 24 * 60;
const WINDOW_PROOF: &[u8] = b"wispkey-local-approval-window-v1";
const MAX_REQUESTS: usize = 8;
static APPROVALS: LazyLock<Mutex<Approvals>> = LazyLock::new(|| Mutex::new(Approvals::default()));

#[derive(Default)]
struct Approvals {
    window: Option<ApprovalWindow>,
    requests: HashMap<Uuid, Request>,
}

struct ApprovalWindow {
    session: String,
    key: hmac::Key,
    deadline: Instant,
}

impl Approvals {
    fn retain_session(&mut self, revision: &str) {
        self.requests
            .retain(|_, request| request.session == revision);
        if self
            .window
            .as_ref()
            .is_some_and(|window| window.session != revision)
        {
            self.window = None;
        }
    }

    fn authorize(&self, params: &Value) -> bool {
        let Some((window, capability)) = self.window.as_ref().zip(params["approval"].as_str())
        else {
            return false;
        };
        let candidate = hmac::Key::new(hmac::HMAC_SHA256, capability.as_bytes());
        hmac::verify(
            &window.key,
            WINDOW_PROOF,
            hmac::sign(&candidate, WINDOW_PROOF).as_ref(),
        )
        .is_ok()
    }

    fn expire(&mut self) {
        let now = Instant::now();
        self.requests.retain(|_, request| request.deadline > now);
        if self
            .window
            .as_ref()
            .is_some_and(|window| window.deadline <= now)
        {
            self.window = None;
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Decision {
    Pending,
    Allowed,
    Denied,
}

struct Request {
    claimant: Uuid,
    project: String,
    credential: String,
    credential_id: String,
    revision: DateTime<Utc>,
    session: String,
    command: Vec<String>,
    directory: String,
    deadline: Instant,
    decision: Decision,
}

fn invalid() -> Value {
    error_body(
        "exec_approval_invalid",
        "The command approval is invalid or expired",
    )
}

fn uuid(params: &Value, field: &str) -> Result<Uuid, Value> {
    params[field]
        .as_str()
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or_else(invalid)
}

fn approvals() -> std::sync::MutexGuard<'static, Approvals> {
    let mut approvals = APPROVALS.lock().expect("local exec approval lock");
    approvals.expire();
    approvals
}

pub(super) fn clear() {
    *approvals() = Approvals::default();
}

pub(super) fn expire() {
    APPROVALS.lock().expect("local exec approval lock").expire();
}

pub(super) fn start_window(session: String) -> Value {
    let capability = Uuid::new_v4().simple().to_string();
    approvals().window = Some(ApprovalWindow {
        session,
        key: hmac::Key::new(hmac::HMAC_SHA256, capability.as_bytes()),
        deadline: Instant::now() + Duration::from_secs(WINDOW_MINUTES as u64 * 60),
    });
    Value::String(capability)
}

pub(super) fn pending(vault: &Vault) -> bool {
    let mut approvals = approvals();
    if approvals.requests.is_empty() {
        return false;
    }
    let Ok(session) = vault.operation_session_binding() else {
        *approvals = Approvals::default();
        return false;
    };
    approvals.retain_session(&session.revision);
    approvals
        .requests
        .values()
        .any(|request| request.decision == Decision::Pending)
}

pub(super) fn create(params: &Value) -> Result<Value, Value> {
    let project = required_string(params, "project")?;
    let credential = required_string(params, "credential")?;
    let directory = required_string(params, "directory")?;
    let command: Vec<String> =
        serde_json::from_value(params.get("command").cloned().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
    if project.len() > 256
        || credential.len() > 256
        || directory.len() > 4096
        || !Path::new(&directory).is_absolute()
        || !command
            .first()
            .is_some_and(|program| Path::new(program).is_absolute())
        || command.len() > 128
        || command.iter().map(String::len).sum::<usize>() > 32768
        || command.iter().any(|argument| argument.contains('\0'))
        || directory.contains('\0')
    {
        return Err(invalid());
    }
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let saved = vault
        .get_credential_in_project(&project, &credential)
        .map_err(vault_error)?;
    if vault
        .access_ring_in_project(&project, &credential)
        .map_err(vault_error)?
        != AccessRing::Restricted
    {
        return Err(error_body(
            "exec_approval_ring",
            "Local approval requires a restricted credential",
        ));
    }
    let session = vault.operation_session_binding().map_err(vault_error)?;
    let remaining = (session.expires_at - Utc::now())
        .to_std()
        .map_err(|_| invalid())?;
    let id = Uuid::new_v4();
    let claimant = Uuid::new_v4();
    let mut approvals = approvals();
    approvals.retain_session(&session.revision);
    if approvals.requests.len() >= MAX_REQUESTS {
        return Err(error_body(
            "busy",
            "Finish a pending command approval first",
        ));
    }
    approvals.requests.insert(
        id,
        Request {
            claimant,
            project,
            credential,
            credential_id: saved.id,
            revision: saved.updated_at,
            session: session.revision,
            command,
            directory,
            deadline: Instant::now() + TTL.min(remaining),
            decision: Decision::Pending,
        },
    );
    Ok(json!({"id":id.to_string(),"claimant":claimant.to_string()}))
}

pub(super) fn list(params: &Value) -> Result<Value, Value> {
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let session = vault
        .operation_session_binding()
        .map_err(vault_error)?
        .revision;
    let mut approvals = approvals();
    approvals.retain_session(&session);
    let pending: Vec<_> = approvals
        .requests
        .iter()
        .filter(|(_, request)| request.decision == Decision::Pending)
        .map(|(id, request)| {
            json!({
                "id":id.to_string(),"project":request.project,"credential":request.credential,
                "command":request.command,"directory":request.directory,
            })
        })
        .collect();
    Ok(json!({"approvals":pending, "ready":approvals.authorize(params)}))
}

pub(super) fn decide(params: &Value) -> Result<Value, Value> {
    let id = uuid(params, "id")?;
    let decision = match params["decision"].as_str() {
        Some("allow") => Decision::Allowed,
        Some("deny") => Decision::Denied,
        _ => return Err(invalid()),
    };
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let session = vault.operation_session_binding().map_err(vault_error)?;
    let mut approvals = approvals();
    approvals.retain_session(&session.revision);
    if !approvals.authorize(params) {
        return Err(error_body(
            "exec_approval_locked",
            "Unlock WispKey in the tray to approve commands",
        ));
    }
    let request = approvals
        .requests
        .get_mut(&id)
        .filter(|request| request.decision == Decision::Pending)
        .ok_or_else(invalid)?;
    request.decision = decision;
    Ok(json!({"accepted":true}))
}

pub(super) fn take(params: &Value) -> Result<Value, Value> {
    let id = uuid(params, "id")?;
    let claimant = uuid(params, "claimant")?;
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let session = vault.operation_session_binding().map_err(vault_error)?;
    let mut approvals = approvals();
    approvals.retain_session(&session.revision);
    let requests = &mut approvals.requests;
    let request = requests
        .get(&id)
        .filter(|request| request.claimant == claimant)
        .ok_or_else(invalid)?;
    if request.decision == Decision::Pending {
        return Ok(json!({"state":"pending"}));
    }
    let request = requests.remove(&id).ok_or_else(invalid)?;
    if request.decision == Decision::Denied {
        return Ok(json!({"state":"denied"}));
    }
    if approvals.window.is_none() {
        return Err(invalid());
    }
    Ok(json!({
        "state":"approved","project":request.project,"credential":request.credential,
        "credential_id":request.credential_id,"revision":request.revision,"session":request.session,
        "command":request.command,"directory":request.directory,
    }))
}

async fn call(method: &str, params: Value) -> Result<Value, String> {
    let reply = tokio::time::timeout(
        Duration::from_secs(5),
        super::call(
            &super::socket_path(),
            json!({"id":"exec","method":method,"params":params}),
        ),
    )
    .await
    .map_err(|_| "WispKey tray request timed out".to_string())?
    .map_err(|error| format!("WispKey tray unavailable: {error}"))?;
    if reply["ok"] != true {
        if method == "exec_approval_create" && reply["error"]["message"] == "unknown owner action" {
            return Err("The running WispKey owner service needs the updated CLI and tray".into());
        }
        return Err(reply["error"]["message"]
            .as_str()
            .unwrap_or("WispKey tray refused the request")
            .to_string());
    }
    Ok(reply["result"].clone())
}

/// Requests and consumes one approval for the command that this process will launch.
pub(crate) async fn request_secret(
    vault: &Vault,
    project: &str,
    credential: &str,
    command: &[String],
    directory: &str,
) -> Result<Zeroizing<String>, String> {
    let started = call(
        "exec_approval_create",
        json!({
            "project":project,"credential":credential,"command":command,"directory":directory
        }),
    )
    .await?;
    let id = started["id"].as_str().ok_or("Invalid tray response")?;
    let claimant = started["claimant"]
        .as_str()
        .ok_or("Invalid tray response")?;
    eprintln!("Approve this command in the WispKey tray.");
    let deadline = Instant::now() + TTL;
    loop {
        if Instant::now() >= deadline {
            return Err("Command approval expired".into());
        }
        let result = call("exec_approval_take", json!({"id":id,"claimant":claimant})).await?;
        match result["state"].as_str() {
            Some("pending") => tokio::time::sleep(Duration::from_millis(500)).await,
            Some("denied") => return Err("Command approval denied".into()),
            Some("approved") => {
                if result["project"] != project
                    || result["credential"] != credential
                    || result["command"] != json!(command)
                    || result["directory"] != directory
                    || Instant::now() >= deadline
                {
                    return Err("Tray approval does not match the command".into());
                }
                let credential_id = result["credential_id"]
                    .as_str()
                    .ok_or("Invalid tray response")?;
                let session = result["session"].as_str().ok_or("Invalid tray response")?;
                let revision = serde_json::from_value(result["revision"].clone())
                    .map_err(|_| "Invalid tray response")?;
                return vault
                    .decrypt_credential_for_approved_exec(
                        project,
                        credential,
                        credential_id,
                        revision,
                        session,
                    )
                    .map(Zeroizing::new)
                    .map_err(|error| error.to_string());
            }
            _ => return Err("Invalid tray response".into()),
        }
    }
}
