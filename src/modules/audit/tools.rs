//! Local call metadata only. Never accept caller IDs, arguments, bodies or error text.
use super::{FallbackAuditEntry, SIDELOAD_FALLBACK_AUDIT_FILE};
use crate::{core::Vault, secure_files};
use uuid::Uuid;

#[derive(Clone)]
pub(crate) struct Call(String);

impl Call {
    pub(crate) fn start(surface: &'static str, registered_name: &str) -> Self {
        let call = Self::new(surface, registered_name);
        call.event("ToolStarted", None);
        call
    }

    pub(crate) fn new(surface: &'static str, registered_name: &str) -> Self {
        Self(format!("{surface}/{registered_name}/{}", Uuid::new_v4()))
    }

    pub(crate) fn event(&self, event: &'static str, status: Option<u16>) {
        // A requester must never open the owner database. Use the local audit
        // export's private JSONL sink without creating a vault or changing ACLs.
        let dir = Vault::vault_dir();
        if !dir.is_dir() || dir.is_symlink() {
            return;
        }
        let row = FallbackAuditEntry {
            timestamp: chrono::Utc::now().to_rfc3339(),
            event_type: event.into(),
            credential_name: None,
            token_fingerprint: None,
            target_host: None,
            target_path: Some(self.0.clone()),
            http_method: None,
            response_status: status,
            denied: event == "ToolDenied",
            deny_reason: None,
            project_name: None,
            sink: "local-tools",
        };
        if let Ok(mut bytes) = serde_json::to_vec(&row) {
            bytes.push(b'\n');
            if secure_files::append_private_file(&dir.join(SIDELOAD_FALLBACK_AUDIT_FILE), &bytes)
                .is_err()
            {
                tracing::warn!("Local tool audit unavailable");
            }
        }
    }
}

tokio::task_local! {
    pub(crate) static CURRENT: Call;
}

pub(crate) fn step(event: &'static str, status: Option<u16>) {
    let _ = CURRENT.try_with(|call| call.event(event, status));
}

pub(crate) fn remote(outcome: crate::cloud::RequesterOutcome, status: Option<u16>) {
    step(remote_event(outcome), status);
}

pub(crate) fn remote_event(outcome: crate::cloud::RequesterOutcome) -> &'static str {
    use crate::cloud::RequesterOutcome::*;
    match outcome {
        Released => "ToolRemoteReleased",
        Denied => "ToolDenied",
        Failed => "ToolRemoteFailed",
        Cancelled => "ToolRemoteCancelled",
        Expired => "ToolRemoteExpired",
        OutcomeUnknown => "ToolRemoteUnknown",
    }
}
