//! Enrolled requesters can offer values, but only an unlocked owner chooses where to save them.
use super::{OpenedRelayRequest, RelayOutcome, RelayRequest, rejected};
use crate::core::{
    Result, Vault,
    local_import::{ImportWrite, is_valid_env_key, normalize_name},
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub(crate) const IMPORTED: &[u8] = b"env.imported.v1";
// Empty ACLs allow all proxy hosts. A parsed URL host can never contain a slash.
pub(crate) const NO_HTTP_HOST: &str = "/";
const ACTION: &str = "import.env";

#[derive(Serialize, Deserialize)]
pub(crate) struct RelayImport(pub(crate) Vec<(String, String)>);

impl Drop for RelayImport {
    fn drop(&mut self) {
        for (_, value) in &mut self.0 {
            value.zeroize();
        }
    }
}

impl std::fmt::Debug for RelayImport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RelayImport([redacted])")
    }
}

impl RelayRequest {
    pub(super) fn import(project: &str) -> Self {
        Self {
            project: project.into(),
            action: ACTION.into(),
            credential: "env".into(),
            target: "owner".into(),
        }
    }
}

impl RelayImport {
    pub(super) fn validate_payload(request: &RelayRequest, batch: Option<&Self>) -> Result<()> {
        let Some(batch) = batch else {
            return if request.action == ACTION {
                Err(rejected("missing import"))
            } else {
                Ok(())
            };
        };
        let mut names = std::collections::HashSet::new();
        if *request != RelayRequest::import(&request.project)
            || batch.0.is_empty()
            || batch.0.iter().any(|(key, value)| {
                let name = normalize_name(key);
                !is_valid_env_key(key)
                    || key.len() > 128
                    || name.is_empty()
                    || !names.insert(name)
                    || value.trim().is_empty()
                    || value.trim_start().starts_with("wk_")
                    || value.contains('\0')
            })
        {
            return Err(rejected("invalid import"));
        }
        Ok(())
    }
}

impl Vault {
    fn import_pairing(
        &self,
        opened: &OpenedRelayRequest,
    ) -> Result<super::approval::ActivePairing> {
        let pairing = self
            .relay_active_pairing(opened)?
            .ok_or_else(|| rejected("unpaired requester"))?;
        if opened.import.is_none()
            || super::approval::expired(opened, Utc::now())
            || self.resolve_project_id(&opened.request().project)? != pairing.project_id
            || self
                .relay_stored_decision(&pairing.id, &opened.context().client_request_id)?
                .is_some()
        {
            return Err(rejected("import unavailable"));
        }
        Ok(pairing)
    }

    pub(crate) fn inspect_relay_import(&self, opened: &OpenedRelayRequest) -> Result<String> {
        Ok(self.import_pairing(opened)?.label)
    }

    /// Persist one decision together with every encrypted row and its audit event.
    pub(crate) fn decide_relay_import(
        &self,
        opened: &OpenedRelayRequest,
        revision: &str,
        destination: Option<(&str, &str)>,
    ) -> Result<String> {
        self.with_current_import_session(revision, || {
            let pairing = self.import_pairing(opened)?;
            let (batch, envelope_digest) = opened
                .import
                .as_ref()
                .ok_or_else(|| rejected("missing import"))?;
            let (outcome, body) = if let Some((project, partition)) = destination {
                let destination = self.get_partition_in_project(project, partition)?;
                let mut prefix = normalize_name(partition);
                if prefix.is_empty() {
                    prefix = format!("partition-{}", destination.id);
                }
                for (key, value) in &batch.0 {
                    let name = format!("{prefix}-{}", normalize_name(key));
                    let saved = self.insert_import(
                        project,
                        &ImportWrite {
                            login: None,
                            name: &name,
                            value,
                            environment: partition,
                            hosts: NO_HTTP_HOST,
                            replace: false,
                        },
                    )?;
                    self.ensure_auth_usable(&saved.id, false, None)?;
                    crate::core::audit::try_log_event(
                        &self.db,
                        "CredentialAdded",
                        Some(&name),
                        None,
                        None,
                        None,
                        None,
                        None,
                        false,
                        None,
                        Some(project),
                    )?;
                }
                (RelayOutcome::Allowed, Some(IMPORTED))
            } else {
                (RelayOutcome::Denied, None)
            };
            let ctx = opened.context();
            self.db.execute(
                "INSERT INTO relay_decisions
                 (pairing_id,client_request_id,request_digest,outcome,expires_at_ms,decided_at)
                 VALUES (?1,?2,?3,?4,?5,?6)",
                rusqlite::params![
                    pairing.id,
                    ctx.client_request_id,
                    envelope_digest,
                    outcome.as_str(),
                    ctx.expires_at_ms as i64,
                    Utc::now().to_rfc3339()
                ],
            )?;
            self.relay_seal_result(opened, outcome, body, Utc::now().timestamp_millis() as u64)
        })
    }
}
