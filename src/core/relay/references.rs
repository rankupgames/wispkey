//! A project inventory is metadata only. It never grants a delivery.
use super::{OpenedRelayRequest, RelayRequest, decode_key32, rejected, valid_text};
use crate::core::{
    CredentialType, Result, Vault, access_ring::AccessRing,
    operation_grants::credential_revision_at,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct References {
    pub project: String,
    pub credentials: Vec<String>,
    pub operations: Vec<OperationReference>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OperationReference {
    pub credential: String,
    pub operation: String,
}

impl std::fmt::Debug for References {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("References").finish_non_exhaustive()
    }
}

impl References {
    pub(crate) fn decode(bytes: &[u8], project: &str) -> Option<Self> {
        let data: Self = serde_json::from_slice(bytes).ok()?;
        (data.project == project
            && data.credentials.iter().all(|name| valid_text(name, 128))
            && data.credentials.windows(2).all(|pair| pair[0] < pair[1])
            && data.operations.iter().all(|entry| {
                valid_text(&entry.credential, 128) && super::valid_operation_id(&entry.operation)
            }))
        .then_some(data)
    }
}

impl RelayRequest {
    pub(crate) fn references(project: String, revision: Option<String>) -> Self {
        Self {
            project,
            credential: "catalog".into(),
            action: "references.list".into(),
            target: revision.unwrap_or_else(|| "full".into()),
        }
    }

    pub(crate) fn is_references(&self) -> bool {
        self.action == "references.list"
            && self.credential == "catalog"
            && (self.target == "full" || decode_key32(&self.target).is_ok())
    }
}

pub(crate) fn reference_revision(bytes: &[u8]) -> String {
    super::encode_b64url(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

impl Vault {
    pub(crate) fn relay_references(
        &self,
        opened: &OpenedRelayRequest,
        now: DateTime<Utc>,
        load_operations: impl FnOnce(
            &str,
            &str,
            DateTime<Utc>,
        ) -> std::result::Result<
            Vec<(String, String, CredentialType)>,
            &'static str,
        >,
    ) -> Result<String> {
        let request = opened.request();
        let pairing = self
            .relay_active_pairing(opened)?
            .ok_or(rejected("pairing unavailable"))?;
        if !request.is_references()
            || self.resolve_project_id(&request.project)? != pairing.project_id
        {
            return Err(rejected("project out of scope"));
        }
        let mut data = References {
            project: request.project.clone(),
            credentials: vec![],
            operations: vec![],
        };
        let operations = load_operations(
            &pairing.project_id,
            &opened.context().requester_signing_key,
            now,
        )
        .map_err(rejected)?;
        for credential in self.list_credentials_in_project(&request.project)? {
            if !valid_text(&credential.name, 128)
                || credential_revision_at(&self.db, &pairing.project_id, &credential.id, now)
                    .is_err()
            {
                continue;
            }
            if !credential.hosts.is_empty()
                && !credential
                    .hosts
                    .iter()
                    .any(|host| host == super::NO_HTTP_HOST)
                && super::execute::credential_header(&credential.credential_type).is_ok()
            {
                data.credentials.push(credential.name.clone());
            }
            let mut named = operations
                .iter()
                .filter(|(id, _, required)| {
                    *id == credential.id && *required == credential.credential_type
                })
                .peekable();
            if named.peek().is_some()
                && self.transport_access_ring(&credential.id)? != AccessRing::Critical
                && self.auth_metadata_for_id(&credential.id)?.is_none()
            {
                data.operations
                    .extend(named.map(|(_, operation, _)| OperationReference {
                        credential: credential.name.clone(),
                        operation: operation.clone(),
                    }));
            }
        }
        let body = serde_json::to_vec(&data).map_err(|_| rejected("invalid references"))?;
        let bytes = if request.target == reference_revision(&body) {
            b"unchanged"
        } else {
            body.as_slice()
        };
        self.seal_reference_result(opened, bytes, now.timestamp_millis() as u64)
    }
}
