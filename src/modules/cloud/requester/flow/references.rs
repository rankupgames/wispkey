//! A saved reply is usable only after the active owner confirms its digest.
//! Cache misses, changed keys and damaged ciphertext request a full reply.
use super::*;
use crate::core::relay::{References, reference_revision};
use crate::secure_files;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedReply {
    client_request_id: String,
    expires_at_ms: u64,
    sealed: String,
}

impl RequesterReceipt {
    pub(super) fn reference_path(&self, project: &str) -> std::path::PathBuf {
        let scope = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            self.api_origin,
            self.account,
            self.owner.generation,
            URL_SAFE_NO_PAD.encode(self.owner.signing_public_key),
            URL_SAFE_NO_PAD.encode(self.requester_signing_key),
            project
        );
        super::super::store_directory().join(format!(
            "references-{}.json",
            reference_revision(scope.as_bytes())
        ))
    }

    fn cached(
        &self,
        keys: &crate::core::relay::RequesterKeys,
        project: &str,
    ) -> Option<(String, References)> {
        let path = self.reference_path(project);
        if !super::super::reject_link(&path).ok()? {
            return None;
        }
        let raw = secure_files::read_private_string(&path, 24 * 1024).ok()?;
        let saved: SavedReply = serde_json::from_str(&raw).ok()?;
        let context = RelayContext {
            client_request_id: saved.client_request_id,
            expires_at_ms: saved.expires_at_ms,
            ..self.context()
        };
        let opened = keys
            .open_result(
                &URL_SAFE_NO_PAD.encode(self.owner.signing_public_key),
                &context,
                &saved.sealed,
            )
            .ok()?;
        let bytes = opened.body()?;
        Some((
            reference_revision(bytes),
            References::decode(bytes, project)?,
        ))
    }
}

impl<T: RequesterTransport> RequesterFlow<T> {
    pub(super) fn prepare_references(
        &self,
        receipt: &mut RequesterReceipt,
        project: String,
    ) -> RelayRequest {
        let revision = receipt
            .cached(&self.signer.keys, &project)
            .map(|(revision, _)| revision);
        receipt.references = Some((project.clone(), revision.clone()));
        RelayRequest::references(project, revision)
    }

    pub(super) fn verify_references(
        &self,
        receipt: &RequesterReceipt,
        body: &[u8],
        sealed: &[u8],
    ) -> Result<References, RequesterError> {
        let (project, revision) = receipt
            .references
            .as_ref()
            .ok_or(RequesterError::ResultMismatch)?;
        if body == b"unchanged" {
            return receipt
                .cached(&self.signer.keys, project)
                .filter(|(digest, _)| Some(digest) == revision.as_ref())
                .map(|(_, data)| data)
                .ok_or(RequesterError::ResultMismatch);
        }
        let data = References::decode(body, project).ok_or(RequesterError::ResultMismatch)?;
        let saved = SavedReply {
            client_request_id: receipt.client_request_id.clone(),
            expires_at_ms: receipt.expires_at_ms,
            sealed: URL_SAFE_NO_PAD.encode(sealed),
        };
        let bytes = serde_json::to_vec(&saved).map_err(|_| RequesterError::ResultMismatch)?;
        secure_files::replace_private(&receipt.reference_path(project), &bytes)
            .map_err(|_| RequesterError::ReferenceStore)?;
        Ok(data)
    }
}
