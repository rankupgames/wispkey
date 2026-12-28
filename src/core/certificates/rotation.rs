//! Owner-only CSR rotation. Bind the replacement before retiring its predecessor.
use super::*;
use crate::pki::{IssueCertRequest, issue_certificate};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rotation {
    pub request_id: String,
    pub certificate_pem: String,
    pub csr: String,
    pub ca_cert: Option<String>,
    pub validity_days: u32,
}

#[derive(Serialize)]
pub(crate) struct Replacement {
    pub replaced: String,
    pub certificate: IssuedLeaf,
    pub certificate_pem: String,
}

const CHANGED: VaultError =
    VaultError::AuthRejected("rotation requires a fresh key and the same certificate scope");

fn same_profile(old: &str, new: &str) -> Result<()> {
    // Both inputs have passed the single-object leaf parser. Compare the
    // signed extensions, including SAN, key usage and authority identifier.
    let old = leaf_pem(old)?;
    let new = leaf_pem(new)?;
    let old = leaf_der(&old.contents)?;
    let new = leaf_der(&new.contents)?;
    if old.issuer().as_raw() != new.issuer().as_raw()
        || old.subject().as_raw() != new.subject().as_raw()
        || old.public_key().algorithm != new.public_key().algorithm
        || old.public_key().subject_public_key.data == new.public_key().subject_public_key.data
        || old.extensions().len() != new.extensions().len()
        || old
            .extensions()
            .iter()
            .zip(new.extensions())
            .any(|(a, b)| a.oid != b.oid || a.critical != b.critical || a.value != b.value)
    {
        return Err(CHANGED);
    }
    Ok(())
}

impl Vault {
    pub(crate) fn rotate_leaf(
        &self,
        scope: LeafScope<'_>,
        owner_id: &str,
        request: Rotation,
    ) -> Result<Replacement> {
        let request_id = Uuid::parse_str(&request.request_id).map_err(|_| INVALID)?;
        if request_id.is_nil() || request.csr.trim().is_empty() {
            return Err(INVALID);
        }
        let original = self.check_issued_leaf(scope, owner_id, &request.certificate_pem)?;
        let signer = self.prepare_leaf_issuer(scope.project, scope.ca_credential)?;
        if signer.authority != original.authority || signer.partition != scope.partition {
            return Err(MISMATCH);
        }
        let issued = issue_certificate(IssueCertRequest {
            ca_pem: &signer.ca_pem,
            ca_cert_pem: request.ca_cert.as_deref(),
            common_name: None,
            san: &[],
            validity_days: Some(request.validity_days),
            key_type: None,
            csr_pem: Some(&request.csr),
        })
        .map_err(|_| VaultError::AuthRejected("invalid rotation signing request or issuer"))?;
        if issued.private_key_pem.is_some()
            || issued.source != "csr"
            || issued.contains_issuer_key(&signer.ca_pem)
        {
            return Err(INVALID);
        }
        drop(signer);
        same_profile(&request.certificate_pem, &issued.certificate_pem)?;

        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let pin = self.pin_loaded_session()?;
        let previous = self.match_leaf(scope, owner_id, &original.identity)?;
        if previous.authority != original.authority {
            return Err(MISMATCH);
        }
        previous.identity.require_current(clock())?;
        let replacement =
            self.insert_issued_leaf(scope, &previous.authority, request_id, &issued)?;
        let at = self.mark_revoked(&previous)?;
        self.leaf_audit(
            "CertificateRevoked",
            scope.project,
            &previous.identity,
            None,
        )?;
        let path = format!(
            "leaf/{}/replacement/{}",
            previous.identity.fingerprint, replacement.identity.fingerprint
        );
        audit::try_log_event(
            &self.db,
            "CertificateRotated",
            None,
            None,
            None,
            Some(&path),
            None,
            None,
            false,
            None,
            Some(scope.project),
        )?;
        if self.leaf_status(&previous)? != revocation::Status::Revoked(at) {
            return Err(UNAVAILABLE);
        }
        self.match_leaf(scope, owner_id, &replacement.identity)?;
        let now = clock();
        previous.identity.require_current(now)?;
        replacement.identity.require_current(now)?;
        pin.validate(self)?;
        tx.commit()?;
        // The final decision takes a new writer reservation before acquiring
        // the session lock again. Release the original guard in that order.
        drop(pin);

        // The rotation is committed. A lost response is reconciled by
        // request ID in the inventory, never by generating another key.
        let certificate = self.check_issued_leaf(scope, owner_id, &issued.certificate_pem)?;
        Ok(Replacement {
            replaced: previous.identity.fingerprint,
            certificate,
            certificate_pem: issued.certificate_pem,
        })
    }
}
