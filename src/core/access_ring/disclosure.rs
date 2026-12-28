//! A native tray action, never a plaintext IPC method. Each action spends
//! a fresh owner approval for one active critical credential.
use super::{AccessRing, AccessRingReview, Result, STALE_RING_REVIEW, Vault, rejected};
use crate::core::{
    CredentialType, LIFECYCLE_ACTIVE, WebsiteLoginPayload, audit,
    auth::AuthMetadata,
    browser,
    operation_session::OperationSessionBinding,
    relay::ApprovalEnrollment,
    session_store::{SessionStore, session_store},
};
use rusqlite::{Transaction, TransactionBehavior};
use serde::Deserialize;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Action {
    Reveal,
    Copy,
}

/// Only a review target and the requested gesture can cross the webview boundary.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraySecretRequest {
    review: AccessRingReview,
    action: Action,
}

#[derive(PartialEq)]
struct Snapshot {
    kind: CredentialType,
    revision: String,
    auth: Option<AuthMetadata>,
    approval: ApprovalEnrollment,
    #[cfg(target_os = "macos")]
    enrollment: Option<String>,
}

struct Reviewed {
    request: TraySecretRequest,
    session: OperationSessionBinding,
    snapshot: Snapshot,
    started: Instant,
}

impl TraySecretRequest {
    fn snapshot(&self, vault: &Vault) -> Result<Snapshot> {
        let r = &self.review;
        if r.access_ring != Some(AccessRing::Critical)
            || &vault.read_access_ring_review(&r.project, &r.name)? != r
        {
            return Err(rejected(STALE_RING_REVIEW));
        }
        let c = vault.get_credential_in_project(&r.project, &r.name)?;
        if c.lifecycle_state != LIFECYCLE_ACTIVE {
            return Err(rejected("credential inactive"));
        }
        vault.ensure_auth_lifecycle(&r.id, false, None)?;
        Ok(Snapshot {
            kind: c.credential_type,
            revision: browser::revision(vault, &r.id).map_err(rejected)?,
            auth: vault.auth_metadata_for_id(&r.id)?,
            approval: vault.approval_enrollment()?,
            #[cfg(target_os = "macos")]
            enrollment: crate::core::touch_id::enrolled()
                .then(crate::core::touch_id::approval_envelope)
                .transpose()?,
        })
    }

    fn bind(self, vault: &Vault) -> Result<Reviewed> {
        let tx = vault.db().unchecked_transaction()?;
        let snapshot = self.snapshot(vault)?;
        let session = vault.operation_session_binding()?;
        vault.pin_loaded_session()?;
        tx.commit()?;
        Ok(Reviewed {
            request: self,
            session,
            snapshot,
            started: Instant::now(),
        })
    }

    fn audit(&self, vault: &Vault, denied: bool) -> Result<()> {
        audit::try_log_event(
            vault.db(),
            match self.action {
                Action::Reveal => "CredentialReveal",
                Action::Copy => "CredentialCopy",
            },
            Some(&self.review.name),
            None,
            None,
            None,
            None,
            None,
            denied,
            denied.then_some("credential disclosure denied"),
            Some(&self.review.project),
        )?;
        Ok(())
    }
}

impl Reviewed {
    fn target(&self) -> String {
        let field = if self.snapshot.kind == CredentialType::WebsiteLogin {
            "password"
        } else {
            "secret"
        };
        let r = &self.request.review;
        format!("{field} for {:?} in project {:?}", r.name, r.project)
    }

    /// No database or session lock is held while the owner responds.
    /// Consume the review once and check all enrollments again at release.
    fn authorize(
        self,
        vault: &Vault,
        confirm: impl FnOnce(&Vault, &str, &ApprovalEnrollment) -> Result<bool>,
    ) -> Result<Option<Zeroizing<String>>> {
        let result = (|| {
            let validate = |record| -> Result<()> {
                vault.validate_loaded_session(&record)?;
                if self.started.elapsed() >= Duration::from_secs(90)
                    || vault.operation_session_binding_from_record(record)? != self.session
                    || self.request.snapshot(vault)? != self.snapshot
                {
                    return Err(rejected(STALE_RING_REVIEW));
                }
                Ok(())
            };
            let store = session_store();
            validate(store.load()?)?;
            let action = match self.request.action {
                Action::Reveal => "Reveal",
                Action::Copy => "Copy",
            };
            if !confirm(
                vault,
                &format!("{action} the {}", self.target()),
                &self.snapshot.approval,
            )? {
                return Ok(None);
            }
            let tx = Transaction::new_unchecked(vault.db(), TransactionBehavior::Immediate)?;
            let _guard = store.lock()?;
            validate(store.load_locked()?)?;
            let r = &self.request.review;
            let raw = Zeroizing::new(vault.read_credential_for_maintenance(&r.project, &r.name)?);
            let value = if self.snapshot.kind == CredentialType::WebsiteLogin {
                let mut login: WebsiteLoginPayload =
                    serde_json::from_str(&raw).map_err(|_| rejected("login unavailable"))?;
                login.username.zeroize();
                Zeroizing::new(login.password)
            } else {
                raw
            };
            if value.is_empty() || value.contains('\0') {
                return Err(rejected("credential text unavailable"));
            }
            self.request.audit(vault, false)?;
            validate(store.load_locked()?)?;
            tx.commit()?;
            Ok(Some(value))
        })();
        if result.is_err() {
            self.request.audit(vault, true)?;
        }
        result
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(i32)]
enum Method {
    TouchId,
    Passphrase,
    MasterPassword,
}

enum Answer {
    Cancel,
    UseMasterPassword,
    Confirm(Zeroizing<String>),
}

/// Each prompt is native. Only declining the system scan or choosing the
/// alternate button advances. Never try a typed password against both hashes.
fn confirm_owner(
    enrollment: &ApprovalEnrollment,
    touch_id_ready: bool,
    mut prompt: impl FnMut(Method) -> Result<Answer>,
    scan: impl FnOnce() -> Result<bool>,
) -> Result<bool> {
    if touch_id_ready {
        match prompt(Method::TouchId)? {
            Answer::Cancel => return Ok(false),
            Answer::Confirm(_) if scan()? => return Ok(true),
            Answer::Confirm(_) => (),
            Answer::UseMasterPassword => return Err(rejected("invalid owner action")),
        }
    }
    if enrollment.has_passphrase() {
        match prompt(Method::Passphrase)? {
            Answer::Cancel => return Ok(false),
            Answer::Confirm(input) => return enrollment.verify_passphrase(&input).map(|()| true),
            Answer::UseMasterPassword => (),
        }
    }
    match prompt(Method::MasterPassword)? {
        Answer::Cancel => Ok(false),
        Answer::Confirm(input) => enrollment.verify_master(&input).map(|()| true),
        Answer::UseMasterPassword => Err(rejected("invalid owner action")),
    }
}

#[cfg(target_os = "macos")]
mod native;

#[cfg(test)]
mod tests;
