//! Local access rings: an owner classification that limits which release paths
//! may decrypt a credential. Rings are orthogonal to project, instance, host,
//! auth registry and policy checks. They never establish identity.
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{Result, Vault, VaultError};

#[cfg(all(feature = "trusted-devices", any(target_os = "macos", test)))]
mod disclosure;
#[cfg(all(feature = "trusted-devices", target_os = "macos"))]
pub use disclosure::TraySecretRequest;

pub(crate) const ACCESS_RING_POLICY_KEY: &str = "access_ring_policy";
pub(crate) const ACCESS_RING_POLICY_VERSION: &str = "1";
pub(crate) const STALE_RING_REVIEW: &str = "access ring review is stale";
pub(crate) const RING_PASSWORD_REQUIRED: &str = "broadening an access ring requires owner password";
/// Shared by every local and delegated path, so it names no credential.
const CRITICAL_RELEASE_DENIED: &str = concat!(
    "access ring critical denies local and delegated release. This request queued no approval. ",
    "Use a paired HTTPS relay request. For a vault SSH key, use a named SSH operation ",
    "with a pinned host key. Use wispkey ssh exec on a paired requester or ",
    "wispkey operation execute with an owner-approved instance grant."
);

/// Records the ring policy for a new or migrated vault. An existing row is kept,
/// so an unsupported stored policy still fails closed.
pub(crate) fn insert_access_ring_policy(db: &Connection) -> rusqlite::Result<()> {
    db.execute(
        "INSERT OR IGNORE INTO vault_meta (key, value) VALUES (?1, ?2)",
        params![ACCESS_RING_POLICY_KEY, ACCESS_RING_POLICY_VERSION],
    )?;
    Ok(())
}

fn rejected(reason: &'static str) -> VaultError {
    VaultError::AuthRejected(reason)
}

/// Ordered from broadest to narrowest release.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessRing {
    Routine,
    Restricted,
    Critical,
}

impl AccessRing {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Routine => "routine",
            Self::Restricted => "restricted",
            Self::Critical => "critical",
        }
    }

    /// Strict parse for owner input and transport formats.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "routine" => Some(Self::Routine),
            "restricted" => Some(Self::Restricted),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

fn ring_label(ring: Option<AccessRing>) -> &'static str {
    ring.map_or("unclassified", AccessRing::as_str)
}

/// The exact credential and classification presented to the owner.
#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccessRingReview {
    pub(crate) project: String,
    project_id: String,
    pub(crate) name: String,
    id: String,
    updated_at: DateTime<Utc>,
    access_ring: Option<AccessRing>,
}

impl AccessRingReview {
    pub(crate) fn effective_ring(&self) -> AccessRing {
        self.access_ring.unwrap_or(AccessRing::Restricted)
    }
}

impl Vault {
    pub(crate) fn ensure_access_ring_policy(&self) -> Result<()> {
        let policy: Option<String> = self
            .db
            .query_row(
                "SELECT value FROM vault_meta WHERE key=?1",
                [ACCESS_RING_POLICY_KEY],
                |row| row.get(0),
            )
            .optional()?;
        if policy.as_deref() != Some(ACCESS_RING_POLICY_VERSION) {
            return Err(rejected("access ring policy unsupported"));
        }
        Ok(())
    }

    fn stored_access_ring(&self, credential_id: &str) -> Result<AccessRing> {
        Ok(self
            .explicit_access_ring(credential_id)?
            .unwrap_or(AccessRing::Restricted))
    }

    /// Transport the effective restriction, including the restricted default.
    /// Omitting an unclassified ring would let older readers ignore it.
    pub(crate) fn transport_access_ring(&self, credential_id: &str) -> Result<AccessRing> {
        self.ensure_access_ring_policy()?;
        self.stored_access_ring(credential_id)
    }

    /// Critical material is released to approved HTTPS destinations through the
    /// relay. Local and delegated egress cannot release it.
    pub(crate) fn ensure_noncritical_release(&self, credential_id: &str) -> Result<()> {
        self.ensure_access_ring_policy()?;
        if self.stored_access_ring(credential_id)? == AccessRing::Critical {
            return Err(rejected(CRITICAL_RELEASE_DENIED));
        }
        Ok(())
    }

    /// Checks an SSH identity for in-process authentication only. Any ring is
    /// accepted because the key never leaves this process; the caller enforces
    /// the confirmation a critical ring needs. Returns the name and stored ring.
    pub(crate) fn operation_identity(
        &self,
        project_id: &str,
        credential_id: &str,
    ) -> Result<(String, AccessRing)> {
        self.ensure_access_ring_policy()?;
        let (name, kind): (String, String) = self
            .db
            .query_row(
                "SELECT c.name, c.credential_type FROM credentials c JOIN partitions p ON p.id=c.partition_id
                 WHERE c.id=?1 AND p.project_id=?2 AND c.lifecycle_state != 'archived'",
                rusqlite::params![credential_id, project_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or(rejected("operation identity unavailable"))?;
        if !matches!(
            super::rows::parse_credential_type_column(0, &kind),
            Ok(super::CredentialType::ApiKey)
        ) {
            return Err(rejected("operation identity unavailable"));
        }
        self.ensure_auth_lifecycle(credential_id, true, None)?;
        Ok((name, self.stored_access_ring(credential_id)?))
    }

    /// Ciphertext of a checked SSH identity, for in-process decryption.
    pub(crate) fn operation_identity_ciphertext(
        &self,
        project_id: &str,
        credential_id: &str,
    ) -> Result<Vec<u8>> {
        self.operation_identity(project_id, credential_id)?;
        let encoded: String = self.db.query_row(
            "SELECT encrypted_value FROM credentials WHERE id=?1",
            [credential_id],
            |row| row.get(0),
        )?;
        self.decode_auth_ciphertext(credential_id, &encoded)
    }

    pub fn access_ring_in_project(&self, project: &str, name: &str) -> Result<AccessRing> {
        let credential = self.get_credential_in_project(project, name)?;
        self.stored_access_ring(&credential.id)
    }

    /// Owner classification. Broadening release needs a fresh interactive owner
    /// password; narrowing does not. The change bumps `updated_at`, so earlier
    /// browser and operation approvals for this revision become stale.
    /// Setting the stored ring again is a no-op. Returns the previous ring.
    /// The audit records metadata only.
    pub fn set_access_ring(
        &self,
        project: &str,
        name: &str,
        ring: AccessRing,
        owner_password: Option<&str>,
    ) -> Result<AccessRing> {
        let review = self.review_access_ring(project, name)?;
        self.set_reviewed_access_ring(&review, ring, owner_password)
    }

    pub(crate) fn review_access_ring(&self, project: &str, name: &str) -> Result<AccessRingReview> {
        let snapshot = self.db.unchecked_transaction()?;
        let review = self.read_access_ring_review(project, name)?;
        snapshot.commit()?;
        Ok(review)
    }

    fn read_access_ring_review(&self, project: &str, name: &str) -> Result<AccessRingReview> {
        self.ensure_access_ring_policy()?;
        let project_id = self.resolve_project_id(project)?;
        let credential = self.get_credential_in_project(project, name)?;
        let access_ring = self.explicit_access_ring(&credential.id)?;
        Ok(AccessRingReview {
            project: project.to_owned(),
            project_id,
            name: credential.name,
            id: credential.id,
            updated_at: credential.updated_at,
            access_ring,
        })
    }

    pub(crate) fn set_reviewed_access_ring(
        &self,
        review: &AccessRingReview,
        ring: AccessRing,
        owner_password: Option<&str>,
    ) -> Result<AccessRing> {
        let previous = review.effective_ring();
        let confirmation = if ring < previous {
            let password = owner_password
                .filter(|password| !password.is_empty())
                .ok_or(rejected(RING_PASSWORD_REQUIRED))?;
            Some(
                self.confirm_operation_owner_password(password)
                    .map_err(rejected)?,
            )
        } else {
            None
        };
        // Reserve the writer before locking the session, as other guarded
        // writes do. The guard stays held through the ring and audit commit.
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let store = super::session_store::session_store();
        let _session_guard = store.lock()?;
        let revalidate_session = || -> Result<()> {
            let record = store.load_locked()?;
            self.validate_loaded_session(&record)?;
            if let Some(proof) = confirmation.as_ref() {
                self.revalidate_owner_password_confirmation(proof, record)
                    .map_err(rejected)?;
            }
            Ok(())
        };
        revalidate_session()?;
        let current = self.read_access_ring_review(&review.project, &review.name)?;
        if &current != review {
            return Err(rejected(STALE_RING_REVIEW));
        }
        if current.access_ring == Some(ring) {
            return Ok(previous);
        }
        let changed = self.db.execute(
            "UPDATE credentials SET access_ring=?1, updated_at=?2 WHERE id=?3",
            params![ring.as_str(), Utc::now().to_rfc3339(), current.id],
        )?;
        if changed != 1 || self.explicit_access_ring(&current.id)? != Some(ring) {
            return Err(rejected(STALE_RING_REVIEW));
        }
        self.log_access_ring_change(
            &current.name,
            previous.as_str(),
            ring.as_str(),
            &current.project,
        )?;
        revalidate_session()?;
        tx.commit()?;
        Ok(previous)
    }

    /// Classifies a row inserted earlier in the caller's transaction. A new row
    /// needs no step-up: the owner supplied its value in the same call.
    pub(crate) fn classify_new_credential(
        &self,
        credential: &super::Credential,
        ring: AccessRing,
        project: &str,
    ) -> Result<()> {
        if self.db.is_autocommit() {
            return Err(rejected(
                "access ring classification requires a transaction",
            ));
        }
        self.ensure_access_ring_policy()?;
        let changed = self.db.execute(
            "UPDATE credentials SET access_ring=?1 WHERE id=?2 AND access_ring IS NULL",
            params![ring.as_str(), credential.id],
        )?;
        if changed != 1 {
            return Err(rejected(
                "access ring classification requires a new credential",
            ));
        }
        self.log_access_ring_change(&credential.name, "unclassified", ring.as_str(), project)
    }

    /// Applies a transported classification to an existing row inside the
    /// caller's transport transaction. A snapshot may keep or narrow a ring,
    /// but never broaden it: only the local owner control can broaden.
    pub(crate) fn replace_transport_access_ring(
        &self,
        credential_id: &str,
        name: &str,
        project: &str,
        ring: Option<AccessRing>,
    ) -> Result<()> {
        if self.db.is_autocommit() {
            return Err(VaultError::InvalidBundle(
                "transport transaction required".into(),
            ));
        }
        let previous = self.explicit_access_ring(credential_id)?;
        if previous == ring {
            return Ok(());
        }
        self.ensure_access_ring_policy()?;
        if ring.unwrap_or(AccessRing::Restricted) < previous.unwrap_or(AccessRing::Restricted) {
            return Err(VaultError::InvalidBundle(
                "snapshot cannot broaden an access ring".into(),
            ));
        }
        self.db.execute(
            "UPDATE credentials SET access_ring=?1 WHERE id=?2",
            params![ring.map(AccessRing::as_str), credential_id],
        )?;
        self.log_access_ring_change(name, ring_label(previous), ring_label(ring), project)
    }

    fn log_access_ring_change(
        &self,
        name: &str,
        previous: &str,
        next: &str,
        project: &str,
    ) -> Result<()> {
        let detail = format!("{previous}->{next}");
        crate::core::audit::try_log_event(
            &self.db,
            "AccessRingChanged",
            Some(name),
            None,
            None,
            Some(&detail),
            None,
            None,
            false,
            None,
            Some(project),
        )?;
        Ok(())
    }

    /// The explicit classification, or none when the owner never classified
    /// the credential (restricted by default).
    pub(crate) fn explicit_access_ring(&self, credential_id: &str) -> Result<Option<AccessRing>> {
        let stored: Option<String> = self.db.query_row(
            "SELECT access_ring FROM credentials WHERE id=?1",
            [credential_id],
            |row| row.get(0),
        )?;
        stored
            .as_deref()
            .map(|value| {
                AccessRing::parse(value).ok_or(rejected("access ring classification unsupported"))
            })
            .transpose()
    }
}
