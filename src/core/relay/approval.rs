//! Vault-local relay approval records. A pairing binds one requester signing
//! key to its reply key, the Cloud account, the owner generation and one
//! project. HTTP reads with a noncritical credential can proceed immediately.
//! Critical reads require the owner passphrase or a live daily approval for
//! the same owner session. Named operations require an explicit owner decision
//! for each request, and the passphrase when the credential is critical.
//!
//! A pending decision row binds the request digest. Only a pending row can
//! change, and only to a final outcome. Unknown, revoked, mismatched, expired
//! or replayed requests are denied.

use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use uuid::Uuid;

use super::envelope::{OpenedRelayRequest, RelayContext, RelayOutcome};
use super::{CRITICAL_APPROVAL_DAY_SECONDS, create_schema, rejected, valid_text};
use crate::core::access_ring::AccessRing;
use crate::core::operation_grants::credential_revision_at;
use crate::core::{Result, Vault, VaultError};

const CRITICAL_PASSPHRASE_SETTING: &str = "critical_passphrase_hash";
const MIN_CRITICAL_PASSPHRASE_CHARS: usize = 12;
const PENDING: &str = "needs_approval";
const DAILY_APPROVAL_REASON: &str = "daily relay approval";
pub(super) const DAILY_REVISION_PREFIX: &str = "daily:";

/// In-memory proof of one passphrase or Touch ID check. It is never accepted from IPC.
pub(crate) struct RelayApprovalDay {
    id: Uuid,
    account: String,
    generation: u64,
    session_issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    deadline: std::time::Instant,
    passphrase_binding: ring::digest::Digest,
}

impl RelayApprovalDay {
    pub(crate) fn effective_deadline(
        &self,
        session_deadline: Option<DateTime<Utc>>,
    ) -> DateTime<Utc> {
        session_deadline.map_or(self.expires_at, |deadline| deadline.min(self.expires_at))
    }

    /// Bind a final decision to this live grant using the existing revision
    /// field. Older clients reject the tagged value as a revision mismatch.
    pub(super) fn bind_revision(&self, revision: &str) -> String {
        format!("{DAILY_REVISION_PREFIX}{}:{revision}", self.id)
    }

    pub(crate) fn expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at || std::time::Instant::now() >= self.deadline
    }

    pub(crate) fn active_for(
        &self,
        vault: &Vault,
        account: &str,
        generation: u64,
        issued_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        if self.expired(now)
            || self.account != account
            || self.generation != generation
            || self.session_issued_at != issued_at
        {
            return Ok(false);
        }
        Ok(vault.relay_critical_hash()?.is_some_and(|hash| {
            ring::digest::digest(&ring::digest::SHA256, hash.as_bytes()).as_ref()
                == self.passphrase_binding.as_ref()
        }))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayPairing {
    pub id: String,
    pub account: String,
    pub owner_generation: u64,
    pub requester_signing_key: String,
    pub project_id: String,
    pub label: String,
    pub active: bool,
    pub created_at: String,
}

/// Owner decision for one pending request. `Debug` is not derived so the
/// passphrase cannot reach logs.
#[derive(Clone, Copy)]
pub enum RelayResolution<'a> {
    /// Critical only: allows this exact request, including a named operation.
    AllowCritical { passphrase: &'a str },
    /// Allows one named operation with a noncritical credential.
    AllowOperation,
    /// Denies this exact request.
    Deny,
}

/// One critical request captured before its Touch ID scan.
#[cfg_attr(not(any(test, target_os = "macos")), allow(dead_code))]
pub(crate) struct RelayTouchIdRequest {
    client_request_id: String,
    digest: String,
    passphrase_hash: String,
}

/// Proof of one successful scan for one exact request. It is never accepted
/// from IPC; only `RelayTouchIdRequest::scan` constructs it.
pub(crate) struct RelayTouchIdApproval(RelayTouchIdRequest);

impl RelayTouchIdRequest {
    pub(crate) fn scan(self, scan: impl FnOnce() -> Result<()>) -> Result<RelayTouchIdApproval> {
        scan()?;
        Ok(RelayTouchIdApproval(self))
    }
}

/// How the owner confirmed one critical request.
#[derive(Clone, Copy)]
pub(crate) enum CriticalConfirmation<'a> {
    Passphrase(&'a str),
    TouchId(&'a RelayTouchIdApproval),
}

impl<'a> From<&'a str> for CriticalConfirmation<'a> {
    fn from(passphrase: &'a str) -> Self {
        Self::Passphrase(passphrase)
    }
}

#[derive(Clone, Copy)]
enum Resolution<'a> {
    Critical(CriticalConfirmation<'a>),
    Operation,
    Deny,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayRequestStatus {
    /// Opened but not yet authorized.
    Undecided,
    Pending,
    Allowed,
    Denied,
    Expired,
}

/// Authoritative approval facts from the opened signed request and the vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayApprovalView {
    pub pairing_id: String,
    pub pairing_label: String,
    pub account: String,
    pub requester_signing_key: String,
    pub project: String,
    pub credential: String,
    pub credential_id: String,
    pub ring: AccessRing,
    pub action: String,
    pub target: String,
    pub client_request_id: String,
    pub expires_at_ms: u64,
    pub status: RelayRequestStatus,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayDecision {
    pub outcome: RelayOutcome,
    pub reason: &'static str,
}

fn decision(outcome: RelayOutcome, reason: &'static str) -> RelayDecision {
    RelayDecision { outcome, reason }
}

fn argon2_hasher() -> Argon2<'static> {
    Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(65536, 3, 4, Some(32)).expect("valid argon2 params"),
    )
}

fn verify_phc(secret: &str, stored: &str) -> Result<bool> {
    let parsed = PasswordHash::new(stored).map_err(|_| rejected("relay verifier invalid"))?;
    Ok(argon2_hasher()
        .verify_password(secret.as_bytes(), &parsed)
        .is_ok())
}

/// SHA-256 over the length-prefixed signed request fields and its expiry.
pub(super) fn request_digest(opened: &OpenedRelayRequest) -> String {
    let request = opened.request();
    let mut context = ::ring::digest::Context::new(&::ring::digest::SHA256);
    for field in [
        &request.project,
        &request.credential,
        &request.action,
        &request.target,
    ] {
        context.update(&(field.len() as u64).to_be_bytes());
        context.update(field.as_bytes());
    }
    context.update(&opened.context().expires_at_ms.to_be_bytes());
    context
        .finish()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(super) fn expired(opened: &OpenedRelayRequest, now: DateTime<Utc>) -> bool {
    let now_ms = u64::try_from(now.timestamp_millis()).unwrap_or(u64::MAX);
    opened.context().expires_at_ms <= now_ms
}

pub(super) struct ActivePairing {
    pub(super) id: String,
    pub(super) project_id: String,
    pub(super) label: String,
}

pub(super) struct StoredDecision {
    pub(super) digest: String,
    pub(super) outcome: String,
    pub(super) credential_id: Option<String>,
    pub(super) revision: Option<String>,
    pub(super) decided_at: String,
}

pub(super) struct CredentialScope {
    pub(super) id: String,
    pub(super) revision: String,
    pub(super) ring: AccessRing,
}

impl Vault {
    /// Pairs the requester of an opened request.
    pub fn relay_pair(
        &self,
        opened: &OpenedRelayRequest,
        project: &str,
        label: &str,
    ) -> Result<RelayPairing> {
        let _ = self.ensure_unlocked()?;
        create_schema(&self.db)?;
        if !valid_text(label, 128) {
            return Err(rejected("relay pairing label invalid"));
        }
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let project_id = self.resolve_project_id(project)?;
        let pairing =
            self.relay_insert_pairing(opened.context(), opened.reply_key(), project_id, label)?;
        tx.commit()?;
        Ok(pairing)
    }

    /// Inserts an active pairing inside the caller's transaction. A fresh
    /// owner generation can replace an older pairing for the same account.
    pub(super) fn relay_insert_pairing(
        &self,
        context: &RelayContext,
        reply_key: &str,
        project_id: String,
        label: &str,
    ) -> Result<RelayPairing> {
        let pairing = RelayPairing {
            id: Uuid::new_v4().to_string(),
            account: context.account.clone(),
            owner_generation: context.owner_generation,
            requester_signing_key: context.requester_signing_key.clone(),
            project_id,
            label: label.to_string(),
            active: true,
            created_at: Utc::now().to_rfc3339(),
        };
        self.db.execute(
            "DELETE FROM relay_pairings
             WHERE requester_signing_key = ?1 AND account = ?2 AND owner_generation < ?3",
            params![
                pairing.requester_signing_key,
                pairing.account,
                pairing.owner_generation as i64
            ],
        )?;
        let inserted = self.db.execute(
            "INSERT INTO relay_pairings (
                 id, account, owner_generation, requester_signing_key,
                 reply_key, project_id, label, state, created_at
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'active', ?8)
             ON CONFLICT(requester_signing_key) DO NOTHING",
            params![
                pairing.id,
                pairing.account,
                pairing.owner_generation as i64,
                pairing.requester_signing_key,
                reply_key,
                pairing.project_id,
                pairing.label,
                pairing.created_at
            ],
        )?;
        if inserted == 0 {
            return Err(rejected("relay requester already paired"));
        }
        Ok(pairing)
    }

    pub fn relay_pairings(&self) -> Result<Vec<RelayPairing>> {
        let _ = self.ensure_unlocked()?;
        create_schema(&self.db)?;
        let mut statement = self.db.prepare(
            "SELECT id, account, owner_generation, requester_signing_key, project_id, label, state, created_at
             FROM relay_pairings ORDER BY created_at, id",
        )?;
        let pairings = statement
            .query_map([], |row| {
                Ok(RelayPairing {
                    id: row.get(0)?,
                    account: row.get(1)?,
                    owner_generation: row.get::<_, i64>(2)? as u64,
                    requester_signing_key: row.get(3)?,
                    project_id: row.get(4)?,
                    label: row.get(5)?,
                    active: row.get::<_, String>(6)? == "active",
                    created_at: row.get(7)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(pairings)
    }

    /// Undo only the unused row created for this refused first grant. Never
    /// erase an explicit revocation or cascade into existing approval history.
    pub(crate) fn relay_rollback_enrollment(&self, pairing_id: &str) -> Result<()> {
        let _ = self.ensure_unlocked()?;
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let session = self.pin_current_session()?;
        let removed = tx.execute(
            "DELETE FROM relay_pairings WHERE id=?1 AND state='active'
             AND NOT EXISTS (SELECT 1 FROM relay_approvals WHERE pairing_id=?1)
             AND NOT EXISTS (SELECT 1 FROM relay_decisions WHERE pairing_id=?1)",
            [pairing_id],
        )?;
        if removed == 0 {
            // A concurrent revocation is already final. Any other surviving
            // row cannot safely be discarded.
            let revoked: bool = tx.query_row(
                "SELECT state='revoked' FROM relay_pairings WHERE id=?1",
                [pairing_id],
                |row| row.get(0),
            )?;
            if !revoked {
                return Err(rejected("relay enrollment already used"));
            }
        }
        session.validate(self)?;
        tx.commit()?;
        Ok(())
    }

    /// Revokes a pairing and deletes its approvals. Decision rows stay until
    /// pruned so a revoked requester cannot replay a request id. The change
    /// commits only while the pinned owner session stays current.
    pub fn relay_revoke_pairing(&self, pairing_id: &str) -> Result<()> {
        let _ = self.ensure_unlocked()?;
        create_schema(&self.db)?;
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let session = self.pin_current_session()?;
        let changed = self.db.execute(
            "UPDATE relay_pairings SET state='revoked' WHERE id=?1 AND state='active'",
            [pairing_id],
        )?;
        if changed != 1 {
            return Err(rejected("relay pairing unavailable"));
        }
        self.db.execute(
            "DELETE FROM relay_approvals WHERE pairing_id=?1",
            [pairing_id],
        )?;
        session.validate(self)?;
        tx.commit()?;
        Ok(())
    }

    /// Sets the critical approval passphrase in an unlocked session. A first
    /// enrollment takes no current phrase. A change needs the current phrase;
    /// there is no reset. The phrase must not verify as the master password.
    /// Only an Argon2id hash is stored.
    pub fn relay_set_critical_passphrase(
        &self,
        current: Option<&str>,
        passphrase: &str,
    ) -> Result<()> {
        let _ = self.ensure_unlocked()?;
        create_schema(&self.db)?;
        if passphrase.chars().count() < MIN_CRITICAL_PASSPHRASE_CHARS {
            return Err(rejected("relay critical passphrase invalid"));
        }
        let master: String = self.db.query_row(
            "SELECT value FROM vault_meta WHERE key = 'password_hash'",
            [],
            |row| row.get(0),
        )?;
        if verify_phc(passphrase, &master)? {
            return Err(rejected(
                "relay critical passphrase matches master password",
            ));
        }
        let stored = self.relay_critical_hash()?;
        match (&stored, current) {
            (None, None) => {}
            (Some(hash), Some(current)) => {
                if !verify_phc(current, hash)? {
                    return Err(rejected("relay critical passphrase rejected"));
                }
            }
            (Some(_), None) => {
                return Err(rejected(
                    "relay critical passphrase change needs current phrase",
                ));
            }
            (None, Some(_)) => return Err(rejected("relay critical passphrase not enrolled")),
        }
        let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
        let hash = argon2_hasher()
            .hash_password(passphrase.as_bytes(), &salt)
            .map_err(|e| VaultError::Encryption(e.to_string()))?
            .to_string();
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let session = self.pin_current_session()?;
        let changed = match &stored {
            None => self.db.execute(
                "INSERT OR IGNORE INTO relay_settings (name, value) VALUES (?1, ?2)",
                params![CRITICAL_PASSPHRASE_SETTING, hash],
            )?,
            Some(previous) => self.db.execute(
                "UPDATE relay_settings SET value=?2 WHERE name=?1 AND value=?3",
                params![CRITICAL_PASSPHRASE_SETTING, hash, previous],
            )?,
        };
        if changed != 1 {
            return Err(rejected("relay critical passphrase changed concurrently"));
        }
        session.validate(self)?;
        tx.commit()?;
        Ok(())
    }

    /// Decides an opened request. Eligible HTTP reads are final at once.
    /// Named operations and critical reads outside a daily approval need an
    /// explicit decision. The same pending request
    /// may be authorized again; a final request id, or the same id with other
    /// signed fields, is rejected as a replay.
    pub fn relay_authorize(
        &self,
        opened: &OpenedRelayRequest,
        now: DateTime<Utc>,
    ) -> Result<RelayDecision> {
        self.relay_authorize_with_day(opened, now, None)
    }

    pub(crate) fn relay_authorize_with_day(
        &self,
        opened: &OpenedRelayRequest,
        now: DateTime<Utc>,
        day: Option<&RelayApprovalDay>,
    ) -> Result<RelayDecision> {
        let _ = self.ensure_unlocked()?;
        create_schema(&self.db)?;
        if expired(opened, now) {
            return Ok(decision(RelayOutcome::Denied, "request expired"));
        }
        let context = opened.context();
        if opened.is_import() {
            return Err(rejected("import requires owner review"));
        }
        let digest = request_digest(opened);
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let session = self.pin_current_session()?;
        let Some(pairing) = self.relay_active_pairing(opened)? else {
            return Ok(decision(RelayOutcome::Denied, "requester not paired"));
        };
        let existing = self.relay_stored_decision(&pairing.id, &context.client_request_id)?;
        if existing
            .as_ref()
            .is_some_and(|row| row.outcome != PENDING || row.digest != digest)
        {
            return Err(rejected("relay request replayed"));
        }
        let active_day = match day {
            Some(day)
                if day.active_for(
                    self,
                    &context.account,
                    context.owner_generation,
                    session.issued_at(),
                    now,
                )? =>
            {
                Some(day)
            }
            _ => None,
        };
        let (mut result, scope) =
            self.relay_evaluate(opened, &pairing, now, active_day.is_some())?;
        let grant = active_day.filter(|_| {
            result.outcome == RelayOutcome::Allowed
                && scope
                    .as_ref()
                    .is_some_and(|scope| scope.ring == AccessRing::Critical)
        });
        let changed = if let Some(row) = existing {
            if scope.as_ref().is_some_and(|scope| {
                row.credential_id.as_deref() != Some(scope.id.as_str())
                    || row.revision.as_deref() != Some(scope.revision.as_str())
            }) {
                result = decision(RelayOutcome::Denied, "relay credential changed");
            }
            if result.outcome == RelayOutcome::NeedsApproval {
                session.validate(self)?;
                return Ok(result);
            }
            self.relay_update_pending(
                &pairing.id,
                &context.client_request_id,
                &digest,
                result.outcome,
                row.revision.as_deref(),
                grant.filter(|_| result.outcome == RelayOutcome::Allowed),
                now,
            )?
        } else {
            let (credential_id, revision) = scope
                .map(|scope| {
                    let revision = match grant {
                        Some(day) => day.bind_revision(&scope.revision),
                        None => scope.revision,
                    };
                    (Some(scope.id), Some(revision))
                })
                .unwrap_or_default();
            self.db.execute(
                "INSERT INTO relay_decisions (pairing_id, client_request_id, request_digest, outcome, credential_id, credential_revision, expires_at_ms, decided_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    pairing.id,
                    context.client_request_id,
                    digest,
                    result.outcome.as_str(),
                    credential_id,
                    revision,
                    context.expires_at_ms as i64,
                    now.to_rfc3339()
                ],
            )?
        };
        if changed != 1 {
            return Err(rejected("relay request replayed"));
        }
        session.validate(self)?;
        tx.commit()?;
        Ok(result)
    }

    /// Returns the approval facts for an opened request without writing.
    /// Unpaired requests and unavailable credentials are errors.
    pub fn relay_inspect(
        &self,
        opened: &OpenedRelayRequest,
        now: DateTime<Utc>,
    ) -> Result<RelayApprovalView> {
        let _ = self.ensure_unlocked()?;
        create_schema(&self.db)?;
        let context = opened.context();
        let request = opened.request();
        let pairing = self
            .relay_active_pairing(opened)?
            .ok_or(rejected("relay requester not paired"))?;
        let scope = self
            .relay_credential_scope(opened, &pairing, now)?
            .map_err(rejected)?;
        let status = match self.relay_stored_decision(&pairing.id, &context.client_request_id)? {
            Some(row) if row.digest != request_digest(opened) => {
                return Err(rejected("relay request replayed"));
            }
            Some(row) if row.outcome == RelayOutcome::Allowed.as_str() => {
                RelayRequestStatus::Allowed
            }
            Some(row) if row.outcome == RelayOutcome::Denied.as_str() => RelayRequestStatus::Denied,
            _ if expired(opened, now) => RelayRequestStatus::Expired,
            Some(_) => RelayRequestStatus::Pending,
            None => RelayRequestStatus::Undecided,
        };
        Ok(RelayApprovalView {
            pairing_id: pairing.id,
            pairing_label: pairing.label,
            account: context.account.clone(),
            requester_signing_key: context.requester_signing_key.clone(),
            project: request.project.clone(),
            credential: request.credential.clone(),
            credential_id: scope.id,
            ring: scope.ring,
            action: request.action.clone(),
            target: request.target.clone(),
            client_request_id: context.client_request_id.clone(),
            expires_at_ms: context.expires_at_ms,
            status,
        })
    }

    /// Applies the owner decision to a pending request. The pending row,
    /// pairing, project, credential id, revision, lifecycle and ring are
    /// rechecked under the write lock and the current session pin. A rejected
    /// passphrase, unsupported tier or changed credential leaves the request
    /// pending. A final request is rejected as a replay.
    pub fn relay_resolve(
        &self,
        opened: &OpenedRelayRequest,
        resolution: RelayResolution<'_>,
        now: DateTime<Utc>,
    ) -> Result<RelayDecision> {
        let resolution = match resolution {
            RelayResolution::AllowCritical { passphrase } => {
                Resolution::Critical(passphrase.into())
            }
            RelayResolution::AllowOperation => Resolution::Operation,
            RelayResolution::Deny => Resolution::Deny,
        };
        self.relay_resolve_inner(opened, resolution, now, false)
            .map(|(decision, _)| decision)
    }

    pub(crate) fn relay_resolve_critical(
        &self,
        opened: &OpenedRelayRequest,
        confirmation: CriticalConfirmation<'_>,
        now: DateTime<Utc>,
    ) -> Result<RelayDecision> {
        self.relay_resolve_inner(opened, Resolution::Critical(confirmation), now, false)
            .map(|(decision, _)| decision)
    }

    pub(crate) fn relay_resolve_for_day<'a>(
        &self,
        opened: &OpenedRelayRequest,
        confirmation: impl Into<CriticalConfirmation<'a>>,
        now: DateTime<Utc>,
    ) -> Result<RelayApprovalDay> {
        if opened.request().is_ssh_operation() {
            return Err(rejected("relay approval tier unsupported"));
        }
        self.relay_resolve_inner(opened, Resolution::Critical(confirmation.into()), now, true)?
            .1
            .ok_or(rejected("daily relay approval was not established"))
    }

    fn relay_resolve_inner(
        &self,
        opened: &OpenedRelayRequest,
        resolution: Resolution<'_>,
        now: DateTime<Utc>,
        start_day: bool,
    ) -> Result<(RelayDecision, Option<RelayApprovalDay>)> {
        let _ = self.ensure_unlocked()?;
        create_schema(&self.db)?;
        if expired(opened, now) {
            return Err(rejected("relay request expired"));
        }
        // The passphrase check is slow; run it before the write lock.
        let verified_hash = if let Resolution::Critical(confirmation) = resolution {
            Some(self.relay_verify_confirmation(opened, confirmation)?)
        } else {
            None
        };
        let context = opened.context();
        let digest = request_digest(opened);
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let session = self.pin_current_session()?;
        if let Some(hash) = verified_hash.as_deref() {
            self.relay_critical_passphrase_unchanged(hash)?;
        }
        let pairing = self
            .relay_active_pairing(opened)?
            .ok_or(rejected("relay requester not paired"))?;
        let pending = self
            .relay_stored_decision(&pairing.id, &context.client_request_id)?
            .ok_or(rejected("relay request not pending"))?;
        if pending.outcome != PENDING || pending.digest != digest {
            return Err(rejected("relay request replayed"));
        }
        let result = if let Resolution::Deny = resolution {
            decision(RelayOutcome::Denied, "owner denied")
        } else {
            let scope = self
                .relay_credential_scope(opened, &pairing, now)?
                .map_err(rejected)?;
            if pending.credential_id.as_deref() != Some(scope.id.as_str())
                || pending.revision.as_deref() != Some(scope.revision.as_str())
            {
                return Err(rejected("relay credential changed"));
            }
            match (resolution, scope.ring) {
                (Resolution::Operation, AccessRing::Routine | AccessRing::Restricted)
                    if opened.request().is_ssh_operation() =>
                {
                    decision(RelayOutcome::Allowed, "owner approved operation")
                }
                (Resolution::Critical(confirmation), AccessRing::Critical) => decision(
                    RelayOutcome::Allowed,
                    match confirmation {
                        CriticalConfirmation::Passphrase(_) => "critical passphrase verified",
                        CriticalConfirmation::TouchId(_) => "critical Touch ID verified",
                    },
                ),
                _ => return Err(rejected("relay approval tier unsupported")),
            }
        };
        let day = verified_hash
            .filter(|_| start_day)
            .map(|hash| RelayApprovalDay {
                id: Uuid::new_v4(),
                account: context.account.clone(),
                generation: context.owner_generation,
                session_issued_at: session.issued_at(),
                expires_at: now + Duration::seconds(CRITICAL_APPROVAL_DAY_SECONDS),
                deadline: std::time::Instant::now()
                    + std::time::Duration::from_secs(CRITICAL_APPROVAL_DAY_SECONDS as u64),
                passphrase_binding: ring::digest::digest(&ring::digest::SHA256, hash.as_bytes()),
            });
        let changed = self.relay_update_pending(
            &pairing.id,
            &context.client_request_id,
            &digest,
            result.outcome,
            pending.revision.as_deref(),
            day.as_ref(),
            now,
        )?;
        if changed != 1 {
            return Err(rejected("relay request replayed"));
        }
        if day.is_some() {
            crate::core::audit::try_log_event(
                &self.db,
                "RelayDailyApprovalStarted",
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                Some("paired relay requests"),
                None,
            )?;
        }
        session.validate(self)?;
        tx.commit()?;
        Ok((result, day))
    }

    /// Deletes stale approval metadata only: expired approvals and approvals
    /// whose pairing is revoked, generation changed or credential revision
    /// changed. Also deletes decision rows past their request expiry. Never
    /// changes credentials, pairings or device keys.
    pub fn relay_prune_stale(&self, now: DateTime<Utc>) -> Result<usize> {
        let _ = self.ensure_unlocked()?;
        create_schema(&self.db)?;
        struct ApprovalRow {
            id: String,
            credential_id: String,
            revision: String,
            expires_at: String,
            generation: i64,
            pairing_active: bool,
            pairing_generation: i64,
            project_id: String,
        }
        let rows: Vec<ApprovalRow> = self
            .db
            .prepare(
                "SELECT a.id, a.credential_id, a.credential_revision, a.expires_at, a.owner_generation,
                        p.state = 'active', p.owner_generation, p.project_id
                 FROM relay_approvals a JOIN relay_pairings p ON p.id=a.pairing_id",
            )?
            .query_map([], |row| {
                Ok(ApprovalRow {
                    id: row.get(0)?,
                    credential_id: row.get(1)?,
                    revision: row.get(2)?,
                    expires_at: row.get(3)?,
                    generation: row.get(4)?,
                    pairing_active: row.get(5)?,
                    pairing_generation: row.get(6)?,
                    project_id: row.get(7)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        let tx = self.db.unchecked_transaction()?;
        let mut removed = 0;
        for row in rows {
            let expired = DateTime::parse_from_rfc3339(&row.expires_at)
                .map(|expiry| expiry <= now)
                .unwrap_or(true);
            let stale = expired
                || !row.pairing_active
                || row.generation != row.pairing_generation
                || !self
                    .relay_scope_revision(&row.project_id, &row.credential_id, now)
                    .is_ok_and(|(_, revision)| revision == row.revision);
            let id = row.id;
            if stale {
                removed += self
                    .db
                    .execute("DELETE FROM relay_approvals WHERE id=?1", [id])?;
            }
        }
        let now_ms = now.timestamp_millis();
        removed += self.db.execute(
            "DELETE FROM relay_decisions WHERE expires_at_ms <= ?1",
            [now_ms],
        )?;
        tx.commit()?;
        Ok(removed)
    }

    pub(super) fn relay_active_pairing(
        &self,
        opened: &OpenedRelayRequest,
    ) -> Result<Option<ActivePairing>> {
        let context = opened.context();
        Ok(self
            .db
            .query_row(
                "SELECT id, project_id, label FROM relay_pairings
                 WHERE requester_signing_key=?1 AND state='active' AND account=?2
                   AND owner_generation=?3 AND reply_key=?4",
                params![
                    context.requester_signing_key,
                    context.account,
                    context.owner_generation as i64,
                    opened.reply_key()
                ],
                |row| {
                    Ok(ActivePairing {
                        id: row.get(0)?,
                        project_id: row.get(1)?,
                        label: row.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    pub(super) fn relay_stored_decision(
        &self,
        pairing_id: &str,
        client_request_id: &str,
    ) -> Result<Option<StoredDecision>> {
        Ok(self
            .db
            .query_row(
                "SELECT request_digest, outcome, credential_id, credential_revision, decided_at
                 FROM relay_decisions WHERE pairing_id=?1 AND client_request_id=?2",
                params![pairing_id, client_request_id],
                |row| {
                    Ok(StoredDecision {
                        digest: row.get(0)?,
                        outcome: row.get(1)?,
                        credential_id: row.get(2)?,
                        revision: row.get(3)?,
                        decided_at: row.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    /// Changes only a pending row with the same digest. Returns the row count.
    #[allow(clippy::too_many_arguments)]
    fn relay_update_pending(
        &self,
        pairing_id: &str,
        client_request_id: &str,
        digest: &str,
        outcome: RelayOutcome,
        revision: Option<&str>,
        day: Option<&RelayApprovalDay>,
        now: DateTime<Utc>,
    ) -> Result<usize> {
        let daily_revision = day
            .zip(revision)
            .map(|(day, revision)| day.bind_revision(revision));
        Ok(self.db.execute(
            "UPDATE relay_decisions SET outcome=?4, credential_revision=COALESCE(?5, credential_revision), decided_at=?6
             WHERE pairing_id=?1 AND client_request_id=?2 AND request_digest=?3 AND outcome=?7",
            params![
                pairing_id,
                client_request_id,
                digest,
                outcome.as_str(),
                daily_revision,
                now.to_rfc3339(),
                PENDING
            ],
        )?)
    }

    fn relay_credential_id(&self, project_id: &str, name: &str) -> Result<String> {
        self.db
            .query_row(
                "SELECT c.id FROM credentials c JOIN partitions p ON p.id=c.partition_id
                 WHERE p.project_id=?1 AND c.name=?2",
                params![project_id, name],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(rejected("relay credential unavailable"))
    }

    /// Reports whether a critical passphrase is enrolled. Read-only: a vault
    /// that never used relay has no relay tables and reports `false`.
    pub fn relay_critical_passphrase_set(&self) -> Result<bool> {
        let _ = self.ensure_unlocked()?;
        let has_table: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='relay_settings')",
            [],
            |row| row.get(0),
        )?;
        Ok(has_table && self.relay_critical_hash()?.is_some())
    }

    /// Slow check; call it before the write lock. Returns the verified hash
    /// for `relay_critical_passphrase_unchanged` inside the transaction.
    pub(crate) fn relay_verify_critical_passphrase(&self, passphrase: &str) -> Result<String> {
        let stored = self
            .relay_critical_hash()?
            .ok_or(rejected("relay critical passphrase not enrolled"))?;
        if !verify_phc(passphrase, &stored)? {
            return Err(rejected("relay critical passphrase rejected"));
        }
        Ok(stored)
    }

    /// Captures the exact request and passphrase enrollment before a scan.
    #[cfg_attr(not(any(test, target_os = "macos")), allow(dead_code))]
    pub(crate) fn relay_touch_id_request(
        &self,
        opened: &OpenedRelayRequest,
    ) -> Result<RelayTouchIdRequest> {
        let _ = self.ensure_unlocked()?;
        Ok(RelayTouchIdRequest {
            client_request_id: opened.context().client_request_id.clone(),
            digest: request_digest(opened),
            passphrase_hash: self
                .relay_critical_hash()?
                .ok_or(rejected("relay critical passphrase not enrolled"))?,
        })
    }

    /// Returns the passphrase hash for `relay_critical_passphrase_unchanged`.
    pub(super) fn relay_verify_confirmation(
        &self,
        opened: &OpenedRelayRequest,
        confirmation: CriticalConfirmation<'_>,
    ) -> Result<String> {
        match confirmation {
            CriticalConfirmation::Passphrase(passphrase) => {
                self.relay_verify_critical_passphrase(passphrase)
            }
            CriticalConfirmation::TouchId(RelayTouchIdApproval(approved)) => {
                if approved.client_request_id != opened.context().client_request_id
                    || approved.digest != request_digest(opened)
                {
                    return Err(rejected("Touch ID approved a different request"));
                }
                self.relay_critical_passphrase_unchanged(&approved.passphrase_hash)?;
                Ok(approved.passphrase_hash.clone())
            }
        }
    }

    pub(crate) fn relay_critical_passphrase_unchanged(&self, verified_hash: &str) -> Result<()> {
        if self.relay_critical_hash()?.as_deref() != Some(verified_hash) {
            return Err(rejected("relay critical passphrase changed"));
        }
        Ok(())
    }

    fn relay_critical_hash(&self) -> Result<Option<String>> {
        Ok(self
            .db
            .query_row(
                "SELECT value FROM relay_settings WHERE name=?1",
                [CRITICAL_PASSPHRASE_SETTING],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Resolves the signed project and credential in the pairing scope. The
    /// inner error is a final denial reason.
    pub(super) fn relay_credential_scope(
        &self,
        opened: &OpenedRelayRequest,
        pairing: &ActivePairing,
        now: DateTime<Utc>,
    ) -> Result<std::result::Result<CredentialScope, &'static str>> {
        let request = opened.request();
        let Ok(project_id) = self.resolve_project_id(&request.project) else {
            return Ok(Err("project unavailable"));
        };
        if project_id != pairing.project_id {
            return Ok(Err("project out of scope"));
        }
        let Ok(id) = self.relay_credential_id(&project_id, &request.credential) else {
            return Ok(Err("credential unavailable"));
        };
        let Ok((ring, revision)) = self.relay_scope_revision(&project_id, &id, now) else {
            return Ok(Err("credential unavailable"));
        };
        Ok(Ok(CredentialScope { id, revision, ring }))
    }

    pub(super) fn relay_scope_revision(
        &self,
        project_id: &str,
        credential_id: &str,
        now: DateTime<Utc>,
    ) -> Result<(AccessRing, String)> {
        let revision =
            credential_revision_at(&self.db, project_id, credential_id, now).map_err(rejected)?;
        let ring = self.transport_access_ring(credential_id)?;
        Ok((ring, format!("{revision}:{}", ring.as_str())))
    }

    /// Evaluates a request without writing. `NeedsApproval` means pending.
    fn relay_evaluate(
        &self,
        opened: &OpenedRelayRequest,
        pairing: &ActivePairing,
        now: DateTime<Utc>,
        daily: bool,
    ) -> Result<(RelayDecision, Option<CredentialScope>)> {
        let scope = match self.relay_credential_scope(opened, pairing, now)? {
            Ok(scope) => scope,
            Err(reason) => return Ok((decision(RelayOutcome::Denied, reason), None)),
        };
        let result = match (opened.request().is_ssh_operation(), scope.ring) {
            (true, AccessRing::Routine | AccessRing::Restricted) => {
                decision(RelayOutcome::NeedsApproval, "operation needs approval")
            }
            (false, AccessRing::Routine | AccessRing::Restricted) => {
                decision(RelayOutcome::Allowed, "noncritical")
            }
            (false, AccessRing::Critical) if daily => {
                decision(RelayOutcome::Allowed, DAILY_APPROVAL_REASON)
            }
            // A daily approval never covers a named operation.
            (_, AccessRing::Critical) => {
                decision(RelayOutcome::NeedsApproval, "critical needs passphrase")
            }
        };
        Ok((result, Some(scope)))
    }
}
