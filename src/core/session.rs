use argon2::{Argon2, PasswordVerifier};
use chrono::{DateTime, Utc};

use crate::core::audit;

use super::protector::{self, ProtectorBackend, ProtectorStatus};
use super::session_store::{
    SessionFileStore, SessionGuard, SessionRecord, SessionStore, session_store,
    validate_timeout_minutes,
};
use super::{Result, Vault, VaultError};

/// Pins the current session through a synchronous release or acknowledgement.
/// Timeout-zero sessions remain valid; finite operation grants use their own binding.
pub(crate) struct SessionPin {
    store: SessionFileStore,
    _guard: SessionGuard,
    issued_at: DateTime<Utc>,
    timeout_minutes: i64,
}

impl SessionPin {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn issued_at(&self) -> DateTime<Utc> {
        self.issued_at
    }

    pub(crate) fn validate(&self, vault: &Vault) -> Result<()> {
        let record = self.store.load_locked()?;
        validate_session_key(vault, &record)?;
        if record.issued_at != self.issued_at || record.timeout_minutes != self.timeout_minutes {
            return Err(VaultError::SessionInvalid);
        }
        Ok(())
    }
}

pub(super) fn validate_session_key(vault: &Vault, record: &SessionRecord) -> Result<()> {
    let domain = b"wispkey-operation-session-key-check-v1";
    let expected = ring::hmac::sign(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, vault.ensure_unlocked()?),
        domain,
    );
    ring::hmac::verify(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &record.key),
        domain,
        expected.as_ref(),
    )
    .map_err(|_| VaultError::SessionInvalid)
}

impl Vault {
    /// Acquire only after the database reservation to preserve lock order.
    pub(crate) fn pin_current_session(&self) -> Result<SessionPin> {
        self.pin_session(validate_session_key)
    }

    /// A transfer cannot resume under a replacement unlock, even with the same key.
    pub(crate) fn pin_loaded_session(&self) -> Result<SessionPin> {
        self.pin_session(Self::validate_loaded_session)
    }

    fn pin_session(&self, check: fn(&Self, &SessionRecord) -> Result<()>) -> Result<SessionPin> {
        let store = session_store();
        let guard = store.lock()?;
        let record = store.load_locked()?;
        check(self, &record)?;
        Ok(SessionPin {
            store,
            _guard: guard,
            issued_at: record.issued_at,
            timeout_minutes: record.timeout_minutes,
        })
    }
    /// Unlocks with the master password using the default session timeout from env.
    #[allow(dead_code)]
    pub fn unlock(&mut self, password: &str) -> Result<()> {
        self.unlock_with_timeout(password, None)
    }

    /// Unlocks with the master password and optional per-call session timeout override (minutes).
    pub fn unlock_with_timeout(
        &mut self,
        password: &str,
        timeout_minutes: Option<i64>,
    ) -> Result<()> {
        if let Some(timeout_minutes) = timeout_minutes {
            validate_timeout_minutes(timeout_minutes)?;
        }
        self.master_key = Some(self.key_from_password(password)?);
        self.session_timeout_override = timeout_minutes;
        self.write_session()?;

        tracing::info!("Vault unlocked");
        Ok(())
    }

    pub(super) fn key_from_password(&self, password: &str) -> Result<[u8; 32]> {
        let stored_hash: String = self.db.query_row(
            "SELECT value FROM vault_meta WHERE key = 'password_hash'",
            [],
            |row| row.get(0),
        )?;

        let parsed_hash = argon2::PasswordHash::new(&stored_hash)
            .map_err(|e| VaultError::Encryption(e.to_string()))?;
        let argon2 = Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            argon2::Params::new(65536, 3, 4, Some(32)).expect("valid argon2 params"),
        );
        argon2
            .verify_password(password.as_bytes(), &parsed_hash)
            .map_err(|_| VaultError::InvalidPassword)?;

        let salt = parsed_hash
            .salt
            .ok_or_else(|| VaultError::Encryption("missing salt in hash".into()))?
            .to_string();
        Ok(Self::derive_key(password, &salt))
    }

    /// Reloads a valid session and optionally refreshes its timeout.
    pub fn restore_or_refresh_session(&mut self, timeout_minutes: Option<i64>) -> Result<()> {
        self.load_session()?;
        if let Some(timeout_minutes) = timeout_minutes {
            validate_timeout_minutes(timeout_minutes)?;
            self.session_timeout_override = Some(timeout_minutes);
            self.write_session()?;
        }
        Ok(())
    }

    /// Restores an unlocked session from a remembered OS or file protector.
    pub fn unlock_from_protector(
        &mut self,
        timeout_minutes: Option<i64>,
    ) -> Result<ProtectorBackend> {
        if let Some(timeout_minutes) = timeout_minutes {
            validate_timeout_minutes(timeout_minutes)?;
        }
        let record = protector::load_protector()?;
        self.master_key = Some(record.key);
        self.session_timeout_override = timeout_minutes;
        self.write_session()?;
        tracing::info!("Vault unlocked from {} protector", record.backend.label());
        Ok(record.backend)
    }

    /// Stores the derived vault key in the preferred session protector. Never stores the password.
    pub fn remember_protector(&self, timeout_minutes: Option<i64>) -> Result<ProtectorBackend> {
        let key = self.ensure_unlocked()?;
        let timeout = match timeout_minutes {
            Some(timeout) => validate_timeout_minutes(timeout)?,
            None => protector::default_protector_timeout_minutes(),
        };
        protector::save_protector(key, timeout)
    }

    /// Deletes the local unlocked session file without touching a remembered protector.
    pub fn lock_session() -> Result<()> {
        session_store().clear()
    }

    /// Deletes remembered unlock methods without changing the active session.
    pub fn forget_protector() -> Result<()> {
        // Try every method and report the first error. A damaged record must
        // not prevent removal of an independent unlock method.
        let desktop = {
            let _guard = session_store().lock()?;
            let result = super::approval_unlock::remove();
            #[cfg(target_os = "macos")]
            let result = result.and(super::touch_id::remove());
            result
        };
        desktop.and(protector::clear_protector())
    }

    /// Whether the derived master key is currently loaded in memory.
    #[allow(dead_code)]
    pub fn is_unlocked(&self) -> bool {
        self.master_key.is_some()
    }

    pub(super) fn ensure_unlocked(&self) -> Result<&[u8; 32]> {
        self.master_key.as_ref().ok_or(VaultError::Locked)
    }

    pub(crate) fn derive_key(password: &str, salt_str: &str) -> [u8; 32] {
        let argon2 = Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            argon2::Params::new(65536, 3, 4, Some(32)).expect("valid argon2 params"),
        );
        let mut key = [0u8; 32];
        argon2
            .hash_password_into(password.as_bytes(), salt_str.as_bytes(), &mut key)
            .expect("key derivation failed");
        key
    }

    /// Default session lifetime in minutes (`WISPKEY_SESSION_TIMEOUT`, else 30).
    #[must_use]
    pub fn session_timeout_minutes() -> i64 {
        std::env::var("WISPKEY_SESSION_TIMEOUT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(30)
    }

    pub(super) fn write_session(&self) -> Result<DateTime<Utc>> {
        self.loaded_session.set(None);
        let key = self.ensure_unlocked()?;
        let timeout = self
            .session_timeout_override
            .unwrap_or_else(Self::session_timeout_minutes);
        let issued_at = Utc::now();
        session_store().save(key, issued_at, timeout)?;
        self.loaded_session.set(Some((issued_at, timeout)));
        Ok(issued_at)
    }

    pub(super) fn load_session(&mut self) -> Result<()> {
        self.loaded_session.set(None);
        let store = session_store();
        let guard = store.lock()?;
        self.load_session_locked(&store, guard)
    }

    /// Returns `false` at once when another process holds the session lock.
    pub(super) fn try_load_session(&mut self) -> Result<bool> {
        self.loaded_session.set(None);
        let store = session_store();
        let Some(guard) = store.try_lock()? else {
            return Ok(false);
        };
        self.load_session_locked(&store, guard)?;
        Ok(true)
    }

    /// When the session that opened this handle was created.
    pub(crate) fn session_issued_at(&self) -> Option<DateTime<Utc>> {
        self.loaded_session.get().map(|(issued_at, _)| issued_at)
    }

    /// Keeps legacy-format upgrades in the same lock interval as the read so
    /// an intervening lock cannot be undone by rewriting an old session.
    fn load_session_locked(&mut self, store: &SessionFileStore, guard: SessionGuard) -> Result<()> {
        let record = match store.load_locked() {
            Ok(record) => record,
            Err(VaultError::SessionExpired) => {
                drop(guard);
                audit::log_event(
                    &self.db,
                    "SessionExpired",
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    true,
                    Some("session_expired"),
                    None,
                );
                return Err(VaultError::SessionExpired);
            }
            Err(error) => return Err(error),
        };
        self.master_key = Some(record.key);
        if store.should_upgrade(&record) {
            store.save_locked(&record.key, record.issued_at, record.timeout_minutes)?;
        }
        self.loaded_session
            .set(Some((record.issued_at, record.timeout_minutes)));
        Ok(())
    }

    /// Identifies the session that unlocked this handle, even after the same
    /// password creates a replacement session.
    pub(super) fn validate_loaded_session(&self, record: &SessionRecord) -> Result<()> {
        validate_session_key(self, record)?;
        if self.loaded_session.get() != Some((record.issued_at, record.timeout_minutes)) {
            return Err(VaultError::SessionInvalid);
        }
        Ok(())
    }

    /// Reports the configured session-at-rest protection backend.
    #[must_use]
    pub fn session_protection_label() -> &'static str {
        session_store().protection_label()
    }

    /// Clears the on-disk session and drops the in-memory master key.
    pub fn lock(&mut self) -> Result<()> {
        session_store().clear()?;
        self.master_key = None;
        self.loaded_session.set(None);
        Ok(())
    }

    /// Issued-at and timeout for the current session file, if it is still valid.
    pub fn session_metadata() -> Result<(DateTime<Utc>, i64)> {
        let record = session_store().load()?;
        Ok((record.issued_at, record.timeout_minutes))
    }

    /// Status of a remembered OS or file protector, if any.
    #[must_use]
    pub fn protector_status() -> ProtectorStatus {
        protector::protector_status().unwrap_or_else(|_| protector::unavailable_status())
    }

    pub(crate) fn checked_protector_status() -> Result<ProtectorStatus> {
        protector::protector_status()
    }

    /// Default remembered-protector lifetime in minutes (`WISPKEY_PROTECTOR_TIMEOUT`, else 480).
    #[must_use]
    pub fn protector_timeout_minutes() -> i64 {
        protector::default_protector_timeout_minutes()
    }
}
