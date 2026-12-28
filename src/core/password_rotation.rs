//! Owner master-password change for an existing vault.
//!
//! The rotation re-encrypts every master-key ciphertext, rebinds cloud sync
//! hashes, replaces the password hash and writes the audit event in one
//! SQLite write transaction under the exclusive vault lifecycle lease.
use super::schema::{harden_db_file, restore_lifecycle_lease};
use super::session_store::session_store;
use super::*;
use argon2::password_hash::{PasswordHasher, SaltString};
use argon2::{Argon2, PasswordVerifier};
use zeroize::{Zeroize, Zeroizing};

const CLOUD_STATE_PREFIX: &str = "cloud_sync_v1:";

/// Result of a committed master-password change.
pub struct MasterPasswordChange {
    /// `true` when a new session for the new key was written after commit.
    pub session_active: bool,
    /// Relay refresh seal keys for the old and new master keys. The Cloud
    /// Relay refresh token is outside the vault and must be resealed.
    pub(crate) relay_seal_keys: RelaySealKeys,
}

impl std::fmt::Debug for MasterPasswordChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterPasswordChange")
            .field("session_active", &self.session_active)
            .finish_non_exhaustive()
    }
}

/// Seal keys derived from the old and the new master key.
pub(crate) struct RelaySealKeys {
    pub(crate) previous: CloudRelaySealKey,
    pub(crate) next: CloudRelaySealKey,
}

struct CloudState {
    key: String,
    value: String,
    project: String,
    partition: String,
}

fn argon2() -> Argon2<'static> {
    Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(65536, 3, 4, Some(32)).expect("valid argon2 params"),
    )
}

fn hash_salt(stored_hash: &str) -> Result<(argon2::PasswordHash<'_>, String)> {
    let parsed = argon2::PasswordHash::new(stored_hash)
        .map_err(|e| VaultError::Encryption(e.to_string()))?;
    let salt = parsed
        .salt
        .ok_or_else(|| VaultError::Encryption("missing salt in hash".into()))?
        .to_string();
    Ok((parsed, salt))
}

fn invalid(message: &'static str) -> VaultError {
    VaultError::InvalidMasterPasswordChange(message)
}

fn require_one_row(changed: usize) -> Result<()> {
    if changed == 1 {
        Ok(())
    } else {
        Err(VaultError::Encryption(
            "vault changed during master password rotation".into(),
        ))
    }
}

impl Vault {
    /// Changes the master password. Requires the current password and two
    /// matching new entries, and excludes every other open vault handle.
    /// The old session and remembered protector are always invalidated.
    pub fn change_master_password(
        current_password: &str,
        new_password: &str,
        confirm_password: &str,
    ) -> Result<MasterPasswordChange> {
        Self::change_master_password_with(
            current_password,
            new_password,
            confirm_password,
            protector::clear_all_protectors,
        )
    }

    fn open_exclusive() -> Result<Self> {
        let vault_dir = Self::vault_dir();
        if !vault_dir.exists() {
            return Err(VaultError::NotFound);
        }
        let lease = match restore_lifecycle_lease(&vault_dir, false) {
            Ok(Some(lease)) => lease,
            Ok(None) => return Err(VaultError::NotFound),
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock => {
                return Err(VaultError::LifecycleBusy);
            }
            Err(error) => return Err(error),
        };
        let db_path = Self::db_path();
        if !db_path.exists() {
            return Err(VaultError::NotFound);
        }
        let db = Connection::open(&db_path)?;
        harden_db_file(&db_path)?;
        Self::migrate_schema(&db)?;
        Ok(Self {
            db,
            master_key: None,
            session_timeout_override: None,
            loaded_session: None.into(),
            _lifecycle_lease: Some(lease),
        })
    }

    fn change_master_password_with(
        current_password: &str,
        new_password: &str,
        confirm_password: &str,
        clear_protectors: fn() -> Result<()>,
    ) -> Result<MasterPasswordChange> {
        if new_password.trim().is_empty() {
            return Err(invalid("new master password must not be empty"));
        }
        if new_password != confirm_password {
            return Err(invalid("new master password entries do not match"));
        }
        let mut vault = Self::open_exclusive()?;
        vault.db.execute_batch("BEGIN IMMEDIATE")?;
        let store = session_store();
        let prepared = vault.rotate_in_transaction(current_password, new_password);
        if let Some(mut key) = vault.master_key.take() {
            key.zeroize();
        }
        let (new_key, relay_seal_keys, guard) =
            match prepared.and_then(|(new_key, relay_seal_keys)| {
                // Invalidate old unlock methods before committing. On failure
                // the old password still opens the unchanged vault.
                let guard = store.lock()?;
                clear_protectors()?;
                store.clear_locked()?;
                approval_unlock::remove()?;
                #[cfg(target_os = "macos")]
                touch_id::remove()?;
                Ok((new_key, relay_seal_keys, guard))
            }) {
                Ok(value) => value,
                Err(error) => {
                    let _ = vault.db.execute_batch("ROLLBACK");
                    return Err(error);
                }
            };
        if let Err(error) = vault.db.execute_batch("COMMIT") {
            let _ = vault.db.execute_batch("ROLLBACK");
            return Err(error.into());
        }
        let session_active = store
            .save_locked(&new_key, Utc::now(), Self::session_timeout_minutes())
            .is_ok();
        if !session_active {
            let _ = store.clear_locked();
        }
        drop(guard);
        tracing::info!("Vault master password changed");
        Ok(MasterPasswordChange {
            session_active,
            relay_seal_keys,
        })
    }

    /// Runs inside `BEGIN IMMEDIATE`. Returns the new key and the relay seal
    /// keys; the caller commits.
    fn rotate_in_transaction(
        &mut self,
        current_password: &str,
        new_password: &str,
    ) -> Result<(Zeroizing<[u8; 32]>, RelaySealKeys)> {
        let stored_hash: String = self.db.query_row(
            "SELECT value FROM vault_meta WHERE key = 'password_hash'",
            [],
            |row| row.get(0),
        )?;
        let (parsed, old_salt) = hash_salt(&stored_hash)?;
        argon2()
            .verify_password(current_password.as_bytes(), &parsed)
            .map_err(|_| VaultError::InvalidPassword)?;
        if new_password == current_password {
            return Err(invalid(
                "new master password must differ from the current one",
            ));
        }
        let old_key = Zeroizing::new(Self::derive_key(current_password, &old_salt));

        let new_salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
        let new_hash = argon2()
            .hash_password(new_password.as_bytes(), &new_salt)
            .map_err(|e| VaultError::Encryption(e.to_string()))?
            .to_string();
        let new_key = Zeroizing::new(Self::derive_key(new_password, new_salt.as_str()));
        let (parsed_new, proof_salt) = hash_salt(&new_hash)?;
        argon2()
            .verify_password(new_password.as_bytes(), &parsed_new)
            .map_err(|_| VaultError::Encryption("new password hash does not verify".into()))?;
        if *Zeroizing::new(Self::derive_key(new_password, &proof_salt)) != *new_key {
            return Err(VaultError::Encryption(
                "new password hash does not derive the new key".into(),
            ));
        }

        let result = self.rewrap_all(&old_key, &new_key, &stored_hash, &new_hash);
        if let Some(mut key) = self.master_key.take() {
            key.zeroize();
        }
        result?;
        let relay_seal_keys = RelaySealKeys {
            previous: CloudRelaySealKey::derive(&old_key)?,
            next: CloudRelaySealKey::derive(&new_key)?,
        };
        Ok((new_key, relay_seal_keys))
    }

    fn rewrap_all(
        &mut self,
        old_key: &[u8; 32],
        new_key: &[u8; 32],
        stored_hash: &str,
        new_hash: &str,
    ) -> Result<()> {
        self.master_key = Some(*old_key);
        let cloud_states = self.cloud_states()?;
        let mut cloud_before = Vec::with_capacity(cloud_states.len());
        for state in &cloud_states {
            let snapshot = self.rotation_cloud_snapshot(&state.project, &state.partition)?;
            cloud_before.push(
                snapshot
                    .as_ref()
                    .map(|snapshot| self.cloud_snapshot_hash(snapshot))
                    .transpose()?,
            );
        }

        self.rewrap_table("credentials", true, old_key, new_key)?;
        self.rewrap_table("signup_profiles", false, old_key, new_key)?;
        super::signing_keys::rewrap(&self.db, old_key, new_key)?;
        super::device_store::rewrap(&self.db, old_key, new_key)?;
        super::history::rewrap(&self.db, old_key, new_key)?;
        super::certificates::rewrap(&self.db, old_key, new_key)?;
        super::certificates::revocation::rewrap(&self.db, old_key, new_key)?;
        if super::relay::schema_present(&self.db)? {
            self.rewrap_table("relay_device_keys", false, old_key, new_key)?;
        }

        self.master_key = Some(*new_key);
        for (state, old_hash) in cloud_states.iter().zip(cloud_before) {
            let snapshot = self.rotation_cloud_snapshot(&state.project, &state.partition)?;
            let previous_key_hash = snapshot
                .as_ref()
                .map(|snapshot| Self::cloud_snapshot_hash_with_key(snapshot, old_key))
                .transpose()?;
            if previous_key_hash != old_hash {
                return Err(VaultError::Encryption(
                    "cloud snapshot changed during master password rotation".into(),
                ));
            }
            let (Some(snapshot), Some(old_hash)) = (snapshot, old_hash) else {
                continue;
            };
            let new_hash = self.cloud_snapshot_hash(&snapshot)?;
            self.rebind_cloud_state(state, &old_hash, &new_hash)?;
        }

        require_one_row(self.db.execute(
            "UPDATE vault_meta SET value = ?1 WHERE key = 'password_hash' AND value = ?2",
            params![new_hash, stored_hash],
        )?)?;
        crate::core::audit::try_log_event(
            &self.db,
            "MasterPasswordChanged",
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            None,
            None,
        )?;
        Ok(())
    }

    fn rotation_cloud_snapshot(
        &self,
        project: &str,
        partition: &str,
    ) -> Result<Option<super::cloud_sync::Snapshot>> {
        match self.cloud_snapshot(project, partition) {
            // Sync metadata can outlive its local project.
            Err(VaultError::ProjectNotFound(_)) => Ok(None),
            result => result,
        }
    }

    /// Re-encrypts every row of a master-key ciphertext column and proves each
    /// new blob decrypts to the original plaintext before it is written.
    fn rewrap_table(
        &self,
        table: &'static str,
        allow_auth_prefix: bool,
        old_key: &[u8; 32],
        new_key: &[u8; 32],
    ) -> Result<()> {
        let rows: Vec<(String, String)> = self
            .db
            .prepare(&format!("SELECT id, encrypted_value FROM {table}"))?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (id, encoded) in rows {
            let (prefix, body) = match encoded.strip_prefix(auth::CIPHERTEXT_PREFIX) {
                Some(body) if allow_auth_prefix => (auth::CIPHERTEXT_PREFIX, body),
                Some(_) => {
                    return Err(VaultError::Encryption(format!(
                        "unexpected ciphertext prefix in {table}"
                    )));
                }
                None => ("", encoded.as_str()),
            };
            let ciphertext = BASE64
                .decode(body)
                .map_err(|e| VaultError::Encryption(e.to_string()))?;
            let plaintext = Zeroizing::new(self.decrypt_bytes(old_key, &ciphertext)?);
            let rewrapped = self.encrypt_bytes(new_key, &plaintext)?;
            if *Zeroizing::new(self.decrypt_bytes(new_key, &rewrapped)?) != *plaintext {
                return Err(VaultError::Encryption(
                    "re-encrypted value does not round-trip".into(),
                ));
            }
            let replacement = format!("{prefix}{}", BASE64.encode(rewrapped));
            require_one_row(self.db.execute(
                &format!(
                    "UPDATE {table} SET encrypted_value = ?1 WHERE id = ?2 AND encrypted_value = ?3"
                ),
                params![replacement, id, encoded],
            )?)?;
        }
        Ok(())
    }

    fn cloud_states(&self) -> Result<Vec<CloudState>> {
        let rows: Vec<(String, String)> = self
            .db
            .prepare("SELECT key, value FROM vault_meta WHERE key LIKE 'cloud_sync_v1:%'")?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        rows.into_iter()
            .filter(|(key, _)| key.starts_with(CLOUD_STATE_PREFIX))
            .map(|(key, value)| {
                let parsed: serde_json::Value = serde_json::from_str(&value)
                    .map_err(|_| VaultError::InvalidBundle("invalid cloud sync state".into()))?;
                let field = |name: &str| {
                    parsed
                        .get(name)
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                        .ok_or_else(|| VaultError::InvalidBundle("invalid cloud sync state".into()))
                };
                Ok(CloudState {
                    project: field("project")?,
                    partition: field("partition")?,
                    key,
                    value,
                })
            })
            .collect()
    }

    /// Replaces only hashes that matched the old-key snapshot. Other values
    /// stay as they are and keep their existing sync meaning.
    fn rebind_cloud_state(&self, state: &CloudState, old_hash: &str, new_hash: &str) -> Result<()> {
        let mut parsed: serde_json::Value = serde_json::from_str(&state.value)
            .map_err(|_| VaultError::InvalidBundle("invalid cloud sync state".into()))?;
        let mut changed = false;
        let mut rebind = |slot: Option<&mut serde_json::Value>| {
            if let Some(slot) = slot
                && slot.as_str() == Some(old_hash)
            {
                *slot = serde_json::Value::String(new_hash.to_owned());
                changed = true;
            }
        };
        rebind(parsed.get_mut("local_hash"));
        rebind(
            parsed
                .get_mut("pending")
                .and_then(|pending| pending.get_mut("local_hash")),
        );
        if !changed {
            return Ok(());
        }
        let updated = serde_json::to_string(&parsed)
            .map_err(|_| VaultError::InvalidBundle("invalid cloud sync state".into()))?;
        require_one_row(self.db.execute(
            "UPDATE vault_meta SET value = ?1 WHERE key = ?2 AND value = ?3",
            params![updated, state.key, state.value],
        )?)
    }

    // A production rotation also clears the OS protector, even in file mode.
    #[cfg(test)]
    pub(crate) fn change_fixture_password(
        current: &str,
        new: &str,
    ) -> Result<MasterPasswordChange> {
        assert_eq!(std::env::var("WISPKEY_PROTECTOR").as_deref(), Ok("file"));
        assert_eq!(
            Self::vault_dir().canonicalize()?.parent(),
            Some(std::env::temp_dir().canonicalize()?.as_path())
        );
        Self::change_master_password_with(current, new, new, protector::clear_protector)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::auth::{AuthRegistration, ProviderExpiry};
    use crate::core::signup::SignupIdentity;

    const OLD: &str = "synthetic-old-master";
    const NEW: &str = "synthetic-new-master";
    const FLAG: &str = "WISPKEY_PASSWORD_ROTATION_CHILD";

    /// Runs the named test in a child process with an isolated vault directory.
    fn isolated(name: &str) -> bool {
        if std::env::var_os(FLAG).is_some() {
            return true;
        }
        let directory = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("core::password_rotation::tests::{name}"),
                "--nocapture",
            ])
            .env(FLAG, "1")
            .env("WISPKEY_VAULT_PATH", directory.path())
            .env("WISPKEY_PROTECTOR", "file")
            .env("WISPKEY_SESSION_TIMEOUT", "30")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    fn fixture() -> Vault {
        Vault::init(OLD).unwrap();
        let mut vault = Vault::open().unwrap();
        vault.unlock(OLD).unwrap();
        for (name, value) in [
            ("plain-key", "synthetic-plain"),
            ("auth-key", "synthetic-auth"),
        ] {
            vault
                .add_credential(
                    AddCredentialRequest::new(name, CredentialType::ApiKey, value)
                        .hosts(Some("api.example.test"))
                        .project(Some("default")),
                )
                .unwrap();
        }
        vault
            .register_auth(
                "default",
                "auth-key",
                AuthRegistration {
                    provider: "example".into(),
                    account: "work".into(),
                    origins: vec!["https://api.example.test".into()],
                    provider_expiry: ProviderExpiry::Unknown,
                    use_until: Some(Utc::now() + chrono::Duration::hours(1)),
                },
            )
            .unwrap();
        vault
            .generate_website_login(GenerateWebsiteLoginRequest {
                name: "site-login",
                username: "synthetic-user",
                url: "https://login.example.test",
                project: Some("default"),
                partition: Some(super::DEFAULT_PARTITION_NAME),
                review_at: None,
                length: None,
                symbols: false,
            })
            .unwrap();
        vault
            .create_signup_profile(
                "default",
                super::DEFAULT_PARTITION_NAME,
                "synthetic-profile",
                SignupIdentity {
                    email: "synthetic@example.test".into(),
                    username: Some("synthetic".into()),
                },
            )
            .unwrap();
        vault
    }

    fn snapshot_bytes(vault: &Vault) -> Vec<u8> {
        let snapshot = vault
            .cloud_snapshot("default", super::DEFAULT_PARTITION_NAME)
            .unwrap()
            .unwrap();
        serde_json::to_vec(&snapshot).unwrap()
    }

    fn raw_state(vault: &Vault) -> Vec<(String, String)> {
        vault
            .db
            .prepare(
                "SELECT 'c:' || id, encrypted_value FROM credentials \
                 UNION ALL SELECT 's:' || id, encrypted_value FROM signup_profiles \
                 UNION ALL SELECT 'm:' || key, value FROM vault_meta ORDER BY 1",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    fn unlocks_with(password: &str) -> bool {
        Vault::open().unwrap().unlock(password).is_ok()
    }

    #[test]
    fn rotation_preserves_deleted_project_sync_metadata() {
        if !isolated("rotation_preserves_deleted_project_sync_metadata") {
            return;
        }
        let vault = fixture();
        vault.create_project("retired", "").unwrap();
        vault
            .add_credential(
                AddCredentialRequest::new("moved-key", CredentialType::ApiKey, "synthetic-moved")
                    .project(Some("retired")),
            )
            .unwrap();
        let state = serde_json::json!({
            "project": "retired", "partition": super::DEFAULT_PARTITION_NAME,
            "remote_id": "remote", "revision": "1", "local_hash": "previous",
            "last_success": null, "last_error": null, "conflict_revision": null,
            "pending": null
        })
        .to_string();
        let key = "cloud_sync_v1:test:retired";
        vault
            .db
            .execute(
                "INSERT INTO vault_meta (key, value) VALUES (?1, ?2)",
                params![key, state],
            )
            .unwrap();
        vault.delete_project("retired").unwrap();
        drop(vault);

        let change = Vault::change_fixture_password(OLD, NEW).unwrap();
        assert!(change.session_active);
        let vault = Vault::open_with_session().unwrap();
        assert_eq!(
            vault.decrypt_credential_value("moved-key").unwrap(),
            "synthetic-moved"
        );
        let stored: String = vault
            .db
            .query_row(
                "SELECT value FROM vault_meta WHERE key = ?1",
                [key],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored, state);
    }

    #[test]
    fn rotation_preserves_records_and_invalidates_old_unlock_paths() {
        if !isolated("rotation_preserves_records_and_invalidates_old_unlock_paths") {
            return;
        }
        let vault = fixture();
        #[cfg(unix)]
        let signing_identity = {
            use russh::keys::{Algorithm, PrivateKey, key::safe_rng};
            let key = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap();
            vault
                .store_signing_key("default", "rotation-test", &key)
                .unwrap();
            key.public_key().clone()
        };
        vault.remember_protector(None).unwrap();
        let phrase = "synthetic-rotation-approval";
        vault.relay_set_critical_passphrase(None, phrase).unwrap();
        approval_unlock::enable(&vault, OLD, phrase).unwrap();
        assert!(approval_unlock::enrolled());
        #[cfg(target_os = "macos")]
        secure_files::write_private(&Vault::vault_dir().join("touch-id"), b"synthetic").unwrap();
        let before = snapshot_bytes(&vault);
        let old_hash = vault
            .cloud_snapshot_hash(
                &vault
                    .cloud_snapshot("default", super::DEFAULT_PARTITION_NAME)
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
        let state = serde_json::json!({
            "project": "default", "partition": super::DEFAULT_PARTITION_NAME, "remote_id": "remote",
            "revision": "1", "local_hash": old_hash, "last_success": null,
            "last_error": null, "conflict_revision": null,
            "pending": {"expected_revision": "1", "local_hash": old_hash, "body": "opaque"}
        });
        vault
            .db
            .execute(
                "INSERT INTO vault_meta (key, value) VALUES ('cloud_sync_v1:test:default', ?1)",
                [state.to_string()],
            )
            .unwrap();
        drop(vault);

        let change = Vault::change_fixture_password(OLD, NEW).unwrap();
        assert!(change.session_active);

        assert!(!unlocks_with(OLD));
        assert!(!Vault::protector_status().available);
        assert!(!approval_unlock::enrolled());
        #[cfg(target_os = "macos")]
        assert!(!touch_id::enrolled());
        let mut vault = Vault::open_with_session().unwrap();
        #[cfg(unix)]
        assert_eq!(
            vault
                .signing_key("default", "rotation-test")
                .unwrap()
                .0
                .public_key(),
            &signing_identity
        );
        assert_eq!(snapshot_bytes(&vault), before);
        assert_eq!(
            vault.decrypt_credential_value("plain-key").unwrap(),
            "synthetic-plain"
        );
        assert_eq!(
            vault.decrypt_credential_value("auth-key").unwrap(),
            "synthetic-auth"
        );
        let new_hash = vault
            .cloud_snapshot_hash(
                &vault
                    .cloud_snapshot("default", super::DEFAULT_PARTITION_NAME)
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
        let stored: String = vault
            .db
            .query_row(
                "SELECT value FROM vault_meta WHERE key = 'cloud_sync_v1:test:default'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let stored: serde_json::Value = serde_json::from_str(&stored).unwrap();
        assert_eq!(stored["local_hash"], new_hash);
        assert_eq!(stored["pending"]["local_hash"], new_hash);
        assert_eq!(stored["pending"]["body"], "opaque");
        let events: i64 = vault
            .db
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE event_type = 'MasterPasswordChanged'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(events, 1);

        vault.lock().unwrap();
        assert!(unlocks_with(NEW));
    }

    #[test]
    fn protector_failure_keeps_the_old_passphrase_unlock() {
        if !isolated("protector_failure_keeps_the_old_passphrase_unlock") {
            return;
        }
        const PHRASE: &str = "synthetic-rotation-approval";
        let vault = fixture();
        vault.relay_set_critical_passphrase(None, PHRASE).unwrap();
        approval_unlock::enable(&vault, OLD, PHRASE).unwrap();
        drop(vault);
        let result = Vault::change_master_password_with(OLD, NEW, NEW, || {
            Err(VaultError::ProtectorUnavailable)
        });
        assert!(matches!(result, Err(VaultError::ProtectorUnavailable)));
        Vault::lock_session().unwrap();
        let locked = Vault::open().unwrap();
        approval_unlock::unlock(&locked, PHRASE, 30).unwrap();
        assert!(Vault::open_with_session().is_ok());
        assert!(unlocks_with(OLD));
        assert!(!unlocks_with(NEW));
    }

    #[test]
    fn old_session_key_is_rejected_after_rotation() {
        if !isolated("old_session_key_is_rejected_after_rotation") {
            return;
        }
        let stale = fixture();
        drop(stale);
        let mut stale = Vault::open_with_session().unwrap();
        // Release the shared lease so the rotation can run, keeping the old key.
        stale._lifecycle_lease = None;
        Vault::change_fixture_password(OLD, NEW).unwrap();
        assert!(matches!(
            stale.pin_current_session(),
            Err(VaultError::SessionInvalid)
        ));
        assert!(stale.decrypt_credential_value("plain-key").is_err());
    }

    #[test]
    fn open_vault_handle_blocks_rotation_without_changes() {
        if !isolated("open_vault_handle_blocks_rotation_without_changes") {
            return;
        }
        let vault = fixture();
        let before = raw_state(&vault);
        assert!(matches!(
            Vault::change_master_password(OLD, NEW, NEW),
            Err(VaultError::LifecycleBusy)
        ));
        assert_eq!(raw_state(&vault), before);
        drop(vault);
        assert!(unlocks_with(OLD));
        assert!(!unlocks_with(NEW));
    }

    #[test]
    fn invalid_input_is_rejected_without_changes() {
        if !isolated("invalid_input_is_rejected_without_changes") {
            return;
        }
        let vault = fixture();
        vault.remember_protector(None).unwrap();
        let before = raw_state(&vault);
        drop(vault);
        let cases = [
            ("wrong-current", NEW, NEW),
            (OLD, NEW, "different-confirm"),
            (OLD, OLD, OLD),
            (OLD, "   ", "   "),
            (OLD, "", ""),
        ];
        for (current, new, confirm) in cases {
            let error = Vault::change_master_password(current, new, confirm).unwrap_err();
            assert!(
                matches!(
                    error,
                    VaultError::InvalidPassword | VaultError::InvalidMasterPasswordChange(_)
                ),
                "{error}"
            );
        }
        assert!(matches!(
            Vault::change_master_password("wrong-current", NEW, NEW),
            Err(VaultError::InvalidPassword)
        ));
        let vault = Vault::open().unwrap();
        assert_eq!(raw_state(&vault), before);
        assert!(Vault::protector_status().available);
        Vault::session_metadata().unwrap();
        drop(vault);
        assert!(unlocks_with(OLD));
    }

    #[test]
    fn audit_failure_rolls_back_the_whole_rotation() {
        if !isolated("audit_failure_rolls_back_the_whole_rotation") {
            return;
        }
        let vault = fixture();
        vault
            .db
            .execute_batch(
                "CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log \
                 WHEN NEW.event_type = 'MasterPasswordChanged' \
                 BEGIN SELECT RAISE(ABORT, 'synthetic audit failure'); END;",
            )
            .unwrap();
        let before = raw_state(&vault);
        drop(vault);
        assert!(matches!(
            Vault::change_master_password(OLD, NEW, NEW),
            Err(VaultError::Database(_))
        ));
        let vault = Vault::open().unwrap();
        assert_eq!(raw_state(&vault), before);
        drop(vault);
        assert!(unlocks_with(OLD));
        assert!(!unlocks_with(NEW));
    }

    #[test]
    fn missing_vault_fails_closed() {
        if !isolated("missing_vault_fails_closed") {
            return;
        }
        assert!(matches!(
            Vault::change_master_password(OLD, NEW, NEW),
            Err(VaultError::NotFound)
        ));
    }
}
