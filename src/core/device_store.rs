//! Separate from credentials, relay settings and transfer formats. A reader
//! without trusted-device support cannot discover a value or issue a token.
use super::{Result, VaultError, crypto::SealKey};
use rusqlite::{Connection, params};

const DOMAIN: &[u8] = b"wispkey-device-custody-v1";
const INVALID: VaultError = VaultError::AuthRejected("device record unavailable");

fn present(db: &Connection) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='device_custody')",
        [],
        |r| r.get(0),
    )?)
}

/// Password changes must protect these keys even in builds with enrollment disabled.
pub(super) fn rewrap(db: &Connection, old: &[u8; 32], new: &[u8; 32]) -> Result<()> {
    if !present(db)? {
        return Ok(());
    }
    let old = SealKey::for_domain(old, DOMAIN)?;
    let new = SealKey::for_domain(new, DOMAIN)?;
    let rows = db
        .prepare("SELECT id,sealed FROM device_custody")?
        .query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (id, sealed) in rows {
        let raw = old.open(id.as_bytes(), &sealed)?;
        let next = new.seal(id.as_bytes(), &raw)?;
        if new.open(id.as_bytes(), &next)? != raw
            || db.execute(
                "UPDATE device_custody SET sealed=?1 WHERE id=?2 AND sealed=?3",
                params![next, id, sealed],
            )? != 1
        {
            return Err(INVALID);
        }
    }
    Ok(())
}

#[cfg(feature = "trusted-devices")]
impl super::Vault {
    /// The reviewed bundle never contains a login or a device identity. Pin the
    /// replacement vault and recheck its independent password proof at commit.
    pub(crate) fn with_recovery_session<T>(
        &self,
        session: &str,
        password: &str,
        action: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let proof = self
            .confirm_operation_owner_password(password)
            .map_err(VaultError::AuthRejected)?;
        self.with_current_import_session(session, || {
            let verify = || {
                let record = super::session_store::session_store().load_locked()?;
                self.validate_loaded_session(&record)?;
                self.revalidate_owner_password_confirmation(&proof, record)
                    .map_err(VaultError::AuthRejected)
            };
            verify()?;
            let value = action()?;
            verify()?;
            Ok(value)
        })
    }

    pub(crate) fn device_record<T: serde::de::DeserializeOwned>(
        &self,
        id: &str,
    ) -> Result<Option<T>> {
        use rusqlite::OptionalExtension;
        let key = SealKey::for_domain(self.ensure_unlocked()?, DOMAIN)?;
        if !present(&self.db)? {
            return Ok(None);
        }
        let sealed: Option<Vec<u8>> = self
            .db
            .query_row("SELECT sealed FROM device_custody WHERE id=?1", [id], |r| {
                r.get(0)
            })
            .optional()?;
        sealed
            .map(|bytes| {
                let raw = key.open(id.as_bytes(), &bytes)?;
                serde_json::from_slice(&raw).map_err(|_| INVALID)
            })
            .transpose()
    }

    /// Writers hold the database reservation and the same loaded session.
    pub(crate) fn store_device_record<T: serde::Serialize>(
        &self,
        id: &str,
        value: &T,
    ) -> Result<()> {
        if self.db.is_autocommit() {
            return Err(INVALID);
        }
        let key = SealKey::for_domain(self.ensure_unlocked()?, DOMAIN)?;
        let raw = zeroize::Zeroizing::new(serde_json::to_vec(value).map_err(|_| INVALID)?);
        let sealed = key.seal(id.as_bytes(), &raw)?;
        self.db.execute_batch(
            "CREATE TABLE IF NOT EXISTS device_custody(
            id TEXT PRIMARY KEY NOT NULL, sealed BLOB NOT NULL
        )",
        )?;
        let count = self.db.execute(
            "INSERT INTO device_custody(id,sealed) VALUES(?1,?2)
            ON CONFLICT(id) DO UPDATE SET sealed=excluded.sealed",
            params![id, sealed],
        )?;
        if count != 1
            || !self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM device_custody WHERE id=?1 AND sealed=?2)",
                params![id, sealed],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Err(INVALID);
        }
        Ok(())
    }

    pub(crate) fn remove_device_record(&self, id: &str) -> Result<()> {
        if self.db.is_autocommit() {
            return Err(INVALID);
        }
        if present(&self.db)? {
            self.db
                .execute("DELETE FROM device_custody WHERE id=?1", [id])?;
            if self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM device_custody WHERE id=?1)",
                [id],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(INVALID);
            }
        }
        Ok(())
    }
}
