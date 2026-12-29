//! Device records live outside generic credentials, exported vault metadata,
//! share files and cloud snapshots. Losing the local key requires enrollment.
use super::*;
use crate::core::crypto::SealKey;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use zeroize::Zeroizing;

pub(super) fn consume(vault: &Vault, nonce: &str, expires: i64) -> Result<()> {
    vault.db.execute(
        "DELETE FROM local_device_nonces_v1 WHERE expires_at<=?1",
        [now()],
    )?;
    require(vault.db.execute(
        "INSERT OR IGNORE INTO local_device_nonces_v1 SELECT ?1, ?2 WHERE (SELECT COUNT(*) FROM local_device_nonces_v1)<512",
        params![nonce,expires])?==1)
}

fn key(vault: &Vault) -> Result<SealKey> {
    SealKey::for_domain(vault.ensure_unlocked()?, b"wispkey-device-record-v1")
}

pub(super) fn transaction<T>(vault: &Vault, change: impl FnOnce() -> Result<T>) -> Result<T> {
    let tx = Transaction::new_unchecked(&vault.db, TransactionBehavior::Immediate)?;
    let session = vault.pin_loaded_session()?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS local_device_nonces_v1 (
        nonce TEXT PRIMARY KEY, expires_at INTEGER NOT NULL
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS local_device_records_v1 (
        slot TEXT NOT NULL, digest TEXT NOT NULL, sealed BLOB NOT NULL,
        PRIMARY KEY(slot,digest)
    ) WITHOUT ROWID;",
    )?;
    let value = change()?;
    session.validate(vault)?;
    tx.commit()?;
    Ok(value)
}

pub(super) fn read(vault: &Vault, slot: &str, handle: &str) -> Result<Zeroizing<Vec<u8>>> {
    optional(vault, slot, handle)?.ok_or_else(denied)
}
pub(super) fn optional(
    vault: &Vault,
    slot: &str,
    handle: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let bytes: Option<Vec<u8>> = vault
        .db
        .query_row(
            "SELECT sealed FROM local_device_records_v1 WHERE slot=?1 AND digest=?2",
            params![slot, handle],
            |row| row.get(0),
        )
        .optional()?;
    bytes
        .map(|b| {
            key(vault)?
                .open(format!("{slot}:{handle}").as_bytes(), &b)
                .map_err(|_| denied())
        })
        .transpose()
}

pub(super) fn put(vault: &Vault, slot: &str, handle: &str, bytes: &[u8], new: bool) -> Result<()> {
    let sealed = key(vault)?.seal(format!("{slot}:{handle}").as_bytes(), bytes)?;
    let sql = if new {
        "INSERT OR IGNORE INTO local_device_records_v1 (slot,digest,sealed) VALUES (?1,?2,?3)"
    } else {
        "UPDATE local_device_records_v1 SET sealed=?3 WHERE slot=?1 AND digest=?2"
    };
    require(vault.db.execute(sql, params![slot, handle, sealed])? == 1)
}

pub(super) fn forget(vault: &Vault, slot: &str, handle: &str) -> Result<()> {
    require(
        vault.db.execute(
            "DELETE FROM local_device_records_v1 WHERE slot=?1 AND digest=?2",
            params![slot, handle],
        )? == 1,
    )
}

pub(super) fn try_retire(vault: &Vault, handle: &str) -> Result<bool> {
    let revoked = key(vault)?.seal(format!("consent:{handle}").as_bytes(), b"revoked")?;
    Ok(vault.db.execute(
        "UPDATE local_device_records_v1 SET sealed=?1 WHERE slot='consent' AND digest=?2",
        params![revoked, handle],
    )? == 1)
}
