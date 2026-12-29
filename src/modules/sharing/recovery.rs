//! Offline recovery of selected owner exports. This path cannot register,
//! replace or sign in as the Cloud Relay owner.
use super::{Vault, VaultError, insert_credential, read_credential};
use crate::{
    audit,
    cloud::{CloudResult, ConfigLock},
};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

const TARGET: VaultError =
    VaultError::AuthRejected("initialize a separate empty recovery vault first");
const MATERIAL: VaultError =
    VaultError::AuthRejected("current encrypted credential exports required");

fn separate(vault: &Vault) -> crate::core::Result<()> {
    let dir = Vault::vault_dir();
    let previously_used:bool = vault.db().query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE name='device_custody')
            OR EXISTS (SELECT 1 FROM instances) OR EXISTS (SELECT 1 FROM bootstrap_tokens)
            OR EXISTS (SELECT 1 FROM vault_meta WHERE key GLOB 'cloud_sync_v1:*' OR key GLOB 'auto_sync_v1:*')
            OR (SELECT COUNT(*) FROM projects) != 1 OR (SELECT COUNT(*) FROM partitions) != 1",
        [], |r|r.get(0))?;
    if std::env::var_os("WISPKEY_VAULT_PATH").is_none()
        || !dir.is_absolute()
        || dir.is_symlink()
        || dir
            .canonicalize()?
            .components()
            .any(|p| p.as_os_str().eq_ignore_ascii_case(".wispkey"))
        || previously_used
        || vault.credential_count()? != 0
        || vault.relay_device_configured()?
    {
        return Err(TARGET);
    }
    // Only the files of a freshly initialized vault. Refuse existing Cloud
    // sessions, requester sidecars, proxy connections and consumer settings.
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file()
            || !matches!(
                entry.file_name().to_str(),
                Some(
                    "vault.db"
                        | "vault.db-shm"
                        | "vault.db-wal"
                        | "vault.db-journal"
                        | "lifecycle.lock"
                        | "session"
                        | "session.lock"
                        | "session-device-seed"
                        | "cloud-auth.lock"
                        | audit::SIDELOAD_FALLBACK_AUDIT_FILE
                )
            )
        {
            return Err(TARGET);
        }
    }
    vault.ensure_access_ring_policy()
}

pub(crate) fn recover(
    vault: &Vault,
    paths: &[String],
    passphrase: &str,
    confirm: &mut dyn FnMut(&Value) -> CloudResult<zeroize::Zeroizing<String>>,
) -> CloudResult<Value> {
    separate(vault)?;
    let session = vault.import_session_revision()?;
    vault.operation_session_binding()?;
    if !(1..=16).contains(&paths.len()) {
        return Err(MATERIAL.into());
    }
    let mut payloads = Vec::new();
    let mut review = Vec::new();
    for path in paths {
        let (payload, protected) = read_credential(path, passphrase).map_err(|_| MATERIAL)?;
        let c = &payload.credential;
        if !protected || c.access_ring.is_none() || c.lifecycle_state.is_none() {
            return Err(MATERIAL.into());
        }
        let auth = payload
            .auth_data
            .as_ref()
            .and_then(|d| d.records.first())
            .map(|record| {
                let m = &record.metadata;
                json!({"provider":m.provider,"origins":m.origins,"expires":m.provider_expiry,
                "use_until":m.use_until,"revoked":m.revoked_at.is_some()})
            });
        review.push(json!({"project":payload.project,"partition":payload.partition,"exported":payload.exported_at,
            "name":c.name,"ring":c.access_ring,"type":c.credential_type.display_name(),
            "origin":c.origin,"hosts":c.hosts,"lifecycle":c.lifecycle_state,"auth":auth}));
        payloads.push(payload);
    }
    // Keep the authenticated data in memory. A path swap during review must
    // never select a different export after the user confirms.
    let started = Instant::now();
    let password = confirm(
        &json!({"restore_data_only":review,"device_grants":false,"relay_ownership":false}),
    )?;
    let _lock = vault.with_recovery_session(&session, &password, || {
        // Non-blocking. Retain the config reservation through SQLite commit.
        let lock = ConfigLock::acquire().map_err(|_| TARGET)?;
        separate(vault)?;
        if started.elapsed() >= Duration::from_secs(120) {
            return Err(VaultError::SessionExpired);
        }
        for p in &payloads {
            let result = insert_credential(vault, p, true, &p.project, &p.partition)?;
            if result.imported != 1 {
                return Err(MATERIAL);
            }
        }
        audit::try_log_event(
            vault.db(),
            "DeviceDataRecovered",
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
        Ok(lock)
    })?;
    Ok(json!({"recovered":payloads.len(),"device_grants":false,"relay_ownership":false}))
}
