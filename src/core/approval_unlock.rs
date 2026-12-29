//! Optional local unlock with the owner's approval passphrase. It is off until
//! the owner enables it in an active session with both secrets. The record
//! holds the vault key sealed under a passphrase key with its own salt, so the
//! stored passphrase verifier cannot open it. Backup, sync and export omit it.
//!
//! Enrollment verifies both inputs before pinning the existing session.
//! An unlock holds the session lock, like Touch ID, so a later lock wins.
use argon2::password_hash::{SaltString, rand_core::OsRng};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use zeroize::Zeroizing;

use super::session_store::{session_store, validate_timeout_minutes};
use super::{Result, Vault, VaultError, crypto::SealKey, secure_files};

const FILE_NAME: &str = "approval-unlock";
const HEADER: &str = "v1:approval-unlock";
const DOMAIN: &[u8] = b"wispkey-approval-unlock-v1";
const MAX_RECORD: u64 = 256;
/// Length of a generated `SaltString`. A shorter stored salt would panic in Argon2.
const SALT_LENGTH: usize = 22;
const UNAVAILABLE: VaultError = VaultError::AuthRejected(
    "Passphrase unlock is unavailable. Unlock with your master password and set it up again.",
);

/// A verified but uncommitted change, bound to the verifiers it was checked against.
struct Pending {
    record: String,
    binding: Zeroizing<Vec<u8>>,
    key: Zeroizing<[u8; 32]>,
}

fn path() -> std::path::PathBuf {
    Vault::vault_dir().join(FILE_NAME)
}

pub(crate) fn enrolled() -> bool {
    path().is_file()
}

/// Deletes the record. The caller must hold the session lock.
pub(crate) fn remove() -> Result<()> {
    match std::fs::remove_file(path()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn disable(vault: &Vault) -> Result<()> {
    let _session = vault.pin_loaded_session()?;
    remove()
}

/// Checks both secrets again. Never creates or extends a session.
pub(crate) fn enable(vault: &Vault, master_password: &str, passphrase: &str) -> Result<()> {
    commit_enable(vault, &prepare_enable(vault, master_password, passphrase)?)
}

pub(crate) fn unlock(vault: &Vault, passphrase: &str, minutes: i64) -> Result<()> {
    validate_timeout_minutes(minutes)?;
    let store = session_store();
    let _guard = store.lock()?;
    let record = read_record()?;
    let binding = verified_binding(vault, passphrase)?;
    let key = open_record(&record, passphrase, &binding)?;
    if read_record()? != record {
        return Err(UNAVAILABLE);
    }
    store.save_locked(&key, chrono::Utc::now(), minutes)
}

fn prepare_enable(vault: &Vault, master_password: &str, passphrase: &str) -> Result<Pending> {
    drop(vault.pin_loaded_session()?);
    // A later master password change can make the two secrets equal.
    if master_password == passphrase {
        return Err(VaultError::AuthRejected(
            "The approval passphrase must differ from the master password.",
        ));
    }
    let key = Zeroizing::new(vault.key_from_password(master_password)?);
    let binding = verified_binding(vault, passphrase)?;
    Ok(Pending {
        record: seal_record(&key, passphrase, &binding)?,
        binding,
        key,
    })
}

fn commit_enable(vault: &Vault, pending: &Pending) -> Result<()> {
    let _session = vault.pin_loaded_session()?;
    let approval = Zeroizing::new(vault.approval_passphrase_hash()?.ok_or(UNAVAILABLE)?);
    if binding(vault, &approval)? != pending.binding || *pending.key != *vault.ensure_unlocked()? {
        return Err(VaultError::SessionInvalid);
    }
    if !secure_files::publish_private(&path(), pending.record.as_bytes())? {
        return Err(VaultError::AuthRejected(
            "Turn off passphrase unlock before setting it up again.",
        ));
    }
    Ok(())
}

fn read_record() -> Result<String> {
    secure_files::read_private_string(&path(), MAX_RECORD).map_err(|_| UNAVAILABLE)
}

// Bind to the exact verifier that accepted this input.
fn verified_binding(vault: &Vault, passphrase: &str) -> Result<Zeroizing<Vec<u8>>> {
    let verified = Zeroizing::new(vault.relay_verify_critical_passphrase(passphrase)?);
    binding(vault, &verified)
}

/// Authenticated data for this vault location and both secret generations.
fn binding(vault: &Vault, approval: &str) -> Result<Zeroizing<Vec<u8>>> {
    let master = Zeroizing::new(vault.db.query_row::<String, _, _>(
        "SELECT value FROM vault_meta WHERE key = 'password_hash'",
        [],
        |row| row.get(0),
    )?);
    let directory = Vault::vault_dir();
    serde_json::to_vec(&(
        directory.as_os_str().as_encoded_bytes(),
        master.as_str(),
        approval,
    ))
    .map(Zeroizing::new)
    .map_err(|_| UNAVAILABLE)
}

fn record_key(passphrase: &str, salt: &str) -> Result<SealKey> {
    SealKey::for_domain(&Zeroizing::new(Vault::derive_key(passphrase, salt)), DOMAIN)
}

fn seal_record(key: &[u8; 32], passphrase: &str, binding: &[u8]) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let sealed = record_key(passphrase, salt.as_str())?.seal(binding, key)?;
    Ok(format!("{HEADER}\n{salt}\n{}", BASE64.encode(sealed)))
}

fn open_record(record: &str, passphrase: &str, binding: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut lines = record.lines();
    let (Some(HEADER), Some(salt), Some(sealed), None) =
        (lines.next(), lines.next(), lines.next(), lines.next())
    else {
        return Err(UNAVAILABLE);
    };
    if salt.len() != SALT_LENGTH {
        return Err(UNAVAILABLE);
    }
    let sealed = BASE64.decode(sealed).map_err(|_| UNAVAILABLE)?;
    let raw = record_key(passphrase, salt)?
        .open(binding, &sealed)
        .map_err(|_| UNAVAILABLE)?;
    let key = <&[u8; 32]>::try_from(raw.as_slice()).map_err(|_| UNAVAILABLE)?;
    Ok(Zeroizing::new(*key))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MASTER: &str = "synthetic-master-password";
    const PASSPHRASE: &str = "synthetic-approval-passphrase";
    const NEXT: &str = "synthetic-changed-passphrase";
    const CHILD: &str = "WISPKEY_APPROVAL_UNLOCK_CHILD";

    /// Runs the named test in a child process with a disposable vault. The file
    /// protector keeps the test away from the operating-system keychain.
    fn isolated(name: &str) -> bool {
        if let Some(directory) = std::env::var_os(CHILD) {
            assert_eq!(Vault::vault_dir(), std::path::PathBuf::from(directory));
            return true;
        }
        let directory = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("core::approval_unlock::tests::{name}"),
                "--nocapture",
            ])
            .env(CHILD, directory.path())
            .env("WISPKEY_VAULT_PATH", directory.path())
            .env("WISPKEY_PROTECTOR", "file")
            .env("WISPKEY_SESSION_TIMEOUT", "30")
            .env_remove("WISPKEY_SESSION_PLAINTEXT")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    fn fixture() -> Vault {
        let vault = Vault::init(MASTER).unwrap();
        vault
            .relay_set_critical_passphrase(None, PASSPHRASE)
            .unwrap();
        vault
    }

    #[test]
    fn record_opens_only_with_its_passphrase_and_binding() {
        let key = [7; 32];
        let record = seal_record(&key, PASSPHRASE, b"binding").unwrap();
        assert!(record.len() as u64 <= MAX_RECORD);
        assert!(!record.contains(&BASE64.encode(key)));
        assert!(open_record(&record, PASSPHRASE, b"binding").unwrap()[..] == key[..]);
        assert!(open_record(&record, NEXT, b"binding").is_err());
        assert!(open_record(&record, PASSPHRASE, b"other").is_err());

        let lines: Vec<_> = record.lines().collect();
        let other_salt = SaltString::generate(&mut OsRng);
        for damaged in [
            String::new(),
            format!("v2:approval-unlock\n{}\n{}", lines[1], lines[2]),
            format!("{HEADER}\nabcd\n{}", lines[2]),
            format!("{HEADER}\n{other_salt}\n{}", lines[2]),
            format!("{HEADER}\n{}\nnot base64", lines[1]),
            format!("{HEADER}\n{}\n{}", lines[1], BASE64.encode([0; 60])),
            format!("{record}\nextra"),
        ] {
            assert!(open_record(&damaged, PASSPHRASE, b"binding").is_err());
        }
    }

    #[test]
    fn owner_enables_unlocks_and_disables() {
        if !isolated("owner_enables_unlocks_and_disables") {
            return;
        }
        let vault = Vault::init(MASTER).unwrap();
        assert!(enable(&vault, MASTER, PASSPHRASE).is_err());
        vault
            .relay_set_critical_passphrase(None, PASSPHRASE)
            .unwrap();
        assert!(unlock(&vault, PASSPHRASE, 30).is_err());
        assert!(matches!(
            enable(&vault, NEXT, PASSPHRASE),
            Err(VaultError::InvalidPassword)
        ));
        assert!(enable(&vault, MASTER, NEXT).is_err());
        assert!(enable(&vault, MASTER, MASTER).is_err());
        assert!(!enrolled());

        let session = Vault::session_metadata().unwrap();
        enable(&vault, MASTER, PASSPHRASE).unwrap();
        assert!(enrolled());
        assert_eq!(Vault::session_metadata().unwrap(), session);
        #[cfg(unix)]
        secure_files::inspect_private_file(&path()).unwrap();
        assert!(enable(&vault, MASTER, PASSPHRASE).is_err());

        Vault::lock_session().unwrap();
        let locked = Vault::open().unwrap();
        assert!(unlock(&locked, NEXT, 30).is_err());
        assert!(unlock(&locked, MASTER, 30).is_err());
        assert!(matches!(
            unlock(&locked, PASSPHRASE, -1),
            Err(VaultError::InvalidSessionTimeout)
        ));
        assert!(disable(&locked).is_err());
        assert!(!Vault::session_path().exists());
        assert!(enrolled());

        unlock(&locked, PASSPHRASE, 45).unwrap();
        assert_eq!(Vault::session_metadata().unwrap().1, 45);
        let unlocked = Vault::open_with_session().unwrap();
        assert!(unlocked.ensure_unlocked().unwrap() == vault.ensure_unlocked().unwrap());
        disable(&unlocked).unwrap();
        assert!(!enrolled());
        assert!(Vault::session_metadata().is_ok());
        Vault::lock_session().unwrap();
        assert!(unlock(&locked, PASSPHRASE, 30).is_err());
        assert!(!Vault::session_path().exists());
    }

    #[test]
    fn session_change_stops_enrollment() {
        if !isolated("session_change_stops_enrollment") {
            return;
        }
        let mut vault = fixture();
        let pending = prepare_enable(&vault, MASTER, PASSPHRASE).unwrap();
        Vault::lock_session().unwrap();
        assert!(commit_enable(&vault, &pending).is_err());
        assert!(prepare_enable(&vault, MASTER, PASSPHRASE).is_err());
        // The same password in another handle makes a different session.
        Vault::open().unwrap().unlock(MASTER).unwrap();
        assert!(commit_enable(&vault, &pending).is_err());
        assert!(!enrolled());

        vault.unlock(MASTER).unwrap();
        let pending = prepare_enable(&vault, MASTER, PASSPHRASE).unwrap();
        vault
            .relay_set_critical_passphrase(Some(PASSPHRASE), NEXT)
            .unwrap();
        assert!(commit_enable(&vault, &pending).is_err());
        assert!(!enrolled());
    }

    #[test]
    fn revoked_changed_or_damaged_record_never_unlocks() {
        if !isolated("revoked_changed_or_damaged_record_never_unlocks") {
            return;
        }
        let mut vault = fixture();
        enable(&vault, MASTER, PASSPHRASE).unwrap();
        let record = read_record().unwrap();

        // The public lock command locks the session before forgetting protectors.
        Vault::lock_session().unwrap();
        Vault::forget_protector().unwrap();
        assert!(!enrolled());
        assert!(unlock(&vault, PASSPHRASE, 30).is_err());
        assert!(!Vault::session_path().exists());

        let replace_hash = |value: &str| {
            let changed = vault
                .db
                .execute(
                    "UPDATE vault_meta SET value = ?1 WHERE key = 'password_hash'",
                    [value],
                )
                .unwrap();
            assert_eq!(changed, 1);
        };
        let hash: String = vault
            .db
            .query_row(
                "SELECT value FROM vault_meta WHERE key = 'password_hash'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        secure_files::write_private(&path(), record.as_bytes()).unwrap();
        replace_hash("synthetic-other-generation");
        assert!(unlock(&vault, PASSPHRASE, 30).is_err());
        replace_hash(&hash);

        secure_files::write_private(&path(), &[b'x'; MAX_RECORD as usize + 1]).unwrap();
        assert!(unlock(&vault, PASSPHRASE, 30).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            secure_files::write_private(&path(), record.as_bytes()).unwrap();
            std::fs::set_permissions(path(), std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(unlock(&vault, PASSPHRASE, 30).is_err());
        }
        assert!(!Vault::session_path().exists());

        // A record replayed after a passphrase change opens with neither phrase.
        vault.unlock(MASTER).unwrap();
        vault
            .relay_set_critical_passphrase(Some(PASSPHRASE), NEXT)
            .unwrap();
        assert!(!enrolled());
        Vault::lock_session().unwrap();
        secure_files::write_private(&path(), record.as_bytes()).unwrap();
        assert!(unlock(&vault, PASSPHRASE, 30).is_err());
        assert!(unlock(&vault, NEXT, 30).is_err());
        assert!(!Vault::session_path().exists());
    }
}
