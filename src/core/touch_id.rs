//! Only the local owner can initiate biometric enrollment, unlock or approval.
//! The device-bound envelope is independent of headless remembered unlock.
use super::{Result, Vault, VaultError, secure_files, session_store::session_store};
use ring::digest::{Context, SHA256};
use zeroize::Zeroizing;

const MAX_ENVELOPE: usize = 8192;
const FAILURE: VaultError = VaultError::AuthRejected(
    "Touch ID was cancelled or is unavailable. Try again or use your master password.",
);
pub(crate) const SCAN_DECLINED: &str = "Touch ID was cancelled or is unavailable.";

unsafe extern "C" {
    fn wispkey_touch_id_available() -> bool;
    fn wispkey_touch_id_seal(
        key: *const u8,
        binding: *const u8,
        output: *mut u8,
        capacity: usize,
    ) -> usize;
    fn wispkey_touch_id_open(
        input: *const u8,
        length: usize,
        binding: *const u8,
        reason: *const std::ffi::c_char,
        key: *mut u8,
    ) -> i32;
}

fn path() -> std::path::PathBuf {
    Vault::vault_dir().join("touch-id")
}

pub(crate) fn enrolled() -> bool {
    path().is_file()
}

pub(crate) fn available() -> bool {
    // Checks hardware and enrollment only. Never evaluates a policy.
    unsafe { wispkey_touch_id_available() }
}

pub(super) fn remove() -> Result<()> {
    match std::fs::remove_file(path()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn disable(vault: &Vault) -> Result<()> {
    let _pin = vault.pin_current_session()?;
    remove()
}

// Bind the protected key to this vault location and password generation.
// A copied envelope cannot mint a session for another or rotated vault.
fn binding(vault: &Vault) -> Result<[u8; 32]> {
    let verifier = Zeroizing::new(vault.db.query_row::<String, _, _>(
        "SELECT value FROM vault_meta WHERE key = 'password_hash'",
        [],
        |row| row.get(0),
    )?);
    let mut hash = Context::new(&SHA256);
    hash.update(Vault::vault_dir().as_os_str().as_encoded_bytes());
    hash.update(&[0]);
    hash.update(verifier.as_bytes());
    Ok(hash.finish().as_ref().try_into().expect("SHA-256 digest"))
}

fn seal(key: &[u8; 32], binding: &[u8; 32]) -> Result<Vec<u8>> {
    let mut output = vec![0; MAX_ENVELOPE];
    // SAFETY: both inputs are 32 bytes. Swift enforces the supplied output capacity.
    let count = unsafe {
        wispkey_touch_id_seal(
            key.as_ptr(),
            binding.as_ptr(),
            output.as_mut_ptr(),
            output.len(),
        )
    };
    if !(1..=output.len()).contains(&count) {
        return Err(FAILURE);
    }
    output.truncate(count);
    Ok(output)
}

fn open(input: &[u8], binding: &[u8; 32], reason: &str) -> Result<Zeroizing<[u8; 32]>> {
    let reason = std::ffi::CString::new(reason).map_err(|_| FAILURE)?;
    let mut key = Zeroizing::new([0; 32]);
    // SAFETY: Swift reads the bounded envelope, digest and reason synchronously and
    // writes exactly 32 bytes only after authentication and AES-GCM verification.
    match unsafe {
        wispkey_touch_id_open(
            input.as_ptr(),
            input.len(),
            binding.as_ptr(),
            reason.as_ptr(),
            key.as_mut_ptr(),
        )
    } {
        1 => Ok(key),
        0 => Err(VaultError::AuthRejected(SCAN_DECLINED)),
        _ => Err(FAILURE),
    }
}

fn publish(envelope: &[u8]) -> Result<()> {
    if !secure_files::publish_private(&path(), envelope)? {
        return Err(VaultError::AuthRejected(
            "Turn off Touch ID before setting it up again.",
        ));
    }
    Ok(())
}

// Settings enrollment must never create or extend a session. Let the proxy
// and relay use the current session during the scan, then pin it for publication.
pub(crate) fn enroll(vault: &Vault, password: &str) -> Result<()> {
    enroll_with(vault, password, seal)
}

fn enroll_with(
    vault: &Vault,
    password: &str,
    seal_key: impl FnOnce(&[u8; 32], &[u8; 32]) -> Result<Vec<u8>>,
) -> Result<()> {
    let issued_at = vault.pin_current_session()?.issued_at();
    let identity = binding(vault)?;
    let key = Zeroizing::new(vault.key_from_password(password)?);
    let envelope = seal_key(&key, &identity)?;
    let session = vault.pin_current_session()?;
    if session.issued_at() != issued_at || binding(vault)? != identity {
        return Err(VaultError::SessionInvalid);
    }
    publish(&envelope)
}

pub(crate) fn unlock(vault: &Vault, password: Option<&str>, minutes: i64) -> Result<()> {
    unlock_with(vault, password, minutes, seal, |input, binding| {
        open(input, binding, "Unlock your WispKey vault")
    })
}

/// One fresh scan for one owner decision. The scan must open the sealed key of
/// the current session. It never creates or extends a session.
pub(crate) fn approve(vault: &Vault, reason: &str) -> Result<()> {
    approve_with(vault, |input, binding| open(input, binding, reason))
}

/// Pin the exact enrollment, including across a disable and re-enroll.
pub(super) fn approval_envelope() -> Result<String> {
    secure_files::read_private_string(&path(), MAX_ENVELOPE as u64).map_err(|_| FAILURE)
}

fn approve_with(
    vault: &Vault,
    open_key: impl FnOnce(&[u8], &[u8; 32]) -> Result<Zeroizing<[u8; 32]>>,
) -> Result<()> {
    let issued_at = vault.pin_current_session()?.issued_at();
    let identity = binding(vault)?;
    let envelope = approval_envelope()?;
    let key = open_key(envelope.as_bytes(), &identity);
    let session = vault.pin_current_session()?;
    if session.issued_at() != issued_at
        || binding(vault)? != identity
        || approval_envelope()? != envelope
    {
        return Err(VaultError::SessionInvalid);
    }
    if *key? != *vault.ensure_unlocked()? {
        return Err(VaultError::SessionInvalid);
    }
    Ok(())
}

fn unlock_with(
    vault: &Vault,
    password: Option<&str>,
    minutes: i64,
    seal_key: impl FnOnce(&[u8; 32], &[u8; 32]) -> Result<Vec<u8>>,
    open_key: impl FnOnce(&[u8], &[u8; 32]) -> Result<Zeroizing<[u8; 32]>>,
) -> Result<()> {
    let binding = binding(vault)?;
    let store = session_store();
    // Serialize the bounded scan with lock/forget. A later lock always wins.
    let _guard = store.lock()?;
    let key = if let Some(password) = password {
        let key = Zeroizing::new(vault.key_from_password(password)?);
        let envelope = seal_key(&key, &binding)?;
        publish(&envelope)?;
        key
    } else {
        let envelope =
            secure_files::read_private_string(&path(), MAX_ENVELOPE as u64).map_err(|_| FAILURE)?;
        open_key(envelope.as_bytes(), &binding)?
    };
    if let Err(error) = store.save_locked(&key, chrono::Utc::now(), minutes) {
        if password.is_some() {
            remove()?;
        }
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_envelope_fails_before_any_biometric_prompt() {
        let error = open(b"{}", &[0; 32], "synthetic").unwrap_err();
        assert!(!matches!(error, VaultError::AuthRejected(SCAN_DECLINED)));
    }

    #[test]
    fn tray_unlock_lifecycle() {
        const CHILD: &str = "WISPKEY_TOUCH_ID_TEST_DIR";
        if std::env::var_os(CHILD).is_none() {
            let dir = tempfile::tempdir().unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "core::touch_id::tests::tray_unlock_lifecycle",
                    "--nocapture",
                ])
                .env(CHILD, dir.path())
                .env("WISPKEY_VAULT_PATH", dir.path())
                .env("WISPKEY_PROTECTOR", "file")
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed")
            );
            assert!(dir.path().join("vault.db").is_file());
            return;
        }
        assert_eq!(
            Vault::vault_dir(),
            std::path::PathBuf::from(std::env::var_os(CHILD).unwrap())
        );
        const PASSWORD: &str = "synthetic vault password";
        let mut vault = Vault::init(PASSWORD).unwrap();
        let expected = Zeroizing::new(*vault.ensure_unlocked().unwrap());
        let identity = binding(&vault).unwrap();
        vault.lock().unwrap();
        let denied = |_: &[u8], _: &[u8; 32]| Err(FAILURE);
        let never = |_: &[u8; 32], _: &[u8; 32]| panic!("unexpected enrollment");
        assert!(matches!(
            unlock_with(&vault, Some("incorrect"), 1440, never, denied),
            Err(VaultError::InvalidPassword)
        ));
        assert!(unlock_with(&vault, Some(PASSWORD), 1440, |_, _| Err(FAILURE), denied).is_err());
        assert!(!enrolled());
        assert!(!Vault::session_path().exists());

        unlock_with(
            &vault,
            Some(PASSWORD),
            1440,
            |key, digest| {
                assert!(key == &*expected && digest == &identity);
                Ok(b"synthetic sealed envelope".to_vec())
            },
            denied,
        )
        .unwrap();
        secure_files::inspect_private_file(&path()).unwrap();
        assert!(enrolled());
        assert_eq!(Vault::session_metadata().unwrap().1, 1440);
        Vault::lock_session().unwrap();
        assert!(unlock_with(&vault, None, 1440, never, denied).is_err());
        assert!(!Vault::session_path().exists());
        assert!(disable(&vault).is_err());

        unlock_with(&vault, None, 1440, never, |bytes, digest| {
            assert_eq!(bytes, b"synthetic sealed envelope");
            assert!(digest == &identity);
            Ok(expected.clone())
        })
        .unwrap();
        let unlocked = Vault::open_with_session().unwrap();
        assert!(unlocked.ensure_unlocked().unwrap() == &*expected);
        let session = Vault::session_metadata().unwrap();
        approve_with(&unlocked, |bytes, digest| {
            assert!(bytes == b"synthetic sealed envelope" && digest == &identity);
            Ok(expected.clone())
        })
        .unwrap();
        assert!(matches!(
            approve_with(&unlocked, |_, _| Err(VaultError::AuthRejected(
                SCAN_DECLINED
            ))),
            Err(VaultError::AuthRejected(SCAN_DECLINED))
        ));
        assert!(!matches!(
            approve_with(&unlocked, denied),
            Err(VaultError::AuthRejected(SCAN_DECLINED))
        ));
        assert!(approve_with(&unlocked, |_, _| Ok(Zeroizing::new([7; 32]))).is_err());
        assert!(
            approve_with(&unlocked, |_, _| {
                disable(&unlocked)?;
                publish(b"replacement synthetic enrollment")?;
                Ok(expected.clone())
            })
            .is_err()
        );
        assert_eq!(Vault::session_metadata().unwrap(), session);
        disable(&unlocked).unwrap();
        assert!(approve_with(&unlocked, |_, _| panic!("absent envelope")).is_err());
        assert!(!enrolled());
        assert!(Vault::session_metadata().is_ok());
        Vault::lock_session().unwrap();
        secure_files::write_private(&path(), b"synthetic").unwrap();
        Vault::forget_protector().unwrap();
        assert!(!enrolled());
        assert!(unlock_with(&vault, None, 1440, never, |_, _| panic!("absent envelope")).is_err());
        assert!(Vault::open_with_session().is_err());
        vault.unlock(PASSWORD).unwrap();
        let session = Vault::session_metadata().unwrap();
        enroll_with(&vault, PASSWORD, |_, _| {
            assert_eq!(Vault::session_metadata().unwrap(), session);
            Ok(b"synthetic".to_vec())
        })
        .unwrap();
        assert_eq!(session, Vault::session_metadata().unwrap());
        disable(&vault).unwrap();
        assert!(
            enroll_with(&vault, PASSWORD, |_, _| {
                Vault::lock_session().unwrap();
                Ok(b"synthetic".to_vec())
            })
            .is_err()
        );
        assert!(!enrolled());
        assert!(Vault::session_metadata().is_err());
        vault.unlock(PASSWORD).unwrap();
        secure_files::write_private(&path(), b"synthetic").unwrap();
        let locked_during_scan = approve_with(&vault, |_, _| {
            Vault::lock_session().unwrap();
            Ok(expected.clone())
        });
        assert!(locked_during_scan.is_err());
    }
}
