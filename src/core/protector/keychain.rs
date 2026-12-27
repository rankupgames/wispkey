// keyring's macOS backend uses the legacy login Keychain. Serialize changes to
// its interaction flag and restore the caller's setting even on early return.
use super::{Result, VaultError};
use std::{ffi::c_void, ptr, sync::Mutex};

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecKeychainCopyDomainDefault(domain: i32, keychain: *mut *mut c_void) -> i32;
    fn SecKeychainFindGenericPassword(
        keychain: *mut c_void,
        service_len: u32,
        service: *const u8,
        account_len: u32,
        account: *const u8,
        password_len: *mut u32,
        password: *mut *mut c_void,
        item: *mut *mut c_void,
    ) -> i32;
    fn SecKeychainItemDelete(item: *mut c_void) -> i32;
    fn CFRelease(object: *mut c_void);
    fn SecKeychainGetUserInteractionAllowed(state: *mut u8) -> i32;
    fn SecKeychainSetUserInteractionAllowed(state: u8) -> i32;
}

static ACCESS: Mutex<()> = Mutex::new(());

struct Restore(u8);
impl Drop for Restore {
    fn drop(&mut self) {
        // Failure leaves interaction disabled.
        unsafe { SecKeychainSetUserInteractionAllowed(self.0) };
    }
}

pub(super) fn silent<T>(operation: impl FnOnce() -> Result<T>) -> Result<T> {
    let unavailable = || VaultError::ProtectorUnavailableOs("Silent Keychain access failed".into());
    let _guard = ACCESS.lock().map_err(|_| unavailable())?;
    let mut previous = 0;
    // SAFETY: the output byte is live for the synchronous Security call.
    if unsafe { SecKeychainGetUserInteractionAllowed(&mut previous) } != 0
        || unsafe { SecKeychainSetUserInteractionAllowed(0) } != 0
    {
        return Err(unavailable());
    }
    let _restore = Restore(previous);
    operation()
}

// Match keyring's user domain, service and per-vault account. Passing null for
// both password outputs checks existence without asking for the protected value.
pub(super) fn present() -> Result<bool> {
    with_item(|_| Ok(()))
}

pub(super) fn delete() -> Result<()> {
    with_item(|item| {
        // SAFETY: the retained item is valid for the duration of the callback.
        delete_result(unsafe { SecKeychainItemDelete(item) })
    })
    .map(drop)
}

const ITEM_NOT_FOUND: i32 = -25300;

fn delete_result(status: i32) -> Result<()> {
    match status {
        0 | ITEM_NOT_FOUND => Ok(()),
        _ => Err(VaultError::ProtectorUnavailableOs(
            "Could not delete the login Keychain item".into(),
        )),
    }
}

// The keyring crate reads the password before deleting it. A newly installed
// build may have permission to delete an old item but not to read its value.
fn with_item(action: impl FnOnce(*mut c_void) -> Result<()>) -> Result<bool> {
    const USER_DOMAIN: i32 = 0;
    let mut item = ptr::null_mut();
    let account = super::keyring_user();
    let service = super::KEYRING_SERVICE;
    silent(|| {
        let mut keychain = ptr::null_mut();
        let unavailable =
            || VaultError::ProtectorUnavailableOs("Could not check the login Keychain".into());
        // SAFETY: Copy returns a retained reference, released after the query.
        // Both strings are live and bounded by the fixed service and SHA-256 account.
        let result = unsafe {
            if SecKeychainCopyDomainDefault(USER_DOMAIN, &mut keychain) != 0 || keychain.is_null() {
                return Err(unavailable());
            }
            let status = SecKeychainFindGenericPassword(
                keychain,
                service.len() as u32,
                service.as_ptr(),
                account.len() as u32,
                account.as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut item,
            );
            CFRelease(keychain);
            status
        };
        match result {
            0 if !item.is_null() => {
                let outcome = action(item);
                // SAFETY: Find returned a retained reference, even on deletion.
                unsafe { CFRelease(item) };
                outcome.map(|()| true)
            }
            ITEM_NOT_FOUND => Ok(false),
            _ => Err(unavailable()),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deleting_a_remembered_item_fails_closed_on_access_denial() {
        delete_result(0).unwrap();
        delete_result(ITEM_NOT_FOUND).unwrap();
        assert!(delete_result(-25308).is_err()); // interaction required
        assert!(delete_result(-25293).is_err()); // authentication failed
    }

    #[test]
    fn legacy_keychain_operations_disallow_dialogs_even_on_error() {
        let result: Result<()> = silent(|| {
            let mut allowed = 1;
            assert_eq!(
                unsafe { SecKeychainGetUserInteractionAllowed(&mut allowed) },
                0
            );
            assert_eq!(allowed, 0);
            Err(VaultError::ProtectorUnavailable)
        });
        assert!(matches!(result, Err(VaultError::ProtectorUnavailable)));
    }
}
