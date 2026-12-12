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
    const USER_DOMAIN: i32 = 0;
    const ITEM_NOT_FOUND: i32 = -25300;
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
                ptr::null_mut(),
            );
            CFRelease(keychain);
            status
        };
        match result {
            0 => Ok(true),
            ITEM_NOT_FOUND => Ok(false),
            _ => Err(unavailable()),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
