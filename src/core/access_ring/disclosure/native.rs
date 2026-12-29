//! AppKit runs synchronously on the tray main thread. No plaintext is
//! returned to the tray webview, the owner socket, or a child process.
use super::*;
use crate::core::{operation_session::disclosure_session_current, touch_id};
use std::ffi::{CString, c_char, c_void};

unsafe extern "C" {
    fn wispkey_confirm_critical(
        review: *const c_char,
        copy: bool,
        method: Method,
        context: *mut c_void,
        receive: extern "C" fn(*mut c_void, *const u8, usize),
    ) -> i32;
    fn wispkey_present_critical(
        value: *const u8,
        size: usize,
        copy: bool,
        revision: *const u8,
        length: usize,
        active: extern "C" fn(*const u8, usize) -> bool,
    ) -> bool;
    fn wispkey_critical_clipboard(clear: bool) -> bool;
}

extern "C" fn current(revision: *const u8, length: usize) -> bool {
    if revision.is_null() || !(1..=128).contains(&length) {
        return false;
    }
    // SAFETY: AppKit retains only the copied session revision for the timer.
    let revision = unsafe { std::slice::from_raw_parts(revision, length) };
    std::panic::catch_unwind(|| disclosure_session_current(revision)).unwrap_or(false)
}

extern "C" fn current_with_touch_id(revision: *const u8, length: usize) -> bool {
    std::panic::catch_unwind(touch_id::enrolled).unwrap_or(false) && current(revision, length)
}

fn prompt(text: &CString, copy: bool, method: Method) -> Result<Answer> {
    extern "C" fn receive(context: *mut c_void, bytes: *const u8, length: usize) {
        if bytes.is_null() || length > isize::MAX as usize {
            return;
        }
        // SAFETY: The synchronous modal owns the field. Its bytes live for this
        // callback, and the context points to the caller's exclusive buffer.
        let input = unsafe { &mut *context.cast::<Zeroizing<String>>() };
        let bytes = unsafe { std::slice::from_raw_parts(bytes, length) };
        if let Ok(value) = std::str::from_utf8(bytes) {
            input.push_str(value);
        }
    }
    let mut input = Zeroizing::new(String::new());
    // SAFETY: Neither the callback nor either pointer outlives this call.
    match unsafe {
        wispkey_confirm_critical(
            text.as_ptr(),
            copy,
            method,
            (&raw mut input).cast(),
            receive,
        )
    } {
        0 => Ok(Answer::Cancel),
        1 => Ok(Answer::Confirm(input)),
        2 if method == Method::Passphrase => Ok(Answer::UseMasterPassword),
        _ => Err(rejected("native confirmation unavailable")),
    }
}

impl TraySecretRequest {
    /// Confirm the specific action locally. A caller can request the dialog
    /// but cannot supply its answer or select where the secret goes.
    pub fn present(self) -> Result<bool> {
        let unavailable = || rejected("native confirmation unavailable");
        let copy = self.action == Action::Copy;
        let vault = Vault::open_with_session()?;
        let bound = self.bind(&vault)?;
        let text = CString::new(bound.target()).map_err(|_| unavailable())?;
        let enrolled = bound.snapshot.enrollment.is_some();
        let ready = enrolled && touch_id::available();
        let revision = bound.session.revision.clone();
        let Some(value) = bound.authorize(&vault, |vault, reason, approval| {
            confirm_owner(
                approval,
                ready,
                |method| prompt(&text, copy, method),
                || {
                    // Use the macOS scan sheet for this native-only flow. No
                    // credential or action detail needs a trip through the page.
                    let next = if approval.has_passphrase() {
                        "approval passphrase"
                    } else {
                        "master password"
                    };
                    let message =
                        format!("Waiting for Touch ID\n{reason}. Cancel to use your {next}.");
                    match touch_id::approve(vault, &message) {
                        Ok(()) => Ok(true),
                        Err(crate::core::VaultError::AuthRejected(touch_id::SCAN_DECLINED)) => {
                            Ok(false)
                        }
                        Err(error) => Err(error),
                    }
                },
            )
        })?
        else {
            return Ok(false);
        };
        // SAFETY: Both byte slices stay live throughout the synchronous call.
        // Native timers keep their own non-secret session revision only.
        if !unsafe {
            wispkey_present_critical(
                value.as_ptr(),
                value.len(),
                copy,
                revision.as_ptr(),
                revision.len(),
                if enrolled {
                    current_with_touch_id
                } else {
                    current
                },
            )
        } {
            return Err(unavailable());
        }
        Ok(true)
    }

    /// Do not feed a fresh critical copy back through clipboard import.
    pub fn owns_clipboard() -> bool {
        // SAFETY: This checks the native change count without reading content.
        unsafe { wispkey_critical_clipboard(false) }
    }

    pub fn clear_clipboard() {
        // SAFETY: The native layer clears only its own unchanged copy.
        unsafe {
            wispkey_critical_clipboard(true);
        }
    }
}
