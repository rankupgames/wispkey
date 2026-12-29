//! Private wire helpers shared by owner command adapters and framing.

use crate::core::{
    VaultError,
    relay::{CriticalConfirmation, RelayTouchIdApproval},
};
use serde_json::{Value, json};

pub(super) const PROTOCOL_VERSION: u8 = 1;

/// Absence requests a native scan. A malformed or ambiguous password never does.
pub(super) fn manual_confirmation(
    params: &Value,
) -> Result<Option<CriticalConfirmation<'_>>, Value> {
    let invalid = || error_body("invalid_input", "Choose one confirmation method.");
    if [
        "approved",
        "verified",
        "touch_id",
        "touch_id_verified",
        "password",
        "owner_confirmed",
    ]
    .iter()
    .any(|key| params.get(key).is_some())
    {
        return Err(invalid());
    }
    match (
        params.get("approval_passphrase"),
        params.get("master_password"),
    ) {
        (None, None) => Ok(None),
        (Some(Value::String(phrase)), None) if !phrase.is_empty() => {
            Ok(Some(CriticalConfirmation::Passphrase(phrase)))
        }
        (None, Some(Value::String(password))) if !password.is_empty() => {
            Ok(Some(CriticalConfirmation::MasterPassword(password)))
        }
        _ => Err(invalid()),
    }
}

pub(super) fn confirmation_required() -> Value {
    error_body("invalid_input", "Confirm this action in the owner tray.")
}

/// A native proof can come only from the scan for this review.
pub(super) fn require_confirmation<'a>(
    manual: Option<CriticalConfirmation<'a>>,
    scanned: Option<&'a RelayTouchIdApproval>,
) -> Result<CriticalConfirmation<'a>, Value> {
    manual
        .or_else(|| scanned.map(CriticalConfirmation::TouchId))
        .ok_or_else(confirmation_required)
}

pub(super) fn require_destination_confirmation(params: &Value) -> Result<(), Value> {
    if params.get("destination_confirmed").and_then(Value::as_bool) == Some(true) {
        Ok(())
    } else {
        Err(error_body(
            "confirmation_required",
            "confirm the destination project and partition before saving",
        ))
    }
}

pub(super) fn required_string(params: &Value, key: &str) -> Result<String, Value> {
    params
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| error_body("invalid_input", &format!("{key} is required")))
}

pub(super) fn optional_string(params: &Value, key: &str) -> Option<String> {
    params
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

pub(super) fn vault_error(error: VaultError) -> Value {
    let code = match error {
        #[cfg(target_os = "macos")]
        VaultError::AuthRejected(crate::core::touch_id::SCAN_DECLINED) => "touch_id_declined",
        VaultError::NotFound => "not_initialized",
        VaultError::Locked | VaultError::SessionInvalid | VaultError::SessionExpired => "locked",
        VaultError::InvalidPassword => "unauthorized",
        VaultError::DuplicateCredential(_) => "duplicate",
        VaultError::EmptyCredentialName | VaultError::EmptyCredentialValue => "invalid_input",
        VaultError::InvalidCredentialType(_) | VaultError::InvalidCredentialTemplate(_) => {
            "invalid_input"
        }
        VaultError::ProjectNotFound(_) | VaultError::PartitionNotFound(_) => "invalid_input",
        VaultError::InvalidMasterPasswordChange(_) => "invalid_input",
        VaultError::LifecycleBusy => "busy",
        _ => "unavailable",
    };
    error_body(code, &error.to_string())
}

pub(super) fn error_body(code: &str, message: &str) -> Value {
    json!({ "code": code, "message": message })
}

pub(super) fn clear_request_values(value: &mut Value) {
    use zeroize::Zeroize;
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(clear_request_values),
        Value::Object(fields) => fields.values_mut().for_each(clear_request_values),
        _ => {}
    }
}
