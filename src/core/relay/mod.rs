//! Owner relay core: owner device keys, sealed request/result envelopes and
//! vault-local approval records. Transport and sign-in live in `src/modules/cloud`.
//!
//! The relay tables are created on first relay use with `IF NOT EXISTS`, so
//! the vault schema version does not change and older clients ignore them.
//! Full-vault backups exclude relay state. A restored vault needs a signed
//! transfer to take over an existing Cloud owner binding.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::Connection;

use super::{Result, VaultError};

pub(crate) fn valid_operation_id(value: &str) -> bool {
    value.len() <= 64
        && value
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

#[cfg(feature = "experimental-device-access")]
pub mod access;
mod api;
pub(crate) use api::{ApiTarget, numbers_are_exact, valid_pointer};
mod approval;
mod device;
mod envelope;
mod execute;
mod import;
#[cfg(feature = "experimental-local-executor")]
pub mod local;
pub(crate) use import::{IMPORTED, NO_HTTP_HOST, RelayImport};
mod pairing;
mod references;
pub(crate) use references::{BoundOperation, References, reference_revision};
#[cfg(test)]
mod tests;
mod transfer;
#[cfg(feature = "trusted-devices")]
pub(crate) mod trusted;
mod update;
pub(crate) use update::{RelayUpdate, UpdateMachine};
pub use update::{lowercase_hex, stable_version};
mod upload;
pub(crate) use upload::{
    MAX_INLINE_ATTEMPT_BYTES, MAX_SEALED_CHUNK_BYTES, MAX_UPLOAD_BYTES, MAX_UPLOAD_CHUNKS,
    UploadMeta, UploadSource, seal_chunks,
};

#[cfg(all(feature = "trusted-devices", any(target_os = "macos", test)))]
pub(crate) use approval::ApprovalEnrollment;
pub(crate) use approval::{CriticalConfirmation, RelayTouchIdApproval, VerifiedOwner};
pub use approval::{
    RelayApprovalView, RelayDecision, RelayPairing, RelayRequestStatus, RelayResolution,
};
pub use device::{OwnerProofAction, RelayDevicePublic};
pub use envelope::{
    MAX_SEALED_REQUEST_BYTES, MAX_SEALED_RESULT_BYTES, OpenedRelayRequest, OpenedRelayResult,
    RelayContext, RelayOutcome, RelayRequest, RequesterKeys,
};
pub use execute::{PreparedRelayHttp, RelayDeliveryLedger, RelayDestination, RelayHttpMethod};
pub(crate) use execute::{
    RelayCredentialBinding, RelayLoopbackHttp, RelaySshIdentity, RelaySshTarget,
    parse_relay_http_target,
};
/// The owner catalog selects the fixed command or helper for an SSH exec request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OperationAction {
    #[default]
    Exec,
    Upload,
    Download,
    UploadOverwrite,
    DownloadOverwrite,
    /// One owner-cataloged request to a loopback HTTP service.
    Http,
}

impl OperationAction {
    pub(crate) fn is_exec(&self) -> bool {
        matches!(self, Self::Exec)
    }
    pub(crate) fn wire(self) -> &'static str {
        match self {
            Self::Exec => SSH_OPERATION_ACTION,
            Self::Upload => "operation.sftp-upload",
            Self::Download => "operation.sftp-download",
            Self::UploadOverwrite => "operation.sftp-upload-replace",
            Self::DownloadOverwrite => "operation.sftp-download-replace",
            Self::Http => HTTP_OPERATION_ACTION,
        }
    }
    pub(crate) fn recognizes(action: &str) -> bool {
        [
            Self::Exec,
            Self::Upload,
            Self::Download,
            Self::UploadOverwrite,
            Self::DownloadOverwrite,
            Self::Http,
        ]
        .iter()
        .any(|a| a.wire() == action)
    }
}

// Both SSH exec modes use the existing signed request format.
pub(crate) const SSH_OPERATION_ACTION: &str = "operation.ssh-helper";
pub(crate) const HTTP_OPERATION_ACTION: &str = "operation.http-loopback";
pub use pairing::{OpenedRelayPairIntent, RelayPairOutcome, RequesterPairIntent};
pub use transfer::{OpenedRelayTransferIntent, RelayTransferOffer, RequesterTransferIntent};

/// Cloud request lifetime plus the accepted clock skew.
pub const MAX_REQUEST_LIFETIME_MS: u64 = 5 * 60 * 1000 + 60 * 1000;

fn rejected(reason: &'static str) -> VaultError {
    VaultError::AuthRejected(reason)
}

/// A `needs_approval` decision row is pending; `allowed` and `denied` are final.
pub(super) fn create_schema(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS relay_device_keys (
            id TEXT PRIMARY KEY,
            signing_public_key TEXT NOT NULL UNIQUE,
            encryption_public_key TEXT NOT NULL UNIQUE,
            encrypted_value TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('active','retired')),
            created_at TEXT NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS relay_device_keys_one_active
            ON relay_device_keys(state) WHERE state = 'active';
        CREATE TABLE IF NOT EXISTS relay_pairings (
            id TEXT PRIMARY KEY,
            account TEXT NOT NULL,
            owner_generation INTEGER NOT NULL CHECK (owner_generation >= 1),
            requester_signing_key TEXT NOT NULL UNIQUE,
            reply_key TEXT NOT NULL,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            label TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('active','revoked')),
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS relay_approvals (
            id TEXT PRIMARY KEY,
            pairing_id TEXT NOT NULL REFERENCES relay_pairings(id) ON DELETE CASCADE,
            credential_id TEXT NOT NULL REFERENCES credentials(id) ON DELETE CASCADE,
            credential_revision TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            owner_generation INTEGER NOT NULL,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS relay_decisions (
            pairing_id TEXT NOT NULL REFERENCES relay_pairings(id) ON DELETE CASCADE,
            client_request_id TEXT NOT NULL,
            request_digest TEXT NOT NULL,
            outcome TEXT NOT NULL CHECK (outcome IN ('allowed','denied','needs_approval')),
            credential_id TEXT,
            credential_revision TEXT,
            expires_at_ms INTEGER NOT NULL,
            decided_at TEXT NOT NULL,
            PRIMARY KEY (pairing_id, client_request_id)
        );
        CREATE TABLE IF NOT EXISTS relay_settings (
            name TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );",
    )?;
    Ok(())
}

/// True when the relay tables exist. Rotation uses it to avoid creating
/// relay state on vaults that never used the relay.
pub(super) fn schema_present(db: &Connection) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='relay_device_keys')",
        [],
        |row| row.get(0),
    )?)
}

/// Strict canonical unpadded base64url, the encoding Cloud enforces.
pub(super) fn decode_b64url(value: &str, max_bytes: usize) -> Result<Vec<u8>> {
    if value.is_empty() || value.len() > max_bytes.div_ceil(3) * 4 {
        return Err(rejected("relay encoding invalid"));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| rejected("relay encoding invalid"))?;
    if bytes.is_empty() || bytes.len() > max_bytes || URL_SAFE_NO_PAD.encode(&bytes) != value {
        return Err(rejected("relay encoding invalid"));
    }
    Ok(bytes)
}

pub(super) fn encode_b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(super) fn decode_key32(value: &str) -> Result<[u8; 32]> {
    decode_b64url(value, 32)?
        .try_into()
        .map_err(|_| rejected("relay key invalid"))
}

fn token_chars(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// Cloud `clientRequestId`: `[A-Za-z0-9_-]{16,128}`.
pub(super) fn valid_client_request_id(value: &str) -> bool {
    token_chars(value, 16, 128)
}

/// Cloud device id and account id charset: `[A-Za-z0-9_-]{1,128}`.
pub(super) fn valid_identifier(value: &str) -> bool {
    token_chars(value, 1, 128)
}

/// Action names: lowercase ASCII words joined by `.`, `:`, `_` or `-`.
pub(super) fn valid_action(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b':' | b'_' | b'-')
        })
}

/// Free text bound into records: printable, no control characters.
pub(crate) fn valid_text(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.trim() == value
        && !value.chars().any(char::is_control)
}
