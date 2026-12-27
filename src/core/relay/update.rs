//! Owner authorization of one exact machine update.
//!
//! The owner device signs the complete update after an explicit confirmation.
//! The machine verifies it with the owner key from its own enrollment, so Cloud
//! can deliver an authorization but cannot create, change or redirect one.

use ring::digest::{SHA256, digest};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

use super::approval::{CriticalConfirmation, RelayTouchIdRequest};
use super::device::canonical_uuid_v4;
use super::{decode_b64url, rejected, valid_identifier};
use crate::core::{Result, Vault};

const UPDATE_VERSION: &str = "wispkey-update-v1";
/// Cloud update lifetime plus the accepted clock skew.
const MAX_UPDATE_LIFETIME_MS: u64 = 16 * 60 * 1000;

const UPDATE_PLATFORMS: [&str; 5] = [
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
];

/// Canonical `x.y.z` with at most five digits per part, as Cloud accepts it.
pub fn stable_version(version: &str) -> Option<[u32; 3]> {
    let mut parts = version.split('.').map(|part| {
        part.parse::<u32>()
            .ok()
            .filter(|value| *value <= 99_999 && value.to_string() == part)
    });
    let result = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some(result)
}

pub fn lowercase_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// One exact update, as Cloud delivers it and the owner signs it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RelayUpdate {
    pub id: String,
    pub generation: u64,
    pub machine_id: String,
    pub from_version: String,
    pub version: String,
    pub platform: String,
    pub sha256: String,
    pub expires_at: u64,
}

/// What this machine knows about itself and its owner, from local state only.
pub(crate) struct UpdateMachine<'a> {
    pub account: &'a str,
    pub generation: u64,
    pub owner_key: &'a [u8; 32],
    pub machine_id: &'a str,
    pub version: &'a str,
    pub platform: &'a str,
}

impl RelayUpdate {
    /// Checks every field, a newer version and a bounded lifetime.
    pub(crate) fn validate(&self, now_ms: u64) -> Result<()> {
        let newer = stable_version(&self.version)
            .zip(stable_version(&self.from_version))
            .is_some_and(|(next, current)| next > current);
        if !canonical_uuid_v4(&self.id)
            || !(1..1 << 53).contains(&self.generation)
            || !valid_identifier(&self.machine_id)
            || !UPDATE_PLATFORMS.contains(&self.platform.as_str())
            || !lowercase_hex(&self.sha256, 64)
            || !newer
        {
            return Err(rejected("update is invalid"));
        }
        if self.expires_at <= now_ms {
            return Err(rejected("update expired"));
        }
        if self.expires_at - now_ms > MAX_UPDATE_LIFETIME_MS {
            return Err(rejected("update lifetime is invalid"));
        }
        Ok(())
    }

    /// The exact lines that the owner signs. The caller validates the update first.
    pub(crate) fn message(&self, account: &str) -> Result<String> {
        if !valid_identifier(account) {
            return Err(rejected("update account is invalid"));
        }
        Ok([
            UPDATE_VERSION,
            account,
            &self.id,
            &self.generation.to_string(),
            &self.machine_id,
            &self.from_version,
            &self.version,
            &self.platform,
            &self.sha256,
            &self.expires_at.to_string(),
        ]
        .join("\n"))
    }

    fn digest(&self, account: &str) -> Result<String> {
        Ok(digest(&SHA256, self.message(account)?.as_bytes())
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect())
    }

    /// Accepts the update only for this machine, its installed version and its pinned owner.
    pub(crate) fn authorize(
        &self,
        authorization: &str,
        machine: &UpdateMachine<'_>,
        now_ms: u64,
    ) -> Result<()> {
        self.validate(now_ms)?;
        for (matches, reason) in [
            (
                self.machine_id == machine.machine_id,
                "update is for another machine",
            ),
            (
                self.generation == machine.generation,
                "update is from another owner generation",
            ),
            (
                self.from_version == machine.version,
                "update is for another installed version",
            ),
            (
                self.platform == machine.platform,
                "update is for another platform",
            ),
        ] {
            if !matches {
                return Err(rejected(reason));
            }
        }
        let signature = decode_b64url(authorization, 64)?;
        UnparsedPublicKey::new(&ED25519, machine.owner_key)
            .verify(self.message(machine.account)?.as_bytes(), &signature)
            .map_err(|_| rejected("update authorization is invalid"))
    }
}

impl Vault {
    /// Captures the exact update before a Touch ID scan.
    pub(crate) fn relay_touch_id_update(
        &self,
        account: &str,
        update: &RelayUpdate,
    ) -> Result<RelayTouchIdRequest> {
        self.relay_touch_id_for(&update.id, update.digest(account)?)
    }

    /// Signs one update after the owner confirmed that exact update.
    pub(crate) fn relay_sign_update(
        &self,
        expected_key: &[u8; 32],
        account: &str,
        update: &RelayUpdate,
        confirmation: CriticalConfirmation<'_>,
        now_ms: u64,
    ) -> Result<[u8; 64]> {
        let _ = self.ensure_unlocked()?;
        update.validate(now_ms)?;
        let confirmed =
            self.relay_verify_confirmation_for(&update.id, &update.digest(account)?, confirmation)?;
        self.relay_sign_pinned(
            expected_key,
            update.message(account)?.as_bytes(),
            Some(&confirmed),
        )
    }
}

#[cfg(test)]
mod tests;
