//! Requester device keys for a CLI remote agent. Each Cloud origin and account
//! has one owner-only file under `cloud-relay-requesters/`, so re-login to the
//! same scope keeps the same keys. Only public keys leave this module.

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::oauth::relay::{relay_credential, relay_status};
use super::relay::{RelayError, RelaySigner};
use super::{CloudError, CloudResult};
use crate::core::Vault;
use crate::core::relay::RequesterKeys;
use crate::secure_files;

const STORE_VERSION: u8 = 1;
const MAX_STORE_BYTES: u64 = 2048;

/// Public requester identity. It never contains secret material.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RequesterIdentity {
    pub api_origin: String,
    pub account_id: String,
    pub signing_public_key: String,
    pub reply_public_key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRequester {
    v: u8,
    api_origin: String,
    account_id: String,
    signing_public_key: String,
    reply_public_key: String,
    secret: String,
}

impl Drop for StoredRequester {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// `RelaySigner` for requester proofs only. Debug output is redacted.
pub(crate) struct RequesterSigner {
    keys: RequesterKeys,
    public_key: [u8; 32],
}

impl RequesterSigner {
    pub(crate) fn from_keys(keys: RequesterKeys) -> crate::core::Result<Self> {
        let public_key = keys.signing_public_key_bytes()?;
        Ok(Self { keys, public_key })
    }

    pub(crate) fn keys(&self) -> &RequesterKeys {
        &self.keys
    }
}

impl std::fmt::Debug for RequesterSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RequesterSigner([redacted])")
    }
}

impl RelaySigner for RequesterSigner {
    fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], RelayError> {
        self.keys
            .sign_requester_message(message)
            .map_err(|_| RelayError::Signer)
    }
}

fn store_error(code: &str) -> CloudError {
    CloudError::ApiError(code.to_owned())
}

fn store_directory() -> PathBuf {
    Vault::vault_dir().join("cloud-relay-requesters")
}

fn store_path(api_origin: &str, account_id: &str) -> PathBuf {
    let scope = digest(&SHA256, format!("{api_origin}\n{account_id}").as_bytes());
    let name: String = scope.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    store_directory().join(format!("{name}.json"))
}

fn reject_link(path: &Path) -> CloudResult<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(store_error("unsafe_relay_requester_store"))
        }
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(store_error("relay_requester_store_unreadable")),
    }
}

fn identity(
    keys: &RequesterKeys,
    api_origin: &str,
    account_id: &str,
) -> CloudResult<RequesterIdentity> {
    let invalid = |_| store_error("relay_requester_key_invalid");
    Ok(RequesterIdentity {
        api_origin: api_origin.to_owned(),
        account_id: account_id.to_owned(),
        signing_public_key: keys.signing_public_key().map_err(invalid)?,
        reply_public_key: keys.reply_public_key().map_err(invalid)?,
    })
}

/// Loads and checks the stored keys. A missing file is `None`; anything unsafe fails closed.
fn load(
    api_origin: &str,
    account_id: &str,
) -> CloudResult<Option<(RequesterKeys, RequesterIdentity)>> {
    let path = store_path(api_origin, account_id);
    if reject_link(&store_directory())?
        && !fs::symlink_metadata(store_directory()).is_ok_and(|m| m.is_dir())
    {
        return Err(store_error("unsafe_relay_requester_store"));
    }
    if !reject_link(&path)? {
        return Ok(None);
    }
    let raw = Zeroizing::new(
        secure_files::read_private_string(&path, MAX_STORE_BYTES)
            .map_err(|_| store_error("unsafe_or_unreadable_relay_requester_key"))?,
    );
    let stored: StoredRequester =
        serde_json::from_str(&raw).map_err(|_| store_error("relay_requester_key_invalid"))?;
    let secret = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(stored.secret.as_bytes())
            .map_err(|_| store_error("relay_requester_key_invalid"))?,
    );
    let keys = RequesterKeys::from_secret_bytes(&secret)
        .map_err(|_| store_error("relay_requester_key_invalid"))?;
    let identity = identity(&keys, api_origin, account_id)?;
    if stored.v != STORE_VERSION
        || stored.api_origin != api_origin
        || stored.account_id != account_id
        || stored.signing_public_key != identity.signing_public_key
        || stored.reply_public_key != identity.reply_public_key
    {
        return Err(store_error("relay_requester_key_invalid"));
    }
    Ok(Some((keys, identity)))
}

/// Returns the requester identity for one Cloud origin and account, creating it once.
fn ensure(api_origin: &str, account_id: &str) -> CloudResult<RequesterIdentity> {
    if let Some((_, identity)) = load(api_origin, account_id)? {
        return Ok(identity);
    }
    let keys =
        RequesterKeys::generate().map_err(|_| store_error("relay_requester_key_unavailable"))?;
    let identity = identity(&keys, api_origin, account_id)?;
    let stored = StoredRequester {
        v: STORE_VERSION,
        api_origin: api_origin.to_owned(),
        account_id: account_id.to_owned(),
        signing_public_key: identity.signing_public_key.clone(),
        reply_public_key: identity.reply_public_key.clone(),
        secret: URL_SAFE_NO_PAD.encode(keys.to_secret_bytes().as_slice()),
    };
    let bytes = Zeroizing::new(
        serde_json::to_vec(&stored).map_err(|_| store_error("relay_requester_store_failed"))?,
    );
    let directory = store_directory();
    reject_link(&directory)?;
    secure_files::ensure_private_directory(&directory)
        .map_err(|_| store_error("relay_requester_store_failed"))?;
    let published = secure_files::publish_private(&store_path(api_origin, account_id), &bytes)
        .map_err(|_| store_error("relay_requester_store_failed"))?;
    if published {
        return Ok(identity);
    }
    // A concurrent login published first; use its keys.
    load(api_origin, account_id)?
        .map(|(_, identity)| identity)
        .ok_or_else(|| store_error("relay_requester_store_failed"))
}

/// Initializes requester keys for the checked relay sign-in.
pub fn ensure_relay_requester() -> CloudResult<RequesterIdentity> {
    let credential = relay_credential()?;
    ensure(&credential.api_origin, &credential.account_id)
}

/// Reads the requester identity for the saved relay sign-in. Never creates keys.
pub fn relay_requester_identity() -> CloudResult<Option<RequesterIdentity>> {
    let status = relay_status()?;
    match (status.api_origin, status.account_id) {
        (Some(origin), Some(account)) => Ok(load(&origin, &account)?.map(|(_, identity)| identity)),
        _ => Ok(None),
    }
}

/// Loads the signer for the relay grant already checked by the caller.
fn relay_requester_signer(api_origin: &str, account_id: &str) -> CloudResult<RequesterSigner> {
    let (keys, _) = load(api_origin, account_id)?.ok_or_else(|| {
        store_error("relay_requester_not_initialized; run `wispkey cloud relay login --requester`")
    })?;
    RequesterSigner::from_keys(keys).map_err(|_| store_error("relay_requester_key_invalid"))
}

/// Public identity only. A saved enrollment takes precedence over interactive login,
/// exactly as in RequesterFlow::load. This does not contact the owner or create keys.
pub(crate) fn requester_settings() -> CloudResult<Option<([u8; 32], Option<String>)>> {
    if let Some((invite, signer)) = enrollment::load_enrollment()? {
        return Ok(Some((signer.public_key, Some(invite.project))));
    }
    let status = relay_status()?;
    let (Some(origin), Some(account)) = (status.api_origin, status.account_id) else {
        return Ok(None);
    };
    let Some((keys, _)) = load(&origin, &account)? else {
        return Ok(None);
    };
    Ok(Some((keys.signing_public_key_bytes()?, None)))
}

mod enrollment;
mod flow;

pub(crate) use enrollment::{EnrollmentInvite, EnrollmentOwner};
pub(crate) use enrollment::{
    clear_enrollment, create_enrollment_invite, enroll_requester, enrolled_account,
    enrollment_summary, pending_device_code, revoke_enrollment,
};
pub(crate) use flow::report_enrolled_machine;

pub(crate) use flow::{
    ENROLLMENT_REJECTED_HINT, RequesterCallback, RequesterError, RequesterFlow, RequesterOutcome,
    RequesterReceipt,
};

#[cfg(test)]
mod tests;
