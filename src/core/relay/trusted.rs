//! Trusted local custody v1. A device key is never a relay pairing, a plugin
//! identity or an owner. The owner signs a separate, narrowly scoped grant.
//! A copy contains ciphertext only. The per-use key goes to an ephemeral
//! recipient, and only after the owner checks the live source again.
use super::device::{canonical_uuid_v4, proof_message, random_32};
use super::envelope::{
    KIND_ENROLL, KIND_GRANTS, KIND_RELEASE, KIND_USE, open, seal, signed_message, split_signed,
    verify_signature,
};
use super::pairing::{comparison_code, transcript_digest};
use super::{
    RequesterKeys, VerifiedOwner, decode_key32, encode_b64url, reference_revision, rejected,
    valid_identifier, valid_text,
};
use crate::core::{Result, Vault, VaultError, access_ring::AccessRing, audit, crypto::SealKey};
use chrono::Utc;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::{Zeroize, Zeroizing};

mod access;
mod release;
pub(crate) use access::{GrantSpec, Review};
pub(crate) use release::{Decision, Released, Use};
#[cfg(test)]
pub(crate) mod tests;

const MAX_PACKAGE: usize = 48 * 1024;
const MAX_INTENT: usize = 4096;
const MAX_RECORDS: usize = 16;
const DOMAIN: &str = "wispkey-devices-v1";
const PEER: &str = "peer";
pub(crate) const FRESH: i64 = 30_000;
const INVALID: VaultError = VaultError::AuthRejected("device binding or signature invalid");
const STALE: VaultError = VaultError::AuthRejected("device permission expired or changed");
const DENIED: VaultError = VaultError::AuthRejected("device permission denied");

pub(crate) fn now() -> i64 {
    Utc::now().timestamp_millis()
}

/// The reviewed revision is the one being replaced, before the upload.
pub(crate) fn grant_action(revision: u64) -> &'static str {
    if revision == 0 { "approve" } else { "rotate" }
}

fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Zeroizing<Vec<u8>>> {
    serde_json::to_vec(value)
        .map(Zeroizing::new)
        .map_err(|_| INVALID)
}

fn seal_signed<T: Serialize>(
    recipient: &str,
    kind: u8,
    aad: &[u8],
    value: &T,
    sign: impl FnOnce(&[u8]) -> Result<[u8; 64]>,
) -> Result<String> {
    let raw = encode(value)?;
    let message = Zeroizing::new(signed_message(kind, aad, &raw));
    let mut bytes = Zeroizing::new(sign(&message)?.to_vec());
    bytes.extend_from_slice(&raw);
    let max = if matches!(kind, KIND_ENROLL | KIND_USE) {
        MAX_INTENT
    } else {
        MAX_PACKAGE
    };
    seal(recipient, kind, aad, &bytes, max)
}

fn verified<T: DeserializeOwned>(public: &str, kind: u8, aad: &[u8], bytes: &[u8]) -> Result<T> {
    let (signature, raw) = split_signed(bytes)?;
    let message = Zeroizing::new(signed_message(kind, aad, raw));
    verify_signature(public, &message, signature)?;
    serde_json::from_slice(raw).map_err(|_| INVALID)
}

fn sign(keys: &RequesterKeys, message: &[u8]) -> Result<[u8; 64]> {
    keys.signing_pair()?
        .sign(message)
        .as_ref()
        .try_into()
        .map_err(|_| INVALID)
}

pub(crate) enum Signer<'a> {
    Owner,
    Device(&'a Peer),
}

impl Signer<'_> {
    pub(crate) fn public<'a>(&'a self, owner: &'a Owner) -> &'a str {
        match self {
            Self::Owner => &owner.signing,
            Self::Device(p) => &p.binding.device,
        }
    }

    /// Sign only the device protocol, never a caller-provided transcript.
    pub(crate) fn proof(
        &self,
        vault: &Vault,
        owner: &Owner,
        op: &str,
        stamp: i64,
        body: &[u8],
    ) -> Result<String> {
        // Transport holds a loaded session pin and the vault writer through
        // preparation, signing and commit of this exact message.
        if vault.db().is_autocommit() {
            return Err(STALE);
        }
        let msg = proof_message(
            DOMAIN,
            op,
            "POST",
            "/api/v1/devices",
            &owner.account,
            stamp.try_into().map_err(|_| INVALID)?,
            body,
        )?;
        let signature = match self {
            Self::Owner => {
                owner.local(vault)?;
                vault.relay_device_secret()?.sign(msg.as_bytes())?
            }
            Self::Device(p) => {
                let active = Peer::load(vault, owner, &p.binding.endpoint)?;
                if active.binding != p.binding
                    || active.scope != p.scope
                    || active.revision != p.revision
                {
                    return Err(STALE);
                }
                sign(&active.keys()?, msg.as_bytes())?
            }
        };
        Ok(encode_b64url(&signature))
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct Owner {
    pub v: u8,
    pub account: String,
    pub generation: u64,
    pub signing: String,
    pub encryption: String,
}

impl Owner {
    pub(crate) fn validate(&self, account: &str) -> Result<()> {
        if self.v != 1
            || self.generation == 0
            || self.account != account
            || !valid_identifier(account)
            || self.signing == self.encryption
        {
            return Err(INVALID);
        }
        decode_key32(&self.signing)?;
        decode_key32(&self.encryption)?;
        Ok(())
    }

    pub(crate) fn local(&self, vault: &Vault) -> Result<()> {
        let device = vault.relay_device_public()?.ok_or(DENIED)?;
        if self.signing != device.signing_public_key
            || self.encryption != device.encryption_public_key
        {
            return Err(DENIED);
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Copy, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rights {
    pub discover: bool,
    pub replicate: bool,
    pub request: bool,
    #[serde(rename = "use")]
    pub use_secret: bool,
}

impl Rights {
    pub(crate) fn parse(input: &str) -> Result<Self> {
        let mut rights = Self::default();
        for part in input.split(',') {
            let flag = match part {
                "discover" => &mut rights.discover,
                "replicate" => &mut rights.replicate,
                "request" => &mut rights.request,
                "use" => &mut rights.use_secret,
                _ => return Err(rejected("unknown device permission")),
            };
            if *flag {
                return Err(rejected("duplicate device permission"));
            }
            *flag = true;
        }
        Ok(rights)
    }

    fn within(self, ceiling: Self) -> bool {
        self != Self::default()
            && (!self.discover || ceiling.discover)
            && (!self.replicate || ceiling.replicate)
            && (!self.request || ceiling.request)
            && (!self.use_secret || ceiling.use_secret)
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scope {
    pub label: String,
    pub project: String,
    pub partition: String,
    pub permissions: Rights,
}

impl Scope {
    fn validate(&self) -> Result<()> {
        if !valid_text(&self.label, 64)
            || !valid_text(&self.project, 128)
            || !valid_text(&self.partition, 128)
            || self.permissions == Rights::default()
            || [&self.label, &self.project, &self.partition]
                .iter()
                .any(|s| {
                    s.chars()
                        .any(|c| matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
                })
        {
            return Err(INVALID);
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub owner: Owner,
    pub endpoint: String,
    pub id: String,
    pub device: String,
    pub recipient: String,
    pub deadline: i64,
}

impl Binding {
    fn validate(&self) -> Result<()> {
        self.owner.validate(&self.owner.account)?;
        if !canonical_uuid_v4(&self.id)
            || self.deadline <= 0
            || self.device == self.recipient
            || [&self.owner.signing, &self.owner.encryption]
                .iter()
                .any(|k| **k == self.device || **k == self.recipient)
        {
            return Err(INVALID);
        }
        decode_key32(&self.device)?;
        decode_key32(&self.recipient)?;
        Ok(())
    }

    fn code(&self, scope: &Scope) -> Result<String> {
        Ok(comparison_code(&transcript_digest(
            b"wispkey-devices-code-v1\0",
            KIND_ENROLL,
            &encode(self)?,
            &encode(scope)?,
        )))
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub(crate) enum State {
    Pending,
    Approved,
    Cancelled,
    Revoked,
    Expired,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Remote {
    pub id: String,
    pub device: String,
    pub recipient: String,
    pub deadline: i64,
    pub intent: String,
    pub state: State,
    pub revision: u64,
    pub valid_until: Option<i64>,
    pub package: Option<String>,
    pub sequence: u64,
    pub challenge: Option<String>,
    pub challenge_until: Option<i64>,
    pub answer_until: Option<i64>,
}

impl Remote {
    pub(crate) fn valid_id(&self) -> bool {
        canonical_uuid_v4(&self.id)
    }

    pub(crate) fn binding(&self, owner: &Owner, endpoint: &str) -> Result<Binding> {
        let b = Binding {
            owner: owner.clone(),
            endpoint: endpoint.to_owned(),
            id: self.id.clone(),
            deadline: self.deadline,
            device: self.device.clone(),
            recipient: self.recipient.clone(),
        };
        b.validate()?;
        Ok(b)
    }

    pub(crate) fn scope(&self, vault: &Vault, b: &Binding) -> Result<Scope> {
        b.owner.local(vault)?;
        let aad = encode(b)?;
        let bytes = open(
            &vault.relay_device_secret()?.encryption_private_key()?,
            KIND_ENROLL,
            &aad,
            &self.intent,
            MAX_INTENT,
        )?;
        let scope: Scope = verified(&b.device, KIND_ENROLL, &aad, &bytes)?;
        scope.validate()?;
        Ok(scope)
    }

    fn active(&self) -> Result<i64> {
        let until = self.valid_until.ok_or(STALE)?;
        if self.state != State::Approved || self.revision == 0 || now() >= until {
            return Err(STALE);
        }
        Ok(until)
    }
}

/// One pending or active identity per vault. Retry uses its exact signed intent.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Peer {
    pub binding: Binding,
    pub scope: Scope,
    pub intent: String,
    project_id: String,
    secret: Vec<u8>,
    revision: u64,
    package: Option<String>,
    last_sequence: u64,
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl Peer {
    pub(crate) fn prepare(
        vault: &Vault,
        owner: &Owner,
        endpoint: &str,
        scope: Scope,
    ) -> Result<Self> {
        scope.validate()?;
        if scope.project != crate::core::resolve_active_project() {
            return Err(DENIED);
        }
        let project_id = vault.get_project(&scope.project)?.id;
        if let Some(previous) = vault.device_record::<Self>(PEER)? {
            if previous.binding.owner != *owner
                || previous.project_id != project_id
                || previous.binding.endpoint != endpoint
                || previous.scope != scope
                || previous.binding.deadline <= now()
                || previous.revision != 0
            {
                return Err(rejected("existing device request needs review"));
            }
            return Ok(previous);
        }
        if vault.relay_device_configured()? && owner.local(vault).is_ok() {
            return Err(DENIED);
        }
        let keys = RequesterKeys::generate()?;
        let binding = Binding {
            owner: owner.clone(),
            endpoint: endpoint.into(),
            id: uuid::Uuid::new_v4().to_string(),
            device: keys.signing_public_key()?,
            recipient: keys.reply_public_key()?,
            deadline: now() + 270_000,
        };
        binding.validate()?;
        let intent = seal_signed(
            &owner.encryption,
            KIND_ENROLL,
            &encode(&binding)?,
            &scope,
            |m| sign(&keys, m),
        )?;
        let peer = Self {
            binding,
            scope,
            intent,
            project_id,
            secret: keys.to_secret_bytes().to_vec(),
            revision: 0,
            package: None,
            last_sequence: 0,
        };
        vault.store_device_record(PEER, &peer)?;
        Ok(peer)
    }

    pub(crate) fn load(vault: &Vault, owner: &Owner, endpoint: &str) -> Result<Self> {
        let peer = vault
            .device_record::<Self>(PEER)?
            .ok_or(rejected("device enrollment required"))?;
        peer.binding.validate()?;
        if peer.binding.owner != *owner
            || peer.binding.endpoint != endpoint
            || peer.scope.project != crate::core::resolve_active_project()
            || peer.project_id != vault.get_project(&peer.scope.project)?.id
        {
            return Err(STALE);
        }
        peer.keys()?;
        Ok(peer)
    }

    fn keys(&self) -> Result<RequesterKeys> {
        let keys = RequesterKeys::from_secret_bytes(&self.secret)?;
        if keys.signing_public_key()? != self.binding.device
            || keys.reply_public_key()? != self.binding.recipient
        {
            return Err(INVALID);
        }
        Ok(keys)
    }

    pub(crate) fn code(&self) -> Result<String> {
        self.binding.code(&self.scope)
    }

    pub(crate) fn matches(&self, row: &Remote) -> Result<()> {
        if self.intent != row.intent
            || self.binding != row.binding(&self.binding.owner, &self.binding.endpoint)?
            || row.revision < self.revision
            || row.sequence < self.last_sequence
        {
            return Err(STALE);
        }
        Ok(())
    }

    pub(crate) fn forget(vault: &Vault) -> Result<()> {
        let peer = vault
            .device_record::<Self>(PEER)?
            .ok_or(rejected("device enrollment required"))?;
        vault.remove_device_record(PEER)?;
        audit_device(vault, &peer.binding.id, peer.revision, "forget", None, None)
    }
}

/// Record a failed attempt outside the rolled-back writer. Accept only a
/// canonical device UUID. Derive revisions from protected custody.
pub(crate) fn audit_refusal(
    vault: &Vault,
    owner_device_id: Option<&str>,
    action: &'static str,
    reason: &'static str,
) -> Result<()> {
    let (id, revision) = if let Some(id) = owner_device_id {
        if !canonical_uuid_v4(id) {
            return Ok(());
        }
        let revision = vault
            .device_record::<access::Issued>(id)?
            .map_or(0, |item| item.revision);
        (id.to_owned(), revision)
    } else if let Some(peer) = vault.device_record::<Peer>(PEER)? {
        (peer.binding.id.clone(), peer.revision)
    } else {
        return Ok(());
    };
    audit_device(vault, &id, revision, action, None, Some(reason))
}

pub(crate) fn audit_device(
    vault: &Vault,
    id: &str,
    revision: u64,
    action: &'static str,
    ring: Option<AccessRing>,
    denial: Option<&'static str>,
) -> Result<()> {
    if !canonical_uuid_v4(id) {
        return Err(INVALID);
    }
    let target = format!(
        "device/v1/{id}/{revision}/{}/{}",
        ring.map_or("none", |r| r.as_str()),
        action
    );
    audit::try_log_event(
        vault.db(),
        "DeviceAccess",
        None,
        None,
        None,
        Some(&target),
        None,
        None,
        denial.is_some(),
        denial,
        None,
    )?;
    Ok(())
}
