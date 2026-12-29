//! Owner-only relay device keys. Each device has an independent Ed25519
//! signing key for Cloud proofs and result signatures, and an independent
//! X25519 key that receives sealed requests. The private halves are stored
//! encrypted with the vault master key and never leave this module.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::Utc;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as _, Serializable};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use rusqlite::{OptionalExtension, params};
use zeroize::Zeroizing;

use super::{create_schema, encode_b64url, rejected, valid_identifier};
use crate::core::{Result, Vault, VaultError};

const SECRET_VERSION: u8 = 1;
const SECRET_LEN: usize = 1 + 32 + 32;
const OWNER_PROOF_VERSION: &str = "wispkey-owner-v1";

/// Public half of the active owner device, as Cloud stores it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayDevicePublic {
    pub device_id: String,
    pub signing_public_key: String,
    pub encryption_public_key: String,
}

/// Owner proof actions accepted by Cloud (`owner-relay.ts`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerProofAction {
    Claim,
    Transfer,
    Inbox,
    Outcome,
    TransferReplacement,
}

impl OwnerProofAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Claim => "claim",
            Self::Transfer => "transfer",
            Self::Inbox => "inbox",
            Self::Outcome => "outcome",
            Self::TransferReplacement => "transfer-replacement",
        }
    }
}

/// Decrypted device secret. Only constructed inside the relay module.
pub(super) struct DeviceSecret {
    signing_seed: Zeroizing<[u8; 32]>,
    encryption_secret: Zeroizing<[u8; 32]>,
}

impl DeviceSecret {
    pub(super) fn sign(&self, message: &[u8]) -> Result<[u8; 64]> {
        let pair = Ed25519KeyPair::from_seed_unchecked(self.signing_seed.as_ref())
            .map_err(|_| rejected("relay device key invalid"))?;
        pair.sign(message)
            .as_ref()
            .try_into()
            .map_err(|_| rejected("relay device key invalid"))
    }

    pub(super) fn encryption_private_key(
        &self,
    ) -> Result<<X25519HkdfSha256 as hpke::Kem>::PrivateKey> {
        <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(self.encryption_secret.as_ref())
            .map_err(|_| rejected("relay device key invalid"))
    }
}

fn signing_public_key(seed: &[u8; 32]) -> Result<[u8; 32]> {
    Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|_| rejected("relay device key invalid"))?
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| rejected("relay device key invalid"))
}

fn encryption_public_key(secret: &[u8; 32]) -> Result<[u8; 32]> {
    let private = <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(secret)
        .map_err(|_| rejected("relay device key invalid"))?;
    let public = X25519HkdfSha256::sk_to_pk(&private).to_bytes();
    public
        .as_slice()
        .try_into()
        .map_err(|_| rejected("relay device key invalid"))
}

pub(super) fn random_32() -> Result<Zeroizing<[u8; 32]>> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(bytes.as_mut())
        .map_err(|_| VaultError::Encryption("RNG failure".into()))?;
    Ok(bytes)
}

pub(super) fn generate_encryption_secret() -> Zeroizing<[u8; 32]> {
    let (private, _) = X25519HkdfSha256::gen_keypair();
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(private.to_bytes().as_slice());
    secret
}

pub(super) fn canonical_uuid_v4(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok_and(|uuid| {
        uuid.get_version_num() == 4
            && uuid.get_variant() == uuid::Variant::RFC4122
            && uuid.to_string() == id
    })
}

/// Cloud proof message: version, action, `METHOD path`, account, timestamp and
/// the SHA-256 hex of the exact body, joined by `\n`.
pub(super) fn proof_message(
    version: &str,
    action: &str,
    method: &str,
    path: &str,
    account: &str,
    timestamp_ms: u64,
    body: &[u8],
) -> Result<String> {
    let method_ok = !method.is_empty() && method.bytes().all(|b| b.is_ascii_uppercase());
    let path_ok =
        path.starts_with('/') && path.len() <= 512 && path.bytes().all(|b| b.is_ascii_graphic());
    let timestamp_ok = (1..=9_999_999_999_999_999).contains(&timestamp_ms);
    if !method_ok || !path_ok || !valid_identifier(account) || !timestamp_ok {
        return Err(rejected("relay proof input invalid"));
    }
    let body_hash: String = digest(&SHA256, body)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok([
        version,
        action,
        &format!("{method} {path}"),
        account,
        &timestamp_ms.to_string(),
        &body_hash,
    ]
    .join("\n"))
}

pub(super) fn requester_proof_message(
    action: &str,
    method: &str,
    path: &str,
    account: &str,
    timestamp_ms: u64,
    body: &[u8],
) -> Result<String> {
    let (verb, enrollment_id) = action
        .split_once(':')
        .map_or((action, None), |(verb, id)| (verb, Some(id)));
    let enrollment_valid = enrollment_id.is_none_or(canonical_uuid_v4);
    // Cloud accepts `dot` and `report` only from an enrolled device.
    let verb_valid = match verb {
        "create" | "read" | "cancel" | "upload" | "upload-chunk" => true,
        "dot" | "report" => enrollment_id.is_some(),
        _ => false,
    };
    if !verb_valid || !enrollment_valid {
        return Err(rejected("relay proof input invalid"));
    }
    proof_message(
        "wispkey-requester-v1",
        action,
        method,
        path,
        account,
        timestamp_ms,
        body,
    )
}

impl Vault {
    /// Returns the active device, creating one when none exists.
    pub fn relay_device_ensure(&self) -> Result<RelayDevicePublic> {
        let _ = self.ensure_unlocked()?;
        create_schema(&self.db)?;
        if let Some(device) = self.relay_device_public()? {
            return Ok(device);
        }
        self.relay_device_insert()
    }

    /// Retires the active device and creates a new one. Cloud must be told
    /// with a `transfer-replacement` proof signed by the old device first.
    pub fn relay_device_rotate(&self) -> Result<RelayDevicePublic> {
        let _ = self.ensure_unlocked()?;
        create_schema(&self.db)?;
        let tx = self.db.unchecked_transaction()?;
        self.db.execute(
            "UPDATE relay_device_keys SET state='retired' WHERE state='active'",
            [],
        )?;
        let device = self.relay_device_insert()?;
        tx.commit()?;
        Ok(device)
    }

    pub fn relay_device_public(&self) -> Result<Option<RelayDevicePublic>> {
        let _ = self.ensure_unlocked()?;
        create_schema(&self.db)?;
        self.read_relay_device_public()
    }

    /// Match the registered Cloud owner while locked without loading its private keys.
    pub(crate) fn relay_device_matches_public(&self, owner: &RelayDevicePublic) -> Result<bool> {
        Ok(self.read_relay_device_public()?.as_ref() == Some(owner))
    }

    pub(crate) fn has_relay_device(&self) -> bool {
        self.relay_device_configured().unwrap_or(false)
    }

    pub(crate) fn relay_device_configured(&self) -> Result<bool> {
        Ok(super::schema_present(&self.db)? && self.read_relay_device_public()?.is_some())
    }

    fn read_relay_device_public(&self) -> Result<Option<RelayDevicePublic>> {
        Ok(self
            .db
            .query_row(
                "SELECT id, signing_public_key, encryption_public_key FROM relay_device_keys WHERE state='active'",
                [],
                |row| {
                    Ok(RelayDevicePublic {
                        device_id: row.get(0)?,
                        signing_public_key: row.get(1)?,
                        encryption_public_key: row.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    /// Signs a Cloud owner proof with the active device. Returns the base64url
    /// signature for `X-WispKey-Owner-Signature`.
    pub fn relay_sign_owner_proof(
        &self,
        action: OwnerProofAction,
        method: &str,
        path: &str,
        account: &str,
        timestamp_ms: u64,
        body: &[u8],
    ) -> Result<String> {
        let message = proof_message(
            OWNER_PROOF_VERSION,
            action.as_str(),
            method,
            path,
            account,
            timestamp_ms,
            body,
        )?;
        let secret = self.relay_device_secret()?;
        Ok(encode_b64url(&secret.sign(message.as_bytes())?))
    }

    /// Signs a transport-generated Cloud owner transcript with the pinned active device.
    pub(crate) fn relay_sign_owner_message(
        &self,
        expected_key: &[u8; 32],
        message: &[u8],
    ) -> Result<[u8; 64]> {
        if !message.starts_with(b"wispkey-owner-v1\n") {
            return Err(rejected("relay proof context invalid"));
        }
        self.relay_sign_pinned(expected_key, message, None)
    }

    /// Pins the session, device and any owner proof through signing.
    pub(super) fn relay_sign_pinned(
        &self,
        expected_key: &[u8; 32],
        message: &[u8],
        confirmation: Option<&super::VerifiedOwner>,
    ) -> Result<[u8; 64]> {
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.db,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let session = if confirmation.is_some() {
            self.pin_loaded_session()?
        } else {
            self.pin_current_session()?
        };
        let secret = self.relay_device_secret()?;
        if signing_public_key(&secret.signing_seed)? != *expected_key {
            return Err(rejected("relay device changed"));
        }
        if let Some(verified) = confirmation {
            verified.revalidate(self)?;
        }
        let signature = secret.sign(message)?;
        session.validate(self)?;
        transaction.commit()?;
        Ok(signature)
    }

    fn relay_device_insert(&self) -> Result<RelayDevicePublic> {
        let key = self.ensure_unlocked()?;
        let signing_seed = random_32()?;
        let encryption_secret = generate_encryption_secret();
        let signing_public = encode_b64url(&signing_public_key(&signing_seed)?);
        let encryption_public = encode_b64url(&encryption_public_key(&encryption_secret)?);
        let device_id = encode_b64url(&random_32()?[..16]);
        let mut plaintext = Zeroizing::new(Vec::with_capacity(SECRET_LEN));
        plaintext.push(SECRET_VERSION);
        plaintext.extend_from_slice(signing_seed.as_ref());
        plaintext.extend_from_slice(encryption_secret.as_ref());
        let encrypted = BASE64.encode(self.encrypt_bytes(key, &plaintext)?);
        self.db.execute(
            "INSERT INTO relay_device_keys (id, signing_public_key, encryption_public_key, encrypted_value, state, created_at) VALUES (?1, ?2, ?3, ?4, 'active', ?5)",
            params![device_id, signing_public, encryption_public, encrypted, Utc::now().to_rfc3339()],
        )?;
        Ok(RelayDevicePublic {
            device_id,
            signing_public_key: signing_public,
            encryption_public_key: encryption_public,
        })
    }

    /// Decrypts the active device and checks it against its public columns.
    pub(super) fn relay_device_secret(&self) -> Result<DeviceSecret> {
        let key = self.ensure_unlocked()?;
        create_schema(&self.db)?;
        let (signing_public, encryption_public, encrypted): (String, String, String) = self
            .db
            .query_row(
                "SELECT signing_public_key, encryption_public_key, encrypted_value FROM relay_device_keys WHERE state='active'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?
            .ok_or(rejected("relay device unavailable"))?;
        let ciphertext = BASE64
            .decode(encrypted)
            .map_err(|_| rejected("relay device key invalid"))?;
        let plaintext = Zeroizing::new(self.decrypt_bytes(key, &ciphertext)?);
        if plaintext.len() != SECRET_LEN || plaintext[0] != SECRET_VERSION {
            return Err(rejected("relay device key invalid"));
        }
        let mut signing_seed = Zeroizing::new([0u8; 32]);
        signing_seed.copy_from_slice(&plaintext[1..33]);
        let mut encryption_secret = Zeroizing::new([0u8; 32]);
        encryption_secret.copy_from_slice(&plaintext[33..65]);
        if encode_b64url(&signing_public_key(&signing_seed)?) != signing_public
            || encode_b64url(&encryption_public_key(&encryption_secret)?) != encryption_public
        {
            return Err(rejected("relay device key invalid"));
        }
        Ok(DeviceSecret {
            signing_seed,
            encryption_secret,
        })
    }
}
