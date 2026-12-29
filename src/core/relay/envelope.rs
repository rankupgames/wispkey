//! Sealed relay envelopes. RFC 9180 HPKE base mode with
//! DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM.
//!
//! Wire form (decoded): `[version 1][kind 1][enc 32][ciphertext]`.
//! The AAD binds kind, account, owner generation, requester signing key,
//! client request id and expiry. HPKE base mode does not authenticate the
//! sender, so each plaintext also carries an Ed25519 signature: the requester
//! signs requests and the owner device signs results.

use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::device::{generate_encryption_secret, random_32, requester_proof_message};
use super::{
    MAX_REQUEST_LIFETIME_MS, decode_b64url, decode_key32, encode_b64url, rejected, valid_action,
    valid_client_request_id, valid_identifier, valid_text,
};
use crate::core::{Result, Vault};

/// Cloud limit for a decoded sealed request.
pub const MAX_SEALED_REQUEST_BYTES: usize = 8192;
/// Cloud limit for a decoded sealed result.
pub const MAX_SEALED_RESULT_BYTES: usize = 16384;

const ENVELOPE_VERSION: u8 = 1;
const KIND_REQUEST: u8 = 1;
const KIND_RESULT: u8 = 2;
pub(super) const KIND_PAIR: u8 = 3;
pub(super) const KIND_PAIR_RESULT: u8 = 4;
pub(super) const KIND_TRANSFER: u8 = 5;
pub(super) const KIND_TRANSFER_RESULT: u8 = 6;
#[cfg(feature = "experimental-device-access")]
pub(super) const KIND_DEVICE_CHALLENGE: u8 = 7;
#[cfg(feature = "experimental-device-access")]
pub(super) const KIND_DEVICE_REVISION: u8 = 8;
// Trusted devices must not reuse their previous Dev range of 7 through 10.
#[cfg(feature = "trusted-devices")]
pub(super) const KIND_ENROLL: u8 = 11;
#[cfg(feature = "trusted-devices")]
pub(super) const KIND_GRANTS: u8 = 12;
#[cfg(feature = "trusted-devices")]
pub(super) const KIND_USE: u8 = 13;
#[cfg(feature = "trusted-devices")]
pub(super) const KIND_RELEASE: u8 = 14;
const ENC_LEN: usize = 32;
const HEADER_LEN: usize = 2 + ENC_LEN;
const SIGNATURE_LEN: usize = 64;
pub(super) const PAYLOAD_VERSION: u8 = 1;
const REQUESTER_SECRET_VERSION: u8 = 1;
const REQUESTER_SECRET_LEN: usize = 1 + 32 + 32;

/// Values both sides know from the Cloud request row. Every field is bound
/// into the AAD and the signed payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayContext {
    pub account: String,
    pub owner_generation: u64,
    pub requester_signing_key: String,
    pub client_request_id: String,
    pub expires_at_ms: u64,
}

impl RelayContext {
    pub(super) fn validate(&self) -> Result<()> {
        if !valid_identifier(&self.account)
            || self.owner_generation == 0
            || !valid_client_request_id(&self.client_request_id)
            || self.expires_at_ms == 0
        {
            return Err(rejected("relay context invalid"));
        }
        decode_key32(&self.requester_signing_key)?;
        Ok(())
    }

    pub(super) fn aad(&self, kind: u8) -> Vec<u8> {
        format!(
            "wispkey-relay-aad-v1\n{kind}\n{}\n{}\n{}\n{}\n{}",
            self.account,
            self.owner_generation,
            self.requester_signing_key,
            self.client_request_id,
            self.expires_at_ms
        )
        .into_bytes()
    }
}

/// What the requester asks the owner to decide.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayRequest {
    pub project: String,
    pub credential: String,
    pub action: String,
    pub target: String,
}

impl RelayRequest {
    pub(super) fn validate(&self) -> Result<()> {
        if !valid_text(&self.project, 128)
            || !valid_text(&self.credential, 128)
            || !valid_action(&self.action)
            || !valid_text(&self.target, if self.is_api() { 3072 } else { 512 })
        {
            return Err(rejected("relay request invalid"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayOutcome {
    Allowed,
    Denied,
    NeedsApproval,
}

impl RelayOutcome {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
            Self::NeedsApproval => "needs_approval",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestPayload {
    v: u8,
    account: String,
    owner_generation: u64,
    client_request_id: String,
    requester_signing_key: String,
    reply_key: String,
    expires_at_ms: u64,
    project: String,
    credential: String,
    action: String,
    target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    import: Option<super::RelayImport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    upload: Option<super::upload::UploadWire>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultPayload {
    v: u8,
    account: String,
    owner_generation: u64,
    client_request_id: String,
    requester_signing_key: String,
    outcome: RelayOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<String>,
}

/// A request that passed decryption, signature and context checks. Only
/// `Vault::relay_open_request` constructs it.
#[derive(Debug)]
pub struct OpenedRelayRequest {
    context: RelayContext,
    reply_key: String,
    request: RelayRequest,
    pub(super) import: Option<(super::RelayImport, String)>,
    upload: Option<super::UploadSource>,
}

impl OpenedRelayRequest {
    pub(crate) fn is_import(&self) -> bool {
        self.import.is_some()
    }

    pub(crate) fn import_keys(&self) -> Option<Vec<&str>> {
        self.import
            .as_ref()
            .map(|(batch, _)| batch.0.iter().map(|(key, _)| key.as_str()).collect())
    }

    pub fn context(&self) -> &RelayContext {
        &self.context
    }

    pub fn reply_key(&self) -> &str {
        &self.reply_key
    }

    pub fn request(&self) -> &RelayRequest {
        &self.request
    }

    /// Where the reviewed upload body is. Never log or display it.
    pub(crate) fn upload(&self) -> Option<&super::UploadSource> {
        self.upload.as_ref()
    }
}

/// An upload source must exist exactly when the signed target names an upload,
/// and must match its size, digest and chunk count.
fn validate_upload(request: &RelayRequest, upload: Option<&super::UploadSource>) -> Result<()> {
    let meta = if request.is_api() {
        request.api_target()?.upload
    } else {
        None
    };
    match (meta, upload) {
        (None, None) => Ok(()),
        (Some(meta), Some(source)) => source.validate(&meta),
        _ => Err(rejected("relay upload invalid")),
    }
}

/// A verified owner result. The body is zeroized on drop and never printed.
pub struct OpenedRelayResult {
    outcome: RelayOutcome,
    body: Option<Zeroizing<Vec<u8>>>,
}

impl OpenedRelayResult {
    pub fn outcome(&self) -> RelayOutcome {
        self.outcome
    }

    pub fn body(&self) -> Option<&[u8]> {
        self.body.as_deref().map(Vec::as_slice)
    }
}

impl std::fmt::Debug for OpenedRelayResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedRelayResult")
            .field("outcome", &self.outcome)
            .field("body", &self.body.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

fn info(kind: u8) -> &'static [u8] {
    match kind {
        KIND_REQUEST => b"wispkey-relay-v1\0request",
        KIND_PAIR => b"wispkey-relay-v1\0pair",
        KIND_PAIR_RESULT => b"wispkey-relay-v1\0pair-result",
        KIND_TRANSFER => b"wispkey-relay-v1\0transfer",
        KIND_TRANSFER_RESULT => b"wispkey-relay-v1\0transfer-result",
        #[cfg(feature = "experimental-device-access")]
        KIND_DEVICE_CHALLENGE => b"wispkey-device-v1\0challenge",
        #[cfg(feature = "experimental-device-access")]
        KIND_DEVICE_REVISION => b"wispkey-device-v1\0revision",
        #[cfg(feature = "trusted-devices")]
        KIND_ENROLL => b"wispkey-devices-v1\0enrollment",
        #[cfg(feature = "trusted-devices")]
        KIND_GRANTS => b"wispkey-devices-v1\0grants",
        #[cfg(feature = "trusted-devices")]
        KIND_USE => b"wispkey-devices-v1\0operation",
        #[cfg(feature = "trusted-devices")]
        KIND_RELEASE => b"wispkey-devices-v1\0release",
        _ => b"wispkey-relay-v1\0result",
    }
}

pub(super) fn signed_message(kind: u8, aad: &[u8], json: &[u8]) -> Vec<u8> {
    let prefix: &[u8] = match kind {
        KIND_REQUEST => b"wispkey-relay-request-v1\0",
        KIND_PAIR => b"wispkey-relay-pair-v1\0",
        KIND_PAIR_RESULT => b"wispkey-relay-pair-result-v1\0",
        KIND_TRANSFER => b"wispkey-relay-transfer-v1\0",
        KIND_TRANSFER_RESULT => b"wispkey-relay-transfer-result-v1\0",
        #[cfg(feature = "trusted-devices")]
        KIND_ENROLL | KIND_GRANTS | KIND_USE | KIND_RELEASE => info(kind),
        _ => b"wispkey-relay-result-v1\0",
    };
    [prefix, aad, b"\0", json].concat()
}

pub(super) fn verify_signature(public_key: &str, message: &[u8], signature: &[u8]) -> Result<()> {
    let public_key = decode_key32(public_key)?;
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(message, signature)
        .map_err(|_| rejected("relay signature invalid"))
}

pub(super) fn seal(
    recipient_public_key: &str,
    kind: u8,
    aad: &[u8],
    plaintext: &[u8],
    max: usize,
) -> Result<String> {
    let recipient = <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(&decode_key32(
        recipient_public_key,
    )?)
    .map_err(|_| rejected("relay key invalid"))?;
    let (encapped, ciphertext) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
        &OpModeS::Base,
        &recipient,
        info(kind),
        plaintext,
        aad,
    )
    .map_err(|_| rejected("relay seal failed"))?;
    let enc = encapped.to_bytes();
    if enc.len() != ENC_LEN || HEADER_LEN + ciphertext.len() > max {
        return Err(rejected("relay envelope too large"));
    }
    let mut sealed = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    sealed.push(ENVELOPE_VERSION);
    sealed.push(kind);
    sealed.extend_from_slice(&enc);
    sealed.extend_from_slice(&ciphertext);
    Ok(encode_b64url(&sealed))
}

pub(super) fn open(
    private_key: &<X25519HkdfSha256 as hpke::Kem>::PrivateKey,
    kind: u8,
    aad: &[u8],
    sealed: &str,
    max: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let sealed = decode_b64url(sealed, max)?;
    if sealed.len() <= HEADER_LEN || sealed[0] != ENVELOPE_VERSION || sealed[1] != kind {
        return Err(rejected("relay envelope invalid"));
    }
    let encapped = <X25519HkdfSha256 as hpke::Kem>::EncappedKey::from_bytes(&sealed[2..HEADER_LEN])
        .map_err(|_| rejected("relay envelope invalid"))?;
    hpke::single_shot_open::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        private_key,
        &encapped,
        info(kind),
        &sealed[HEADER_LEN..],
        aad,
    )
    .map(Zeroizing::new)
    .map_err(|_| rejected("relay envelope invalid"))
}

pub(super) fn split_signed(plaintext: &[u8]) -> Result<(&[u8], &[u8])> {
    if plaintext.len() <= SIGNATURE_LEN {
        return Err(rejected("relay envelope invalid"));
    }
    Ok(plaintext.split_at(SIGNATURE_LEN))
}

pub(super) fn x25519_private(
    secret: &[u8; 32],
) -> Result<<X25519HkdfSha256 as hpke::Kem>::PrivateKey> {
    <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(secret)
        .map_err(|_| rejected("relay key invalid"))
}

/// Requester-side keys: an Ed25519 identity key and a separate X25519 reply
/// key. The caller owns persistence through `to_secret_bytes`.
pub struct RequesterKeys {
    signing_seed: Zeroizing<[u8; 32]>,
    reply_secret: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for RequesterKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RequesterKeys([redacted])")
    }
}

impl RequesterKeys {
    pub fn generate() -> Result<Self> {
        Ok(Self {
            signing_seed: random_32()?,
            reply_secret: generate_encryption_secret(),
        })
    }

    /// Versioned 65-byte secret form. Store it only in owner-only storage.
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(REQUESTER_SECRET_LEN));
        bytes.push(REQUESTER_SECRET_VERSION);
        bytes.extend_from_slice(self.signing_seed.as_ref());
        bytes.extend_from_slice(self.reply_secret.as_ref());
        bytes
    }

    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != REQUESTER_SECRET_LEN || bytes[0] != REQUESTER_SECRET_VERSION {
            return Err(rejected("relay requester key invalid"));
        }
        let mut signing_seed = Zeroizing::new([0u8; 32]);
        signing_seed.copy_from_slice(&bytes[1..33]);
        let mut reply_secret = Zeroizing::new([0u8; 32]);
        reply_secret.copy_from_slice(&bytes[33..65]);
        let keys = Self {
            signing_seed,
            reply_secret,
        };
        keys.signing_pair()?;
        x25519_private(&keys.reply_secret)?;
        Ok(keys)
    }

    pub(super) fn signing_pair(&self) -> Result<Ed25519KeyPair> {
        Ed25519KeyPair::from_seed_unchecked(self.signing_seed.as_ref())
            .map_err(|_| rejected("relay requester key invalid"))
    }

    pub(super) fn reply_private_key(&self) -> Result<<X25519HkdfSha256 as hpke::Kem>::PrivateKey> {
        x25519_private(&self.reply_secret)
    }

    /// Cloud `requesterPublicKey`.
    pub fn signing_public_key(&self) -> Result<String> {
        Ok(encode_b64url(self.signing_pair()?.public_key().as_ref()))
    }

    pub fn reply_public_key(&self) -> Result<String> {
        let private = x25519_private(&self.reply_secret)?;
        Ok(encode_b64url(
            X25519HkdfSha256::sk_to_pk(&private).to_bytes().as_slice(),
        ))
    }

    /// Signs a Cloud requester proof for one action allowed by `requester_proof_message`.
    pub fn sign_proof(
        &self,
        action: &str,
        method: &str,
        path: &str,
        account: &str,
        timestamp_ms: u64,
        body: &[u8],
    ) -> Result<String> {
        let message = requester_proof_message(action, method, path, account, timestamp_ms, body)?;
        Ok(encode_b64url(
            self.signing_pair()?.sign(message.as_bytes()).as_ref(),
        ))
    }

    /// Raw Ed25519 public key for the relay transport signer.
    pub(crate) fn signing_public_key_bytes(&self) -> Result<[u8; 32]> {
        self.signing_pair()?
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| rejected("relay requester key invalid"))
    }

    /// Signs a complete transport-built requester proof. Any message that is not
    /// a canonical `wispkey-requester-v1` proof is refused, so this key never
    /// signs owner proofs or other data.
    pub(crate) fn sign_requester_message(&self, message: &[u8]) -> Result<[u8; 64]> {
        let invalid = || rejected("relay proof input invalid");
        let text = std::str::from_utf8(message).map_err(|_| invalid())?;
        let (head, body_hash) = text.rsplit_once('\n').ok_or_else(invalid)?;
        let lines: Vec<&str> = head.split('\n').collect();
        let [_, action, request, account, timestamp] = lines[..] else {
            return Err(invalid());
        };
        let (method, path) = request.split_once(' ').ok_or_else(invalid)?;
        let timestamp_ms: u64 = timestamp.parse().map_err(|_| invalid())?;
        let canonical = requester_proof_message(action, method, path, account, timestamp_ms, b"")?;
        let hash_ok = body_hash.len() == 64
            && body_hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !hash_ok || canonical.rsplit_once('\n').map(|(prefix, _)| prefix) != Some(head) {
            return Err(invalid());
        }
        self.signing_pair()?
            .sign(message)
            .as_ref()
            .try_into()
            .map_err(|_| rejected("relay requester key invalid"))
    }

    /// Seals a request to the owner device X25519 key from the Cloud binding.
    pub fn seal_request(
        &self,
        owner_encryption_public_key: &str,
        context: &RelayContext,
        request: &RelayRequest,
    ) -> Result<String> {
        self.seal_payload(owner_encryption_public_key, context, request, None, None)
    }

    /// Seals a reviewed API upload with its body source.
    pub(crate) fn seal_upload_request(
        &self,
        owner_encryption_public_key: &str,
        context: &RelayContext,
        request: &RelayRequest,
        upload: super::UploadSource,
    ) -> Result<String> {
        self.seal_payload(
            owner_encryption_public_key,
            context,
            request,
            None,
            Some(upload),
        )
    }

    pub(crate) fn seal_import(
        &self,
        owner_key: &str,
        context: &RelayContext,
        project: &str,
        batch: super::RelayImport,
    ) -> Result<String> {
        self.seal_payload(
            owner_key,
            context,
            &RelayRequest::import(project),
            Some(batch),
            None,
        )
    }

    fn seal_payload(
        &self,
        owner_encryption_public_key: &str,
        context: &RelayContext,
        request: &RelayRequest,
        import: Option<super::RelayImport>,
        upload: Option<super::UploadSource>,
    ) -> Result<String> {
        context.validate()?;
        request.validate()?;
        super::RelayImport::validate_payload(request, import.as_ref())?;
        validate_upload(request, upload.as_ref())?;
        let (upload, tail) = upload.as_ref().map_or((None, &[][..]), |source| {
            let (wire, tail) = source.to_wire();
            (Some(wire), tail)
        });
        if context.requester_signing_key != self.signing_public_key()? {
            return Err(rejected("relay context invalid"));
        }
        let payload = RequestPayload {
            v: PAYLOAD_VERSION,
            account: context.account.clone(),
            owner_generation: context.owner_generation,
            client_request_id: context.client_request_id.clone(),
            requester_signing_key: context.requester_signing_key.clone(),
            reply_key: self.reply_public_key()?,
            expires_at_ms: context.expires_at_ms,
            project: request.project.clone(),
            credential: request.credential.clone(),
            action: request.action.clone(),
            target: request.target.clone(),
            import,
            upload,
        };
        // An inline upload follows the JSON as raw bytes; both are signed.
        let mut json = Zeroizing::new(
            serde_json::to_vec(&payload).map_err(|_| rejected("relay request invalid"))?,
        );
        json.extend_from_slice(tail);
        let aad = context.aad(KIND_REQUEST);
        let signature =
            self.signing_pair()?
                .sign(&Zeroizing::new(signed_message(KIND_REQUEST, &aad, &json)));
        let plaintext = Zeroizing::new([signature.as_ref(), json.as_slice()].concat());
        seal(
            owner_encryption_public_key,
            KIND_REQUEST,
            &aad,
            &plaintext,
            MAX_SEALED_REQUEST_BYTES,
        )
    }

    /// Opens and verifies a result with the owner signing key from the Cloud
    /// binding. Rejects results for any other request or requester.
    pub fn open_result(
        &self,
        owner_signing_public_key: &str,
        context: &RelayContext,
        sealed: &str,
    ) -> Result<OpenedRelayResult> {
        context.validate()?;
        if context.requester_signing_key != self.signing_public_key()? {
            return Err(rejected("relay context invalid"));
        }
        let aad = context.aad(KIND_RESULT);
        let plaintext = open(
            &x25519_private(&self.reply_secret)?,
            KIND_RESULT,
            &aad,
            sealed,
            MAX_SEALED_RESULT_BYTES,
        )?;
        let (signature, json) = split_signed(&plaintext)?;
        verify_signature(
            owner_signing_public_key,
            &signed_message(KIND_RESULT, &aad, json),
            signature,
        )?;
        let payload: ResultPayload =
            serde_json::from_slice(json).map_err(|_| rejected("relay result invalid"))?;
        let body = payload
            .body
            .as_deref()
            .map(|body| decode_b64url(body, MAX_SEALED_RESULT_BYTES).map(Zeroizing::new))
            .transpose()?;
        if payload.v != PAYLOAD_VERSION
            || payload.account != context.account
            || payload.owner_generation != context.owner_generation
            || payload.client_request_id != context.client_request_id
            || payload.requester_signing_key != context.requester_signing_key
            || (body.is_some() && payload.outcome != RelayOutcome::Allowed)
        {
            return Err(rejected("relay result invalid"));
        }
        Ok(OpenedRelayResult {
            outcome: payload.outcome,
            body,
        })
    }
}

impl Vault {
    /// Opens a sealed request with the active device. Checks the requester
    /// signature, that every payload field equals the Cloud context, and that
    /// the expiry is in the future and within the Cloud lifetime.
    pub fn relay_open_request(
        &self,
        context: &RelayContext,
        sealed: &str,
        now_ms: u64,
    ) -> Result<OpenedRelayRequest> {
        context.validate()?;
        if context.expires_at_ms <= now_ms
            || context.expires_at_ms > now_ms.saturating_add(MAX_REQUEST_LIFETIME_MS)
        {
            return Err(rejected("relay request expired"));
        }
        let device = self.relay_device_secret()?;
        let aad = context.aad(KIND_REQUEST);
        let plaintext = open(
            &device.encryption_private_key()?,
            KIND_REQUEST,
            &aad,
            sealed,
            MAX_SEALED_REQUEST_BYTES,
        )?;
        let (signature, json) = split_signed(&plaintext)?;
        verify_signature(
            &context.requester_signing_key,
            &Zeroizing::new(signed_message(KIND_REQUEST, &aad, json)),
            signature,
        )?;
        // Only an inline upload may follow the JSON; see `seal_payload`.
        let mut stream = serde_json::Deserializer::from_slice(json).into_iter::<RequestPayload>();
        let payload = stream
            .next()
            .and_then(std::result::Result::ok)
            .ok_or(rejected("relay request invalid"))?;
        let tail = &json[stream.byte_offset()..];
        let upload = match payload.upload {
            Some(wire) => Some(super::UploadSource::from_wire(wire, tail)?),
            None if tail.is_empty() => None,
            None => return Err(rejected("relay request invalid")),
        };
        if payload.v != PAYLOAD_VERSION
            || payload.account != context.account
            || payload.owner_generation != context.owner_generation
            || payload.client_request_id != context.client_request_id
            || payload.requester_signing_key != context.requester_signing_key
            || payload.expires_at_ms != context.expires_at_ms
        {
            return Err(rejected("relay request invalid"));
        }
        decode_key32(&payload.reply_key)?;
        let request = RelayRequest {
            project: payload.project,
            credential: payload.credential,
            action: payload.action,
            target: payload.target,
        };
        request.validate()?;
        super::RelayImport::validate_payload(&request, payload.import.as_ref())?;
        validate_upload(&request, upload.as_ref())?;
        Ok(OpenedRelayRequest {
            upload,
            import: payload.import.map(|batch| {
                // Bind the decision to the ciphertext, never to a guessable plaintext hash.
                let digest = ring::digest::digest(&ring::digest::SHA256, sealed.as_bytes());
                (batch, encode_b64url(digest.as_ref()))
            }),
            context: context.clone(),
            reply_key: payload.reply_key,
            request,
        })
    }

    /// Seals the recorded decision to the paired reply key, signed by the
    /// active device. A body is allowed only for an allowed outcome.
    pub fn relay_seal_result(
        &self,
        opened: &OpenedRelayRequest,
        outcome: RelayOutcome,
        body: Option<&[u8]>,
        now_ms: u64,
    ) -> Result<String> {
        let context = &opened.context;
        if context.expires_at_ms <= now_ms {
            return Err(rejected("relay request expired"));
        }
        if body.is_some() && outcome != RelayOutcome::Allowed {
            return Err(rejected("relay result invalid"));
        }
        let device = self.relay_device_secret()?;
        let recorded: Option<String> = self
            .db
            .query_row(
                "SELECT d.outcome FROM relay_decisions d JOIN relay_pairings p ON p.id=d.pairing_id
                 WHERE p.requester_signing_key=?1 AND p.state='active' AND p.reply_key=?2
                   AND p.account=?3 AND p.owner_generation=?4 AND d.client_request_id=?5",
                params![
                    context.requester_signing_key,
                    opened.reply_key,
                    context.account,
                    context.owner_generation as i64,
                    context.client_request_id
                ],
                |row| row.get(0),
            )
            .optional()?;
        if recorded.as_deref() != Some(outcome.as_str()) {
            return Err(rejected("relay decision unavailable"));
        }
        self.seal_result_payload(opened, outcome, body, device)
    }

    pub(super) fn seal_reference_result(
        &self,
        opened: &OpenedRelayRequest,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<String> {
        let device = self.relay_device_secret()?;
        if !opened.request.is_references()
            || opened.context.expires_at_ms <= now_ms
            || self.relay_active_pairing(opened)?.is_none_or(|p| {
                self.resolve_project_id(&opened.request.project)
                    .ok()
                    .as_ref()
                    != Some(&p.project_id)
            })
        {
            return Err(rejected("reference request unavailable"));
        }
        self.seal_result_payload(opened, RelayOutcome::Allowed, Some(bytes), device)
    }

    fn seal_result_payload(
        &self,
        opened: &OpenedRelayRequest,
        outcome: RelayOutcome,
        body: Option<&[u8]>,
        device: super::device::DeviceSecret,
    ) -> Result<String> {
        let context = &opened.context;
        let payload = ResultPayload {
            v: PAYLOAD_VERSION,
            account: context.account.clone(),
            owner_generation: context.owner_generation,
            client_request_id: context.client_request_id.clone(),
            requester_signing_key: context.requester_signing_key.clone(),
            outcome,
            body: body.map(encode_b64url),
        };
        let json = Zeroizing::new(
            serde_json::to_vec(&payload).map_err(|_| rejected("relay result invalid"))?,
        );
        let aad = context.aad(KIND_RESULT);
        let signature = device.sign(&signed_message(KIND_RESULT, &aad, &json))?;
        let plaintext = Zeroizing::new([signature.as_slice(), json.as_slice()].concat());
        seal(
            &opened.reply_key,
            KIND_RESULT,
            &aad,
            &plaintext,
            MAX_SEALED_RESULT_BYTES,
        )
    }
}
