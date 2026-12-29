//! Signed HTTP transport for the owner relay routes (wispkey-cloud `docs/owner-relay.md`).
//!
//! Callers inject the signing keys, so key storage and envelope sealing stay with their owner.
//! Envelopes are opaque bytes here: this module never sees or returns plaintext secrets.
//! Mutations are never retried. A mutation whose outcome is unknown returns
//! [`RelayError::Unconfirmed`]; the caller reconciles with a status read or an idempotent replay.

use super::*;
use crate::core::relay::RelayDevicePublic;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::digest;
use std::collections::HashMap;
use std::sync::Mutex;
use zeroize::Zeroizing;

const OWNER_PROOF: &str = "wispkey-owner-v1";
const REQUESTER_PROOF: &str = "wispkey-requester-v1";
const OWNER_CLAIM_PATH: &str = "/api/v1/owner/claim";
const REQUEST_CREATE_PATH: &str = "/api/v1/relay/requests";
const UPLOAD_CREATE_PATH: &str = "/api/v1/relay/uploads";
const MAX_TRANSFER_BODY_BYTES: usize = 1024;
const TRANSFER_PROOF_WINDOW_MS: u64 = 60_000;
const OWNER_HEADER: &str = "X-WispKey-Owner";
const REQUESTER_HEADER: &str = "X-WispKey-Requester";
const SEALED_REQUEST_MAX_BYTES: usize = 8 * 1024;
const SEALED_RESULT_MAX_BYTES: usize = 16 * 1024;
const DELIVERY_LIMIT: usize = 32;
/// The largest valid inbox is 32 sealed requests plus metadata.
const MAX_RESPONSE_BYTES: usize = 512 * 1024;
const MAX_ERROR_CODE_BYTES: usize = 64;

/// An Ed25519 key the caller owns. The transport asks only for a public key and a signature.
pub(crate) trait RelaySigner: Send + Sync {
    fn public_key(&self) -> [u8; 32];
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], RelayError>;
}

/// A reference to the local owner device, with no private key held between requests.
pub(crate) struct VaultOwnerSigner {
    pub(crate) device_id: String,
    pub(crate) signing_public_key: [u8; 32],
    pub(crate) encryption_public_key: [u8; 32],
}

impl VaultOwnerSigner {
    pub(crate) fn load() -> crate::core::Result<Self> {
        let vault = Vault::open_with_session()?;
        let device = vault
            .relay_device_public()?
            .ok_or(VaultError::AuthRejected("relay device unavailable"))?;
        let decode = |key: &str| {
            key_from_wire(key).map_err(|_| VaultError::AuthRejected("relay device key invalid"))
        };
        Ok(Self {
            device_id: device.device_id,
            signing_public_key: decode(&device.signing_public_key)?,
            encryption_public_key: decode(&device.encryption_public_key)?,
        })
    }
}

impl RelaySigner for VaultOwnerSigner {
    fn public_key(&self) -> [u8; 32] {
        self.signing_public_key
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], RelayError> {
        Vault::open_with_session()
            .and_then(|vault| vault.relay_sign_owner_message(&self.signing_public_key, message))
            .map_err(|_| RelayError::Signer)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum RelayError {
    /// The Cloud answered with a definitive relay error envelope.
    #[error("cloud relay rejected the request: {code} ({status})")]
    Rejected { status: u16, code: String },
    /// A mutation may or may not have been applied. Never retry it blindly.
    #[error("cloud relay outcome unconfirmed; check the request status before any retry")]
    Unconfirmed,
    /// The request did not reach the Cloud, or a read failed.
    #[error("cloud relay network error: {0}")]
    Network(&'static str),
    #[error("invalid relay input: {0}")]
    InvalidInput(&'static str),
    #[error("invalid relay response: {0}")]
    InvalidResponse(&'static str),
    #[error("relay signer failed")]
    Signer,
}

/// Distinguishes a new write from an idempotent replay of the same write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Write<T> {
    Created(T),
    Replayed(T),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Presence {
    Unlocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OwnerPresence {
    Locked,
    Unlocked,
    Unknown,
    Unavailable,
    #[serde(skip_deserializing)]
    SessionExpired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    Released,
    Denied,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RequestState {
    Pending,
    Delivered,
    Released,
    Denied,
    Failed,
    Cancelled,
    Expired,
    OutcomeUnknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Owner {
    pub generation: u64,
    pub device_id: String,
    pub signing_public_key: [u8; 32],
    pub encryption_public_key: [u8; 32],
    pub presence: OwnerPresence,
    pub claimed_at: i64,
    pub last_seen_at: Option<i64>,
}

impl Owner {
    pub(crate) fn device_public(&self) -> RelayDevicePublic {
        RelayDevicePublic {
            device_id: self.device_id.clone(),
            signing_public_key: URL_SAFE_NO_PAD.encode(self.signing_public_key),
            encryption_public_key: URL_SAFE_NO_PAD.encode(self.encryption_public_key),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnerLookup {
    pub account: String,
    pub owner: Option<Owner>,
    pub pairing_pending: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RelayRequest {
    pub id: uuid::Uuid,
    pub client_request_id: String,
    pub owner_generation: u64,
    pub state: RequestState,
    pub revision: u64,
    pub created_at: i64,
    pub expires_at: i64,
    pub delivered_at: Option<i64>,
    /// Sealed result bytes. Only the requester's key can open them.
    pub sealed_result: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeliveredRequest {
    pub request: RelayRequest,
    pub requester_public_key: [u8; 32],
    pub sealed_request: Vec<u8>,
    pub enrollment_project: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Inbox {
    pub generation: u64,
    pub requests: Vec<DeliveredRequest>,
}

// ---- wire shapes ----

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OwnerWire {
    generation: u64,
    device_id: String,
    signing_public_key: String,
    encryption_public_key: String,
    presence: OwnerPresence,
    claimed_at: i64,
    last_seen_at: Option<i64>,
    session_expired_at: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LookupWire {
    account: String,
    owner: Option<OwnerWire>,
    #[serde(default)]
    pairing_pending: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RequestWire {
    id: String,
    client_request_id: String,
    owner_generation: u64,
    state: RequestState,
    revision: u64,
    created_at: i64,
    expires_at: i64,
    delivered_at: Option<i64>,
    #[serde(default)]
    sealed_result: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeliveredWire {
    #[serde(flatten)]
    request: RequestWire,
    requester_public_key: String,
    sealed_request: String,
    enrollment_project: Option<String>,
}

#[derive(Deserialize)]
struct InboxWire {
    generation: u64,
    requests: Vec<DeliveredWire>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ClaimBody<'a> {
    mode: &'a str,
    // Only the device making a first claim can supply its own name. An
    // incoming transfer offer must not name the replacement on its behalf.
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    generation: Option<u64>,
    device_id: &'a str,
    signing_public_key: String,
    encryption_public_key: String,
}

pub(crate) use crate::core::relay::RelayTransferOffer as OwnerTransferOffer;

struct PreparedOwnerSignature {
    key: [u8; 32],
    transcript: Vec<u8>,
    signature: [u8; 64],
}

impl RelaySigner for PreparedOwnerSignature {
    fn public_key(&self) -> [u8; 32] {
        self.key
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], RelayError> {
        if message == self.transcript {
            Ok(self.signature)
        } else {
            Err(RelayError::Signer)
        }
    }
}

#[derive(Serialize)]
struct InboxBody {
    generation: u64,
    presence: Presence,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OutcomeBody {
    generation: u64,
    expected_revision: u64,
    state: Outcome,
    sealed_result: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enrollment_project: Option<String>,
}

pub(crate) struct CompletionPayload<'a> {
    pub sealed: Option<&'a [u8]>,
    pub enrollment_project: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EnrollmentInviteResponse {
    pub id: String,
    pub generation: u64,
    pub project: String,
    pub expires_at: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateBody<'a> {
    client_request_id: &'a str,
    requester_public_key: String,
    owner_generation: u64,
    expires_at: u64,
    sealed_request: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    upload_id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UploadBody {
    id: String,
    requester_public_key: String,
    chunk_count: usize,
    total_bytes: usize,
}

/// One proof header pair. Transfer sends two proofs that share one timestamp.
struct Proof<'a> {
    version: &'static str,
    action: &'static str,
    prefix: &'static str,
    signature_header: &'static str,
    signer: &'a dyn RelaySigner,
}

/// Relay client bound to one checked `wispkey:relay` grant.
pub(crate) struct RelayClient {
    http: reqwest::Client,
    origin: String,
    account: String,
    auth: RelayAuthSource,
    /// Last inbox proof timestamp per owner generation. The Cloud requires a strict increase.
    last_inbox_proof: Mutex<HashMap<u64, u64>>,
}

enum RelayAuthSource {
    Local {
        generation: String,
    },
    Enrollment {
        id: String,
        owner: super::requester::EnrollmentOwner,
    },
    #[cfg(test)]
    Fixture(Zeroizing<String>),
}

/// Test-only client factory for multi-process acceptance fixtures. Production never sets it.
#[cfg(test)]
pub(crate) static TEST_CLIENT: std::sync::OnceLock<fn() -> RelayClient> =
    std::sync::OnceLock::new();

impl RelayClient {
    pub(crate) fn from_enrollment(invite: &super::requester::EnrollmentInvite) -> Self {
        Self {
            http: CloudClient::new(CloudConfig::default()).http_client,
            origin: invite.api_origin.clone(),
            account: invite.account.clone(),
            auth: RelayAuthSource::Enrollment {
                id: invite.id.clone(),
                owner: invite.owner.clone(),
            },
            last_inbox_proof: Mutex::new(HashMap::new()),
        }
    }

    /// Load the relay grant. It fails closed when sign-in is missing, expired or rebound.
    pub(crate) fn load() -> CloudResult<Self> {
        #[cfg(test)]
        if let Some(make) = TEST_CLIENT.get() {
            return Ok(make());
        }
        let credential = super::oauth::relay::relay_credential()?;
        Ok(Self::from_credential(&credential))
    }

    pub(crate) fn from_credential(credential: &super::oauth::relay::RelayCredential) -> Self {
        Self {
            http: CloudClient::new(CloudConfig::default()).http_client,
            origin: credential.api_origin.clone(),
            account: credential.account_id.clone(),
            auth: RelayAuthSource::Local {
                generation: credential.generation.clone(),
            },
            last_inbox_proof: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn origin(&self) -> &str {
        &self.origin
    }

    #[cfg(test)]
    pub(crate) fn account(&self) -> &str {
        &self.account
    }

    #[cfg(test)]
    pub(crate) fn with_client(
        http: reqwest::Client,
        origin: String,
        account: String,
        token: Zeroizing<String>,
    ) -> Self {
        Self {
            http,
            origin,
            account,
            auth: RelayAuthSource::Fixture(token),
            last_inbox_proof: Mutex::new(HashMap::new()),
        }
    }

    fn access_token(&self) -> Result<Zeroizing<String>, RelayError> {
        match &self.auth {
            RelayAuthSource::Local { generation } => {
                let credential = super::oauth::relay::relay_credential()
                    .map_err(|_| RelayError::InvalidInput("relay_sign_in_required"))?;
                if credential.generation != *generation
                    || credential.api_origin != self.origin
                    || credential.account_id != self.account
                {
                    return Err(RelayError::InvalidInput("relay_sign_in_changed"));
                }
                Ok(credential.token)
            }
            RelayAuthSource::Enrollment { .. } => {
                Err(RelayError::InvalidInput("owner_sign_in_required"))
            }
            #[cfg(test)]
            RelayAuthSource::Fixture(token) => Ok(token.clone()),
        }
    }

    pub(crate) async fn owner(&self) -> Result<OwnerLookup, RelayError> {
        let (_, data) = self
            .send(reqwest::Method::GET, "/api/v1/owner", None, &[], false)
            .await?;
        let wire: LookupWire = parse(data)?;
        if wire.account != self.account {
            return Err(RelayError::InvalidResponse("account_mismatch"));
        }
        let owner = wire.owner.map(owner_from_wire).transpose()?;
        if let RelayAuthSource::Enrollment {
            owner: expected, ..
        } = &self.auth
            && owner.as_ref().is_none_or(|owner| !expected.matches(owner))
        {
            return Err(RelayError::InvalidResponse("enrollment_owner_changed"));
        }
        Ok(OwnerLookup {
            account: wire.account,
            owner,
            pairing_pending: wire.pairing_pending,
        })
    }

    pub(crate) async fn invite_requester(
        &self,
        id: uuid::Uuid,
        generation: u64,
        project: &str,
        device_name: Option<&str>,
        signer: &dyn RelaySigner,
    ) -> Result<EnrollmentInviteResponse, RelayError> {
        let id = id.hyphenated().to_string();
        let mut invite =
            serde_json::json!({ "id": id, "generation": generation, "project": project });
        if let Some(name) = device_name.filter(|name| valid_device_name(name)) {
            invite["deviceName"] = name.into();
        }
        let body = json_bytes(&invite)?;
        let proofs = [owner_proof("invite", "Signature", signer)];
        let (_, response) = self
            .send(
                reqwest::Method::POST,
                "/api/v1/relay/enrollment",
                Some(body),
                &proofs,
                true,
            )
            .await?;
        let invite: EnrollmentInviteResponse = confirmed_write(parse(response))?;
        if invite.id != id
            || invite.generation != generation
            || invite.project != project
            || invite.expires_at <= now_ms()
            || invite.expires_at > now_ms() + 660_000
        {
            return Err(RelayError::Unconfirmed);
        }
        Ok(invite)
    }

    pub(crate) async fn revoke_enrollment(
        &self,
        id: &str,
        signer: &dyn RelaySigner,
    ) -> Result<(), RelayError> {
        let proofs = [owner_proof("revoke-enrollment", "Signature", signer)];
        let path = format!("/api/v1/relay/enrollment/{id}");
        let (_, data) = self
            .send(reqwest::Method::DELETE, &path, None, &proofs, true)
            .await?;
        if data.get("revoked").and_then(serde_json::Value::as_bool) != Some(true) {
            return Err(RelayError::Unconfirmed);
        }
        Ok(())
    }

    /// First claim. The new key signs; replaying the same claim returns `Replayed`.
    pub(crate) async fn claim(
        &self,
        device_id: &str,
        signer: &dyn RelaySigner,
        encryption_public_key: &[u8; 32],
    ) -> Result<Write<Owner>, RelayError> {
        let body = claim_body(None, device_id, &signer.public_key(), encryption_public_key)?;
        let proofs = [owner_proof("claim", "Signature", signer)];
        let (status, data) = self
            .send(
                reqwest::Method::POST,
                OWNER_CLAIM_PATH,
                Some(body),
                &proofs,
                true,
            )
            .await?;
        let owner = confirmed_write(parse(data).and_then(owner_from_wire))?;
        if owner.device_id != device_id
            || owner.signing_public_key != signer.public_key()
            || owner.encryption_public_key != *encryption_public_key
        {
            return Err(RelayError::Unconfirmed);
        }
        Ok(written(status, owner))
    }

    /// Sign the exact body the replacement machine will submit to Cloud.
    pub(crate) fn prepare_transfer(
        &self,
        generation: u64,
        current: &dyn RelaySigner,
        device_id: &str,
        replacement_key: &[u8; 32],
        encryption_public_key: &[u8; 32],
    ) -> Result<OwnerTransferOffer, RelayError> {
        self.access_token()?;
        positive(generation)?;
        if current.public_key() == *replacement_key {
            return Err(RelayError::InvalidInput("replacement_key_reused"));
        }
        let body = claim_body(
            Some(generation),
            device_id,
            replacement_key,
            encryption_public_key,
        )?;
        let timestamp_ms = now_ms();
        let transcript = proof_message(
            OWNER_PROOF,
            "transfer",
            "POST",
            OWNER_CLAIM_PATH,
            &self.account,
            &timestamp_ms.to_string(),
            &body,
        );
        let signature = current.sign(&transcript)?;
        Ok(OwnerTransferOffer {
            origin: self.origin.clone(),
            account: self.account.clone(),
            timestamp_ms,
            body,
            signature: URL_SAFE_NO_PAD.encode(signature),
        })
    }

    /// Verify the old owner's proof, then add the replacement proof on this machine.
    pub(crate) async fn accept_transfer(
        &self,
        offer: &OwnerTransferOffer,
        current_key: &[u8; 32],
        replacement: &dyn RelaySigner,
        device_id: &str,
        encryption_public_key: &[u8; 32],
    ) -> Result<Owner, RelayError> {
        if offer.account != self.account
            || offer.origin != self.origin
            || offer.body.len() > MAX_TRANSFER_BODY_BYTES
        {
            return Err(RelayError::InvalidInput("transfer_offer_scope"));
        }
        if offer.timestamp_ms == 0
            || offer.timestamp_ms.abs_diff(now_ms()) > TRANSFER_PROOF_WINDOW_MS
        {
            return Err(RelayError::InvalidInput("transfer_offer_expired"));
        }
        let candidate: ClaimBody<'_> = serde_json::from_slice(&offer.body)
            .map_err(|_| RelayError::InvalidInput("transfer_offer_body"))?;
        let generation = candidate
            .generation
            .ok_or(RelayError::InvalidInput("generation"))?;
        positive(generation)?;
        let signer = replacement.public_key();
        if candidate.mode != "transfer"
            || !id_text(candidate.device_id, 1, 128)
            || candidate.device_id != device_id
            || candidate.encryption_public_key != URL_SAFE_NO_PAD.encode(encryption_public_key)
            || candidate.signing_public_key != URL_SAFE_NO_PAD.encode(signer)
            || signer == *current_key
        {
            return Err(RelayError::InvalidInput("transfer_replacement"));
        }
        let signature: [u8; 64] = envelope_from_wire(&offer.signature, 64)
            .and_then(|bytes| {
                bytes
                    .try_into()
                    .map_err(|_| RelayError::InvalidResponse("transfer_signature"))
            })
            .map_err(|_| RelayError::InvalidInput("transfer_signature"))?;
        let transcript = proof_message(
            OWNER_PROOF,
            "transfer",
            "POST",
            OWNER_CLAIM_PATH,
            &self.account,
            &offer.timestamp_ms.to_string(),
            &offer.body,
        );
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, current_key)
            .verify(&transcript, &signature)
            .map_err(|_| RelayError::InvalidInput("transfer_signature"))?;
        let current = PreparedOwnerSignature {
            key: *current_key,
            transcript,
            signature,
        };
        let proofs = [
            owner_proof("transfer", "Signature", &current),
            owner_proof("transfer-replacement", "Replacement-Signature", replacement),
        ];
        let (_, data) = self
            .send_at(
                reqwest::Method::POST,
                OWNER_CLAIM_PATH,
                Some(offer.body.clone()),
                &proofs,
                true,
                offer.timestamp_ms,
            )
            .await?;
        let owner = confirmed_write(parse(data).and_then(owner_from_wire))?;
        if owner.generation != generation + 1
            || owner.device_id != candidate.device_id
            || owner.signing_public_key != signer
            || owner.encryption_public_key != *encryption_public_key
        {
            return Err(RelayError::Unconfirmed);
        }
        Ok(owner)
    }

    /// Poll the inbox. Unlocked presence claims delivery atomically: if this call returns
    /// `Unconfirmed`, requests it delivered are not returned again.
    pub(crate) async fn inbox(
        &self,
        generation: u64,
        presence: Presence,
        signer: &dyn RelaySigner,
    ) -> Result<Inbox, RelayError> {
        positive(generation)?;
        let body = json_bytes(&InboxBody {
            generation,
            presence,
        })?;
        let timestamp = {
            let mut last = self
                .last_inbox_proof
                .lock()
                .map_err(|_| RelayError::InvalidInput("inbox_state_poisoned"))?;
            let previous = last.get(&generation).copied().unwrap_or(0);
            let timestamp = now_ms().max(previous.saturating_add(1));
            last.insert(generation, timestamp);
            timestamp
        };
        let proofs = [owner_proof("inbox", "Signature", signer)];
        let (_, data) = self
            .send_at(
                reqwest::Method::POST,
                "/api/v1/relay/inbox",
                Some(body),
                &proofs,
                true,
                timestamp,
            )
            .await?;
        let wire: InboxWire = confirmed_write(parse(data))?;
        if wire.generation != generation || wire.requests.len() > DELIVERY_LIMIT {
            return Err(RelayError::Unconfirmed);
        }
        let requests = confirmed_write(
            wire.requests
                .into_iter()
                .map(|delivered| {
                    let request = request_from_wire(delivered.request)?;
                    if request.owner_generation != generation
                        || request.state != RequestState::Delivered
                    {
                        return Err(RelayError::InvalidResponse("inbox_request"));
                    }
                    Ok(DeliveredRequest {
                        request,
                        requester_public_key: key_from_wire(&delivered.requester_public_key)?,
                        sealed_request: envelope_from_wire(
                            &delivered.sealed_request,
                            SEALED_REQUEST_MAX_BYTES,
                        )?,
                        enrollment_project: delivered.enrollment_project,
                    })
                })
                .collect::<Result<_, _>>(),
        )?;
        Ok(Inbox {
            generation,
            requests,
        })
    }

    /// Record the owner decision. An identical replay succeeds; a different one conflicts.
    pub(crate) async fn complete(
        &self,
        id: uuid::Uuid,
        generation: u64,
        expected_revision: u64,
        outcome: Outcome,
        payload: CompletionPayload<'_>,
        signer: &dyn RelaySigner,
    ) -> Result<RelayRequest, RelayError> {
        positive(generation)?;
        positive(expected_revision).map_err(|_| RelayError::InvalidInput("expected_revision"))?;
        if matches!(outcome, Outcome::Released | Outcome::Denied) != payload.sealed.is_some() {
            return Err(RelayError::InvalidInput("outcome_result_mismatch"));
        }
        let wire_result = payload
            .sealed
            .map(|bytes| envelope_to_wire(bytes, SEALED_RESULT_MAX_BYTES))
            .transpose()?;
        let body = json_bytes(&OutcomeBody {
            generation,
            expected_revision,
            state: outcome,
            sealed_result: wire_result,
            enrollment_project: payload.enrollment_project.map(str::to_owned),
        })?;
        let proofs = [owner_proof("outcome", "Signature", signer)];
        let path = format!("/api/v1/relay/requests/{}/outcome", id.hyphenated());
        let (_, data) = self
            .send(reqwest::Method::POST, &path, Some(body), &proofs, true)
            .await?;
        let request = confirmed_write(self.checked_request(id, data))?;
        let expected_state = match outcome {
            Outcome::Released => RequestState::Released,
            Outcome::Denied => RequestState::Denied,
            Outcome::Failed => RequestState::Failed,
        };
        if request.owner_generation != generation
            || request.revision != expected_revision + 1
            || request.state != expected_state
            || request.sealed_result.as_deref() != payload.sealed
        {
            return Err(RelayError::Unconfirmed);
        }
        Ok(request)
    }

    /// Store sealed upload chunks for one later request. An exact replay of the
    /// upload or any chunk succeeds, so an unconfirmed write can be retried.
    pub(crate) async fn upload(
        &self,
        id: uuid::Uuid,
        chunks: &[Vec<u8>],
        signer: &dyn RelaySigner,
    ) -> Result<(), RelayError> {
        use crate::core::relay::{MAX_SEALED_CHUNK_BYTES, MAX_UPLOAD_CHUNKS};
        if chunks.is_empty()
            || chunks.len() > MAX_UPLOAD_CHUNKS
            || chunks
                .iter()
                .any(|chunk| chunk.is_empty() || chunk.len() > MAX_SEALED_CHUNK_BYTES)
        {
            return Err(RelayError::InvalidInput("upload_size"));
        }
        let id = id.hyphenated().to_string();
        let body = json_bytes(&UploadBody {
            id: id.clone(),
            requester_public_key: URL_SAFE_NO_PAD.encode(signer.public_key()),
            chunk_count: chunks.len(),
            total_bytes: chunks.iter().map(Vec::len).sum(),
        })?;
        let proofs = [requester_proof("upload", signer)];
        let (_, data) = self
            .send(
                reqwest::Method::POST,
                UPLOAD_CREATE_PATH,
                Some(body),
                &proofs,
                true,
            )
            .await?;
        if data["id"] != id.as_str() {
            return Err(RelayError::Unconfirmed);
        }
        for (index, chunk) in chunks.iter().enumerate() {
            let path = format!("{UPLOAD_CREATE_PATH}/{id}/chunks/{index}");
            let proofs = [requester_proof("upload-chunk", signer)];
            let request = self.signed(reqwest::Method::PUT, &path, chunk, &proofs, now_ms())?;
            let request = request
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(chunk.clone());
            let (_, data) = self.finish(request, &path, true).await?;
            if data["index"] != index {
                return Err(RelayError::Unconfirmed);
            }
        }
        Ok(())
    }

    /// Read one sealed chunk of a delivered request. Only the owner can open it.
    pub(crate) async fn upload_chunk(
        &self,
        id: uuid::Uuid,
        index: u32,
        signer: &dyn RelaySigner,
    ) -> Result<Vec<u8>, RelayError> {
        use crate::core::relay::MAX_SEALED_CHUNK_BYTES;
        let path = format!("/api/v1/relay/requests/{}/upload/{index}", id.hyphenated());
        let proofs = [owner_proof("upload-read", "Signature", signer)];
        let response = self
            .signed(reqwest::Method::GET, &path, &[], &proofs, now_ms())?
            .send()
            .await
            .map_err(|_| RelayError::Network("request_failed"))?;
        if response.status().as_u16() != 200
            || response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .is_none_or(|value| value != "application/octet-stream")
        {
            return Err(RelayError::Rejected {
                status: response.status().as_u16(),
                code: "upload_unavailable".into(),
            });
        }
        let bytes = CloudClient::response_bytes(response, MAX_SEALED_CHUNK_BYTES)
            .await
            .map_err(|_| RelayError::Network("response_interrupted"))?;
        if bytes.is_empty() {
            return Err(RelayError::InvalidResponse("upload_chunk"));
        }
        Ok(bytes)
    }

    /// Queue a sealed request. The client request ID makes the call idempotent.
    pub(crate) async fn create(
        &self,
        client_request_id: &str,
        owner_generation: u64,
        expires_at_ms: u64,
        sealed_request: &[u8],
        signer: &dyn RelaySigner,
    ) -> Result<Write<RelayRequest>, RelayError> {
        self.create_with_upload(
            client_request_id,
            owner_generation,
            expires_at_ms,
            sealed_request,
            None,
            signer,
        )
        .await
    }

    /// As [`Self::create`]. A complete upload is bound to the request in one write.
    pub(crate) async fn create_with_upload(
        &self,
        client_request_id: &str,
        owner_generation: u64,
        expires_at_ms: u64,
        sealed_request: &[u8],
        upload: Option<uuid::Uuid>,
        signer: &dyn RelaySigner,
    ) -> Result<Write<RelayRequest>, RelayError> {
        positive(owner_generation)?;
        positive(expires_at_ms).map_err(|_| RelayError::InvalidInput("request_deadline"))?;
        if !id_text(client_request_id, 16, 128) {
            return Err(RelayError::InvalidInput("client_request_id"));
        }
        let body = json_bytes(&CreateBody {
            client_request_id,
            requester_public_key: URL_SAFE_NO_PAD.encode(signer.public_key()),
            owner_generation,
            expires_at: expires_at_ms,
            sealed_request: envelope_to_wire(sealed_request, SEALED_REQUEST_MAX_BYTES)?,
            upload_id: upload.map(|id| id.hyphenated().to_string()),
        })?;
        let proofs = [requester_proof("create", signer)];
        let (status, data) = self
            .send(
                reqwest::Method::POST,
                REQUEST_CREATE_PATH,
                Some(body),
                &proofs,
                true,
            )
            .await?;
        let request = confirmed_write(parse(data).and_then(request_from_wire))?;
        if request.client_request_id != client_request_id
            || request.owner_generation != owner_generation
            || request.expires_at != expires_at_ms as i64
        {
            return Err(RelayError::Unconfirmed);
        }
        Ok(written(status, request))
    }

    /// Read request status. A wrong requester key is indistinguishable from `not_found`.
    pub(crate) async fn status(
        &self,
        id: uuid::Uuid,
        signer: &dyn RelaySigner,
    ) -> Result<RelayRequest, RelayError> {
        let path = format!("/api/v1/relay/requests/{}", id.hyphenated());
        let proofs = [requester_proof("read", signer)];
        let (_, data) = self
            .send(reqwest::Method::GET, &path, None, &proofs, false)
            .await?;
        self.checked_request(id, data)
    }

    pub(crate) async fn cancel(
        &self,
        id: uuid::Uuid,
        signer: &dyn RelaySigner,
    ) -> Result<RelayRequest, RelayError> {
        let path = format!("/api/v1/relay/requests/{}", id.hyphenated());
        let proofs = [requester_proof("cancel", signer)];
        let (_, data) = self
            .send(reqwest::Method::DELETE, &path, None, &proofs, true)
            .await?;
        let request = confirmed_write(self.checked_request(id, data))?;
        if request.state != RequestState::Cancelled {
            return Err(RelayError::Unconfirmed);
        }
        Ok(request)
    }

    fn checked_request(
        &self,
        id: uuid::Uuid,
        data: serde_json::Value,
    ) -> Result<RelayRequest, RelayError> {
        let request = request_from_wire(parse(data)?)?;
        if request.id != id {
            return Err(RelayError::InvalidResponse("request_id"));
        }
        Ok(request)
    }

    pub(crate) async fn dot(
        &self,
        signer: &dyn RelaySigner,
        body: serde_json::Value,
    ) -> Result<serde_json::Value, RelayError> {
        if !matches!(self.auth, RelayAuthSource::Enrollment { .. }) {
            return Err(RelayError::InvalidInput("enrollment_required"));
        }
        let (_, data) = self
            .send(
                reqwest::Method::POST,
                "/api/v1/relay/dot",
                Some(json_bytes(&body)?),
                &[requester_proof("dot", signer)],
                true,
            )
            .await?;
        // Cloud echoes a named client. A missing or different one is not this offer.
        if data["client_id"] != body["client_id"] {
            return Err(RelayError::InvalidResponse("client_id"));
        }
        Ok(data)
    }

    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Vec<u8>>,
        proofs: &[Proof<'_>],
        mutation: bool,
    ) -> Result<(u16, serde_json::Value), RelayError> {
        self.send_at(method, path, body, proofs, mutation, now_ms())
            .await
    }

    /// Sign the exact bytes that go on the wire, send once and map the outcome.
    async fn send_at(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Vec<u8>>,
        proofs: &[Proof<'_>],
        mutation: bool,
        timestamp: u64,
    ) -> Result<(u16, serde_json::Value), RelayError> {
        let raw = body.as_deref().unwrap_or_default();
        let mut request = self.signed(method, path, raw, proofs, timestamp)?;
        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
        }
        self.finish(request, path, mutation).await
    }

    /// Authentication and proof headers over the exact body bytes.
    fn signed(
        &self,
        method: reqwest::Method,
        path: &str,
        raw: &[u8],
        proofs: &[Proof<'_>],
        timestamp: u64,
    ) -> Result<reqwest::RequestBuilder, RelayError> {
        let timestamp = timestamp.to_string();
        let request = self
            .http
            .request(method.clone(), format!("{}{path}", self.origin));
        let mut request = match &self.auth {
            RelayAuthSource::Enrollment { id, .. } => {
                let mut credential = reqwest::header::HeaderValue::from_str(id)
                    .map_err(|_| RelayError::InvalidInput("invalid_enrollment"))?;
                credential.set_sensitive(true);
                request.header("X-WispKey-Enrollment", credential)
            }
            _ => request.bearer_auth(self.access_token()?.as_str()),
        };
        let mut timestamp_prefix = None;
        for proof in proofs {
            let action = match &self.auth {
                RelayAuthSource::Enrollment { id, .. } if proof.version == REQUESTER_PROOF => {
                    std::borrow::Cow::Owned(format!("{}:{id}", proof.action))
                }
                _ => std::borrow::Cow::Borrowed(proof.action),
            };
            let message = proof_message(
                proof.version,
                &action,
                method.as_str(),
                path,
                &self.account,
                &timestamp,
                raw,
            );
            let signature = proof.signer.sign(&message)?;
            if timestamp_prefix != Some(proof.prefix) {
                request = request.header(format!("{}-Timestamp", proof.prefix), &timestamp);
                timestamp_prefix = Some(proof.prefix);
            }
            request = request.header(
                format!("{}-{}", proof.prefix, proof.signature_header),
                URL_SAFE_NO_PAD.encode(signature),
            );
        }
        Ok(request)
    }

    /// Send once and map the Cloud envelope.
    async fn finish(
        &self,
        request: reqwest::RequestBuilder,
        path: &str,
        mutation: bool,
    ) -> Result<(u16, serde_json::Value), RelayError> {
        let response = request.send().await.map_err(|error| {
            if !mutation || error.is_connect() || error.is_builder() {
                RelayError::Network(if error.is_timeout() {
                    "request_timed_out"
                } else {
                    "request_failed"
                })
            } else {
                RelayError::Unconfirmed
            }
        })?;
        let status = response.status().as_u16();
        let bytes = match CloudClient::response_bytes(response, MAX_RESPONSE_BYTES).await {
            Ok(bytes) => bytes,
            Err(_) if mutation => return Err(RelayError::Unconfirmed),
            Err(_) => return Err(RelayError::Network("response_interrupted")),
        };
        let envelope: Option<serde_json::Value> = serde_json::from_slice(&bytes).ok();
        let success = envelope.as_ref().and_then(|e| e["success"].as_bool());
        match (status, success, envelope) {
            (200 | 201, Some(true), Some(mut envelope)) => Ok((status, envelope["data"].take())),
            (503, Some(false), Some(envelope))
                if path == REQUEST_CREATE_PATH && envelope["error"] == "owner_unavailable" =>
            {
                // The Cloud returns this code only when creation did not queue a request.
                Err(RelayError::Rejected {
                    status,
                    code: "owner_unavailable".into(),
                })
            }
            (500..=599, _, _) if mutation => Err(RelayError::Unconfirmed),
            (400..=599, Some(false), Some(envelope)) => {
                match envelope["error"].as_str().filter(|code| error_code(code)) {
                    Some(code) => Err(RelayError::Rejected {
                        status,
                        code: code.to_owned(),
                    }),
                    None if mutation => Err(RelayError::Unconfirmed),
                    None => Err(RelayError::InvalidResponse("error_envelope")),
                }
            }
            // A proxy or gateway answer says nothing about whether the Worker applied the write.
            _ if mutation => Err(RelayError::Unconfirmed),
            _ => Err(RelayError::InvalidResponse("envelope")),
        }
    }
}

fn owner_proof<'a>(
    action: &'static str,
    signature_header: &'static str,
    signer: &'a dyn RelaySigner,
) -> Proof<'a> {
    Proof {
        version: OWNER_PROOF,
        action,
        prefix: OWNER_HEADER,
        signature_header,
        signer,
    }
}

fn requester_proof<'a>(action: &'static str, signer: &'a dyn RelaySigner) -> Proof<'a> {
    Proof {
        version: REQUESTER_PROOF,
        action,
        prefix: REQUESTER_HEADER,
        signature_header: "Signature",
        signer,
    }
}

/// `version\naction\nMETHOD path\naccount\ntimestamp\nsha256hex(body)`, matching the Cloud verifier.
fn proof_message(
    version: &str,
    action: &str,
    method: &str,
    path: &str,
    account: &str,
    timestamp: &str,
    body: &[u8],
) -> Vec<u8> {
    let body_hash: String = digest::digest(&digest::SHA256, body)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    [
        version,
        action,
        &format!("{method} {path}"),
        account,
        timestamp,
        &body_hash,
    ]
    .join("\n")
    .into_bytes()
}

fn valid_device_name(name: &str) -> bool {
    crate::core::relay::valid_text(name, 64) && !name.contains(['/', '\\'])
}

#[cfg(unix)]
fn owner_hostname() -> Option<String> {
    let mut bytes = [0u8; 256];
    // SAFETY: gethostname writes at most the supplied buffer length.
    if unsafe { libc::gethostname(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
        return None;
    }
    let end = bytes.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&bytes[..end]).ok().map(str::to_owned)
}

#[cfg(windows)]
fn owner_hostname() -> Option<String> {
    std::env::var("COMPUTERNAME").ok()
}

fn claim_body(
    generation: Option<u64>,
    device_id: &str,
    signing_public_key: &[u8; 32],
    encryption_public_key: &[u8; 32],
) -> Result<Vec<u8>, RelayError> {
    if !id_text(device_id, 1, 128) {
        return Err(RelayError::InvalidInput("device_id"));
    }
    json_bytes(&ClaimBody {
        device_name: if generation.is_none() {
            owner_hostname().filter(|name| valid_device_name(name))
        } else {
            None
        },
        mode: if generation.is_some() {
            "transfer"
        } else {
            "claim"
        },
        generation,
        device_id,
        signing_public_key: URL_SAFE_NO_PAD.encode(signing_public_key),
        encryption_public_key: URL_SAFE_NO_PAD.encode(encryption_public_key),
    })
}

fn json_bytes(value: &impl Serialize) -> Result<Vec<u8>, RelayError> {
    serde_json::to_vec(value).map_err(|_| RelayError::InvalidInput("body"))
}

fn parse<T: serde::de::DeserializeOwned>(data: serde_json::Value) -> Result<T, RelayError> {
    serde_json::from_value(data).map_err(|_| RelayError::InvalidResponse("data"))
}

fn confirmed_write<T>(result: Result<T, RelayError>) -> Result<T, RelayError> {
    result.map_err(|_| RelayError::Unconfirmed)
}

fn written<T>(status: u16, value: T) -> Write<T> {
    if status == 201 {
        Write::Created(value)
    } else {
        Write::Replayed(value)
    }
}

fn positive(generation: u64) -> Result<(), RelayError> {
    // The Cloud accepts only JavaScript safe integers.
    if generation == 0 || generation > (1 << 53) - 1 {
        return Err(RelayError::InvalidInput("generation"));
    }
    Ok(())
}

fn id_text(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn error_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= MAX_ERROR_CODE_BYTES
        && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

pub(super) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

fn envelope_to_wire(bytes: &[u8], max: usize) -> Result<String, RelayError> {
    if bytes.is_empty() || bytes.len() > max {
        return Err(RelayError::InvalidInput("envelope_size"));
    }
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Strict canonical unpadded base64url within the Cloud bound.
fn envelope_from_wire(text: &str, max: usize) -> Result<Vec<u8>, RelayError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| RelayError::InvalidResponse("envelope"))?;
    if bytes.is_empty() || bytes.len() > max || URL_SAFE_NO_PAD.encode(&bytes) != text {
        return Err(RelayError::InvalidResponse("envelope"));
    }
    Ok(bytes)
}

fn key_from_wire(text: &str) -> Result<[u8; 32], RelayError> {
    let bytes = envelope_from_wire(text, 32)?;
    bytes
        .try_into()
        .map_err(|_| RelayError::InvalidResponse("public_key"))
}

fn owner_from_wire(wire: OwnerWire) -> Result<Owner, RelayError> {
    if wire.generation == 0 || !id_text(&wire.device_id, 1, 128) {
        return Err(RelayError::InvalidResponse("owner"));
    }
    let presence = match wire.session_expired_at {
        Some(expiry) if expiry > 0 && wire.presence == OwnerPresence::Unavailable => {
            OwnerPresence::SessionExpired
        }
        Some(_) => return Err(RelayError::InvalidResponse("owner_session_expired_at")),
        None => wire.presence,
    };
    Ok(Owner {
        generation: wire.generation,
        signing_public_key: key_from_wire(&wire.signing_public_key)?,
        encryption_public_key: key_from_wire(&wire.encryption_public_key)?,
        device_id: wire.device_id,
        presence,
        claimed_at: wire.claimed_at,
        last_seen_at: wire.last_seen_at,
    })
}

fn request_from_wire(wire: RequestWire) -> Result<RelayRequest, RelayError> {
    let id = uuid::Uuid::parse_str(&wire.id)
        .ok()
        .filter(|id| id.hyphenated().to_string() == wire.id)
        .ok_or(RelayError::InvalidResponse("request_id"))?;
    if !id_text(&wire.client_request_id, 16, 128) || wire.owner_generation == 0 {
        return Err(RelayError::InvalidResponse("request"));
    }
    Ok(RelayRequest {
        id,
        client_request_id: wire.client_request_id,
        owner_generation: wire.owner_generation,
        state: wire.state,
        revision: wire.revision,
        created_at: wire.created_at,
        expires_at: wire.expires_at,
        delivered_at: wire.delivered_at,
        sealed_result: wire
            .sealed_result
            .as_deref()
            .map(|text| envelope_from_wire(text, SEALED_RESULT_MAX_BYTES))
            .transpose()?,
    })
}

mod machine;
pub(crate) use machine::{
    CheckState, CloudProject, DeliveredUpdate, MachineChecks, MachineEvent, MachineReply,
    MachineReport, RequestedUpdate,
};

#[cfg(test)]
pub(crate) mod tests;
