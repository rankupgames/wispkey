//! Device pairing handshake over the existing sealed relay envelope.
//!
//! The requester signs a typed pair intent and seals it to the current owner
//! device. The intent binds the Cloud origin and account, the owner
//! generation, the requester signing and reply keys, the owner device keys,
//! one project and a label. Both sides derive the same comparison code from
//! the exact signed transcript. The owner approves only the exact opened
//! intent; the owner-signed result carries no credential or body.

use ring::digest::{Context, SHA256};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::envelope::{
    KIND_PAIR, KIND_PAIR_RESULT, MAX_SEALED_REQUEST_BYTES, MAX_SEALED_RESULT_BYTES,
    PAYLOAD_VERSION, RelayContext, RequesterKeys, open, seal, signed_message, split_signed,
    verify_signature,
};
use super::{
    MAX_REQUEST_LIFETIME_MS, RelayDevicePublic, RelayPairing, create_schema, decode_key32,
    encode_b64url, rejected, valid_text,
};
use crate::core::{Result, Vault};

const CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_DOMAIN: &[u8] = b"wispkey-relay-pair-code-v1\0";
const MAX_ORIGIN_LEN: usize = 256;

/// Owner decision carried in a pair result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayPairOutcome {
    Paired,
    Denied,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairIntentPayload {
    v: u8,
    origin: String,
    account: String,
    owner_generation: u64,
    client_request_id: String,
    requester_signing_key: String,
    reply_key: String,
    expires_at_ms: u64,
    owner_signing_key: String,
    owner_encryption_key: String,
    project: String,
    label: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairResultPayload {
    v: u8,
    account: String,
    owner_generation: u64,
    client_request_id: String,
    requester_signing_key: String,
    transcript: String,
    outcome: RelayPairOutcome,
}

pub(super) fn valid_origin(origin: &str) -> bool {
    valid_text(origin, MAX_ORIGIN_LEN) && origin.starts_with("https://")
}

/// SHA-256 over a code domain and the exact signed message.
pub(super) fn transcript_digest(domain: &[u8], kind: u8, aad: &[u8], json: &[u8]) -> [u8; 32] {
    let mut digest = Context::new(&SHA256);
    digest.update(domain);
    digest.update(&signed_message(kind, aad, json));
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.finish().as_ref());
    out
}

/// 16 Crockford base32 characters from the first 80 transcript bits.
pub(super) fn comparison_code(transcript: &[u8; 32]) -> String {
    let mut bits: u128 = 0;
    for byte in &transcript[..10] {
        bits = (bits << 8) | u128::from(*byte);
    }
    (0..16)
        .rev()
        .map(|index| CODE_ALPHABET[((bits >> (index * 5)) & 31) as usize] as char)
        .collect()
}

/// A sealed intent plus what the requester needs to show the code and verify
/// the owner result.
#[derive(Debug)]
pub struct RequesterPairIntent {
    context: RelayContext,
    owner_signing_key: String,
    transcript: [u8; 32],
    sealed: String,
}

impl RequesterPairIntent {
    /// Cloud `sealedRequest`.
    pub fn sealed(&self) -> &str {
        &self.sealed
    }

    pub fn comparison_code(&self) -> String {
        comparison_code(&self.transcript)
    }
}

/// A pair intent that passed decryption, signature, context and device-key
/// checks. Only `Vault::relay_open_pair_intent` constructs it.
#[derive(Debug)]
pub struct OpenedRelayPairIntent {
    context: RelayContext,
    origin: String,
    reply_key: String,
    owner_signing_key: String,
    owner_encryption_key: String,
    project: String,
    label: String,
    transcript: [u8; 32],
}

impl OpenedRelayPairIntent {
    pub fn context(&self) -> &RelayContext {
        &self.context
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn project(&self) -> &str {
        &self.project
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn comparison_code(&self) -> String {
        comparison_code(&self.transcript)
    }
}

impl RequesterKeys {
    /// Signs a pair intent and seals it to the owner device from the Cloud
    /// binding. The caller shows `comparison_code` to the human.
    pub fn seal_pair_intent(
        &self,
        owner: &RelayDevicePublic,
        origin: &str,
        context: &RelayContext,
        project: &str,
        label: &str,
    ) -> Result<RequesterPairIntent> {
        context.validate()?;
        if context.requester_signing_key != self.signing_public_key()? {
            return Err(rejected("relay context invalid"));
        }
        if !valid_origin(origin) || !valid_text(project, 128) || !valid_text(label, 128) {
            return Err(rejected("relay pair intent invalid"));
        }
        decode_key32(&owner.signing_public_key)?;
        let payload = PairIntentPayload {
            v: PAYLOAD_VERSION,
            origin: origin.to_string(),
            account: context.account.clone(),
            owner_generation: context.owner_generation,
            client_request_id: context.client_request_id.clone(),
            requester_signing_key: context.requester_signing_key.clone(),
            reply_key: self.reply_public_key()?,
            expires_at_ms: context.expires_at_ms,
            owner_signing_key: owner.signing_public_key.clone(),
            owner_encryption_key: owner.encryption_public_key.clone(),
            project: project.to_string(),
            label: label.to_string(),
        };
        let json =
            serde_json::to_vec(&payload).map_err(|_| rejected("relay pair intent invalid"))?;
        let aad = context.aad(KIND_PAIR);
        let signature = self
            .signing_pair()?
            .sign(&signed_message(KIND_PAIR, &aad, &json));
        let plaintext = [signature.as_ref(), json.as_slice()].concat();
        let sealed = seal(
            &owner.encryption_public_key,
            KIND_PAIR,
            &aad,
            &plaintext,
            MAX_SEALED_REQUEST_BYTES,
        )?;
        Ok(RequesterPairIntent {
            context: context.clone(),
            owner_signing_key: owner.signing_public_key.clone(),
            transcript: transcript_digest(CODE_DOMAIN, KIND_PAIR, &aad, &json),
            sealed,
        })
    }

    /// Opens a pair result and checks that the bound owner device signed it
    /// for this exact intent.
    pub fn open_pair_result(
        &self,
        intent: &RequesterPairIntent,
        sealed: &str,
    ) -> Result<RelayPairOutcome> {
        let context = &intent.context;
        if context.requester_signing_key != self.signing_public_key()? {
            return Err(rejected("relay context invalid"));
        }
        let aad = context.aad(KIND_PAIR_RESULT);
        let plaintext = open(
            &self.reply_private_key()?,
            KIND_PAIR_RESULT,
            &aad,
            sealed,
            MAX_SEALED_RESULT_BYTES,
        )?;
        let (signature, json) = split_signed(&plaintext)?;
        verify_signature(
            &intent.owner_signing_key,
            &signed_message(KIND_PAIR_RESULT, &aad, json),
            signature,
        )?;
        let payload: PairResultPayload =
            serde_json::from_slice(json).map_err(|_| rejected("relay pair result invalid"))?;
        if payload.v != PAYLOAD_VERSION
            || payload.account != context.account
            || payload.owner_generation != context.owner_generation
            || payload.client_request_id != context.client_request_id
            || payload.requester_signing_key != context.requester_signing_key
            || payload.transcript != encode_b64url(&intent.transcript)
        {
            return Err(rejected("relay pair result invalid"));
        }
        Ok(payload.outcome)
    }
}

impl Vault {
    /// Opens a sealed pair intent with the active device. Checks the requester
    /// signature, that every payload field equals the Cloud context and
    /// origin, that the intent names the current device keys, and the expiry.
    pub fn relay_open_pair_intent(
        &self,
        origin: &str,
        context: &RelayContext,
        sealed: &str,
        now_ms: u64,
    ) -> Result<OpenedRelayPairIntent> {
        context.validate()?;
        if context.expires_at_ms <= now_ms
            || context.expires_at_ms > now_ms.saturating_add(MAX_REQUEST_LIFETIME_MS)
        {
            return Err(rejected("relay request expired"));
        }
        let device = self.relay_device_secret()?;
        let aad = context.aad(KIND_PAIR);
        let plaintext = open(
            &device.encryption_private_key()?,
            KIND_PAIR,
            &aad,
            sealed,
            MAX_SEALED_REQUEST_BYTES,
        )?;
        let (signature, json) = split_signed(&plaintext)?;
        verify_signature(
            &context.requester_signing_key,
            &signed_message(KIND_PAIR, &aad, json),
            signature,
        )?;
        let payload: PairIntentPayload =
            serde_json::from_slice(json).map_err(|_| rejected("relay pair intent invalid"))?;
        if payload.v != PAYLOAD_VERSION
            || payload.origin != origin
            || payload.account != context.account
            || payload.owner_generation != context.owner_generation
            || payload.client_request_id != context.client_request_id
            || payload.requester_signing_key != context.requester_signing_key
            || payload.expires_at_ms != context.expires_at_ms
            || !valid_origin(&payload.origin)
            || !valid_text(&payload.project, 128)
            || !valid_text(&payload.label, 128)
        {
            return Err(rejected("relay pair intent invalid"));
        }
        decode_key32(&payload.reply_key)?;
        self.relay_current_device(&payload.owner_signing_key, &payload.owner_encryption_key)?;
        Ok(OpenedRelayPairIntent {
            context: context.clone(),
            origin: payload.origin,
            reply_key: payload.reply_key,
            owner_signing_key: payload.owner_signing_key,
            owner_encryption_key: payload.owner_encryption_key,
            project: payload.project,
            label: payload.label,
            transcript: transcript_digest(CODE_DOMAIN, KIND_PAIR, &aad, json),
        })
    }

    /// Pairs the exact opened intent after the owner compared the code.
    /// `project` must equal the signed project. The insert commits only while
    /// the pinned owner session and the intent's device keys stay current.
    pub fn relay_approve_pairing(
        &self,
        intent: &OpenedRelayPairIntent,
        project: &str,
        now_ms: u64,
    ) -> Result<RelayPairing> {
        let _ = self.ensure_unlocked()?;
        create_schema(&self.db)?;
        if project != intent.project {
            return Err(rejected("relay pair project mismatch"));
        }
        if intent.context.expires_at_ms <= now_ms {
            return Err(rejected("relay request expired"));
        }
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let session = self.pin_current_session()?;
        self.relay_current_device(&intent.owner_signing_key, &intent.owner_encryption_key)?;
        let project_id = self.resolve_project_id(&intent.project)?;
        let pairing = self.relay_insert_pairing(
            &intent.context,
            &intent.reply_key,
            project_id,
            &intent.label,
        )?;
        session.validate(self)?;
        tx.commit()?;
        Ok(pairing)
    }

    /// A new headless grant can reuse a pairing only after the owner approves
    /// this specific invite. Never replace a revoked key or widen its project.
    pub(crate) fn relay_decide_enrollment(
        &self,
        intent: &OpenedRelayPairIntent,
        project: &str,
        outcome: RelayPairOutcome,
        now_ms: u64,
    ) -> Result<(String, Option<String>)> {
        let _ = self.ensure_unlocked()?;
        create_schema(&self.db)?;
        if intent.project != project || intent.context.expires_at_ms <= now_ms {
            return Err(rejected("relay enrollment unavailable"));
        }
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let session = self.pin_current_session()?;
        self.relay_current_device(&intent.owner_signing_key, &intent.owner_encryption_key)?;
        let mut created = None;
        if outcome == RelayPairOutcome::Paired {
            let project_id = self.resolve_project_id(project)?;
            let existing: Option<bool> = self
                .db
                .query_row(
                    "SELECT account=?2 AND owner_generation=?3 AND reply_key=?4 AND project_id=?5
                    AND state='active' FROM relay_pairings WHERE requester_signing_key=?1",
                    params![
                        intent.context.requester_signing_key,
                        intent.context.account,
                        intent.context.owner_generation as i64,
                        intent.reply_key,
                        project_id
                    ],
                    |row| row.get(0),
                )
                .optional()?;
            if existing == Some(false) {
                return Err(rejected("relay enrollment unavailable"));
            }
            if existing.is_none() {
                let pairing = self.relay_insert_pairing(
                    &intent.context,
                    &intent.reply_key,
                    project_id,
                    &intent.label,
                )?;
                created = Some(pairing.id);
            }
        }
        // Denying a renewal leaves the earlier pairing and grant alone.
        let sealed = self.seal_pair_decision(intent, outcome)?;
        session.validate(self)?;
        tx.commit()?;
        Ok((sealed, created))
    }

    /// Seals the owner decision for an opened intent, signed by the active
    /// device. `Paired` needs the matching active pairing; `Denied` needs no
    /// active pairing for the requester key.
    pub fn relay_seal_pair_result(
        &self,
        intent: &OpenedRelayPairIntent,
        outcome: RelayPairOutcome,
        now_ms: u64,
    ) -> Result<String> {
        let context = &intent.context;
        if context.expires_at_ms <= now_ms {
            return Err(rejected("relay request expired"));
        }
        create_schema(&self.db)?;
        self.relay_current_device(&intent.owner_signing_key, &intent.owner_encryption_key)?;
        let active: Option<(String, i64, String, String)> = self
            .db
            .query_row(
                "SELECT p.account, p.owner_generation, p.reply_key, pr.name FROM relay_pairings p
                 JOIN projects pr ON pr.id=p.project_id
                 WHERE p.requester_signing_key=?1 AND p.state='active'",
                params![context.requester_signing_key],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let consistent = match (outcome, &active) {
            (RelayPairOutcome::Paired, Some((account, generation, reply_key, project))) => {
                *account == context.account
                    && *generation == context.owner_generation as i64
                    && *reply_key == intent.reply_key
                    && *project == intent.project
            }
            (RelayPairOutcome::Denied, None) => true,
            _ => false,
        };
        if !consistent {
            return Err(rejected("relay pairing unavailable"));
        }
        self.seal_pair_decision(intent, outcome)
    }

    fn seal_pair_decision(
        &self,
        intent: &OpenedRelayPairIntent,
        outcome: RelayPairOutcome,
    ) -> Result<String> {
        let context = &intent.context;
        let device = self.relay_device_secret()?;
        let payload = PairResultPayload {
            v: PAYLOAD_VERSION,
            account: context.account.clone(),
            owner_generation: context.owner_generation,
            client_request_id: context.client_request_id.clone(),
            requester_signing_key: context.requester_signing_key.clone(),
            transcript: encode_b64url(&intent.transcript),
            outcome,
        };
        let json = Zeroizing::new(
            serde_json::to_vec(&payload).map_err(|_| rejected("relay pair result invalid"))?,
        );
        let aad = context.aad(KIND_PAIR_RESULT);
        let signature = device.sign(&signed_message(KIND_PAIR_RESULT, &aad, &json))?;
        let plaintext = Zeroizing::new([signature.as_slice(), json.as_slice()].concat());
        seal(
            &intent.reply_key,
            KIND_PAIR_RESULT,
            &aad,
            &plaintext,
            MAX_SEALED_RESULT_BYTES,
        )
    }

    pub(super) fn relay_current_device(
        &self,
        signing_key: &str,
        encryption_key: &str,
    ) -> Result<()> {
        match self.relay_device_public()? {
            Some(device)
                if device.signing_public_key == signing_key
                    && device.encryption_public_key == encryption_key =>
            {
                Ok(())
            }
            _ => Err(rejected("relay device changed")),
        }
    }
}
