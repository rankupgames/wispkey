//! Signed owner transfer between two working owner machines.
//!
//! The replacement machine signs a typed transfer intent with its requester
//! key and seals it to the current owner device. The intent binds the Cloud
//! origin and account, the owner generation, the current owner device keys and
//! the replacement device's fresh public keys. Both sides derive the same
//! comparison code from the exact signed transcript. After the owner confirms,
//! it signs a Cloud transfer offer for the exact replacement keys and returns
//! it in a sealed result signed by the owner device. The replacement verifies
//! that result before it adds its own proof. No password, vault key or
//! credential material is in either envelope.

use rusqlite::{Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::envelope::{
    KIND_TRANSFER, KIND_TRANSFER_RESULT, MAX_SEALED_REQUEST_BYTES, MAX_SEALED_RESULT_BYTES,
    PAYLOAD_VERSION, RelayContext, RequesterKeys, open, seal, signed_message, split_signed,
    verify_signature,
};
use super::pairing::{comparison_code, transcript_digest, valid_origin};
use super::{
    MAX_REQUEST_LIFETIME_MS, RelayDevicePublic, create_schema, decode_key32, encode_b64url,
    rejected, valid_identifier,
};
use crate::core::{Result, Vault};

const CODE_DOMAIN: &[u8] = b"wispkey-relay-transfer-code-v1\0";
/// Cloud `MAX_TRANSFER_BODY_BYTES`.
const MAX_OFFER_BODY_BYTES: usize = 1024;

fn release_pause_key(account: &str, generation: u64) -> String {
    format!("transfer_release_pause_v1:{account}:{generation}")
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferIntentPayload {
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
    replacement_device_id: String,
    replacement_signing_key: String,
    replacement_encryption_key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferResultPayload {
    v: u8,
    account: String,
    owner_generation: u64,
    client_request_id: String,
    requester_signing_key: String,
    transcript: String,
    offer: RelayTransferOffer,
}

/// Cloud owner-claim body for `mode: "transfer"`, as `src/modules/cloud/relay.rs`
/// `ClaimBody` writes it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TransferClaimBody {
    mode: String,
    generation: Option<u64>,
    device_id: String,
    signing_public_key: String,
    encryption_public_key: String,
}

/// The old owner's signed Cloud transfer offer. Same JSON shape as the Cloud
/// client `OwnerTransferOffer`; convert with `serde_json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayTransferOffer {
    pub origin: String,
    pub account: String,
    pub timestamp_ms: u64,
    pub body: Vec<u8>,
    pub signature: String,
}

/// Fields both sides bind the offer to.
struct TransferScope<'a> {
    origin: &'a str,
    context: &'a RelayContext,
    replacement: &'a RelayDevicePublic,
}

impl TransferScope<'_> {
    /// The offer must be for this origin, account and generation, and must
    /// name exactly the replacement device keys from the signed intent.
    fn check_offer(&self, offer: &RelayTransferOffer) -> Result<()> {
        let invalid = || rejected("relay transfer offer invalid");
        if offer.origin != self.origin
            || offer.account != self.context.account
            || offer.timestamp_ms == 0
            || offer.body.is_empty()
            || offer.body.len() > MAX_OFFER_BODY_BYTES
            || offer.signature.is_empty()
        {
            return Err(invalid());
        }
        let body: TransferClaimBody = serde_json::from_slice(&offer.body).map_err(|_| invalid())?;
        if body.mode != "transfer"
            || body.generation != Some(self.context.owner_generation)
            || body.device_id != self.replacement.device_id
            || body.signing_public_key != self.replacement.signing_public_key
            || body.encryption_public_key != self.replacement.encryption_public_key
        {
            return Err(invalid());
        }
        Ok(())
    }
}

fn check_lifetime(context: &RelayContext, now_ms: u64) -> Result<()> {
    if context.expires_at_ms <= now_ms
        || context.expires_at_ms > now_ms.saturating_add(MAX_REQUEST_LIFETIME_MS)
    {
        return Err(rejected("relay request expired"));
    }
    Ok(())
}

fn distinct_devices(owner: &RelayDevicePublic, replacement: &RelayDevicePublic) -> Result<()> {
    decode_key32(&replacement.signing_public_key)?;
    decode_key32(&replacement.encryption_public_key)?;
    if !valid_identifier(&replacement.device_id)
        || replacement.device_id == owner.device_id
        || replacement.signing_public_key == owner.signing_public_key
        || replacement.encryption_public_key == owner.encryption_public_key
    {
        return Err(rejected("relay transfer replacement invalid"));
    }
    Ok(())
}

/// A staged transfer intent on the replacement machine. The sealed bytes are
/// released only by `Vault::relay_release_transfer_intent`.
#[derive(Debug)]
pub struct RequesterTransferIntent {
    origin: String,
    context: RelayContext,
    owner: RelayDevicePublic,
    replacement: RelayDevicePublic,
    transcript: [u8; 32],
    sealed: String,
}

impl RequesterTransferIntent {
    pub fn context(&self) -> &RelayContext {
        &self.context
    }

    /// The current owner device the transfer leaves.
    pub fn owner(&self) -> &RelayDevicePublic {
        &self.owner
    }

    pub fn comparison_code(&self) -> String {
        comparison_code(&self.transcript)
    }

    /// Sealed bytes without the release gate, for synthetic tests only.
    #[cfg(test)]
    pub(crate) fn sealed_unreleased(&self) -> &str {
        &self.sealed
    }
}

/// A transfer intent that passed decryption, signature, context and
/// device-key checks on the current owner. Only
/// `Vault::relay_open_transfer_intent` constructs it.
#[derive(Debug)]
pub struct OpenedRelayTransferIntent {
    origin: String,
    context: RelayContext,
    reply_key: String,
    owner: RelayDevicePublic,
    replacement: RelayDevicePublic,
    transcript: [u8; 32],
}

impl OpenedRelayTransferIntent {
    pub fn context(&self) -> &RelayContext {
        &self.context
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The current owner device.
    pub fn owner(&self) -> &RelayDevicePublic {
        &self.owner
    }

    /// The replacement device named in the signed intent.
    pub fn replacement(&self) -> &RelayDevicePublic {
        &self.replacement
    }

    /// Raw replacement signing and encryption keys for `prepare_transfer`.
    pub fn replacement_keys(&self) -> Result<([u8; 32], [u8; 32])> {
        Ok((
            decode_key32(&self.replacement.signing_public_key)?,
            decode_key32(&self.replacement.encryption_public_key)?,
        ))
    }

    pub fn comparison_code(&self) -> String {
        comparison_code(&self.transcript)
    }

    fn scope(&self) -> TransferScope<'_> {
        TransferScope {
            origin: &self.origin,
            context: &self.context,
            replacement: &self.replacement,
        }
    }
}

impl RequesterKeys {
    /// Opens the owner's transfer result and checks that the bound owner
    /// device signed it for this exact intent and that the offer names the
    /// exact replacement keys, origin, account and generation.
    pub fn open_transfer_result(
        &self,
        intent: &RequesterTransferIntent,
        sealed: &str,
        now_ms: u64,
    ) -> Result<RelayTransferOffer> {
        let context = &intent.context;
        if context.requester_signing_key != self.signing_public_key()? {
            return Err(rejected("relay context invalid"));
        }
        if context.expires_at_ms <= now_ms {
            return Err(rejected("relay request expired"));
        }
        let aad = context.aad(KIND_TRANSFER_RESULT);
        let plaintext = open(
            &self.reply_private_key()?,
            KIND_TRANSFER_RESULT,
            &aad,
            sealed,
            MAX_SEALED_RESULT_BYTES,
        )?;
        let (signature, json) = split_signed(&plaintext)?;
        verify_signature(
            &intent.owner.signing_public_key,
            &signed_message(KIND_TRANSFER_RESULT, &aad, json),
            signature,
        )?;
        let payload: TransferResultPayload =
            serde_json::from_slice(json).map_err(|_| rejected("relay transfer result invalid"))?;
        if payload.v != PAYLOAD_VERSION
            || payload.account != context.account
            || payload.owner_generation != context.owner_generation
            || payload.client_request_id != context.client_request_id
            || payload.requester_signing_key != context.requester_signing_key
            || payload.transcript != encode_b64url(&intent.transcript)
        {
            return Err(rejected("relay transfer result invalid"));
        }
        TransferScope {
            origin: &intent.origin,
            context,
            replacement: &intent.replacement,
        }
        .check_offer(&payload.offer)?;
        Ok(payload.offer)
    }
}

impl Vault {
    /// Whether this owner generation has sent a signed transfer offer.
    pub(crate) fn relay_release_paused_for_transfer(
        &self,
        account: &str,
        generation: u64,
    ) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM relay_settings WHERE name=?1)",
            [release_pause_key(account, generation)],
            |row| row.get(0),
        )?)
    }

    /// Builds a transfer intent on the replacement machine for the owner
    /// device from the Cloud binding. The replacement keys are this vault's
    /// active relay device. The caller shows `comparison_code`; nothing is
    /// sent until `relay_release_transfer_intent`.
    pub fn relay_stage_transfer_intent(
        &self,
        requester: &RequesterKeys,
        owner: &RelayDevicePublic,
        origin: &str,
        context: &RelayContext,
        now_ms: u64,
    ) -> Result<RequesterTransferIntent> {
        context.validate()?;
        check_lifetime(context, now_ms)?;
        if context.requester_signing_key != requester.signing_public_key()? {
            return Err(rejected("relay context invalid"));
        }
        if !valid_origin(origin) || !valid_identifier(&owner.device_id) {
            return Err(rejected("relay transfer intent invalid"));
        }
        decode_key32(&owner.signing_public_key)?;
        let replacement = self
            .relay_device_public()?
            .ok_or(rejected("relay device missing"))?;
        distinct_devices(owner, &replacement)?;
        let payload = TransferIntentPayload {
            v: PAYLOAD_VERSION,
            origin: origin.to_string(),
            account: context.account.clone(),
            owner_generation: context.owner_generation,
            client_request_id: context.client_request_id.clone(),
            requester_signing_key: context.requester_signing_key.clone(),
            reply_key: requester.reply_public_key()?,
            expires_at_ms: context.expires_at_ms,
            owner_signing_key: owner.signing_public_key.clone(),
            owner_encryption_key: owner.encryption_public_key.clone(),
            replacement_device_id: replacement.device_id.clone(),
            replacement_signing_key: replacement.signing_public_key.clone(),
            replacement_encryption_key: replacement.encryption_public_key.clone(),
        };
        let json =
            serde_json::to_vec(&payload).map_err(|_| rejected("relay transfer intent invalid"))?;
        let aad = context.aad(KIND_TRANSFER);
        let signature = requester
            .signing_pair()?
            .sign(&signed_message(KIND_TRANSFER, &aad, &json));
        let plaintext = [signature.as_ref(), json.as_slice()].concat();
        let sealed = seal(
            &owner.encryption_public_key,
            KIND_TRANSFER,
            &aad,
            &plaintext,
            MAX_SEALED_REQUEST_BYTES,
        )?;
        Ok(RequesterTransferIntent {
            origin: origin.to_string(),
            context: context.clone(),
            owner: owner.clone(),
            replacement,
            transcript: transcript_digest(CODE_DOMAIN, KIND_TRANSFER, &aad, &json),
            sealed,
        })
    }

    /// Returns the Cloud `sealedRequest` after the human chose this machine as
    /// the replacement and entered the local relay approval passphrase. The
    /// passphrase, the device keys and the pinned owner session must stay
    /// current through the check.
    pub fn relay_release_transfer_intent(
        &self,
        intent: &RequesterTransferIntent,
        passphrase: &str,
        now_ms: u64,
    ) -> Result<String> {
        let _ = self.ensure_unlocked()?;
        create_schema(&self.db)?;
        check_lifetime(&intent.context, now_ms)?;
        let verified = self.relay_verify_critical_passphrase(passphrase)?;
        let _tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let session = self.pin_current_session()?;
        self.relay_critical_passphrase_unchanged(&verified)?;
        self.relay_current_device(
            &intent.replacement.signing_public_key,
            &intent.replacement.encryption_public_key,
        )?;
        session.validate(self)?;
        Ok(intent.sealed.clone())
    }

    /// Opens a sealed transfer intent with the active device. Checks the
    /// requester signature, that every payload field equals the Cloud context
    /// and origin, that the intent names the current device keys, that the
    /// replacement keys are distinct, and the expiry.
    pub fn relay_open_transfer_intent(
        &self,
        origin: &str,
        context: &RelayContext,
        sealed: &str,
        now_ms: u64,
    ) -> Result<OpenedRelayTransferIntent> {
        context.validate()?;
        check_lifetime(context, now_ms)?;
        let device = self.relay_device_secret()?;
        let aad = context.aad(KIND_TRANSFER);
        let plaintext = open(
            &device.encryption_private_key()?,
            KIND_TRANSFER,
            &aad,
            sealed,
            MAX_SEALED_REQUEST_BYTES,
        )?;
        let (signature, json) = split_signed(&plaintext)?;
        verify_signature(
            &context.requester_signing_key,
            &signed_message(KIND_TRANSFER, &aad, json),
            signature,
        )?;
        let payload: TransferIntentPayload =
            serde_json::from_slice(json).map_err(|_| rejected("relay transfer intent invalid"))?;
        if payload.v != PAYLOAD_VERSION
            || payload.origin != origin
            || payload.account != context.account
            || payload.owner_generation != context.owner_generation
            || payload.client_request_id != context.client_request_id
            || payload.requester_signing_key != context.requester_signing_key
            || payload.expires_at_ms != context.expires_at_ms
            || !valid_origin(&payload.origin)
        {
            return Err(rejected("relay transfer intent invalid"));
        }
        decode_key32(&payload.reply_key)?;
        self.relay_current_device(&payload.owner_signing_key, &payload.owner_encryption_key)?;
        let owner = self
            .relay_device_public()?
            .ok_or(rejected("relay device changed"))?;
        let replacement = RelayDevicePublic {
            device_id: payload.replacement_device_id,
            signing_public_key: payload.replacement_signing_key,
            encryption_public_key: payload.replacement_encryption_key,
        };
        distinct_devices(&owner, &replacement)?;
        Ok(OpenedRelayTransferIntent {
            origin: payload.origin,
            context: context.clone(),
            reply_key: payload.reply_key,
            owner,
            replacement,
            transcript: transcript_digest(CODE_DOMAIN, KIND_TRANSFER, &aad, json),
        })
    }

    /// Seals the old owner's Cloud offer for the exact opened intent, signed by
    /// the active device. Commits the release pause before returning the offer.
    /// Call it after `prepare_transfer` so the signer can open the vault first.
    pub fn relay_seal_transfer_result(
        &self,
        intent: &OpenedRelayTransferIntent,
        offer: &RelayTransferOffer,
        now_ms: u64,
    ) -> Result<String> {
        let context = &intent.context;
        if context.expires_at_ms <= now_ms {
            return Err(rejected("relay request expired"));
        }
        intent.scope().check_offer(offer)?;
        let _ = self.ensure_unlocked()?;
        create_schema(&self.db)?;
        let payload = TransferResultPayload {
            v: PAYLOAD_VERSION,
            account: context.account.clone(),
            owner_generation: context.owner_generation,
            client_request_id: context.client_request_id.clone(),
            requester_signing_key: context.requester_signing_key.clone(),
            transcript: encode_b64url(&intent.transcript),
            offer: offer.clone(),
        };
        let json = Zeroizing::new(
            serde_json::to_vec(&payload).map_err(|_| rejected("relay transfer result invalid"))?,
        );
        let aad = context.aad(KIND_TRANSFER_RESULT);
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let session = self.pin_current_session()?;
        self.relay_current_device(
            &intent.owner.signing_public_key,
            &intent.owner.encryption_public_key,
        )?;
        let device = self.relay_device_secret()?;
        let signature = device.sign(&signed_message(KIND_TRANSFER_RESULT, &aad, &json))?;
        let plaintext = Zeroizing::new([signature.as_slice(), json.as_slice()].concat());
        let sealed = seal(
            &intent.reply_key,
            KIND_TRANSFER_RESULT,
            &aad,
            &plaintext,
            MAX_SEALED_RESULT_BYTES,
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO relay_settings (name, value) VALUES (?1, ?2)",
            params![
                release_pause_key(&context.account, context.owner_generation),
                context.client_request_id
            ],
        )?;
        session.validate(self)?;
        tx.commit()?;
        Ok(sealed)
    }
}
