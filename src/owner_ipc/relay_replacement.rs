//! Replacement side of the two-proof owner transfer.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use super::{OwnerBinding, ensure_current_session, network_code, now_ms};
use crate::cloud::RequesterSigner;
use crate::cloud::relay::{Owner, RelayClient, RelayError, RequestState, VaultOwnerSigner, Write};
use crate::core::Vault;
use crate::core::relay::{RelayContext, RelayDevicePublic, RequesterKeys, RequesterTransferIntent};

const TRANSFER_INTENT_LIFETIME_MS: u64 = 270_000;
const TRANSFER_POLL: Duration = Duration::from_secs(2);

pub(super) struct ReplacementTransfer {
    client: RelayClient,
    requester: RequesterSigner,
    intent: RequesterTransferIntent,
    device: RelayDevicePublic,
    pub(super) session_issued_at: DateTime<Utc>,
}

impl ReplacementTransfer {
    pub(super) fn stage(
        client: RelayClient,
        account: String,
        owner: Owner,
        session_issued_at: DateTime<Utc>,
    ) -> Result<Self, &'static str> {
        let invalid = |_| "transfer_intent_unavailable";
        let requester = RequesterSigner::from_keys(RequesterKeys::generate().map_err(invalid)?)
            .map_err(invalid)?;
        let now = now_ms();
        let context = RelayContext {
            account,
            owner_generation: owner.generation,
            requester_signing_key: requester.keys().signing_public_key().map_err(invalid)?,
            client_request_id: uuid::Uuid::new_v4().to_string(),
            expires_at_ms: now + TRANSFER_INTENT_LIFETIME_MS,
        };
        let owner_device = RelayDevicePublic {
            device_id: owner.device_id,
            signing_public_key: URL_SAFE_NO_PAD.encode(owner.signing_public_key),
            encryption_public_key: URL_SAFE_NO_PAD.encode(owner.encryption_public_key),
        };
        let vault = Vault::open_with_session().map_err(invalid)?;
        let intent = vault
            .relay_stage_transfer_intent(
                requester.keys(),
                &owner_device,
                client.origin(),
                &context,
                now,
            )
            .map_err(invalid)?;
        let device = vault
            .relay_device_public()
            .map_err(invalid)?
            .ok_or("device_unavailable")?;
        Ok(Self {
            client,
            requester,
            intent,
            device,
            session_issued_at,
        })
    }

    pub(super) fn context(&self) -> &RelayContext {
        self.intent.context()
    }

    pub(super) fn origin(&self) -> &str {
        self.client.origin()
    }

    pub(super) fn preview(&self) -> Value {
        json!({
            "id": self.context().client_request_id,
            "stage": "prepare",
            "device": self.device.device_id,
            "code": self.intent.comparison_code(),
        })
    }

    pub(super) fn release(&self, vault: &Vault, passphrase: &str) -> crate::core::Result<String> {
        vault.relay_release_transfer_intent(&self.intent, passphrase, now_ms())
    }

    pub(super) async fn submit(
        &self,
        epoch: u64,
        sealed: &str,
    ) -> Result<OwnerBinding, &'static str> {
        self.check_active(epoch)?;
        let context = self.context();
        let sealed = URL_SAFE_NO_PAD
            .decode(sealed)
            .map_err(|_| "transfer_intent_unavailable")?;
        let (Write::Created(request) | Write::Replayed(request)) = self
            .client
            .create(
                &context.client_request_id,
                context.owner_generation,
                context.expires_at_ms,
                &sealed,
                &self.requester,
            )
            .await
            .map_err(network_code)?;
        let id = request.id;

        let offer = loop {
            self.check_active(epoch)?;
            let request = self
                .client
                .status(id, &self.requester)
                .await
                .map_err(network_code)?;
            self.check_active(epoch)?;
            if request.client_request_id != context.client_request_id
                || request.owner_generation != context.owner_generation
                || request.expires_at != context.expires_at_ms as i64
            {
                return Err("transfer_result_mismatch");
            }
            match (request.state, request.sealed_result) {
                (RequestState::Pending | RequestState::Delivered, None) => {
                    let remaining =
                        Duration::from_millis(context.expires_at_ms.saturating_sub(now_ms()));
                    tokio::time::sleep(TRANSFER_POLL.min(remaining)).await;
                }
                (RequestState::Released, Some(sealed)) => {
                    break self
                        .requester
                        .keys()
                        .open_transfer_result(
                            &self.intent,
                            &URL_SAFE_NO_PAD.encode(sealed),
                            now_ms(),
                        )
                        .map_err(|_| "transfer_result_mismatch")?;
                }
                _ => return Err("transfer_not_completed"),
            }
        };

        self.check_active(epoch)?;
        let signer = VaultOwnerSigner::load().map_err(|_| "device_unavailable")?;
        let owner_key = URL_SAFE_NO_PAD
            .decode(&self.intent.owner().signing_public_key)
            .ok()
            .and_then(|key| key.try_into().ok())
            .ok_or("transfer_result_mismatch")?;
        let accepted = self
            .client
            .accept_transfer(
                &offer,
                &owner_key,
                &signer,
                &signer.device_id,
                &signer.encryption_public_key,
            )
            .await;
        let owner = match accepted {
            Ok(owner) => owner,
            Err(RelayError::Unconfirmed) => self
                .client
                .owner()
                .await
                .map_err(network_code)?
                .owner
                .ok_or("transfer_unconfirmed")?,
            Err(error) => return Err(network_code(error)),
        };
        ensure_current_session(epoch, self.session_issued_at)?;
        if owner.generation != context.owner_generation + 1
            || owner.device_id != self.device.device_id
            || URL_SAFE_NO_PAD.encode(owner.signing_public_key) != self.device.signing_public_key
            || URL_SAFE_NO_PAD.encode(owner.encryption_public_key)
                != self.device.encryption_public_key
        {
            return Err("transfer_unconfirmed");
        }
        Ok(OwnerBinding {
            origin: self.origin().to_owned(),
            account: context.account.clone(),
            generation: owner.generation,
        })
    }

    fn check_active(&self, epoch: u64) -> Result<(), &'static str> {
        ensure_current_session(epoch, self.session_issued_at)?;
        if self.context().expires_at_ms <= now_ms() {
            return Err("transfer_expired");
        }
        Ok(())
    }
}
