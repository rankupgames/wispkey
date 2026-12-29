//! One owner-approved, read-only HTTPS availability check. A local operator
//! supplies the pin, the paired request and the live authority channel. There
//! is no listener, client credential, command interpreter or raw response API.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use super::{
    OpenedRelayRequest, RelayDeliveryLedger, RelayDevicePublic, RelayPairing, RelayRequestStatus,
    Result, decode_key32, device::canonical_uuid_v4, encode_b64url, lowercase_hex,
    parse_relay_http_target, rejected, valid_identifier,
};
use crate::core::{Vault, VaultError};
use crate::policy::{
    PolicyEngine, load_policy_config_from_path, policies_path, validate_policy_config,
};
use crate::proxy::relay::{
    RelayHttpReport, check_relay_destination, relay_http_client_builder, send_relay_http,
};

fn unavailable() -> VaultError {
    rejected("local operation unavailable")
}

/// Owner-installed, non-secret identity of exactly one approved operation.
/// The entry digest pins the entire reviewed registry entry, including the
/// selected session, issuer, principal, executor key and output constraints.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Scope {
    pub entry_digest: String,
    pub tenant: String,
    pub client: String,
    pub executor_id: String,
    pub resource: String,
    pub target: String,
    pub credential: String,
    pub credential_revision: String,
    pub ring: String,
    pub policy_revision: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StatusCall {
    pub version: u8,
    pub operation: String,
    pub job_id: String,
    pub expires_at: i64,
    pub grant_digest: String,
    pub scope: Scope,
}

impl StatusCall {
    /// Use this identifier and exactly expires_at * 1000 in the existing
    /// requester-signed, owner-encrypted relay envelope. No bearer is accepted.
    pub fn request_id(&self) -> Result<String> {
        let s = &self.scope;
        let url = parse_relay_http_target(&s.target)?;
        if self.version != 1
            || self.operation != "availability"
            || !canonical_uuid_v4(&self.job_id)
            || super::decode_b64url(&s.executor_id, 16)?.len() != 16
            || !canonical_uuid_v4(&s.credential)
            || !lowercase_hex(&self.grant_digest, 64)
            || !lowercase_hex(&s.entry_digest, 64)
            || self.expires_at <= 0
            || ![&s.tenant, &s.client, &s.resource]
                .iter()
                .all(|name| valid_identifier(name))
            || !(1..=9_007_199_254_740_991).contains(&s.policy_revision)
            || crate::core::access_ring::AccessRing::parse(&s.ring).is_none()
            || DateTime::parse_from_rfc3339(&s.credential_revision).is_err()
            || url.query().is_some()
            || s.target.len() > 512
            || !url.path().split('/').skip(1).all(valid_identifier)
        {
            return Err(unavailable());
        }
        let wire = serde_json::to_vec(&(
            "wispkey-local-call-v1",
            &self.job_id,
            self.expires_at,
            &self.grant_digest,
            &s.entry_digest,
            &s.tenant,
            &s.client,
            &s.executor_id,
            &s.resource,
            &s.target,
            &s.credential,
            &s.credential_revision,
            &s.ring,
            s.policy_revision,
        ))
        .map_err(|_| unavailable())?;
        let digest = ring::digest::digest(&ring::digest::SHA256, &wire);
        Ok(format!("local1-{}", encode_b64url(digest.as_ref())))
    }
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    Succeeded,
    Failed,
    Cancelled,
    OutcomeUnknown,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    pub job_id: String,
    pub status: Outcome,
    pub signature: String,
}

/// Use the same policy engine and delivery ledger as the owning relay. Never
/// create them per request. The registered pairing must already exist.
pub struct LocalExecutor<'a> {
    owner: RelayDevicePublic,
    pairing: RelayPairing,
    scope: Scope,
    policy: &'a PolicyEngine,
    ledger: &'a RelayDeliveryLedger,
    client: reqwest::Client,
}

impl<'a> LocalExecutor<'a> {
    pub fn bind(
        owner: RelayDevicePublic,
        pairing: RelayPairing,
        scope: Scope,
        policy: &'a PolicyEngine,
        ledger: &'a RelayDeliveryLedger,
    ) -> Result<Self> {
        if !pairing.active || scope.executor_id != owner.device_id {
            return Err(unavailable());
        }
        let client = relay_http_client_builder()
            .build()
            .map_err(|_| unavailable())?;
        Ok(Self {
            owner,
            pairing,
            scope,
            policy,
            ledger,
            client,
        })
    }

    fn current(&self, vault: &Vault, opened: &OpenedRelayRequest) -> Result<()> {
        let p = &self.pairing;
        let s = &self.scope;
        let context = opened.context();
        let request = opened.request();
        if context.requester_signing_key != p.requester_signing_key
            || context.account != p.account
            || context.owner_generation != p.owner_generation
            || !vault.relay_device_matches_public(&self.owner)?
            || !vault
                .relay_active_pairing(opened)?
                .is_some_and(|live| live.id == p.id && live.project_id == p.project_id)
        {
            return Err(unavailable());
        }
        let credential = vault.get_credential_in_project(&request.project, &request.credential)?;
        if credential.id != s.credential
            || credential.updated_at
                != DateTime::parse_from_rfc3339(&s.credential_revision)
                    .map_err(|_| unavailable())?
            || vault.transport_access_ring(&credential.id)?.as_str() != s.ring
        {
            return Err(unavailable());
        }
        // A missing file is not the initial empty policy. Keep the shared
        // engine (and its rate buckets) only while the validated rules match.
        let live = load_policy_config_from_path(&policies_path()).map_err(|_| unavailable())?;
        validate_policy_config(&live).map_err(|_| unavailable())?;
        if live.policy.is_empty()
            || serde_json::to_vec(&live.policy).map_err(|_| unavailable())?
                != serde_json::to_vec(self.policy.policies()).map_err(|_| unavailable())?
        {
            return Err(unavailable());
        }
        Ok(())
    }

    fn receipt(
        &self,
        vault: &Vault,
        call: &StatusCall,
        id: &str,
        status: Outcome,
    ) -> Result<Receipt> {
        let wire = serde_json::to_vec(&("wispkey-local-result-v1", id, status))
            .map_err(|_| unavailable())?;
        let key = decode_key32(&self.owner.signing_public_key)?;
        let signature = vault
            .relay_sign_pinned(&key, &wire, None)
            .map_err(|_| unavailable())?;
        Ok(Receipt {
            job_id: call.job_id.clone(),
            status,
            signature: encode_b64url(&signature),
        })
    }

    /// The owner supplies a fresh watch per job after re-reading authority.
    /// Changing or closing it withdraws permission, including on disconnect.
    /// A dropped future, lost receipt or interrupted send must never be retried.
    pub async fn execute(
        &self,
        vault: &Vault,
        opened: &OpenedRelayRequest,
        call: &StatusCall,
        authority: watch::Receiver<Option<StatusCall>>,
    ) -> Result<Receipt> {
        self.execute_guarded(vault, opened, call, authority, || Ok(()))
            .await
    }

    pub(super) async fn execute_guarded(
        &self,
        vault: &Vault,
        opened: &OpenedRelayRequest,
        call: &StatusCall,
        mut authority: watch::Receiver<Option<StatusCall>>,
        check: impl Fn() -> Result<()>,
    ) -> Result<Receipt> {
        check()?;
        let id = call.request_id().map_err(|_| unavailable())?;
        let now = Utc::now();
        let context = opened.context();
        if call.scope != self.scope
            || opened.request().action != "http.get"
            || opened.request().target != self.scope.target
            || id != context.client_request_id
            || call.expires_at <= now.timestamp()
            || call.expires_at > now.timestamp() + 300
            || context.expires_at_ms != call.expires_at as u64 * 1000
            || vault
                .relay_inspect(opened, now)
                .map_err(|_| unavailable())?
                .status
                != RelayRequestStatus::Allowed
        {
            return Err(unavailable());
        }
        self.current(vault, opened).map_err(|_| unavailable())?;
        // In addition to the relay's envelope claim, consume the job on
        // cancellation and prevent approval of a different envelope for it.
        self.ledger
            .claim(
                "local-executor",
                &call.job_id,
                context.expires_at_ms,
                now.timestamp_millis() as u64,
            )
            .map_err(|_| unavailable())?;
        let live = |receiver: &watch::Receiver<Option<StatusCall>>| {
            receiver.borrow().as_ref() == Some(call)
                && matches!(receiver.has_changed(), Ok(false))
                && Utc::now().timestamp() < call.expires_at
        };
        if !live(&authority) {
            return self.receipt(vault, call, &id, Outcome::Cancelled);
        }
        let prepared = vault
            .relay_prepare_http(
                opened,
                self.ledger,
                |destination| {
                    if !live(&authority) || self.current(vault, opened).is_err() || check().is_err()
                    {
                        return Err("local operation unavailable");
                    }
                    check_relay_destination(self.policy, destination)
                },
                Utc::now(),
            )
            .map_err(|_| unavailable())?;
        let ms = (call.expires_at * 1000 - Utc::now().timestamp_millis()).min(10_000);
        if ms <= 0 || !live(&authority) || check().is_err() {
            return self.receipt(vault, call, &id, Outcome::Cancelled);
        }
        let limit = std::time::Duration::from_millis(ms as u64);
        let status = tokio::select! {
            biased;
            _ = authority.changed() => Outcome::OutcomeUnknown,
            report = send_relay_http(prepared, &self.client, limit) => match report {
                RelayHttpReport::Delivered { status: 200..=299 } => Outcome::Succeeded,
                RelayHttpReport::Delivered { .. } => Outcome::Failed,
                _ => Outcome::OutcomeUnknown,
            }
        };
        let result = if live(&authority) && self.current(vault, opened).is_ok() && check().is_ok() {
            status
        } else {
            Outcome::OutcomeUnknown
        };
        self.receipt(vault, call, &id, result)
    }

    #[cfg(test)]
    pub(crate) fn with_test_client(mut self, client: reqwest::Client) -> Self {
        self.client = client;
        self
    }
}
