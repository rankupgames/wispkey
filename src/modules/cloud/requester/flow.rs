//! Requester relay flow: resolve the bound owner, seal one request, submit it
//! once and read its signed callback.
//!
//! A [`RequesterReceipt`] pins the Cloud origin, account, owner device and
//! generation, requester key, client request ID and deadline. Every later
//! call uses only that binding: the flow never looks up a new owner for an
//! existing receipt, so an owner transfer ends it as `cancelled` or
//! `outcome_unknown`. A one-use SSH or API request reconciles one ambiguous create using the
//! same sealed bytes. After any other unconfirmed create the receipt has no server ID and keeps only the sealed
//! ciphertext, so the caller can make one exact idempotent replay with
//! [`RequesterFlow::reconcile`] before the deadline.

mod references;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::{RequesterSigner, relay_requester_signer};
use crate::cloud::CloudResult;
use crate::cloud::oauth::relay::relay_credential;
use crate::cloud::relay::{
    Owner, OwnerLookup, OwnerPresence, RelayClient, RelayError, RelayRequest as CloudRequest,
    RelaySigner, RequestState, Write,
};
use crate::core::relay::{
    RelayContext, RelayOutcome, RelayPairOutcome, RelayRequest, RequesterPairIntent,
};
use crate::proxy::relay::RelayHttpReport;

/// Cloud admits a request deadline at most five minutes after admission.
pub(crate) const MAX_REQUEST_LIFETIME: Duration = Duration::from_secs(5 * 60);

/// The signed Cloud relay routes the requester flow uses.
pub(crate) trait RequesterTransport {
    async fn owner(&self) -> Result<OwnerLookup, RelayError>;
    async fn create(
        &self,
        client_request_id: &str,
        owner_generation: u64,
        expires_at_ms: u64,
        sealed_request: &[u8],
        upload: Option<uuid::Uuid>,
        signer: &dyn RelaySigner,
    ) -> Result<Write<CloudRequest>, RelayError>;
    async fn upload(
        &self,
        id: uuid::Uuid,
        chunks: &[Vec<u8>],
        signer: &dyn RelaySigner,
    ) -> Result<(), RelayError>;
    async fn status(
        &self,
        id: uuid::Uuid,
        signer: &dyn RelaySigner,
    ) -> Result<CloudRequest, RelayError>;
    #[allow(dead_code)] // Reserved for callers that retain the live receipt.
    async fn cancel(
        &self,
        id: uuid::Uuid,
        signer: &dyn RelaySigner,
    ) -> Result<CloudRequest, RelayError>;
}

impl RequesterTransport for RelayClient {
    async fn owner(&self) -> Result<OwnerLookup, RelayError> {
        RelayClient::owner(self).await
    }

    async fn create(
        &self,
        client_request_id: &str,
        owner_generation: u64,
        expires_at_ms: u64,
        sealed_request: &[u8],
        upload: Option<uuid::Uuid>,
        signer: &dyn RelaySigner,
    ) -> Result<Write<CloudRequest>, RelayError> {
        RelayClient::create_with_upload(
            self,
            client_request_id,
            owner_generation,
            expires_at_ms,
            sealed_request,
            upload,
            signer,
        )
        .await
    }

    async fn upload(
        &self,
        id: uuid::Uuid,
        chunks: &[Vec<u8>],
        signer: &dyn RelaySigner,
    ) -> Result<(), RelayError> {
        RelayClient::upload(self, id, chunks, signer).await
    }

    async fn status(
        &self,
        id: uuid::Uuid,
        signer: &dyn RelaySigner,
    ) -> Result<CloudRequest, RelayError> {
        RelayClient::status(self, id, signer).await
    }

    async fn cancel(
        &self,
        id: uuid::Uuid,
        signer: &dyn RelaySigner,
    ) -> Result<CloudRequest, RelayError> {
        RelayClient::cancel(self, id, signer).await
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum RequesterError {
    #[error("Cloud Relay is paused on this device")]
    Paused,
    #[error("Cloud Relay preferences are unavailable")]
    PreferencesUnavailable,
    #[error("relay owner is not claimed")]
    OwnerUnclaimed,
    #[error("could not store encrypted relay references")]
    ReferenceStore,
    #[error(
        "Cloud Relay owner is unavailable. Check whether the owner tray is signed out or offline"
    )]
    OwnerUnavailable,
    #[error("Cloud Relay owner vault is locked. Unlock it in the owner tray")]
    OwnerLocked,
    #[error("Cloud Relay owner sign-in expired. Sign in again from the owner tray")]
    OwnerSessionExpired,
    #[error(
        "This account has reached its device limit. Remove a paired device in WispKey Cloud before adding another."
    )]
    MachineLimitReached,
    #[error("relay sign-in changed during the request")]
    BindingChanged,
    /// Cloud does not say why. The grant may have ended, been revoked or replaced.
    #[error("{}", ENROLLMENT_REJECTED_HINT)]
    EnrollmentRejected,
    #[error("relay request lifetime must be 1 ms to 5 minutes")]
    InvalidLifetime,
    #[error("relay polling interval must be at least 1 ms")]
    InvalidPollInterval,
    #[error("relay request invalid")]
    InvalidRequest,
    #[error("relay request creation could not be confirmed")]
    Unconfirmed,
    #[error("relay request deadline passed without a terminal state")]
    DeadlinePassed,
    #[error("relay result does not match the request")]
    ResultMismatch,
    #[error(transparent)]
    Transport(RelayError),
}

impl From<RelayError> for RequesterError {
    fn from(error: RelayError) -> Self {
        match &error {
            RelayError::Rejected { status: 423, code } if code == "owner_locked" => {
                Self::OwnerLocked
            }
            RelayError::Rejected { status: 503, code } if code == "owner_unavailable" => {
                Self::OwnerUnavailable
            }
            RelayError::Rejected { status: 409, code } if code == "owner_session_expired" => {
                Self::OwnerSessionExpired
            }
            RelayError::Rejected { status: 409, code } if code == "machine_limit_reached" => {
                Self::MachineLimitReached
            }
            RelayError::Rejected { status: 401, code } if code == "invalid_enrollment" => {
                Self::EnrollmentRejected
            }
            _ => Self::Transport(error),
        }
    }
}

/// Shared by the CLI message and the relay `hint` field. It names no cause
/// Cloud did not state.
pub(crate) const ENROLLMENT_REJECTED_HINT: &str = "Cloud Relay did not accept this device's saved enrollment. Ask the owner to check this device's access in WispKey Cloud. If the access ended, renew it with a new invite and `wispkey cloud relay enroll --renew`.";

impl RequesterError {
    /// Guidance for a rejection that shares the `relay_rejected` code.
    pub(crate) fn hint(&self) -> Option<&'static str> {
        match self {
            Self::EnrollmentRejected => Some(ENROLLMENT_REJECTED_HINT),
            _ => None,
        }
    }

    pub(crate) fn load_code(error: &crate::cloud::CloudError) -> &'static str {
        match error {
            crate::cloud::CloudError::NotAuthenticated => "relay_not_signed_in",
            _ => "relay_requester_unavailable",
        }
    }

    /// Stable client-facing codes omit provider response details.
    pub(crate) fn public_code(&self) -> &'static str {
        match self {
            Self::Paused => "relay_paused",
            Self::PreferencesUnavailable => "relay_preferences_unavailable",
            Self::ReferenceStore => "relay_reference_store_failed",
            Self::OwnerLocked => "relay_owner_locked",
            Self::OwnerUnclaimed => "relay_owner_unclaimed",
            Self::OwnerUnavailable => "relay_owner_unavailable",
            Self::OwnerSessionExpired => "relay_owner_session_expired",
            Self::BindingChanged => "relay_binding_changed",
            Self::InvalidLifetime | Self::InvalidPollInterval | Self::InvalidRequest => {
                "relay_request_invalid"
            }
            Self::Unconfirmed | Self::Transport(RelayError::Unconfirmed) => "relay_unconfirmed",
            Self::DeadlinePassed => "relay_deadline_passed",
            Self::ResultMismatch => "relay_result_mismatch",
            Self::MachineLimitReached
            | Self::EnrollmentRejected
            | Self::Transport(RelayError::Rejected { .. }) => "relay_rejected",
            Self::Transport(_) => "relay_transport_failed",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct OwnerBinding {
    generation: u64,
    signing_public_key: [u8; 32],
}

/// Only the encrypted pairing request and its public binding are replayable.
/// Delivery requests never use this checkpoint.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PairCheckpoint {
    client_request_id: String,
    pub(super) expires_at_ms: u64,
    sealed: String,
    pub(super) label: String,
    pub(super) server_id: Option<String>,
    pub(super) comparison_code: String,
}

/// Opaque handle for one submitted request. It holds public binding data and,
/// only while creation is unconfirmed, the sealed ciphertext. Debug output
/// shows no keys or ciphertext.
pub(crate) struct RequesterReceipt {
    api_origin: String,
    account: String,
    requester_signing_key: [u8; 32],
    owner: OwnerBinding,
    client_request_id: String,
    expires_at_ms: u64,
    server_id: Option<uuid::Uuid>,
    unconfirmed_create: Option<Vec<u8>>,
    pairing: Option<RequesterPairIntent>,
    /// Cloud upload bound to this request at creation.
    upload: Option<uuid::Uuid>,
    selected: bool,
    expected_body: Option<&'static [u8]>,
    references: Option<(String, Option<String>)>,
}

impl std::fmt::Debug for RequesterReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequesterReceipt")
            .field("client_request_id", &self.client_request_id)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("confirmed", &self.server_id.is_some())
            .finish_non_exhaustive()
    }
}

impl RequesterReceipt {
    #[cfg(test)]
    pub(crate) fn client_request_id(&self) -> &str {
        &self.client_request_id
    }

    pub(crate) fn server_id(&self) -> Option<uuid::Uuid> {
        self.server_id
    }

    #[cfg(test)]
    pub(crate) fn owner_generation(&self) -> u64 {
        self.owner.generation
    }

    pub(crate) fn comparison_code(&self) -> Option<String> {
        self.pairing
            .as_ref()
            .map(RequesterPairIntent::comparison_code)
    }

    fn context(&self) -> RelayContext {
        RelayContext {
            account: self.account.clone(),
            owner_generation: self.owner.generation,
            requester_signing_key: URL_SAFE_NO_PAD.encode(self.requester_signing_key),
            client_request_id: self.client_request_id.clone(),
            expires_at_ms: self.expires_at_ms,
        }
    }
}

/// Terminal request outcome from the Cloud, checked against the signed result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RequesterOutcome {
    Released,
    Denied,
    Failed,
    Cancelled,
    Expired,
    OutcomeUnknown,
}

/// Verified terminal callback. Only reviewed API calls can also return a scalar.
#[derive(Debug)]
pub(crate) struct RequesterCallback {
    outcome: RequesterOutcome,
    http_status: Option<u16>,
    pub(crate) selected: Option<serde_json::Value>,
    pub(crate) references: Option<crate::core::relay::References>,
}

impl RequesterCallback {
    pub(crate) fn outcome(&self) -> RequesterOutcome {
        self.outcome
    }

    pub(crate) fn http_status(&self) -> Option<u16> {
        self.http_status
    }
}

/// One status read: still waiting, or a verified terminal callback.
#[derive(Debug)]
pub(crate) enum RequesterPoll {
    Waiting,
    Terminal(RequesterCallback),
}

pub(crate) struct RequesterFlow<T> {
    transport: T,
    signer: RequesterSigner,
    api_origin: String,
    account: String,
}

impl RequesterFlow<RelayClient> {
    pub(crate) async fn dot(&self, body: serde_json::Value) -> Result<String, RequesterError> {
        self.check_routing()?;
        let id = body["id"].clone();
        let data = self.transport.dot(&self.signer, body).await?;
        if data["id"] != id {
            return Err(RequesterError::ResultMismatch);
        }
        data["state"]
            .as_str()
            .map(str::to_owned)
            .ok_or(RequesterError::ResultMismatch)
    }

    pub(crate) fn load_for_pairing() -> CloudResult<(Self, impl Drop)> {
        let guard = super::enrollment::begin_interactive_pairing()?;
        Ok((Self::load()?, guard))
    }

    /// Binds the flow to the checked relay sign-in and its requester keys.
    pub(crate) fn load() -> CloudResult<Self> {
        if let Some((invite, signer)) = super::enrollment::load_enrollment()? {
            return Ok(Self::for_enrollment(&invite, signer));
        }
        let credential = relay_credential()?;
        let transport = RelayClient::from_credential(&credential);
        let signer = relay_requester_signer(&credential.api_origin, &credential.account_id)?;
        Ok(Self {
            transport,
            signer,
            api_origin: credential.api_origin,
            account: credential.account_id,
        })
    }

    // An interactive lookup cannot pin the owner's encryption key for an import.
    pub(crate) fn load_enrolled() -> CloudResult<(Self, String)> {
        let (invite, signer) = super::enrollment::load_enrollment()?.ok_or_else(|| {
            crate::cloud::CloudError::ApiError("a saved device enrollment is required".into())
        })?;
        Ok((Self::for_enrollment(&invite, signer), invite.project))
    }

    pub(super) fn for_enrollment(
        invite: &super::enrollment::EnrollmentInvite,
        signer: RequesterSigner,
    ) -> Self {
        Self {
            transport: RelayClient::from_enrollment(invite),
            signer,
            api_origin: invite.api_origin.clone(),
            account: invite.account.clone(),
        }
    }
}

/// Sends one opt-in report with the saved enrollment. An authorized update is
/// checked with the owner key from that enrollment.
pub(crate) async fn report_enrolled_machine(
    reporter: &mut crate::cloud::machine::Reporter,
) -> Result<(), &'static str> {
    let Some((invite, signer)) =
        super::enrollment::load_enrollment().map_err(|_| "relay_enrollment_invalid")?
    else {
        return Ok(());
    };
    let Some(scope) = crate::cloud::machine::ReportScope::load(&invite.account) else {
        return Ok(());
    };
    let (generation, _) = invite.owner.pinned();
    reporter.bind(&invite.account, generation, &invite.id);
    let flow = RequesterFlow::for_enrollment(&invite, signer);
    match flow.check_routing() {
        Err(RequesterError::Paused) => return Ok(()),
        result => result.map_err(|error| error.public_code())?,
    }
    let reply = flow
        .transport
        .report_enrolled(&reporter.requester_report(&scope), &flow.signer)
        .await
        .map_err(|error| RequesterError::from(error).public_code())?;
    enrolled_reply(reporter, &invite, scope.platform(), reply).await;
    Ok(())
}

/// Handles the reply for a paired device. It has access to one project and never
/// opens a vault here, so it creates and confirms none of the listed projects.
async fn enrolled_reply(
    reporter: &mut crate::cloud::machine::Reporter,
    invite: &super::enrollment::EnrollmentInvite,
    platform: &str,
    reply: crate::cloud::relay::MachineReply,
) {
    if !reply.projects.is_empty() {
        tracing::debug!("ignored Cloud projects on a paired device");
    }
    let (generation, owner_key) = invite.owner.pinned();
    let machine = crate::core::relay::UpdateMachine {
        account: &invite.account,
        generation,
        owner_key,
        machine_id: &invite.id,
        version: env!("CARGO_PKG_VERSION"),
        platform,
    };
    reporter.delivered(reply.update, &machine).await;
}

impl<T: RequesterTransport> RequesterFlow<T> {
    fn check_routing(&self) -> Result<(), RequesterError> {
        let prefs = crate::core::desktop::DesktopPreferences::read()
            .map_err(|_| RequesterError::PreferencesUnavailable)?;
        if prefs.paused_requester == Some(self.signer.public_key()) {
            return Err(RequesterError::Paused);
        }
        Ok(())
    }

    async fn lookup_owner(&self) -> Result<Owner, RequesterError> {
        let lookup = self.transport.owner().await?;
        if lookup.account != self.account {
            return Err(RequesterError::BindingChanged);
        }
        lookup.owner.ok_or(RequesterError::OwnerUnclaimed)
    }

    pub(crate) async fn owner_presence(
        &self,
        requester: [u8; 32],
    ) -> Result<OwnerPresence, RequesterError> {
        if requester != self.signer.public_key() {
            return Err(RequesterError::BindingChanged);
        }
        self.check_routing()?;
        Ok(self.lookup_owner().await?.presence)
    }

    async fn ready_owner(
        &self,
        lifetime: Duration,
    ) -> Result<(RequesterReceipt, Owner), RequesterError> {
        let (receipt, owner) = self.prepare_receipt(lifetime).await?;
        match owner.presence {
            OwnerPresence::Locked => return Err(RequesterError::OwnerLocked),
            OwnerPresence::Unavailable => return Err(RequesterError::OwnerUnavailable),
            OwnerPresence::SessionExpired => return Err(RequesterError::OwnerSessionExpired),
            _ => {}
        }
        Ok((receipt, owner))
    }

    pub(crate) async fn submit_import(
        &self,
        project: &str,
        batch: crate::core::relay::RelayImport,
        lifetime: Duration,
    ) -> Result<RequesterReceipt, RequesterError> {
        self.check_routing()?;
        let (mut receipt, owner) = self.ready_owner(lifetime).await?;
        receipt.expected_body = Some(crate::core::relay::IMPORTED);
        let sealed = self
            .signer
            .keys
            .seal_import(
                &URL_SAFE_NO_PAD.encode(owner.encryption_public_key),
                &receipt.context(),
                project,
                batch,
            )
            .map_err(|_| RequesterError::InvalidRequest)?;
        self.submit_sealed(receipt, &sealed).await
    }

    /// One-use requests reconcile an ambiguous create once. Other callers retain
    /// their original receipt and decide whether to reconcile explicitly.
    pub(crate) async fn submit(
        &self,
        request: &RelayRequest,
        lifetime: Duration,
    ) -> Result<RequesterReceipt, RequesterError> {
        self.check_routing()?;
        request
            .validate_delivery_input()
            .map_err(|_| RequesterError::InvalidRequest)?;
        let (mut receipt, owner) = self.ready_owner(lifetime).await?;
        let lookup;
        let request = if request.is_references() {
            lookup = self.prepare_references(&mut receipt, request.project.clone());
            &lookup
        } else {
            request
        };
        receipt.selected = request.is_api()
            && request
                .api_target()
                .map_err(|_| RequesterError::InvalidRequest)?
                .select
                .is_some();
        receipt.expected_body = request
            .is_named_operation()
            .then_some(crate::operations::relay::SUCCESS_BODY);
        let sealed = self
            .signer
            .keys
            .seal_request(
                &URL_SAFE_NO_PAD.encode(owner.encryption_public_key),
                &receipt.context(),
                request,
            )
            .map_err(|_| RequesterError::InvalidRequest)?;
        if request.is_named_operation() || request.is_api() {
            self.submit_once(receipt, &sealed).await
        } else {
            self.submit_sealed(receipt, &sealed).await
        }
    }

    /// The owner can still approve a create whose reply was lost, so its ID must be known.
    async fn submit_once(
        &self,
        receipt: RequesterReceipt,
        sealed: &str,
    ) -> Result<RequesterReceipt, RequesterError> {
        let mut receipt = self.submit_sealed(receipt, sealed).await?;
        self.reconcile(&mut receipt).await?;
        Ok(receipt)
    }

    /// Submits a reviewed API upload. A body that fits the 8 KiB sealed request
    /// travels inline with no chunk IO. A larger one is sealed in chunks under
    /// a fresh key and stored in Cloud first; the request then binds it.
    pub(crate) async fn submit_upload(
        &self,
        request: &RelayRequest,
        body: &[u8],
        lifetime: Duration,
    ) -> Result<RequesterReceipt, RequesterError> {
        use crate::core::relay::{MAX_INLINE_ATTEMPT_BYTES, UploadSource, seal_chunks};
        self.check_routing()?;
        request
            .validate_delivery_input()
            .map_err(|_| RequesterError::InvalidRequest)?;
        let target = request
            .api_target()
            .map_err(|_| RequesterError::InvalidRequest)?;
        if !target.upload.is_some_and(|meta| meta.matches(body)) {
            return Err(RequesterError::InvalidRequest);
        }
        let (mut receipt, owner) = self.ready_owner(lifetime).await?;
        receipt.selected = target.select.is_some();
        let owner_key = URL_SAFE_NO_PAD.encode(owner.encryption_public_key);
        let context = receipt.context();
        let seal = |source| {
            self.signer
                .keys
                .seal_upload_request(&owner_key, &context, request, source)
        };
        let inline = (body.len() <= MAX_INLINE_ATTEMPT_BYTES)
            .then(|| seal(UploadSource::inline(body)).ok())
            .flatten();
        let sealed = match inline {
            Some(sealed) => sealed,
            None => {
                let (source, chunks) =
                    seal_chunks(body).map_err(|_| RequesterError::InvalidRequest)?;
                let (id, _) = source.chunks().ok_or(RequesterError::InvalidRequest)?;
                let sealed = seal(source).map_err(|_| RequesterError::InvalidRequest)?;
                // Each write is an exact replay, so one unconfirmed attempt is retried once.
                match self.transport.upload(id, &chunks, &self.signer).await {
                    Err(RelayError::Unconfirmed) => {
                        self.transport.upload(id, &chunks, &self.signer).await?
                    }
                    other => other?,
                }
                receipt.upload = Some(id);
                sealed
            }
        };
        self.submit_once(receipt, &sealed).await
    }

    /// Sends an explicit pairing intent to the current owner for one project.
    pub(crate) async fn submit_pairing(
        &self,
        project: &str,
        label: &str,
        lifetime: Duration,
    ) -> Result<RequesterReceipt, RequesterError> {
        let (receipt, attempt) = self.prepare_pairing(project, label, lifetime, None).await?;
        self.submit_sealed(receipt, &attempt.sealed).await
    }

    pub(super) async fn prepare_pairing(
        &self,
        project: &str,
        label: &str,
        lifetime: Duration,
        saved: Option<PairCheckpoint>,
    ) -> Result<(RequesterReceipt, PairCheckpoint), RequesterError> {
        let (mut receipt, owner) = self.prepare_receipt(lifetime).await?;
        if let Some(attempt) = &saved {
            if attempt.label != label
                || uuid::Uuid::parse_str(&attempt.client_request_id).is_err()
                || attempt.expires_at_ms > receipt.expires_at_ms
            {
                return Err(RequesterError::BindingChanged);
            }
            receipt
                .client_request_id
                .clone_from(&attempt.client_request_id);
            receipt.expires_at_ms = attempt.expires_at_ms;
            receipt.server_id = attempt
                .server_id
                .as_deref()
                .map(uuid::Uuid::parse_str)
                .transpose()
                .map_err(|_| RequesterError::InvalidRequest)?;
        }
        let device = owner.device_public();
        let pairing = self
            .signer
            .keys
            .seal_pair_intent(
                &device,
                &self.api_origin,
                &receipt.context(),
                project,
                label,
            )
            .map_err(|_| RequesterError::InvalidRequest)?;
        // The comparison code and signed result bind the deterministic transcript.
        // A retry must send the original randomized ciphertext byte for byte.
        let attempt = saved.unwrap_or_else(|| PairCheckpoint {
            client_request_id: receipt.client_request_id.clone(),
            expires_at_ms: receipt.expires_at_ms,
            sealed: pairing.sealed().to_owned(),
            comparison_code: pairing.comparison_code(),
            label: label.to_owned(),
            server_id: None,
        });
        if attempt.comparison_code != pairing.comparison_code() {
            return Err(RequesterError::BindingChanged);
        }
        receipt.pairing = Some(pairing);
        Ok((receipt, attempt))
    }

    pub(super) async fn submit_enrollment(
        &self,
        mut receipt: RequesterReceipt,
        attempt: &PairCheckpoint,
    ) -> Result<RequesterReceipt, RequesterError> {
        if receipt.server_id.is_none() {
            receipt.unconfirmed_create = Some(
                URL_SAFE_NO_PAD
                    .decode(&attempt.sealed)
                    .map_err(|_| RequesterError::InvalidRequest)?,
            );
            self.reconcile(&mut receipt).await?;
        }
        Ok(receipt)
    }

    async fn prepare_receipt(
        &self,
        lifetime: Duration,
    ) -> Result<(RequesterReceipt, Owner), RequesterError> {
        if lifetime.as_millis() == 0 || lifetime > MAX_REQUEST_LIFETIME {
            return Err(RequesterError::InvalidLifetime);
        }
        let owner = self.lookup_owner().await?;
        let receipt = RequesterReceipt {
            api_origin: self.api_origin.clone(),
            account: self.account.clone(),
            requester_signing_key: self.signer.public_key(),
            owner: OwnerBinding {
                generation: owner.generation,
                signing_public_key: owner.signing_public_key,
            },
            client_request_id: uuid::Uuid::new_v4().hyphenated().to_string(),
            expires_at_ms: now_ms() + lifetime.as_millis() as u64,
            server_id: None,
            unconfirmed_create: None,
            pairing: None,
            upload: None,
            selected: false,
            expected_body: None,
            references: None,
        };
        Ok((receipt, owner))
    }

    async fn submit_sealed(
        &self,
        mut receipt: RequesterReceipt,
        sealed: &str,
    ) -> Result<RequesterReceipt, RequesterError> {
        let sealed = URL_SAFE_NO_PAD
            .decode(sealed)
            .map_err(|_| RequesterError::InvalidRequest)?;
        match self.create(&receipt, &sealed).await {
            Ok(id) => receipt.server_id = Some(id),
            Err(RequesterError::Transport(RelayError::Unconfirmed)) => {
                receipt.unconfirmed_create = Some(sealed);
            }
            Err(error) => return Err(error),
        }
        Ok(receipt)
    }

    /// Replays an unconfirmed create once with the exact same body. A
    /// confirmed receipt is unchanged. Never call it after the deadline.
    pub(crate) async fn reconcile(
        &self,
        receipt: &mut RequesterReceipt,
    ) -> Result<(), RequesterError> {
        self.check_binding(receipt)?;
        if receipt.server_id.is_some() {
            return Ok(());
        }
        if now_ms() >= receipt.expires_at_ms {
            return Err(RequesterError::DeadlinePassed);
        }
        let sealed = receipt
            .unconfirmed_create
            .take()
            .ok_or(RequesterError::Unconfirmed)?;
        let id = self.create(receipt, &sealed).await?;
        receipt.server_id = Some(id);
        Ok(())
    }

    /// One status read, verified against the receipt binding.
    pub(crate) async fn poll(
        &self,
        receipt: &RequesterReceipt,
    ) -> Result<RequesterPoll, RequesterError> {
        let id = self.confirmed_id(receipt)?;
        let request = self.transport.status(id, &self.signer).await?;
        self.verify(receipt, request)
    }

    /// Reads until a terminal state or the original deadline. After the
    /// deadline it makes one last read so Cloud expiry can settle the state.
    pub(crate) async fn wait(
        &self,
        receipt: &RequesterReceipt,
        interval: Duration,
    ) -> Result<RequesterCallback, RequesterError> {
        if interval.as_millis() == 0 {
            return Err(RequesterError::InvalidPollInterval);
        }
        let mut recover_read =
            receipt.expected_body == Some(crate::operations::relay::SUCCESS_BODY);
        loop {
            let past_deadline = now_ms() >= receipt.expires_at_ms;
            match self.poll(receipt).await {
                Ok(RequesterPoll::Terminal(callback)) => return Ok(callback),
                Ok(RequesterPoll::Waiting) => {}
                Err(RequesterError::Transport(RelayError::Network(_)))
                    if recover_read && !past_deadline =>
                {
                    recover_read = false
                }
                Err(error) => return Err(error),
            }
            if past_deadline {
                return Err(RequesterError::DeadlinePassed);
            }
            let remaining = receipt.expires_at_ms.saturating_sub(now_ms());
            tokio::time::sleep(interval.min(Duration::from_millis(remaining.max(1)))).await;
        }
    }

    /// Cancels a pending request once. Cloud refuses a delivered request with
    /// `request_in_flight`; `Unconfirmed` means read the status next.
    #[allow(dead_code)] // Reserved for callers that retain the live receipt.
    pub(crate) async fn cancel(
        &self,
        receipt: &RequesterReceipt,
    ) -> Result<RequesterCallback, RequesterError> {
        let id = self.confirmed_id(receipt)?;
        let request = self.transport.cancel(id, &self.signer).await?;
        match self.verify(receipt, request)? {
            RequesterPoll::Terminal(callback) => Ok(callback),
            RequesterPoll::Waiting => Err(RequesterError::ResultMismatch),
        }
    }

    async fn create(
        &self,
        receipt: &RequesterReceipt,
        sealed: &[u8],
    ) -> Result<uuid::Uuid, RequesterError> {
        // A pause during owner lookup must still prevent the write. Keep pairing,
        // cancellation and reads of already submitted requests available.
        if receipt.pairing.is_none() {
            self.check_routing()?;
        }
        let (Write::Created(request) | Write::Replayed(request)) = self
            .transport
            .create(
                &receipt.client_request_id,
                receipt.owner.generation,
                receipt.expires_at_ms,
                sealed,
                receipt.upload,
                &self.signer,
            )
            .await?;
        // A replay can report a later state; `poll` verifies it.
        if request.client_request_id != receipt.client_request_id
            || request.owner_generation != receipt.owner.generation
            || request.expires_at != receipt.expires_at_ms as i64
        {
            return Err(RequesterError::ResultMismatch);
        }
        Ok(request.id)
    }

    fn check_binding(&self, receipt: &RequesterReceipt) -> Result<(), RequesterError> {
        if receipt.api_origin != self.api_origin
            || receipt.account != self.account
            || receipt.requester_signing_key != self.signer.public_key()
        {
            return Err(RequesterError::BindingChanged);
        }
        Ok(())
    }

    fn confirmed_id(&self, receipt: &RequesterReceipt) -> Result<uuid::Uuid, RequesterError> {
        self.check_binding(receipt)?;
        receipt.server_id.ok_or(RequesterError::Unconfirmed)
    }

    fn verify(
        &self,
        receipt: &RequesterReceipt,
        request: CloudRequest,
    ) -> Result<RequesterPoll, RequesterError> {
        if Some(request.id) != receipt.server_id
            || request.client_request_id != receipt.client_request_id
            || request.owner_generation != receipt.owner.generation
            || request.expires_at != receipt.expires_at_ms as i64
        {
            return Err(RequesterError::ResultMismatch);
        }
        let (outcome, sealed_outcome) = match request.state {
            RequestState::Pending | RequestState::Delivered => {
                return match request.sealed_result {
                    None => Ok(RequesterPoll::Waiting),
                    Some(_) => Err(RequesterError::ResultMismatch),
                };
            }
            RequestState::Released => (RequesterOutcome::Released, Some(RelayOutcome::Allowed)),
            RequestState::Denied => (RequesterOutcome::Denied, Some(RelayOutcome::Denied)),
            RequestState::Failed => (RequesterOutcome::Failed, None),
            RequestState::Cancelled => (RequesterOutcome::Cancelled, None),
            RequestState::Expired => (RequesterOutcome::Expired, None),
            RequestState::OutcomeUnknown => (RequesterOutcome::OutcomeUnknown, None),
        };
        let mut selected = None;
        let mut references = None;
        let http_status = match (sealed_outcome, request.sealed_result, &receipt.pairing) {
            (None, None, _) => None,
            (Some(expected), Some(sealed), Some(intent)) => {
                let outcome = self
                    .signer
                    .keys
                    .open_pair_result(intent, &URL_SAFE_NO_PAD.encode(sealed))
                    .map_err(|_| RequesterError::ResultMismatch)?;
                if !matches!(
                    (expected, outcome),
                    (RelayOutcome::Allowed, RelayPairOutcome::Paired)
                        | (RelayOutcome::Denied, RelayPairOutcome::Denied)
                ) {
                    return Err(RequesterError::ResultMismatch);
                }
                None
            }
            (Some(expected), Some(sealed), None) => {
                let opened = self
                    .signer
                    .keys
                    .open_result(
                        &URL_SAFE_NO_PAD.encode(receipt.owner.signing_public_key),
                        &receipt.context(),
                        &URL_SAFE_NO_PAD.encode(&sealed),
                    )
                    .map_err(|_| RequesterError::ResultMismatch)?;
                if opened.outcome() != expected {
                    return Err(RequesterError::ResultMismatch);
                }
                if expected == RelayOutcome::Allowed && receipt.references.is_some() {
                    references = Some(self.verify_references(
                        receipt,
                        opened.body().ok_or(RequesterError::ResultMismatch)?,
                        &sealed,
                    )?);
                    None
                } else if expected == RelayOutcome::Allowed && receipt.expected_body.is_some() {
                    if opened.body() != receipt.expected_body {
                        return Err(RequesterError::ResultMismatch);
                    }
                    None
                } else if expected == RelayOutcome::Allowed {
                    let (status, value) = opened
                        .body()
                        .and_then(|body| RelayHttpReport::delivered(body, receipt.selected))
                        .ok_or(RequesterError::ResultMismatch)?;
                    selected = value;
                    Some(status)
                } else {
                    None
                }
            }
            _ => return Err(RequesterError::ResultMismatch),
        };
        Ok(RequesterPoll::Terminal(RequesterCallback {
            outcome,
            http_status,
            selected,
            references,
        }))
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

#[cfg(test)]
mod tests;
