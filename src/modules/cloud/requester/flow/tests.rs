use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::super::{RequesterSigner, ensure, load};
use super::*;
use crate::cloud::relay::tests::{Reply, Server};
use crate::cloud::relay::{Owner, OwnerPresence};
use crate::core::Vault;
use crate::core::access_ring::AccessRing;
use crate::core::relay::{OpenedRelayRequest, RelayDeliveryLedger, RelayResolution, RequesterKeys};
use crate::core::{AddCredentialRequest, CredentialType};
use crate::policy::PolicyEngine;
use crate::proxy::relay::{prepare_relay_http, relay_http_client_builder, send_relay_http};

const CHILD: &str = "WISPKEY_REQUESTER_FLOW_CHILD";
const ORIGIN: &str = "https://api.example.test";
const ACCOUNT: &str = "user_requester";
const MASTER: &str = "synthetic-flow-master";
const LIFETIME: Duration = Duration::from_secs(60);

/// Runs one test in a child process with an isolated vault and session.
fn isolated(test: &str) -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let directory = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("modules::cloud::requester::flow::tests::{test}"),
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env("WISPKEY_VAULT_PATH", directory.path())
        .env("WISPKEY_PROTECTOR", "file")
        .env("WISPKEY_SESSION_TIMEOUT", "30")
        .output()
        .unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

struct Row {
    request: CloudRequest,
    requester: [u8; 32],
    sealed_request: Vec<u8>,
}

/// In-memory Cloud with the relay create, replay, read and cancel rules.
struct FakeCloud {
    owner: Option<Owner>,
    rows: Mutex<Vec<Row>>,
    lose_next_create_reply: Mutex<bool>,
    lose_next_read: Mutex<bool>,
    create_attempts: AtomicUsize,
    uploads: Mutex<std::collections::HashMap<uuid::Uuid, Vec<Vec<u8>>>>,
}

impl FakeCloud {
    fn new(owner: Option<Owner>) -> Self {
        Self {
            owner,
            rows: Mutex::new(Vec::new()),
            lose_next_create_reply: Mutex::new(false),
            lose_next_read: Mutex::new(false),
            create_attempts: AtomicUsize::new(0),
            uploads: Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn rows(&self) -> std::sync::MutexGuard<'_, Vec<Row>> {
        self.rows.lock().unwrap()
    }
}

fn rejected(status: u16, code: &str) -> RelayError {
    RelayError::Rejected {
        status,
        code: code.into(),
    }
}

impl RequesterTransport for FakeCloud {
    async fn owner(&self) -> Result<OwnerLookup, RelayError> {
        Ok(OwnerLookup {
            account: ACCOUNT.into(),
            owner: self.owner.clone(),
            pairing_pending: false,
        })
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
        self.create_attempts.fetch_add(1, Ordering::Relaxed);
        if upload.is_some_and(|id| !self.uploads.lock().unwrap().contains_key(&id)) {
            return Err(rejected(409, "upload_unavailable"));
        }
        let mut rows = self.rows();
        let write = match rows
            .iter()
            .find(|row| row.request.client_request_id == client_request_id)
        {
            Some(row)
                if row.requester == signer.public_key()
                    && row.request.owner_generation == owner_generation
                    && row.request.expires_at == expires_at_ms as i64
                    && row.sealed_request == sealed_request =>
            {
                Write::Replayed(row.request.clone())
            }
            Some(_) => return Err(rejected(409, "request_conflict")),
            None => {
                let request = CloudRequest {
                    id: uuid::Uuid::new_v4(),
                    client_request_id: client_request_id.into(),
                    owner_generation,
                    state: RequestState::Pending,
                    revision: 1,
                    created_at: now_ms() as i64,
                    expires_at: expires_at_ms as i64,
                    delivered_at: None,
                    sealed_result: None,
                };
                rows.push(Row {
                    request: request.clone(),
                    requester: signer.public_key(),
                    sealed_request: sealed_request.to_vec(),
                });
                Write::Created(request)
            }
        };
        if std::mem::take(&mut *self.lose_next_create_reply.lock().unwrap()) {
            return Err(RelayError::Unconfirmed);
        }
        Ok(write)
    }

    async fn upload(
        &self,
        id: uuid::Uuid,
        chunks: &[Vec<u8>],
        _signer: &dyn RelaySigner,
    ) -> Result<(), RelayError> {
        self.uploads.lock().unwrap().insert(id, chunks.to_vec());
        Ok(())
    }

    async fn status(
        &self,
        id: uuid::Uuid,
        signer: &dyn RelaySigner,
    ) -> Result<CloudRequest, RelayError> {
        if std::mem::take(&mut *self.lose_next_read.lock().unwrap()) {
            return Err(RelayError::Network("synthetic lost status reply"));
        }
        self.rows()
            .iter()
            .find(|row| row.request.id == id && row.requester == signer.public_key())
            .map(|row| row.request.clone())
            .ok_or_else(|| rejected(404, "request_not_found"))
    }

    async fn cancel(
        &self,
        id: uuid::Uuid,
        signer: &dyn RelaySigner,
    ) -> Result<CloudRequest, RelayError> {
        let mut rows = self.rows();
        let row = rows
            .iter_mut()
            .find(|row| row.request.id == id && row.requester == signer.public_key())
            .ok_or_else(|| rejected(404, "request_not_found"))?;
        if row.request.state != RequestState::Pending {
            return Err(rejected(409, "request_in_flight"));
        }
        row.request.state = RequestState::Cancelled;
        Ok(row.request.clone())
    }
}

fn key(b64: &str) -> [u8; 32] {
    URL_SAFE_NO_PAD.decode(b64).unwrap().try_into().unwrap()
}

fn signer(keys: RequesterKeys) -> RequesterSigner {
    let public_key = keys.signing_public_key_bytes().unwrap();
    RequesterSigner { keys, public_key }
}

fn owner(signing_public_key: [u8; 32], encryption_public_key: [u8; 32]) -> Owner {
    Owner {
        generation: 1,
        device_id: "device-synthetic".into(),
        signing_public_key,
        encryption_public_key,
        presence: OwnerPresence::Unlocked,
        claimed_at: 1,
        last_seen_at: None,
    }
}

fn flow(transport: FakeCloud, signer: RequesterSigner) -> RequesterFlow<FakeCloud> {
    RequesterFlow {
        transport,
        signer,
        api_origin: ORIGIN.into(),
        account: ACCOUNT.into(),
    }
}

fn relay_request() -> RelayRequest {
    RelayRequest {
        project: "default".into(),
        credential: "routine-key".into(),
        action: "http.get".into(),
        target: "https://api.example.test/v1".into(),
    }
}

fn copy(receipt: &RequesterReceipt) -> RequesterReceipt {
    RequesterReceipt {
        api_origin: receipt.api_origin.clone(),
        account: receipt.account.clone(),
        client_request_id: receipt.client_request_id.clone(),
        unconfirmed_create: receipt.unconfirmed_create.clone(),
        references: receipt.references.clone(),
        pairing: None,
        ..*receipt
    }
}

async fn poll_error<T: RequesterTransport>(
    flow: &RequesterFlow<T>,
    receipt: &RequesterReceipt,
) -> RequesterError {
    flow.poll(receipt).await.unwrap_err()
}

fn open_for_delivery(
    vault: &Vault,
    flow: &RequesterFlow<FakeCloud>,
    receipt: &RequesterReceipt,
) -> OpenedRelayRequest {
    let mut rows = flow.transport.rows();
    let row = rows
        .iter_mut()
        .find(|row| Some(row.request.id) == receipt.server_id())
        .unwrap();
    assert_eq!(row.request.state, RequestState::Pending);
    assert_eq!(
        URL_SAFE_NO_PAD.encode(row.requester),
        receipt.context().requester_signing_key
    );
    row.request.state = RequestState::Delivered;
    row.request.delivered_at = Some(now_ms() as i64);
    vault
        .relay_open_request(
            &receipt.context(),
            &URL_SAFE_NO_PAD.encode(&row.sealed_request),
            now_ms(),
        )
        .unwrap()
}

async fn complete_http_delivery(
    vault: &Vault,
    flow: &RequesterFlow<FakeCloud>,
    receipt: &RequesterReceipt,
    opened: &OpenedRelayRequest,
    ledger: &RelayDeliveryLedger,
    http: &reqwest::Client,
) {
    let decision = vault.relay_authorize(opened, chrono::Utc::now()).unwrap();
    assert_eq!(decision.outcome, RelayOutcome::NeedsApproval);
    vault
        .relay_resolve(opened, RelayResolution::AllowOnce, chrono::Utc::now())
        .unwrap();
    let prepared = prepare_relay_http(
        vault,
        ledger,
        &PolicyEngine::load(),
        opened,
        chrono::Utc::now(),
        None,
    )
    .expect("authorize the current stored credential for the fixture destination");
    let report = send_relay_http(prepared, http, LIFETIME).await;
    let sealed = vault
        .relay_seal_result(
            opened,
            RelayOutcome::Allowed,
            Some(&report.to_body()),
            now_ms(),
        )
        .unwrap();
    let mut rows = flow.transport.rows();
    let row = rows
        .iter_mut()
        .find(|row| Some(row.request.id) == receipt.server_id())
        .unwrap();
    row.request.state = RequestState::Released;
    row.request.sealed_result = Some(URL_SAFE_NO_PAD.decode(sealed).unwrap());
}

#[test]
fn only_the_cloud_limit_conflict_explains_how_to_free_a_device_slot() {
    let limit = RequesterError::from(rejected(409, "machine_limit_reached"));
    assert!(limit.to_string().contains("device limit"));
    assert!(limit.to_string().contains("Remove"));
    for error in [
        rejected(403, "machine_limit_reached"),
        rejected(409, "device_key_revoked"),
    ] {
        assert!(
            !RequesterError::from(error)
                .to_string()
                .contains("device limit")
        );
    }
}

#[tokio::test]
async fn lost_pairing_reply_replays_one_encrypted_request_after_restart() {
    if !isolated("lost_pairing_reply_replays_one_encrypted_request_after_restart") {
        return;
    }
    let keys = RequesterKeys::generate().unwrap();
    let secret = keys.to_secret_bytes();
    let cloud = FakeCloud::new(Some(owner([1; 32], [2; 32])));
    *cloud.lose_next_create_reply.lock().unwrap() = true;
    let first = flow(cloud, signer(keys));
    let (receipt, attempt) = first
        .prepare_pairing("default", "office", LIFETIME, None)
        .await
        .unwrap();
    let code = receipt.comparison_code();
    let saved = serde_json::to_vec(&attempt).unwrap();
    assert!(first.submit_enrollment(receipt, &attempt).await.is_err());
    let restarted = flow(
        first.transport,
        signer(RequesterKeys::from_secret_bytes(&secret).unwrap()),
    );
    let restore = || serde_json::from_slice(&saved).unwrap();
    assert!(matches!(
        restarted
            .prepare_pairing("default", "changed", LIFETIME, Some(restore()))
            .await,
        Err(RequesterError::BindingChanged)
    ));
    let (receipt, mut attempt) = restarted
        .prepare_pairing("default", "office", LIFETIME, Some(restore()))
        .await
        .unwrap();
    assert_eq!(receipt.comparison_code(), code);
    let receipt = restarted
        .submit_enrollment(receipt, &attempt)
        .await
        .unwrap();
    let id = receipt.server_id().unwrap();
    assert_eq!(restarted.transport.rows().len(), 1);
    assert_eq!(restarted.transport.rows()[0].request.id, id);
    attempt.server_id = Some(id.to_string());
    let (receipt, attempt) = restarted
        .prepare_pairing("default", "office", LIFETIME, Some(attempt))
        .await
        .unwrap();
    let receipt = restarted
        .submit_enrollment(receipt, &attempt)
        .await
        .unwrap();
    assert_eq!(receipt.server_id(), Some(id));
    assert_eq!(
        restarted.transport.create_attempts.load(Ordering::Relaxed),
        2
    );
}

#[tokio::test]
async fn pairing_code_matches_and_terminal_result_binds_the_intent() {
    if !isolated("pairing_code_matches_and_terminal_result_binds_the_intent") {
        return;
    }
    Vault::init(MASTER).unwrap();
    let mut vault = Vault::open().unwrap();
    vault.unlock(MASTER).unwrap();
    let device = vault.relay_device_ensure().unwrap();
    let mut offline_owner = owner(
        key(&device.signing_public_key),
        key(&device.encryption_public_key),
    );
    offline_owner.presence = OwnerPresence::Unavailable;
    let cloud = FakeCloud::new(Some(offline_owner));
    let flow = flow(cloud, signer(RequesterKeys::generate().unwrap()));
    let receipt = flow
        .submit_pairing("default", "Synthetic requester", LIFETIME)
        .await
        .unwrap();
    let code = receipt.comparison_code().unwrap();
    assert_eq!(code.len(), 16);
    assert!(matches!(
        flow.poll(&receipt).await.unwrap(),
        RequesterPoll::Waiting
    ));
    {
        let mut rows = flow.transport.rows();
        let row = &mut rows[0];
        let opened = vault
            .relay_open_pair_intent(
                ORIGIN,
                &receipt.context(),
                &URL_SAFE_NO_PAD.encode(&row.sealed_request),
                now_ms(),
            )
            .unwrap();
        assert_eq!(opened.comparison_code(), code);
        assert_eq!(opened.label(), "Synthetic requester");
        vault
            .relay_approve_pairing(&opened, "default", now_ms())
            .unwrap();
        let sealed = vault
            .relay_seal_pair_result(&opened, RelayPairOutcome::Paired, now_ms())
            .unwrap();
        row.request.state = RequestState::Released;
        row.request.sealed_result = Some(URL_SAFE_NO_PAD.decode(sealed).unwrap());
    }
    let callback = flow.wait(&receipt, Duration::from_millis(5)).await.unwrap();
    assert_eq!(callback.outcome(), RequesterOutcome::Released);
    assert_eq!(callback.http_status(), None);
    assert_eq!(
        poll_error(&flow, &copy(&receipt)).await,
        RequesterError::ResultMismatch
    );
    flow.transport.rows()[0].request.state = RequestState::Denied;
    assert_eq!(
        poll_error(&flow, &receipt).await,
        RequesterError::ResultMismatch
    );
}

#[tokio::test]
async fn stable_requester_receives_verified_owner_callback() {
    if !isolated("stable_requester_receives_verified_owner_callback") {
        return;
    }
    Vault::init(MASTER).unwrap();
    let mut vault = Vault::open().unwrap();
    vault.unlock(MASTER).unwrap();
    let device = vault.relay_device_ensure().unwrap();
    vault
        .add_classified_credential(
            AddCredentialRequest::new(
                "routine-key",
                CredentialType::BearerToken,
                "synthetic-relay-secret",
            )
            .hosts(Some("api.example"))
            .project(Some("default")),
            Some(AccessRing::Routine),
        )
        .unwrap();
    let identity = ensure(ORIGIN, ACCOUNT).unwrap();
    let (keys, loaded) = load(ORIGIN, ACCOUNT).unwrap().unwrap();
    assert_eq!(loaded, identity);
    let owner_key = key(&device.signing_public_key);
    let cloud = FakeCloud::new(Some(owner(owner_key, key(&device.encryption_public_key))));
    let flow = flow(cloud, signer(keys));

    let upstream = Server::new(|request| {
        let status = match request.header("authorization") {
            Some("Bearer synthetic-relay-secret") => 200,
            Some("Bearer synthetic-rotated-relay-secret") => 403,
            _ => 422,
        };
        Reply::Raw(status, "synthetic upstream body must stay private")
    });
    let http = relay_http_client_builder()
        .add_root_certificate(reqwest::Certificate::from_der(&upstream.cert_der).unwrap())
        .resolve("api.example", ([127, 0, 0, 1], upstream.port).into())
        .build()
        .unwrap();
    let request = RelayRequest {
        target: format!("https://api.example:{}/v1", upstream.port),
        ..relay_request()
    };
    let receipt = flow.submit(&request, LIFETIME).await.unwrap();
    assert!(receipt.server_id().is_some() && receipt.owner_generation() == 1);
    assert!(matches!(
        flow.poll(&receipt).await.unwrap(),
        RequesterPoll::Waiting
    ));

    // Authorize and send through real TLS. The Cloud transport remains in memory.
    let opened = open_for_delivery(&vault, &flow, &receipt);
    let pairing = vault
        .relay_pair(&opened, "default", "synthetic agent")
        .unwrap();
    let ledger = RelayDeliveryLedger::new(chrono::Utc::now());
    complete_http_delivery(&vault, &flow, &receipt, &opened, &ledger, &http).await;

    assert_eq!(
        flow.wait(&receipt, Duration::ZERO).await.unwrap_err(),
        RequesterError::InvalidPollInterval
    );
    let callback = flow.wait(&receipt, Duration::from_millis(5)).await.unwrap();
    assert_eq!(callback.outcome(), RequesterOutcome::Released);
    assert_eq!(callback.http_status(), Some(200));
    let printed = format!("{callback:?}{receipt:?}");
    assert!(
        !printed.contains("synthetic upstream body")
            && !printed.contains(&identity.signing_public_key)
    );
    assert!(!printed.contains(&device.signing_public_key));

    // A different requester cannot read or open the receipt.
    let other = RequesterFlow {
        transport: FakeCloud::new(None),
        signer: signer(RequesterKeys::generate().unwrap()),
        api_origin: ORIGIN.into(),
        account: ACCOUNT.into(),
    };
    assert_eq!(
        poll_error(&other, &receipt).await,
        RequesterError::BindingChanged
    );

    // A result signed by another owner key does not verify.
    let mut wrong_owner = copy(&receipt);
    wrong_owner.owner.signing_public_key = key(&RequesterKeys::generate()
        .unwrap()
        .signing_public_key()
        .unwrap());
    assert_eq!(
        poll_error(&flow, &wrong_owner).await,
        RequesterError::ResultMismatch
    );

    type Mutation = fn(&mut CloudRequest);
    let mutations: [Mutation; 5] = [
        |request| request.owner_generation = 2,
        |request| request.sealed_result.as_mut().unwrap()[40] ^= 1,
        |request| request.state = RequestState::Denied,
        |request| request.state = RequestState::Cancelled,
        |request| request.sealed_result = None,
    ];
    for mutate in mutations {
        let original = flow.transport.rows()[0].request.clone();
        mutate(&mut flow.transport.rows()[0].request);
        assert_eq!(
            poll_error(&flow, &receipt).await,
            RequesterError::ResultMismatch
        );
        flow.transport.rows()[0].request = original;
    }
    assert!(matches!(
        flow.poll(&receipt).await.unwrap(),
        RequesterPoll::Terminal(_)
    ));

    vault
        .prepare_value_update("default", "personal", "routine-key")
        .unwrap()
        .commit("synthetic-rotated-relay-secret")
        .unwrap();
    let rotated = flow.submit(&request, LIFETIME).await.unwrap();
    let opened = open_for_delivery(&vault, &flow, &rotated);
    complete_http_delivery(&vault, &flow, &rotated, &opened, &ledger, &http).await;
    let callback = flow.wait(&rotated, Duration::from_millis(5)).await.unwrap();
    assert_eq!(callback.outcome(), RequesterOutcome::Released);
    assert_eq!(callback.http_status(), Some(403));

    vault.relay_revoke_pairing(&pairing.id).unwrap();
    let revoked = flow.submit(&request, LIFETIME).await.unwrap();
    let opened = open_for_delivery(&vault, &flow, &revoked);
    assert!(
        prepare_relay_http(
            &vault,
            &ledger,
            &PolicyEngine::load(),
            &opened,
            chrono::Utc::now(),
            None,
        )
        .is_err()
    );
    let calls = upstream.seen();
    assert_eq!(calls.len(), 2, "each authorized request sends once");
    assert!(
        calls
            .iter()
            .all(|call| call.method == "GET" && call.path == "/v1")
    );
    assert!(
        calls.iter().all(|call| call.header("user-agent")
            == Some(concat!("WispKey/", env!("CARGO_PKG_VERSION")))),
        "each request sends only the product name and version"
    );
}

#[tokio::test]
async fn uploads_stay_inline_until_the_envelope_is_full() {
    if !isolated("uploads_stay_inline_until_the_envelope_is_full") {
        return;
    }
    use crate::core::relay::{ApiTarget, UploadMeta};
    Vault::init(MASTER).unwrap();
    let mut vault = Vault::open().unwrap();
    vault.unlock(MASTER).unwrap();
    let device = vault.relay_device_ensure().unwrap();
    let (keys, _) = {
        ensure(ORIGIN, ACCOUNT).unwrap();
        load(ORIGIN, ACCOUNT).unwrap().unwrap()
    };
    let cloud = FakeCloud::new(Some(owner(
        key(&device.signing_public_key),
        key(&device.encryption_public_key),
    )));
    let flow = flow(cloud, signer(keys));
    for (size, chunked) in [(7000, false), (9000, true)] {
        let plain: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let meta = UploadMeta::for_body("application/octet-stream", &plain);
        let request = RelayRequest {
            action: "api.post".into(),
            target: serde_json::to_string(&ApiTarget {
                url: "https://api.example.test/v1/artifacts".into(),
                json: None,
                upload: Some(meta.clone()),
                select: None,
            })
            .unwrap(),
            ..relay_request()
        };
        assert_eq!(
            flow.submit(&request, LIFETIME).await.unwrap_err(),
            RequesterError::InvalidRequest
        );
        assert_eq!(
            flow.submit_upload(&request, &plain[1..], LIFETIME)
                .await
                .unwrap_err(),
            RequesterError::InvalidRequest
        );
        let receipt = flow
            .submit_upload(&request, &plain, LIFETIME)
            .await
            .unwrap();
        assert_eq!(receipt.upload.is_some(), chunked);
        assert_eq!(
            flow.transport.uploads.lock().unwrap().len(),
            usize::from(chunked)
        );
        let opened = open_for_delivery(&vault, &flow, &receipt);
        let sealed_len = flow.transport.rows().last().unwrap().sealed_request.len();
        assert!(sealed_len <= crate::core::relay::MAX_SEALED_REQUEST_BYTES);
        let chunks = receipt
            .upload
            .map(|id| flow.transport.uploads.lock().unwrap()[&id].clone())
            .unwrap_or_default();
        let source = opened.upload().unwrap();
        assert_eq!(source.chunks().map(|(id, _)| id), receipt.upload);
        assert_eq!(*source.body(&meta, &chunks).unwrap(), plain);
    }
}

#[tokio::test]
async fn lost_create_reply_reuses_the_signed_one_use_request() {
    use crate::core::relay::{ApiTarget, UploadMeta};
    let keys = RequesterKeys::generate().unwrap();
    let flow = flow(
        FakeCloud::new(Some(owner(
            keys.signing_public_key_bytes().unwrap(),
            key(&keys.reply_public_key().unwrap()),
        ))),
        signer(RequesterKeys::generate().unwrap()),
    );
    let body = b"synthetic-artifact";
    let upload = ApiTarget {
        url: "https://api.example.test/v1/artifacts".into(),
        json: None,
        upload: Some(UploadMeta::for_body("application/zip", body)),
        select: None,
    };
    let cases = [
        (
            crate::core::relay::OperationAction::Upload.wire(),
            "upload-fixture".to_owned(),
            false,
        ),
        (
            "api.post",
            r#"{"url":"https://api.example.test/v1"}"#.to_owned(),
            false,
        ),
        ("api.post", upload.canonical().unwrap(), true),
    ];
    for (sent, (action, target, upload)) in cases.into_iter().enumerate() {
        let request = RelayRequest {
            action: action.into(),
            target,
            ..relay_request()
        };
        *flow.transport.lose_next_create_reply.lock().unwrap() = true;
        let receipt = if upload {
            flow.submit_upload(&request, body, LIFETIME).await.unwrap()
        } else {
            flow.submit(&request, LIFETIME).await.unwrap()
        };
        assert!(receipt.server_id().is_some(), "{action}");
        assert_eq!(flow.transport.rows().len(), sent + 1);
        assert_eq!(
            flow.transport.create_attempts.load(Ordering::Relaxed),
            2 * (sent + 1)
        );
        assert_eq!(
            flow.cancel(&receipt).await.unwrap().outcome(),
            RequesterOutcome::Cancelled
        );
    }
}

#[tokio::test]
async fn ssh_recovers_a_lost_status_without_resubmitting_or_retrying_http() {
    let keys = RequesterKeys::generate().unwrap();
    let flow = flow(
        FakeCloud::new(Some(owner(
            keys.signing_public_key_bytes().unwrap(),
            key(&keys.reply_public_key().unwrap()),
        ))),
        signer(RequesterKeys::generate().unwrap()),
    );
    let request = RelayRequest {
        action: crate::core::relay::OperationAction::Download.wire().into(),
        target: "fixture".into(),
        ..relay_request()
    };
    let receipt = flow.submit(&request, LIFETIME).await.unwrap();
    flow.transport.rows()[0].request.state = RequestState::OutcomeUnknown;
    *flow.transport.lose_next_read.lock().unwrap() = true;
    let interval = Duration::from_millis(1);
    assert_eq!(
        flow.wait(&receipt, interval).await.unwrap().outcome(),
        RequesterOutcome::OutcomeUnknown
    );
    assert_eq!(flow.transport.create_attempts.load(Ordering::Relaxed), 1);
    let http = flow.submit(&relay_request(), LIFETIME).await.unwrap();
    *flow.transport.lose_next_read.lock().unwrap() = true;
    assert!(matches!(
        flow.wait(&http, interval).await,
        Err(RequesterError::Transport(RelayError::Network(_)))
    ));
}

#[tokio::test]
async fn ambiguous_create_reconciles_without_duplicate() {
    let owner_keys = RequesterKeys::generate().unwrap();
    let owner = owner(
        owner_keys.signing_public_key_bytes().unwrap(),
        key(&owner_keys.reply_public_key().unwrap()),
    );
    let flow = flow(
        FakeCloud::new(Some(owner)),
        signer(RequesterKeys::generate().unwrap()),
    );
    for lifetime in [
        Duration::ZERO,
        Duration::from_nanos(1),
        MAX_REQUEST_LIFETIME + Duration::from_millis(1),
    ] {
        assert_eq!(
            flow.submit(&relay_request(), lifetime).await.unwrap_err(),
            RequesterError::InvalidLifetime
        );
    }
    assert!(flow.transport.rows().is_empty());

    *flow.transport.lose_next_create_reply.lock().unwrap() = true;
    let mut receipt = flow.submit(&relay_request(), LIFETIME).await.unwrap();
    assert_eq!(receipt.server_id(), None);
    assert_eq!(
        poll_error(&flow, &receipt).await,
        RequesterError::Unconfirmed
    );
    assert_eq!(
        flow.cancel(&receipt).await.unwrap_err(),
        RequesterError::Unconfirmed
    );
    flow.reconcile(&mut receipt).await.unwrap();
    flow.reconcile(&mut receipt).await.unwrap();
    {
        let rows = flow.transport.rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(receipt.server_id(), Some(rows[0].request.id));
        assert_eq!(
            rows[0].request.client_request_id,
            receipt.client_request_id()
        );
    }
    let cancelled = flow.cancel(&receipt).await.unwrap();
    assert_eq!(cancelled.outcome(), RequesterOutcome::Cancelled);

    // After the deadline an unconfirmed create is never replayed.
    *flow.transport.lose_next_create_reply.lock().unwrap() = true;
    let mut late = flow
        .submit(&relay_request(), Duration::from_millis(1))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert_eq!(
        flow.reconcile(&mut late).await.unwrap_err(),
        RequesterError::DeadlinePassed
    );
    assert_eq!(flow.transport.rows().len(), 2);

    // If the replay response is lost too, do not send another create.
    *flow.transport.lose_next_create_reply.lock().unwrap() = true;
    let mut unknown = flow.submit(&relay_request(), LIFETIME).await.unwrap();
    *flow.transport.lose_next_create_reply.lock().unwrap() = true;
    assert_eq!(
        flow.reconcile(&mut unknown).await.unwrap_err(),
        RequesterError::Transport(RelayError::Unconfirmed)
    );
    let attempts = flow.transport.create_attempts.load(Ordering::Relaxed);
    assert_eq!(
        flow.reconcile(&mut unknown).await.unwrap_err(),
        RequesterError::Unconfirmed
    );
    assert_eq!(
        flow.transport.create_attempts.load(Ordering::Relaxed),
        attempts
    );
    assert_eq!(unknown.server_id(), None);
    assert_eq!(flow.transport.rows().len(), 3);
}

#[tokio::test]
async fn unclaimed_owner_fails_before_create() {
    let flow = flow(
        FakeCloud::new(None),
        signer(RequesterKeys::generate().unwrap()),
    );
    let mut invalid = relay_request();
    invalid.target = "http://api.example.test/v1".into();
    assert_eq!(
        flow.submit(&invalid, LIFETIME).await.unwrap_err(),
        RequesterError::InvalidRequest
    );
    invalid.target = relay_request().target;
    invalid.action = "http.post".into();
    assert_eq!(
        flow.submit(&invalid, LIFETIME).await.unwrap_err(),
        RequesterError::InvalidRequest
    );
    assert_eq!(
        flow.submit(&relay_request(), LIFETIME).await.unwrap_err(),
        RequesterError::OwnerUnclaimed
    );
    assert!(flow.transport.rows().is_empty());
}

#[tokio::test]
async fn unavailable_or_expired_owner_fails_before_create() {
    let owner_keys = RequesterKeys::generate().unwrap();
    let mut offline_owner = owner(
        owner_keys.signing_public_key_bytes().unwrap(),
        key(&owner_keys.reply_public_key().unwrap()),
    );
    for (presence, error) in [
        (OwnerPresence::Locked, RequesterError::OwnerLocked),
        (OwnerPresence::Unavailable, RequesterError::OwnerUnavailable),
        (
            OwnerPresence::SessionExpired,
            RequesterError::OwnerSessionExpired,
        ),
    ] {
        offline_owner.presence = presence;
        let flow = flow(
            FakeCloud::new(Some(offline_owner.clone())),
            signer(RequesterKeys::generate().unwrap()),
        );
        assert_eq!(
            flow.submit(&relay_request(), LIFETIME).await.unwrap_err(),
            error
        );
        assert_eq!(flow.transport.create_attempts.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn references_require_live_confirmation_after_restart_and_revocation() {
    if !isolated("references_require_live_confirmation_after_restart_and_revocation") {
        return;
    }
    Vault::init(MASTER).unwrap();
    let mut vault = Vault::open().unwrap();
    vault.unlock(MASTER).unwrap();
    let device = vault.relay_device_ensure().unwrap();
    ensure(ORIGIN, ACCOUNT).unwrap();
    let restart = || {
        let (keys, _) = load(ORIGIN, ACCOUNT).unwrap().unwrap();
        flow(
            FakeCloud::new(Some(owner(
                key(&device.signing_public_key),
                key(&device.encryption_public_key),
            ))),
            signer(keys),
        )
    };
    let first = restart();
    let pair = first.submit(&relay_request(), LIFETIME).await.unwrap();
    let pairing = vault
        .relay_pair(
            &open_for_delivery(&vault, &first, &pair),
            "default",
            "fixture",
        )
        .unwrap();
    let request = RelayRequest::references("default".into(), None);
    for step in 0..4 {
        let flow = restart();
        if step == 2 {
            vault
                .add_classified_credential(
                    AddCredentialRequest::new(
                        "visible-name",
                        CredentialType::BearerToken,
                        "synthetic-value",
                    )
                    .hosts(Some("api.example"))
                    .project(Some("default")),
                    Some(AccessRing::Restricted),
                )
                .unwrap();
        }
        let receipt = flow.submit(&request, LIFETIME).await.unwrap();
        let opened = open_for_delivery(&vault, &flow, &receipt);
        assert_eq!(opened.request().target == "full", step == 0 || step == 3);
        let sealed = vault
            .relay_references(
                &opened,
                chrono::Utc::now(),
                crate::operations::relay::references,
            )
            .unwrap();
        let bytes = URL_SAFE_NO_PAD.decode(sealed).unwrap();
        {
            let mut rows = flow.transport.rows();
            rows[0].request.state = RequestState::Released;
            rows[0].request.sealed_result = Some(bytes);
        }
        let result = flow.wait(&receipt, Duration::from_millis(5)).await.unwrap();
        let data = result.references.unwrap();
        assert!(data.operations.is_empty());
        if step < 2 {
            assert!(data.credentials.is_empty());
        } else {
            assert_eq!(data.credentials, ["visible-name"]);
        }
        let path = receipt.reference_path("default");
        let cache = std::fs::read_to_string(&path).unwrap();
        for value in ["visible-name", "synthetic-value", "api.example", "default"] {
            assert!(!cache.contains(value));
        }
        if step == 2 {
            std::fs::write(path, b"corrupt").unwrap();
        }
    }
    let foreign = first
        .submit(&RelayRequest::references("other".into(), None), LIFETIME)
        .await
        .unwrap();
    assert!(
        vault
            .relay_references(
                &open_for_delivery(&vault, &first, &foreign),
                chrono::Utc::now(),
                |_, _, _| panic!("foreign project reached catalog")
            )
            .is_err()
    );
    vault.relay_revoke_pairing(&pairing.id).unwrap();
    let revoked = first.submit(&request, LIFETIME).await.unwrap();
    let opened = open_for_delivery(&vault, &first, &revoked);
    assert_ne!(opened.request().target, "full");
    assert!(
        vault
            .relay_references(&opened, chrono::Utc::now(), |_, _, _| panic!(
                "revoked pairing reached catalog"
            ))
            .is_err()
    );
    assert!(matches!(
        first.poll(&revoked).await.unwrap(),
        RequesterPoll::Waiting
    ));
}

#[tokio::test]
async fn pause_blocks_new_requests_without_losing_pending_or_repaired_requests() {
    use crate::core::desktop::DesktopPreferences;
    if !isolated("pause_blocks_new_requests_without_losing_pending_or_repaired_requests") {
        return;
    }
    let keys = RequesterKeys::generate().unwrap();
    let owner = owner(
        keys.signing_public_key_bytes().unwrap(),
        key(&keys.reply_public_key().unwrap()),
    );
    let client = flow(
        FakeCloud::new(Some(owner.clone())),
        signer(RequesterKeys::generate().unwrap()),
    );
    let receipt = client.submit(&relay_request(), LIFETIME).await.unwrap();
    let requester = client.signer.public_key();
    assert_eq!(
        client.owner_presence(requester).await.unwrap(),
        OwnerPresence::Unlocked
    );
    assert_eq!(
        client.owner_presence([0; 32]).await.unwrap_err(),
        RequesterError::BindingChanged
    );
    let mut prefs = DesktopPreferences {
        start_at_login: true,
        paused_requester: Some(client.signer.public_key()),
    };
    prefs.save().unwrap();
    assert_eq!(
        client.owner_presence(requester).await.unwrap_err(),
        RequesterError::Paused
    );
    assert_eq!(
        client.submit(&relay_request(), LIFETIME).await.unwrap_err(),
        RequesterError::Paused
    );
    assert_eq!(client.transport.create_attempts.load(Ordering::Relaxed), 1);
    client.cancel(&receipt).await.unwrap();
    let replacement = flow(
        FakeCloud::new(Some(owner)),
        signer(RequesterKeys::generate().unwrap()),
    );
    replacement
        .submit(&relay_request(), LIFETIME)
        .await
        .unwrap();
    prefs.paused_requester = None;
    prefs.save().unwrap();
    client.submit(&relay_request(), LIFETIME).await.unwrap();
    crate::secure_files::write_private(&Vault::vault_dir().join("tray.json"), b"{").unwrap();
    assert_eq!(
        client.submit(&relay_request(), LIFETIME).await.unwrap_err(),
        RequesterError::PreferencesUnavailable
    );
}

#[tokio::test]
async fn import_requires_a_pinned_enrollment_and_signed_save_receipt() {
    use crate::core::relay::RelayImport;
    if !isolated("import_requires_a_pinned_enrollment_and_signed_save_receipt") {
        return;
    }
    Vault::init(MASTER).unwrap();
    let mut vault = Vault::open().unwrap();
    vault.unlock(MASTER).unwrap();
    let device = vault.relay_device_ensure().unwrap();
    ensure(ORIGIN, ACCOUNT).unwrap();
    assert!(RequesterFlow::load_enrolled().is_err());
    let cloud = FakeCloud::new(Some(owner(
        key(&device.signing_public_key),
        key(&device.encryption_public_key),
    )));
    let flow = flow(cloud, signer(RequesterKeys::generate().unwrap()));
    for invalid in [
        vec![],
        vec![("A".into(), " ".into())],
        vec![("KEY".into(), "wk_fake".into())],
        vec![("KEY".into(), "a".repeat(8192))],
        vec![("a-b".into(), "v".into())],
        vec![("KEY".into(), "v".into()), ("key".into(), "v".into())],
    ] {
        assert_eq!(
            flow.submit_import("default", RelayImport(invalid), LIFETIME)
                .await
                .unwrap_err(),
            RequesterError::InvalidRequest
        );
    }
    assert!(flow.transport.rows().is_empty());
    let batch = || RelayImport(vec![("DB_URL".into(), "synthetic-import-value".into())]);
    let cancelled = flow
        .submit_import("default", batch(), LIFETIME)
        .await
        .unwrap();
    flow.cancel(&cancelled).await.unwrap();
    assert_eq!(
        flow.wait(&cancelled, Duration::from_millis(5))
            .await
            .unwrap()
            .outcome(),
        RequesterOutcome::Cancelled
    );
    let receipt = flow
        .submit_import("default", batch(), LIFETIME)
        .await
        .unwrap();
    let opened = open_for_delivery(&vault, &flow, &receipt);
    assert!(!format!("{receipt:?}{opened:?}").contains("synthetic-import-value"));
    vault
        .relay_pair(&opened, "default", "synthetic device")
        .unwrap();
    let binding = vault.operation_session_binding().unwrap();
    let sealed = vault
        .decide_relay_import(&opened, &binding.revision, Some(("default", "personal")))
        .unwrap();
    let wrong = vault
        .relay_seal_result(
            &opened,
            RelayOutcome::Allowed,
            Some(b"different-operation"),
            now_ms(),
        )
        .unwrap();
    let complete = |body: String| {
        let mut rows = flow.transport.rows();
        let row = rows.last_mut().unwrap();
        row.request.state = RequestState::Released;
        row.request.sealed_result = Some(URL_SAFE_NO_PAD.decode(body).unwrap());
    };
    complete(wrong);
    assert_eq!(
        poll_error(&flow, &receipt).await,
        RequesterError::ResultMismatch
    );
    complete(sealed);
    let result = flow.wait(&receipt, Duration::from_millis(5)).await.unwrap();
    assert_eq!(result.outcome(), RequesterOutcome::Released);
    assert!(result.http_status().is_none());
}

#[tokio::test]
async fn a_paired_device_ignores_projects_and_trusts_only_its_pinned_owner() {
    if !isolated("a_paired_device_ignores_projects_and_trusts_only_its_pinned_owner") {
        return;
    }
    use crate::cloud::relay::{CloudProject, DeliveredUpdate, MachineReply};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use uuid::Uuid;
    let pinned = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
    let cloud = Ed25519KeyPair::from_seed_unchecked(&[2; 32]).unwrap();
    let id = Uuid::new_v4().to_string();
    let invite: super::super::enrollment::EnrollmentInvite =
        serde_json::from_value(serde_json::json!({
            "version": 1, "id": id, "api_origin": "https://relay.example.test",
            "account": ACCOUNT, "project": "default", "expires_at_ms": now_ms() + 60_000,
            "owner": {"generation": 1, "signing_key": pinned.public_key().as_ref(),
                "encryption_key": vec![2u8; 32]},
        }))
        .unwrap();
    let update: crate::core::relay::RelayUpdate = serde_json::from_value(serde_json::json!({
        "id": Uuid::new_v4().to_string(), "generation": 1, "machineId": id,
        "fromVersion": env!("CARGO_PKG_VERSION"), "version": "99.0.0",
        "platform": "x86_64-unknown-linux-gnu", "sha256": "ab".repeat(32),
        "expiresAt": now_ms() + 600_000,
    }))
    .unwrap();
    let authorization = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        cloud.sign(update.message(ACCOUNT).unwrap().as_bytes()),
    );
    let mut reporter = crate::cloud::machine::Reporter::default();
    let reply = MachineReply {
        projects: vec![CloudProject {
            id: "p_1".into(),
            name: "default".into(),
        }],
        update: Some(DeliveredUpdate {
            update: update.clone(),
            authorization,
        }),
    };
    enrolled_reply(&mut reporter, &invite, "x86_64-unknown-linux-gnu", reply).await;
    let (synced, failed) = reporter.results();
    assert!(synced.is_empty());
    assert_eq!(failed, Some(update.id.as_str()));
    assert!(!Vault::vault_dir().join("vault.db").exists());
}
