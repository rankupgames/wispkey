use super::*;
use crate::core::relay::local::{LocalExecutor, Outcome, Receipt, Scope, StatusCall};
use crate::policy::{policies_path, save_policies};
use tokio::sync::watch;

#[test]
fn public_v1_request_fingerprint() {
    let call: StatusCall = serde_json::from_str(
        r#"{
  "version": 1,
  "operation": "availability",
  "jobId": "22222222-2222-4222-8222-222222222222",
  "expiresAt": 1900000000,
  "grantDigest": "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
  "scope": {
    "entryDigest": "abababababababababababababababababababababababababababababababab",
    "tenant": "team_a",
    "client": "client_a",
    "executorId": "AAECAwQFBgcICQoLDA0ODw",
    "resource": "test-a",
    "target": "https://availability.example/health",
    "credential": "33333333-3333-4333-8333-333333333333",
    "credentialRevision": "2026-12-28T00:00:00Z",
    "ring": "restricted",
    "policyRevision": 5
  }
}"#,
    )
    .unwrap();
    assert_eq!(
        call.request_id().unwrap(),
        "local1-SGvSnCnfO7u8a56ZqLZPv-Vllu2-QLBXZFD5-x9Kiow"
    );
}

struct Fixture {
    vault: Vault,
    owner: RelayDevicePublic,
    keys: RequesterKeys,
    pairing: RelayPairing,
    scope: Scope,
    policy: PolicyEngine,
    ledger: RelayDeliveryLedger,
}

impl Fixture {
    fn new(upstream: &Upstream) -> Self {
        let (vault, owner, keys, pairing) = session_paired();
        add_bearer(&vault, "api-bearer", Some(HOST));
        let credential = vault
            .get_credential_in_project("default", "api-bearer")
            .unwrap();
        let policy = policy(None, &[HOST], false);
        save_policies(&PolicyConfig {
            policy: policy.policies().to_vec(),
        })
        .unwrap();
        let scope = Scope {
            tenant: "team-a".into(),
            client: "client-a".into(),
            entry_digest: "b4".repeat(32),
            executor_id: owner.device_id.clone(),
            resource: "test-a".into(),
            credential: credential.id,
            credential_revision: credential.updated_at.to_rfc3339(),
            target: format!("https://{HOST}:{}/health", upstream.port),
            ring: "routine".into(),
            policy_revision: 2,
        };
        Self {
            vault,
            owner,
            keys,
            pairing,
            scope,
            policy,
            ledger: ledger(),
        }
    }

    fn adapter(&self, upstream: &Upstream) -> LocalExecutor<'_> {
        LocalExecutor::bind(
            self.owner.clone(),
            self.pairing.clone(),
            self.scope.clone(),
            &self.policy,
            &self.ledger,
        )
        .unwrap()
        .with_test_client(upstream.client.clone())
    }

    fn job(&self) -> StatusCall {
        StatusCall {
            version: 1,
            operation: "availability".into(),
            job_id: uuid::Uuid::new_v4().to_string(),
            expires_at: now().timestamp() + 90,
            grant_digest: "b3".repeat(32),
            scope: self.scope.clone(),
        }
    }

    fn request(
        &self,
        keys: &RequesterKeys,
        job: &StatusCall,
        request: &RelayRequest,
    ) -> OpenedRelayRequest {
        let mut ctx = context(keys, &job.request_id().unwrap(), now());
        ctx.expires_at_ms = job.expires_at as u64 * 1000;
        let sealed = keys
            .seal_request(&self.owner.encryption_public_key, &ctx, request)
            .unwrap();
        self.vault
            .relay_open_request(&ctx, &sealed, now_ms(now()))
            .unwrap()
    }

    fn approved(&self, job: &StatusCall) -> OpenedRelayRequest {
        let opened = self.request(
            &self.keys,
            job,
            &http_request("api-bearer", "http.get", &job.scope.target),
        );
        allowed(&self.vault, &opened);
        opened
    }

    async fn run(
        &self,
        server: &Upstream,
        job: &StatusCall,
        request: &OpenedRelayRequest,
    ) -> crate::core::Result<Receipt> {
        let (_tx, rx) = watch::channel(Some(job.clone()));
        self.adapter(server)
            .execute(&self.vault, request, job, rx)
            .await
    }

    fn verify(&self, job: &StatusCall, receipt: &Receipt, expected: Outcome) {
        assert_eq!(receipt.status, expected);
        assert_eq!(receipt.job_id, job.job_id);
        let wire = serde_json::to_vec(&(
            "wispkey-local-result-v1",
            job.request_id().unwrap(),
            expected,
        ))
        .unwrap();
        let signature = decode_b64url(&receipt.signature, 64).unwrap();
        envelope::verify_signature(&self.owner.signing_public_key, &wire, &signature).unwrap();
        let json = serde_json::to_string(receipt).unwrap();
        assert_eq!(
            serde_json::to_value(receipt)
                .unwrap()
                .as_object()
                .unwrap()
                .len(),
            3
        );
        for canary in [
            SECRET,
            "upstream-private",
            "credential-hint",
            &job.grant_digest,
        ] {
            assert!(!json.contains(canary));
        }
    }
}

#[tokio::test]
async fn status_only_and_replay() {
    if !isolated("http::local::status_only_and_replay") {
        return;
    }
    let upstream = Upstream::respond(
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nX-Trace: credential-hint\r\n\r\n8\r\nupstream\r\n8\r\n-private\r\n0\r\n\r\n",
        std::time::Duration::ZERO);
    let mut f = Fixture::new(&upstream);
    for (response, expected) in [
        (None, Outcome::Succeeded),
        (
            Some(&b"HTTP/1.1 503 credential-hint\r\nConnection: close\r\n\r\nupstream-private"[..]),
            Outcome::Failed,
        ),
        (Some(&b""[..]), Outcome::OutcomeUnknown),
    ] {
        let other = response.map(|bytes| Upstream::respond(bytes, std::time::Duration::ZERO));
        let server = other.as_ref().unwrap_or(&upstream);
        f.scope.target = format!("https://{HOST}:{}/health", server.port);
        let job = f.job();
        let opened = f.approved(&job);
        let receipt = f.run(server, &job, &opened).await.unwrap();
        f.verify(&job, &receipt, expected);
        assert!(f.run(server, &job, &opened).await.is_err());
        let seen = server.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].starts_with("get /health "));
        assert!(seen[0].contains(&format!("authorization: bearer {SECRET}")));
    }
    f.scope.target = format!("https://{HOST}:{}/health", upstream.port);
    let job = f.job();
    let opened = f.approved(&job);
    f.ledger = RelayDeliveryLedger::new(now() + Duration::milliseconds(1));
    assert!(f.run(&upstream, &job, &opened).await.is_err());
    assert_eq!(upstream.seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn two_owners_clients_and_devices() {
    if !isolated("http::local::two_owners_clients_and_devices") {
        return;
    }
    let server = Upstream::start();
    let f = Fixture::new(&server);
    let job = f.job();
    let opened = f.approved(&job);
    let other_keys = RequesterKeys::generate().unwrap();
    let other_job = f.job();
    let other = f.request(&other_keys, &other_job, opened.request());
    f.vault
        .relay_pair(&other, "default", "second client")
        .unwrap();
    allowed(&f.vault, &other);
    assert!(f.run(&server, &other_job, &other).await.is_err());
    let (other_vault, owner, _) = fixture();
    let mut pin = job.scope.clone();
    assert!(
        LocalExecutor::bind(
            owner.clone(),
            f.pairing.clone(),
            pin.clone(),
            &f.policy,
            &f.ledger
        )
        .is_err()
    );
    pin.executor_id = owner.device_id.clone();
    let foreign = LocalExecutor::bind(owner, f.pairing.clone(), pin, &f.policy, &f.ledger).unwrap();
    let (_tx, rx) = watch::channel(Some(job.clone()));
    assert!(
        foreign
            .execute(&f.vault, &opened, &job, rx.clone())
            .await
            .is_err()
    );
    assert!(
        f.adapter(&server)
            .execute(&other_vault, &opened, &job, rx)
            .await
            .is_err()
    );
    assert!(server.seen.lock().unwrap().is_empty());
    let receipt = f.run(&server, &job, &opened).await.unwrap();
    f.verify(&job, &receipt, Outcome::Succeeded);
    let wrong = serde_json::to_vec(&(
        "wispkey-local-result-v1",
        other_job.request_id().unwrap(),
        receipt.status,
    ))
    .unwrap();
    assert!(
        envelope::verify_signature(
            &f.owner.signing_public_key,
            &wrong,
            &decode_b64url(&receipt.signature, 64).unwrap()
        )
        .is_err()
    );
}

#[tokio::test]
async fn stale_or_substituted_authority_never_sends() {
    if !isolated("http::local::stale_or_substituted_authority_never_sends") {
        return;
    }
    let server = Upstream::start();
    let mut f = Fixture::new(&server);
    let job = f.job();
    let opened = f.approved(&job);
    let changes: &[fn(&mut StatusCall)] = &[
        |c| c.version = 2,
        |c| c.operation = "update".into(),
        |c| c.scope.client.push('x'),
        |c| c.scope.tenant.push('x'),
        |c| c.scope.resource.push('x'),
        |c| c.scope.target = "https://example.invalid/health".into(),
        |c| c.scope.entry_digest = "bb".repeat(32),
        |c| c.scope.policy_revision += 1,
        |c| c.scope.credential = uuid::Uuid::new_v4().to_string(),
        |c| c.scope.ring = "critical".into(),
        |c| c.expires_at -= 120,
        |c| c.grant_digest = "ca".repeat(32),
    ];
    for change in changes {
        let mut modified = job.clone();
        change(&mut modified);
        assert!(f.run(&server, &modified, &opened).await.is_err());
    }
    let mut raw = serde_json::to_value(&job).unwrap();
    raw["arguments"] = serde_json::json!({"view": "all"});
    assert!(serde_json::from_value::<StatusCall>(raw).is_err());
    for (method, url) in [
        ("http.head", job.scope.target.as_str()),
        ("http.get", "https://example.invalid/health"),
    ] {
        let fresh = f.job();
        let mismatch = f.request(&f.keys, &fresh, &http_request("api-bearer", method, url));
        allowed(&f.vault, &mismatch);
        assert!(f.run(&server, &fresh, &mismatch).await.is_err());
    }
    let pending = f.job();
    let request = f.request(&f.keys, &pending, opened.request());
    f.vault.relay_authorize(&request, now()).unwrap();
    assert!(f.run(&server, &pending, &request).await.is_err());
    std::fs::remove_file(policies_path()).unwrap();
    assert!(f.run(&server, &job, &opened).await.is_err());
    save_policies(&PolicyConfig {
        policy: policy(None, &[HOST], true).policies().to_vec(),
    })
    .unwrap();
    assert!(f.run(&server, &job, &opened).await.is_err());
    save_policies(&PolicyConfig {
        policy: f.policy.policies().to_vec(),
    })
    .unwrap();
    f.vault
        .update_credential(UpdateCredentialRequest {
            name: "api-bearer",
            credential_type: CredentialType::BearerToken,
            value: "replacement",
            description: None,
            hosts: Some(HOST),
            tags: None,
            project: Some("default"),
        })
        .unwrap();
    assert!(f.run(&server, &job, &opened).await.is_err());
    f.scope.credential_revision = f
        .vault
        .get_credential("api-bearer")
        .unwrap()
        .updated_at
        .to_rfc3339();
    let fresh = f.job();
    let opened = f.approved(&fresh);
    f.vault.relay_revoke_pairing(&f.pairing.id).unwrap();
    assert!(f.run(&server, &fresh, &opened).await.is_err());
    assert!(
        f.vault
            .relay_pair(&opened, "default", "new pairing")
            .is_err()
    );
    f.keys = RequesterKeys::generate().unwrap();
    let intent = f.request(&f.keys, &f.job(), opened.request());
    f.pairing = f
        .vault
        .relay_pair(&intent, "default", "new pairing")
        .unwrap();
    let fresh = f.job();
    let opened = f.approved(&fresh);
    f.vault.lock().unwrap();
    assert!(f.run(&server, &fresh, &opened).await.is_err());
    assert!(server.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn cancellation_and_disconnect() {
    if !isolated("http::local::cancellation_and_disconnect") {
        return;
    }
    let server = Upstream::respond(
        b"HTTP/1.1 200 OK\r\n\r\n",
        std::time::Duration::from_secs(2),
    );
    let f = Fixture::new(&server);
    let adapter = f.adapter(&server);
    for before in [true, false] {
        let job = f.job();
        let opened = f.approved(&job);
        let (tx, rx) = watch::channel(Some(job.clone()));
        if before {
            tx.send(None).unwrap();
        }
        let cancel = async {
            if !before {
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    while server.seen.lock().unwrap().is_empty() {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
            }
            drop(tx);
        };
        let (result, ()) = tokio::join!(adapter.execute(&f.vault, &opened, &job, rx), cancel);
        f.verify(
            &job,
            &result.unwrap(),
            if before {
                Outcome::Cancelled
            } else {
                Outcome::OutcomeUnknown
            },
        );
        assert!(f.run(&server, &job, &opened).await.is_err());
        assert_eq!(server.seen.lock().unwrap().len(), usize::from(!before));
    }
}

#[cfg(feature = "experimental-device-access")]
#[tokio::test]
async fn permissions_at_dispatch() {
    if !isolated("http::local::permissions_at_dispatch") {
        return;
    }
    use super::super::access::{enroll, live, scope, selection};
    use crate::core::relay::access::Right;
    let server = Upstream::respond(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        std::time::Duration::ZERO,
    );
    let mut f = Fixture::new(&server);
    f.vault
        .relay_set_critical_passphrase(None, CRITICAL)
        .unwrap();
    let pin = scope(&f.owner);
    f.scope.tenant = pin.account.clone();
    f.scope.client = pin.client.clone();
    f.scope.policy_revision = pin.policy_revision;
    let (tx, s) = live(pin);
    let request = enroll(&s, &f.vault, &f.vault, &[Right::Use, Right::Request]);
    let grant = || {
        s.grant_device(
            &f.vault,
            &request,
            selection("api-bearer", &f.scope.target, &[Right::Use]),
            CRITICAL,
        )
        .unwrap()
    };
    let handle = grant();
    for step in ["send", "withdraw"] {
        let call = f.job();
        let opened = f.approved(&call);
        let proof = s
            .prove(&f.vault, &request, &handle, Right::Use, Some(&call))
            .unwrap();
        let mut changed = call.clone();
        changed.scope.target.push_str("/different");
        assert!(
            s.permit_use(&f.vault, &handle, &proof, &changed, None)
                .is_err()
        );
        let permit = s
            .permit_use(&f.vault, &handle, &proof, &call, None)
            .unwrap();
        assert!(
            s.permit_use(&f.vault, &handle, &proof, &call, None)
                .is_err()
        );
        if step == "withdraw" {
            s.withdraw(&f.vault, &handle).unwrap();
        }
        let (_job_tx, rx) = watch::channel(Some(call.clone()));
        let outcome = permit
            .execute(&f.adapter(&server), &f.vault, &opened, &call, rx)
            .await;
        assert_eq!(outcome.is_ok(), step == "send");
    }
    f.vault
        .set_access_ring("default", "api-bearer", AccessRing::Restricted, None)
        .unwrap();
    f.scope.ring = "restricted".into();
    f.scope.credential_revision = f
        .vault
        .get_credential_in_project("default", "api-bearer")
        .unwrap()
        .updated_at
        .to_rfc3339();
    let handle = s
        .grant_device(
            &f.vault,
            &request,
            selection("api-bearer", &f.scope.target, &[Right::Use]),
            CRITICAL,
        )
        .unwrap();
    for step in ["confirm", "offline"] {
        let call = f.job();
        let opened = f.approved(&call);
        let proof = s
            .prove(&f.vault, &request, &handle, Right::Use, Some(&call))
            .unwrap();
        assert!(
            s.permit_use(&f.vault, &handle, &proof, &call, None)
                .is_err()
        );
        assert!(
            s.permit_use(&f.vault, &handle, &proof, &call, Some("invalid"))
                .is_err()
        );
        let permit = s
            .permit_use(&f.vault, &handle, &proof, &call, Some(CRITICAL))
            .unwrap();
        if step == "offline" {
            tx.send(None).unwrap();
        }
        let (_job_tx, rx) = watch::channel(Some(call.clone()));
        let outcome = permit
            .execute(&f.adapter(&server), &f.vault, &opened, &call, rx)
            .await;
        assert_eq!(outcome.is_ok(), step == "confirm");
    }
    assert_eq!(server.seen.lock().unwrap().len(), 2);
}
