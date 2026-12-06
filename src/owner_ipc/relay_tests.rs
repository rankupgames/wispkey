use super::*;
use crate::cloud::relay::{RelayRequest as CloudRequest, RequestState};
use crate::core::AddCredentialRequest;
use crate::core::CredentialType;
use crate::core::relay::{RelayDevicePublic, RelayPairOutcome, RelayRequest, RequesterKeys};

const ACCOUNT: &str = "acct_synthetic";
const MASTER: &str = "synthetic-owner-master";
const CRITICAL: &str = "synthetic critical passphrase";
const FLAG: &str = "WISPKEY_OWNER_RELAY_CHILD";

/// Runs the named test in a child process with an isolated vault and session,
/// so the process-wide relay stage starts empty.
fn isolated(name: &str) -> bool {
    if std::env::var_os(FLAG).is_some() {
        return true;
    }
    let directory = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &format!("owner_ipc::relay::tests::{name}")])
        .env(FLAG, "1")
        .env(
            "WISPKEY_VAULT_PATH",
            directory.path().canonicalize().unwrap(),
        )
        .env("WISPKEY_PROTECTOR", "file")
        .env("WISPKEY_SESSION_TIMEOUT", "30")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

struct Fixture {
    vault: Vault,
    device: RelayDevicePublic,
    keys: RequesterKeys,
    binding: OwnerBinding,
}

fn fixture() -> Fixture {
    Vault::init(MASTER).unwrap();
    let mut vault = Vault::open().unwrap();
    vault.unlock(MASTER).unwrap();
    let device = vault.relay_device_ensure().unwrap();
    for (name, ring) in [
        ("routine-key", AccessRing::Routine),
        ("restricted-key", AccessRing::Restricted),
        ("critical-key", AccessRing::Critical),
    ] {
        vault
            .add_classified_credential(
                AddCredentialRequest::new(name, CredentialType::ApiKey, "synthetic-relay-secret")
                    .project(Some("default")),
                Some(ring),
            )
            .unwrap();
    }
    let keys = RequesterKeys::generate().unwrap();
    let fixture = Fixture {
        vault,
        device,
        keys,
        binding: OwnerBinding {
            origin: "https://relay.example.test".into(),
            account: ACCOUNT.into(),
            generation: 1,
        },
    };
    let first = fixture.delivered("pair-request-000001", "routine-key");
    let context = context(&fixture.keys, &first.request);
    let opened = fixture
        .vault
        .relay_open_request(
            &context,
            &URL_SAFE_NO_PAD.encode(&first.sealed_request),
            now_ms(),
        )
        .unwrap();
    fixture
        .vault
        .relay_pair(&opened, "default", "synthetic agent")
        .unwrap();
    fixture
}

fn context(keys: &RequesterKeys, request: &CloudRequest) -> RelayContext {
    RelayContext {
        account: ACCOUNT.into(),
        owner_generation: request.owner_generation,
        requester_signing_key: keys.signing_public_key().unwrap(),
        client_request_id: request.client_request_id.clone(),
        expires_at_ms: request.expires_at as u64,
    }
}

impl Fixture {
    fn delivered(&self, client_request_id: &str, credential: &str) -> DeliveredRequest {
        sealed_by(&self.keys, &self.device, client_request_id, credential)
    }

    fn stage(&self, delivered: &DeliveredRequest) -> Staging {
        stage_delivered(&self.vault, &self.binding, 1, delivered, Utc::now(), None)
    }
}

fn cloud_request(client_request_id: &str) -> CloudRequest {
    let now = now_ms() as i64;
    CloudRequest {
        id: uuid::Uuid::new_v4(),
        client_request_id: format!("{client_request_id}-synthetic"),
        owner_generation: 1,
        state: RequestState::Delivered,
        revision: 2,
        created_at: now,
        expires_at: now + 5 * 60 * 1000,
        delivered_at: Some(now),
        sealed_result: None,
    }
}

fn delivered_with(keys: &RequesterKeys, request: CloudRequest, sealed: &str) -> DeliveredRequest {
    let signing_key: [u8; 32] = URL_SAFE_NO_PAD
        .decode(keys.signing_public_key().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    DeliveredRequest {
        request,
        requester_public_key: signing_key,
        sealed_request: URL_SAFE_NO_PAD.decode(sealed).unwrap(),
        enrollment_project: None,
    }
}

fn sealed_by(
    keys: &RequesterKeys,
    device: &RelayDevicePublic,
    client_request_id: &str,
    credential: &str,
) -> DeliveredRequest {
    let request = cloud_request(client_request_id);
    let sealed = keys
        .seal_request(
            &device.encryption_public_key,
            &context(keys, &request),
            &RelayRequest {
                project: "default".into(),
                credential: credential.into(),
                action: "http.get".into(),
                target: "https://api.example.test/v1".into(),
            },
        )
        .unwrap();
    delivered_with(keys, request, &sealed)
}

fn failed_without_result(staging: Staging) {
    match staging {
        Staging::Complete(completion) => {
            assert_eq!(completion.outcome, Outcome::Failed);
            assert!(completion.sealed.is_none());
        }
        _ => panic!("expected a failed completion"),
    }
}

fn bound_stage(fixture: &Fixture) -> MutexGuard<'static, Stage> {
    let mut stage = stage().unwrap();
    stage.owner = Some(fixture.binding.clone());
    stage
}

#[test]
fn connector_health_check_binds_owner_action_and_requires_one_approval() {
    if !isolated("connector_health_check_binds_owner_action_and_requires_one_approval") {
        return;
    }
    let fixture = fixture();
    let keys = RequesterKeys::generate().unwrap();
    let request = cloud_request("connector-pair");
    let intent = keys
        .seal_pair_intent(
            &fixture.device,
            &fixture.binding.origin,
            &context(&keys, &request),
            "default",
            "synthetic Devin",
        )
        .unwrap();
    let mut delivered = delivered_with(&keys, request, intent.sealed());
    let id = delivered.request.id;
    {
        let mut stage = bound_stage(&fixture);
        apply_staging(&mut stage, id, fixture.stage(&delivered));
    }
    assert!(
        decide_approval(&json!({"id": id.to_string(), "decision": "allow_connector"})).is_err()
    );
    stage().unwrap().pairings.remove(&id.to_string());
    delivered.enrollment_project = Some("default".into());
    apply_staging(&mut bound_stage(&fixture), id, fixture.stage(&delivered));
    decide_approval(&json!({"id": id.to_string(), "decision": "allow_connector"})).unwrap();
    let key = keys.signing_public_key().unwrap();
    assert!(
        fixture
            .vault
            .relay_pairings()
            .unwrap()
            .iter()
            .any(|pairing| { pairing.requester_signing_key == key && pairing.connector })
    );
    failed_without_result(fixture.stage(&sealed_by(
        &keys,
        &fixture.device,
        "connector-raw-http",
        "routine-key",
    )));

    let credential = fixture
        .vault
        .add_classified_credential(
            AddCredentialRequest::new(
                "health-key",
                CredentialType::BearerToken,
                "synthetic-health-secret",
            )
            .project(Some("default"))
            .hosts(Some("api.example.test")),
            Some(AccessRing::Routine),
        )
        .unwrap();
    let catalog = format!(
        r#"version = 2
[[operation]]
id = "fixture-health"
kind = "https-health-check"
project_id = "default"
credential_id = "{}"
requester_principal = "relay:{}"
environment_id = "fixture"
target_id = "fixture-service"
expires_at = "2099-01-01T00:00:00Z"
max_grant_seconds = 60
max_runtime_seconds = 10
connect_timeout_seconds = 5
max_concurrency = 1
[operation.health_check]
method = "HEAD"
url = "https://api.example.test/health"
"#,
        credential.id, key
    );
    let path = crate::operations::runtime::catalog_path();
    crate::secure_files::write_private(&path, catalog.as_bytes()).unwrap();
    let make_check = |request_id: &str, selector: &str| {
        let request = cloud_request(request_id);
        let sealed = keys
            .seal_request(
                &fixture.device.encryption_public_key,
                &context(&keys, &request),
                &RelayRequest {
                    project: "default".into(),
                    credential: crate::core::relay::HEALTH_CHECK_CREDENTIAL.into(),
                    action: crate::core::relay::HEALTH_CHECK_ACTION.into(),
                    target: selector.into(),
                },
            )
            .unwrap();
        let mut delivered = delivered_with(&keys, request, &sealed);
        delivered.enrollment_project = Some("default".into());
        delivered
    };
    failed_without_result(fixture.stage(&make_check("connector-unknown", "other-health")));
    let ledger = RelayDeliveryLedger::new(Utc::now());
    let prepare = |staged: &Staged| {
        prepare_relay_http(
            &fixture.vault,
            &ledger,
            &PolicyEngine::load(),
            &staged.opened,
            Utc::now(),
            None,
        )
    };
    let health = make_check("connector-health", "fixture-health");
    let Staging::Approval(staged) = fixture.stage(&health) else {
        panic!("a routine connector check must require approval");
    };
    assert!(prepare(&staged).is_err());
    let id = staged.request_id.to_string();
    bound_stage(&fixture).approvals.insert(id.clone(), *staged);
    let listed = list_approvals().unwrap();
    assert_eq!(listed["approvals"][0]["action"], "fixture-health");
    assert_eq!(
        listed["approvals"][0]["destination"],
        "HEAD https://api.example.test/health"
    );
    assert!(decide_approval(&json!({"id": id, "decision": "allow_24h"})).is_err());
    std::fs::write(&path, catalog.replace("/health", "/changed")).unwrap();
    assert!(decide_approval(&json!({"id": id, "decision": "allow"})).is_err());
    std::fs::write(&path, &catalog).unwrap();
    decide_approval(&json!({"id": id, "decision": "allow"})).unwrap();
    let staged = stage().unwrap().releases.pop_front().unwrap();
    std::fs::write(&path, catalog.replace("HEAD", "GET")).unwrap();
    assert!(prepare(&staged).is_err());
    std::fs::write(&path, &catalog).unwrap();
    let prepared = prepare(&staged).unwrap();
    assert_eq!(prepared.url.as_str(), "https://api.example.test/health");
    assert_eq!(prepared.method.as_str(), "HEAD");
    assert!(prepare(&staged).is_err());

    let revocable = make_check("connector-revoked", "fixture-health");
    let Staging::Approval(staged) = fixture.stage(&revocable) else {
        panic!("a new request must require a new approval");
    };
    let id = staged.request_id.to_string();
    bound_stage(&fixture).approvals.insert(id.clone(), *staged);
    decide_approval(&json!({"id": id, "decision": "allow"})).unwrap();
    let staged = stage().unwrap().releases.pop_front().unwrap();
    fixture.vault.relay_revoke_connector(&key).unwrap();
    assert!(prepare(&staged).is_err());
}

#[test]
fn named_operation_requires_one_decision_for_the_pinned_target() {
    if !isolated("named_operation_requires_one_decision_for_the_pinned_target") {
        return;
    }
    let fixture = fixture();
    let request = cloud_request("operation-000001");
    let sealed = fixture
        .keys
        .seal_request(
            &fixture.device.encryption_public_key,
            &context(&fixture.keys, &request),
            &RelayRequest {
                project: "default".into(),
                credential: "restricted-key".into(),
                action: crate::core::relay::SSH_OPERATION_ACTION.into(),
                target: "fixture-start".into(),
            },
        )
        .unwrap();
    let delivered = delivered_with(&fixture.keys, request, &sealed);
    failed_without_result(fixture.stage(&delivered));
    let credential = fixture
        .vault
        .get_credential_in_project("default", "restricted-key")
        .unwrap();
    let catalog = format!(
        r#"version = 2
[[operation]]
id = "fixture-start"
kind = "ssh-helper"
project_id = "default"
credential_id = "{}"
requester_principal = "relay:{}"
environment_id = "fixture"
target_id = "fixture-host"
expires_at = "2099-01-01T00:00:00Z"
max_grant_seconds = 60
max_runtime_seconds = 30
connect_timeout_seconds = 10
max_concurrency = 1
[operation.ssh]
address = "192.0.2.1"
port = 22
account = "fixture"
host_key_algorithm = "ssh-ed25519"
host_key_sha256 = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
helper_path = "/fixture/helper"
identity_file = "/fixture/identity"
"#,
        credential.id,
        fixture.keys.signing_public_key().unwrap()
    );
    let path = crate::operations::runtime::catalog_path();
    crate::secure_files::write_private(&path, catalog.as_bytes()).unwrap();
    let opened = fixture
        .vault
        .relay_open_request(
            &context(&fixture.keys, &delivered.request),
            &sealed,
            now_ms(),
        )
        .unwrap();
    let view = fixture.vault.relay_inspect(&opened, Utc::now()).unwrap();
    operation_relay::ApprovedTarget::load(&fixture.vault, &view).unwrap();
    let Staging::Approval(staged) = fixture.stage(&delivered) else {
        panic!("the paired operation must require a one-time decision");
    };
    let id = staged.request_id.to_string();
    let ledger = RelayDeliveryLedger::new(Utc::now());
    let target = staged.operation.as_ref().unwrap();
    assert!(
        fixture
            .vault
            .relay_prepare_ssh_operation(&staged.opened, &ledger, target, Utc::now())
            .is_err()
    );
    bound_stage(&fixture).approvals.insert(id.clone(), *staged);
    assert!(decide_approval(&json!({"id": id, "decision": "allow_24h"})).is_err());
    std::fs::write(&path, catalog.replace("192.0.2.1", "192.0.2.2")).unwrap();
    assert!(decide_approval(&json!({"id": id, "decision": "allow"})).is_err());
    std::fs::write(&path, catalog).unwrap();
    decide_approval(&json!({"id": id, "decision": "allow"})).unwrap();
    let staged = stage().unwrap().releases.pop_front().unwrap();
    let target = staged.operation.as_ref().unwrap();
    let secret = fixture
        .vault
        .relay_prepare_ssh_operation(&staged.opened, &ledger, target, Utc::now())
        .unwrap();
    assert!(secret.as_slice() == b"synthetic-relay-secret");
    assert!(
        fixture
            .vault
            .relay_prepare_ssh_operation(&staged.opened, &ledger, target, Utc::now())
            .is_err()
    );
}

#[test]
fn queued_release_checks_the_latest_policy() {
    if !isolated("queued_release_checks_the_latest_policy") {
        return;
    }
    let fixture = fixture();
    fixture
        .vault
        .add_classified_credential(
            AddCredentialRequest::new("http-key", CredentialType::BearerToken, "synthetic-bearer")
                .hosts(Some("api.example.test"))
                .project(Some("default")),
            Some(AccessRing::Routine),
        )
        .unwrap();
    let path = crate::policy::policies_path();
    let rate_policy = "[[policy]]\nname = 'rate'\ncredential = 'rate-key'\nrate_limit = '1/hour'\n";
    std::fs::write(&path, rate_policy).unwrap();
    let mut policy = PolicyEngine::load();
    assert!(
        policy
            .evaluate("http-key", None, "api.example.test", "/v1", "GET")
            .is_none()
    );
    assert!(
        policy
            .evaluate("rate-key", None, "api.example.test", "/v1", "GET")
            .is_none()
    );

    let ledger = RelayDeliveryLedger::new(Utc::now());
    let epoch = bound_stage(&fixture).epoch;
    let deny_policy =
        format!("[[policy]]\nname = 'deny'\ncredential = 'http-key'\ndeny = true\n\n{rate_policy}");
    let http = relay_http_client_builder()
        .resolve("api.example.test", "127.0.0.1:443".parse().unwrap())
        .build()
        .unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for (id, content) in [
        ("http-empty", ""),
        ("http-whitespace", " \t\r\n"),
        ("http-saved", deny_policy.as_str()),
    ] {
        let Staging::Release(staged) = fixture.stage(&fixture.delivered(id, "http-key")) else {
            panic!("expected queued release");
        };
        std::fs::write(&path, content).unwrap();
        let outcome = runtime
            .block_on(execute_release(
                &staged,
                epoch,
                &ledger,
                &mut policy,
                Some(&http),
            ))
            .expect("policy must deny before sending");
        assert_eq!(outcome.outcome, Outcome::Failed);
        assert!(outcome.sealed.is_none());
        assert!(
            policy
                .evaluate("http-key", None, "api.example.test", "/v1", "GET")
                .is_some()
        );
    }
    assert!(
        policy
            .evaluate("rate-key", None, "api.example.test", "/v1", "GET")
            .is_some()
    );
}

#[test]
fn delivered_requests_prompt_or_queue_by_tier() {
    if !isolated("delivered_requests_prompt_or_queue_by_tier") {
        return;
    }
    let fixture = fixture();
    assert!(matches!(
        fixture.stage(&fixture.delivered("routine-000001", "routine-key")),
        Staging::Release(staged) if staged.ring == AccessRing::Routine
    ));
    assert!(matches!(
        fixture.stage(&fixture.delivered("restricted-0001", "restricted-key")),
        Staging::Release(staged) if staged.ring == AccessRing::Restricted
    ));
    match fixture.stage(&fixture.delivered("critical-000001", "critical-key")) {
        Staging::Approval(staged) => {
            assert_eq!(staged.ring, AccessRing::Critical);
            assert_eq!(staged.agent, "synthetic agent");
        }
        _ => panic!("expected an owner prompt for critical credential"),
    }
    match fixture.stage(&fixture.delivered("unknown-0000001", "missing-key")) {
        Staging::Unavailable(entry, completion) => {
            assert_eq!(entry.reason, "unknown_credential");
            assert_eq!(completion.outcome, Outcome::Failed);
        }
        _ => panic!("expected unknown credential metadata"),
    }
    // A requester that never paired cannot prompt the owner.
    let stranger = RequesterKeys::generate().unwrap();
    failed_without_result(fixture.stage(&sealed_by(
        &stranger,
        &fixture.device,
        "stranger-000001",
        "restricted-key",
    )));
    // Tampered ciphertext fails closed.
    let mut tampered = fixture.delivered("tampered-000001", "restricted-key");
    let last = tampered.sealed_request.len() - 1;
    tampered.sealed_request[last] ^= 1;
    failed_without_result(fixture.stage(&tampered));
    // Another owner generation is not ours to answer.
    let mut other = fixture.delivered("othergen-000001", "restricted-key");
    other.request.owner_generation = 2;
    assert!(matches!(fixture.stage(&other), Staging::Ignore));
}

#[test]
fn daily_approval_admits_pending_relay_requests() {
    if !isolated("daily_approval_admits_pending_relay_requests") {
        return;
    }
    let fixture = fixture();
    fixture
        .vault
        .relay_set_critical_passphrase(None, CRITICAL)
        .unwrap();
    let next_critical = fixture.delivered("daily-other-critical", "critical-key");
    let critical = fixture.delivered("daily-critical", "critical-key");
    {
        let mut stage = bound_stage(&fixture);
        for delivered in [&next_critical, &critical] {
            let staging = fixture.stage(delivered);
            assert!(matches!(staging, Staging::Approval(_)));
            apply_staging(&mut stage, delivered.request.id, staging);
        }
    }
    let request = json!({
        "id": critical.request.id.hyphenated().to_string(),
        "decision": "allow_24h",
        "approval_passphrase": CRITICAL,
    });
    assert_eq!(decide_approval(&request).unwrap()["accepted"], true);
    {
        let stage = stage().unwrap();
        assert!(stage.approvals.is_empty());
        assert_eq!(stage.releases.len(), 2);
        let (day, deadline) = active_approval_day(&fixture.vault, &stage, Utc::now())
            .unwrap()
            .unwrap();
        let (issued_at, _) = Vault::session_metadata().unwrap();
        assert_eq!(deadline, issued_at + chrono::Duration::minutes(30));
        assert_eq!(
            day.effective_deadline(Vault::session_deadline(issued_at, 0).unwrap()),
            day.effective_deadline(None)
        );
        let later = fixture.delivered("daily-next-critical", "critical-key");
        assert!(matches!(
            stage_delivered(
                &fixture.vault,
                &fixture.binding,
                1,
                &later,
                Utc::now(),
                Some(day)
            ),
            Staging::Release(_),
        ));
    }
    let pending = fixture.delivered("daily-session-refresh", "critical-key");
    let mut vault = Vault::open_with_session().unwrap();
    vault.restore_or_refresh_session(Some(0)).unwrap();
    {
        let mut stage = stage().unwrap();
        let staging = fixture.stage(&pending);
        assert!(matches!(staging, Staging::Approval(_)));
        apply_staging(&mut stage, pending.request.id, staging);
        assert!(
            active_approval_day(&vault, &stage, Utc::now())
                .unwrap()
                .is_none()
        );
        release_daily_pending(&vault, &mut stage, Utc::now());
        assert_eq!(stage.approvals.len(), 1);
        assert_eq!(stage.releases.len(), 2);
    }
    clear_relay();
    assert!(stage().unwrap().approval_day.is_none());
}

#[test]
fn approvals_queue_once_and_deny_seals() {
    if !isolated("approvals_queue_once_and_deny_seals") {
        return;
    }
    let fixture = fixture();
    let error = owner_sign_in().unwrap_err();
    assert_eq!(error["code"], "invalid_input");
    fixture
        .vault
        .relay_set_critical_passphrase(None, CRITICAL)
        .unwrap();
    let denied = fixture.delivered("critical-denied", "critical-key");
    let critical = fixture.delivered("critical-000001", "critical-key");
    let denied_id = denied.request.id.hyphenated().to_string();
    let critical_id = critical.request.id.hyphenated().to_string();
    {
        let mut stage = bound_stage(&fixture);
        for delivered in [&denied, &critical] {
            let staging = fixture.stage(delivered);
            apply_staging(&mut stage, delivered.request.id, staging);
        }
        assert_eq!(stage.approvals.len(), 2);
    }
    let listed = list_approvals().unwrap();
    assert_eq!(listed["approvals"].as_array().unwrap().len(), 2);
    assert!(!listed.to_string().contains("synthetic-relay-secret"));

    let error = decide_approval(&json!({
        "id": critical_id, "decision": "allow", "approval_passphrase": "wrong synthetic phrase",
    }))
    .unwrap_err();
    assert_eq!(error["code"], "rejected");
    let error = decide_approval(&json!({ "id": critical_id, "decision": "allow" })).unwrap_err();
    assert_eq!(error["code"], "invalid_input");
    let error =
        decide_approval(&json!({ "id": critical_id, "decision": "allow_24h" })).unwrap_err();
    assert_eq!(error["code"], "invalid_input");
    {
        let stage = stage().unwrap();
        assert_eq!(stage.approvals.len(), 2);
        assert!(stage.completions.is_empty());
        let staged = &stage.approvals[&denied_id];
        assert_eq!(
            fixture
                .vault
                .relay_inspect(&staged.opened, Utc::now())
                .unwrap()
                .status,
            RelayRequestStatus::Pending
        );
    }

    let accepted = decide_approval(&json!({ "id": denied_id, "decision": "deny" })).unwrap();
    assert_eq!(accepted["accepted"], true);
    {
        let decided = stage().unwrap();
        assert!(!decided.approvals.contains_key(&denied_id));
        let completion = decided.completions.front().unwrap();
        assert_eq!(completion.outcome, Outcome::Denied);
        assert_eq!(completion.revision, 2);
        assert!(
            completion
                .sealed
                .as_ref()
                .is_some_and(|sealed| !sealed.is_empty())
        );
    }
    let error = decide_approval(&json!({ "id": denied_id, "decision": "deny" })).unwrap_err();
    assert_eq!(error["code"], "not_found");

    let allow = json!({ "id": critical_id, "decision": "allow", "approval_passphrase": CRITICAL });
    assert_eq!(decide_approval(&allow).unwrap()["accepted"], true);
    assert_eq!(decide_approval(&allow).unwrap_err()["code"], "not_found");
    assert_eq!(stage().unwrap().releases.len(), 1);
}

#[test]
fn changed_binding_lock_and_expiry_drop_staged_requests() {
    if !isolated("changed_binding_lock_and_expiry_drop_staged_requests") {
        return;
    }
    let fixture = fixture();
    let delivered = fixture.delivered("critical-000001", "critical-key");
    let id = delivered.request.id.hyphenated().to_string();
    {
        let mut stage = bound_stage(&fixture);
        let staging = fixture.stage(&delivered);
        apply_staging(&mut stage, delivered.request.id, staging);
        stage.owner = Some(OwnerBinding {
            account: "acct_different".into(),
            ..fixture.binding.clone()
        });
    }
    let error = decide_approval(&json!({ "id": id, "decision": "deny" })).unwrap_err();
    assert_eq!(error["code"], "unavailable");

    {
        let mut stage = stage().unwrap();
        expire_staged(&mut stage, u64::MAX);
        assert!(stage.approvals.is_empty());
        assert_eq!(stage.unavailable[&id].reason, "expired");
    }
    assert_eq!(
        remove_unavailable(&json!({ "id": id })).unwrap()["accepted"],
        true
    );

    let epoch = stage().unwrap().epoch;
    {
        let mut stage = bound_stage(&fixture);
        let staging = fixture.stage(&delivered);
        apply_staging(&mut stage, delivered.request.id, staging);
    }
    clear_relay();
    {
        let cleared = stage().unwrap();
        assert!(cleared.owner.is_none() && cleared.approvals.is_empty());
        assert_ne!(cleared.epoch, epoch);
    }
    // A sign-in finished after the clear must not restore the old binding.
    let (issued_at, _) = Vault::session_metadata().unwrap();
    assert_eq!(
        ensure_current_session(epoch, issued_at),
        Err("session_changed")
    );
    finish_sign_in(
        epoch,
        Ok(SignInOutcome::Owner {
            binding: fixture.binding.clone(),
            releases_paused: false,
        }),
    );
    assert!(stage().unwrap().owner.is_none());
}

#[test]
fn replacement_requires_exact_intent_and_local_passphrase() {
    if !isolated("replacement_requires_exact_intent_and_local_passphrase") {
        return;
    }
    let fixture = fixture();
    fixture
        .vault
        .relay_set_critical_passphrase(None, CRITICAL)
        .unwrap();
    let previous = RequesterKeys::generate().unwrap();
    let old_owner = crate::cloud::relay::Owner {
        generation: fixture.binding.generation,
        device_id: "synthetic-old-owner".into(),
        signing_public_key: previous.signing_public_key_bytes().unwrap(),
        encryption_public_key: URL_SAFE_NO_PAD
            .decode(previous.reply_public_key().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        presence: crate::cloud::relay::OwnerPresence::Unlocked,
        claimed_at: 1,
        last_seen_at: None,
    };
    let client = RelayClient::with_client(
        reqwest::Client::new(),
        fixture.binding.origin.clone(),
        ACCOUNT.into(),
        Zeroizing::new("synthetic-token".into()),
    );
    let (issued_at, _) = Vault::session_metadata().unwrap();
    let replacement =
        Arc::new(ReplacementTransfer::stage(client, ACCOUNT.into(), old_owner, issued_at).unwrap());
    let epoch = stage().unwrap().epoch;
    let id = replacement.context().client_request_id.clone();
    let preview = replacement.preview();
    assert_eq!(preview["device"], fixture.device.device_id);
    assert_eq!(preview["code"].as_str().unwrap().len(), 16);
    finish_sign_in(epoch, Ok(SignInOutcome::Replacement(replacement)));
    let (sender, mut receiver) = mpsc::channel(1);
    *JOBS.lock().unwrap() = Some(sender);

    let params = |id: &str, password| json!({"id": id, "approval_passphrase": password});
    assert_eq!(
        prepare_transfer(&params("other", CRITICAL)).unwrap_err()["code"],
        "not_found"
    );
    assert_eq!(
        prepare_transfer(&params(&id, "wrong synthetic phrase")).unwrap_err()["code"],
        "rejected"
    );
    assert!(receiver.try_recv().is_err());
    assert_eq!(
        prepare_transfer(&params(&id, CRITICAL)).unwrap()["accepted"],
        true
    );
    let Job::Transfer {
        epoch: submitted_epoch,
        replacement,
        sealed,
    } = receiver.try_recv().unwrap()
    else {
        panic!("expected a single transfer intent");
    };
    assert_eq!(submitted_epoch, epoch);
    assert_eq!(replacement.context().client_request_id, id);
    assert_eq!(
        URL_SAFE_NO_PAD.decode(sealed).unwrap()[1],
        TRANSFER_ENVELOPE_KIND
    );
    assert_eq!(
        prepare_transfer(&params(&id, CRITICAL)).unwrap_err()["code"],
        "busy"
    );
    clear_relay();
    finish_replacement(epoch, Ok(fixture.binding));
    assert!(stage().unwrap().owner.is_none());
}

#[test]
fn transfer_fence_survives_a_lock_for_the_same_owner_binding() {
    if !isolated("transfer_fence_survives_a_lock_for_the_same_owner_binding") {
        return;
    }
    let fixture = fixture();
    fence_releases(&mut bound_stage(&fixture));
    assert!(stage().unwrap().releases_fenced());
    clear_relay();
    let epoch = stage().unwrap().epoch;
    finish_sign_in(
        epoch,
        Ok(SignInOutcome::Owner {
            binding: fixture.binding.clone(),
            releases_paused: false,
        }),
    );
    assert!(stage().unwrap().releases_fenced());

    *stage().unwrap() = Stage::default();
    finish_sign_in(
        0,
        Ok(SignInOutcome::Owner {
            binding: fixture.binding,
            releases_paused: true,
        }),
    );
    assert!(stage().unwrap().releases_fenced());
}

#[test]
fn device_pairing_stages_code_and_seals_owner_decision() {
    if !isolated("device_pairing_stages_code_and_seals_owner_decision") {
        return;
    }
    let fixture = fixture();
    let mut intents = Vec::new();
    let mut ids = Vec::new();
    {
        let mut stage = bound_stage(&fixture);
        for client_request_id in ["pair-device-0001", "pair-device-0002"] {
            let keys = RequesterKeys::generate().unwrap();
            let request = cloud_request(client_request_id);
            let intent = keys
                .seal_pair_intent(
                    &fixture.device,
                    &fixture.binding.origin,
                    &context(&keys, &request),
                    "default",
                    "synthetic laptop",
                )
                .unwrap();
            let mut delivered = delivered_with(&keys, request, intent.sealed());
            if client_request_id == "pair-device-0001" {
                delivered.enrollment_project = Some("different-project".into());
                failed_without_result(fixture.stage(&delivered));
                delivered.enrollment_project = Some("default".into());
            }
            let staging = fixture.stage(&delivered);
            assert!(matches!(staging, Staging::Pairing(_)));
            apply_staging(&mut stage, delivered.request.id, staging);
            // Ordinary requests from an unpaired requester never pair or prompt.
            failed_without_result(fixture.stage(&sealed_by(
                &keys,
                &fixture.device,
                "unpaired-000001",
                "routine-key",
            )));
            ids.push(delivered.request.id.hyphenated().to_string());
            intents.push((keys, intent));
        }
        assert_eq!(stage.pairings.len(), 2);
    }
    let listed = list_approvals().unwrap();
    let devices: Vec<&Value> = listed["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["tier"] == "device")
        .collect();
    assert_eq!(devices.len(), 2);
    for (index, (id, (_, intent))) in ids.iter().zip(&intents).enumerate() {
        let item = devices.iter().find(|item| item["id"] == *id).unwrap();
        assert_eq!(item["code"], intent.comparison_code());
        assert_eq!(item["headless"], index == 0);
        if index == 0 {
            assert_eq!(item["device"], "synthetic laptop");
            assert_eq!(item["project"], "default");
        } else {
            assert_eq!(item["device"], "synthetic laptop · default");
        }
    }

    let error = decide_approval(&json!({ "id": ids[0], "decision": "allow_24h" })).unwrap_err();
    assert_eq!(error["code"], "invalid_input");
    assert!(fixture.vault.relay_pairings().unwrap().len() == 1);

    for (index, (decision, outcome, result)) in [
        ("allow", Outcome::Released, RelayPairOutcome::Paired),
        ("deny", Outcome::Denied, RelayPairOutcome::Denied),
    ]
    .into_iter()
    .enumerate()
    {
        let accepted = decide_approval(&json!({ "id": ids[index], "decision": decision })).unwrap();
        assert_eq!(accepted["accepted"], true);
        let stage = stage().unwrap();
        assert!(!stage.pairings.contains_key(&ids[index]));
        let completion = stage.completions.back().unwrap();
        assert_eq!(completion.outcome, outcome);
        assert_eq!(
            completion.enrollment_project.as_deref(),
            (index == 0).then_some("default")
        );
        let sealed = URL_SAFE_NO_PAD.encode(completion.sealed.as_ref().unwrap());
        let (keys, intent) = &intents[index];
        assert_eq!(keys.open_pair_result(intent, &sealed).unwrap(), result);
    }
    assert_eq!(fixture.vault.relay_pairings().unwrap().len(), 2);
    let error = decide_approval(&json!({ "id": ids[0], "decision": "allow" })).unwrap_err();
    assert_eq!(error["code"], "not_found");
    // The newly paired requester now reaches routine credentials.
    assert!(matches!(
        fixture.stage(&sealed_by(
            &intents[0].0,
            &fixture.device,
            "paired-0000001",
            "routine-key",
        )),
        Staging::Release(_)
    ));
}
