use super::*;
use crate::cloud::relay::{RelayRequest as CloudRequest, RequestState};
use crate::core::AddCredentialRequest;
use crate::core::CredentialType;
use crate::core::relay::{
    CriticalConfirmation, RelayDevicePublic, RelayPairOutcome, RelayRequest, RequesterKeys,
};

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
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    if name.starts_with("loopback_") {
        // Nothing listens there, so a send that used this proxy would fail.
        for variable in ["HTTP_PROXY", "http_proxy", "ALL_PROXY"] {
            command.env(variable, "http://127.0.0.1:1");
        }
        command.env_remove("NO_PROXY").env_remove("no_proxy");
    }
    let output = command
        .args([
            "--exact",
            &format!("modules::owner_ipc::relay::tests::{name}"),
        ])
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
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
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
        stage_delivered(&self.vault, &self.binding, 1, delivered, Utc::now())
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

/// Approves a staged noncritical request as the owner does.
fn approved(fixture: &Fixture, staging: Staging) -> Staged {
    let Staging::Approval(staged) = staging else {
        panic!("every credential use must wait for the owner");
    };
    let id = staged.request_id.to_string();
    let mut stage_guard = bound_stage(fixture);
    stage_guard.approvals.insert(id.clone(), *staged);
    drop(stage_guard);
    decide_approval(&json!({"id": id, "decision": "allow"})).unwrap();
    stage().unwrap().releases.pop_front().unwrap()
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

#[tokio::test]
async fn named_operation_requires_one_decision_for_the_pinned_target() {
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
    let server =
        crate::operations::ssh::tests::spawn_success_fixture(b"synthetic-relay-secret".to_vec())
            .await;
    let target = server.target.clone();
    #[cfg(windows)]
    let target = {
        let mut target = target;
        target.identity_file = target
            .identity_file
            .map(|path| path.trim_start_matches(r"\\?\").replace('\\', "/"));
        target
    };
    let mut catalog = json!({
        "version": 2,
        "operation": [{
            "id": "fixture-start", "kind": "ssh-helper", "project_id": "default",
            "credential_id": credential.id,
            "requester_principal": format!("relay:{}", fixture.keys.signing_public_key().unwrap()),
            "environment_id": "fixture", "target_id": "fixture-host",
            "expires_at": "2099-01-01T00:00:00Z", "max_grant_seconds": 60,
            "max_runtime_seconds": 30, "connect_timeout_seconds": 10, "max_concurrency": 1,
            "ssh": target
        }]
    });
    let original_catalog = toml::to_string(&catalog).unwrap();
    let path = crate::operations::runtime::catalog_path();
    crate::secure_files::write_private(&path, original_catalog.as_bytes()).unwrap();
    let lookup = cloud_request("references-000001");
    let ctx = context(&fixture.keys, &lookup);
    let ciphertext = fixture
        .keys
        .seal_request(
            &fixture.device.encryption_public_key,
            &ctx,
            &RelayRequest::references("default".into(), None),
        )
        .unwrap();
    let mut lookup = delivered_with(&fixture.keys, lookup, &ciphertext);
    lookup.enrollment_project = Some("other".into());
    failed_without_result(fixture.stage(&lookup));
    lookup.enrollment_project = Some("default".into());
    let Staging::Complete(reply) = fixture.stage(&lookup) else {
        panic!("lookup should complete without a release")
    };
    let result = fixture
        .keys
        .open_result(
            &fixture.device.signing_public_key,
            &ctx,
            &URL_SAFE_NO_PAD.encode(reply.sealed.unwrap()),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(result.body().unwrap()).unwrap(),
        json!({
            "project":"default","credentials":[],"operations":[{"credential":"restricted-key","operation":"fixture-start"}]
        })
    );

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
    let epoch = {
        let mut stage = bound_stage(&fixture);
        stage.approvals.insert(id.clone(), *staged);
        stage.epoch
    };
    assert!(decide_approval(&json!({"id": id, "decision": "allow_24h"})).is_err());
    catalog["operation"][0]["target_id"] = json!("different-fixture-host");
    std::fs::write(&path, toml::to_string(&catalog).unwrap()).unwrap();
    assert!(decide_approval(&json!({"id": id, "decision": "allow"})).is_err());
    assert_eq!(server.received.load(std::sync::atomic::Ordering::SeqCst), 0);
    std::fs::write(&path, original_catalog).unwrap();
    decide_approval(&json!({"id": id, "decision": "allow"})).unwrap();
    let staged = stage().unwrap().releases.pop_front().unwrap();
    let completion = execute_release(
        &staged,
        epoch,
        &ledger,
        &mut PolicyEngine::load(),
        None,
        None,
    )
    .await
    .expect("one approved SSH completion");
    assert_eq!(completion.outcome, Outcome::Released);
    let sealed = URL_SAFE_NO_PAD.encode(completion.sealed.as_deref().expect("signed completion"));
    let result = fixture
        .keys
        .open_result(
            &fixture.device.signing_public_key,
            staged.opened.context(),
            &sealed,
        )
        .unwrap();
    assert_eq!(result.outcome(), RelayOutcome::Allowed);
    assert_eq!(result.body(), Some(operation_relay::SUCCESS_BODY));
    let path = format!("fixture-start/{id}");
    let mut events: Vec<_> =
        crate::audit::query_combined_log_range(Some(fixture.vault.db()), None, None, None)
            .into_iter()
            .filter(|entry| entry.target_path.as_deref() == Some(&path))
            .collect();
    // The first stage ran before the catalog existed.
    let refusal = events.remove(0);
    assert_eq!(refusal.event_type, "RelaySshFailed");
    assert_eq!(
        refusal.deny_reason.as_deref(),
        Some("operation catalog is missing")
    );
    assert_eq!(
        events
            .iter()
            .map(|entry| entry.event_type.as_str())
            .collect::<Vec<_>>(),
        [
            "RelaySshRequested",
            "RelaySshApproved",
            "RelaySshStarted",
            "RelaySshRevalidated",
            "RelaySshConnecting",
            "RelaySshHostVerified",
            "RelaySshIdentityLoaded",
            "RelaySshAuthenticated",
            "RelaySshChannelOpened",
            "RelaySshHelperStarting",
            "RelaySshHelloSent",
            "RelaySshHelperReady",
            "RelaySshCredentialsPrepared",
            "RelaySshDeliverySent",
            "RelaySshSucceeded",
        ]
    );
    assert!(events.iter().all(|entry| entry.credential_name.is_none()
        && entry.token_fingerprint.is_none()
        && entry.target_host.is_none()
        && entry.deny_reason.is_none()
        && !entry.denied));
    assert!(server.saw_secret.load(std::sync::atomic::Ordering::SeqCst));
    let target = staged.operation.as_ref().unwrap();
    assert!(
        fixture
            .vault
            .relay_prepare_ssh_operation(&staged.opened, &ledger, target, Utc::now())
            .is_err()
    );
    server.server_task.abort();
}

/// Writes one `ssh-helper` catalog entry and stages a paired request for it.
fn stage_ssh_helper(fixture: &Fixture, ssh: &Value, credential: &str) -> Staged {
    let credential_id = fixture
        .vault
        .get_credential_in_project("default", credential)
        .unwrap()
        .id;
    let catalog = json!({
        "version": 2,
        "operation": [{
            "id": "fixture-start", "kind": "ssh-helper", "project_id": "default",
            "credential_id": credential_id,
            "requester_principal": format!("relay:{}", fixture.keys.signing_public_key().unwrap()),
            "environment_id": "fixture", "target_id": "fixture-host",
            "expires_at": "2099-01-01T00:00:00Z", "max_grant_seconds": 60,
            "max_runtime_seconds": 30, "connect_timeout_seconds": 10, "max_concurrency": 1,
            "ssh": ssh
        }]
    });
    stage_ssh_request(fixture, &catalog, credential, "operation-000002")
}

fn stage_ssh_request(
    fixture: &Fixture,
    catalog: &Value,
    credential: &str,
    request_id: &str,
) -> Staged {
    crate::secure_files::write_private(
        &crate::operations::runtime::catalog_path(),
        toml::to_string(catalog).unwrap().as_bytes(),
    )
    .unwrap();
    let request = cloud_request(request_id);
    let sealed = fixture
        .keys
        .seal_request(
            &fixture.device.encryption_public_key,
            &context(&fixture.keys, &request),
            &RelayRequest {
                project: "default".into(),
                credential: credential.into(),
                action: crate::core::relay::SSH_OPERATION_ACTION.into(),
                target: catalog["operation"][0]["id"].as_str().unwrap().into(),
            },
        )
        .unwrap();
    let delivered = delivered_with(&fixture.keys, request, &sealed);
    let Staging::Approval(staged) = fixture.stage(&delivered) else {
        panic!("the paired operation must require a one-time decision");
    };
    *staged
}

#[cfg(unix)]
#[tokio::test]
async fn paired_credential_set_returns_one_signed_outcome_after_one_owner_decision() {
    if !isolated("paired_credential_set_returns_one_signed_outcome_after_one_owner_decision") {
        return;
    }
    let fixture = fixture();
    let ledger = RelayDeliveryLedger::new(Utc::now());
    let helper = crate::operations::ssh::tests::spawn_helper_fixture(3).await;
    let mut bindings = Vec::new();
    for (name, kind, value) in [
        (
            "build-login",
            CredentialType::BasicAuth,
            "synthetic-owner:synthetic-password",
        ),
        (
            "read-token",
            CredentialType::BearerToken,
            "synthetic-token-one",
        ),
        (
            "source-token",
            CredentialType::BearerToken,
            "synthetic-token-two",
        ),
    ] {
        let credential = fixture
            .vault
            .add_classified_credential(
                AddCredentialRequest::new(name, kind, value).project(Some("default")),
                Some(AccessRing::Restricted),
            )
            .unwrap();
        bindings.push(
            json!({"name":name, "credential_id":credential.id, "type":credential.credential_type.display_name()}),
        );
    }
    let catalog = json!({
        "version": 2,
        "operation": [{
            "id":"fixture-dispatch", "kind":"ssh-credential-set", "project_id":"default",
            "credential_id":bindings[0]["credential_id"],
            "requester_principal":format!("relay:{}", fixture.keys.signing_public_key().unwrap()),
            "environment_id":"fixture", "target_id":"fixture-host",
            "expires_at":"2099-01-01T00:00:00Z", "max_grant_seconds":60,
            "max_runtime_seconds":30, "connect_timeout_seconds":10, "max_concurrency":1,
            "ssh":helper.target,
            "credential_set":{"helper_config_sha256":helper.config_sha256, "binding":bindings}
        }]
    });
    let request = stage_ssh_request(&fixture, &catalog, "build-login", "dispatch-000001");
    let id = request.request_id.to_string();
    let epoch = {
        let mut stage = bound_stage(&fixture);
        stage.approvals.insert(id.clone(), request);
        stage.epoch
    };
    let review = list_approvals().unwrap();
    let approvals = review["approvals"].as_array().unwrap();
    assert_eq!(approvals.len(), 1);
    let destination = approvals[0]["destination"].as_str().unwrap();
    assert!(destination.ends_with("credentials: build-login, read-token, source-token"));
    assert!(!review.to_string().contains("synthetic-token"));
    assert!(!review.to_string().contains("synthetic-password"));
    assert!(!helper.dispatched());
    let allow = json!({"id":id, "decision":"allow"});
    decide_approval(&allow).unwrap();
    assert!(decide_approval(&allow).is_err());
    let staged = stage().unwrap().releases.pop_front().unwrap();
    let completion = execute_release(
        &staged,
        epoch,
        &ledger,
        &mut PolicyEngine::load(),
        None,
        None,
    )
    .await
    .unwrap();
    assert!(helper.dispatched());
    assert_eq!(completion.outcome, Outcome::Released);
    let result = fixture
        .keys
        .open_result(
            &fixture.device.signing_public_key,
            staged.opened.context(),
            &URL_SAFE_NO_PAD.encode(completion.sealed.unwrap()),
        )
        .unwrap();
    assert_eq!(result.outcome(), RelayOutcome::Allowed);
    assert_eq!(result.body(), Some(operation_relay::SUCCESS_BODY));
    assert!(stage().unwrap().releases.is_empty());
}

#[tokio::test]
async fn critical_ssh_command_uses_the_pinned_key_once_without_delivery() {
    if !isolated("critical_ssh_command_uses_the_pinned_key_once_without_delivery") {
        return;
    }
    let fixture = fixture();
    fixture
        .vault
        .relay_set_critical_passphrase(None, CRITICAL)
        .unwrap();
    let host = crate::operations::command_fixture::Host::start().await;
    let key = fixture
        .vault
        .add_classified_credential(
            AddCredentialRequest::new("ssh-identity", CredentialType::ApiKey, &host.key)
                .project(Some("default")),
            Some(AccessRing::Critical),
        )
        .unwrap();
    let requester = fixture.keys.signing_public_key().unwrap();
    let catalog = host.catalog(&key.id, &format!("relay:{requester}"));
    let ledger = RelayDeliveryLedger::new(Utc::now());
    let staged = stage_ssh_request(&fixture, &catalog, &key.name, "command-000001");
    let listed = operation_relay::references("default", &requester, Utc::now()).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].0, key.id);
    assert_eq!(listed[0].1, "fixture-start");
    assert!(scan_reason(&staged).contains("/usr/bin/uname -s"));
    let id = staged.request_id.to_string();
    let epoch = {
        let mut stage = bound_stage(&fixture);
        stage.approvals.insert(id.clone(), staged);
        stage.epoch
    };
    let approval = &list_approvals().unwrap()["approvals"][0];
    assert_eq!(approval["tier"], "critical_operation");
    let destination = approval["destination"].as_str().unwrap();
    for part in ["runner@127.0.0.1:", "SHA256:", "/usr/bin/uname -s"] {
        assert!(destination.contains(part));
    }
    for refused in [
        json!({"id":id, "decision":"allow"}),
        json!({"id":id, "decision":"allow", "approval_passphrase":"wrong"}),
        json!({"id":id, "decision":"allow_24h", "approval_passphrase":CRITICAL}),
    ] {
        assert!(decide_approval(&refused).is_err());
        assert!(stage().unwrap().releases.is_empty());
    }
    let allow = json!({"id":id, "decision":"allow", "approval_passphrase":CRITICAL});
    let path = crate::operations::runtime::catalog_path();
    let mut changed = catalog.clone();
    changed["operation"][0]["command"]["args"] = json!(["-r"]);
    std::fs::write(&path, toml::to_string(&changed).unwrap()).unwrap();
    assert!(decide_approval(&allow).is_err());
    assert!(stage().unwrap().releases.is_empty());
    std::fs::write(&path, toml::to_string(&catalog).unwrap()).unwrap();
    decide_approval(&allow).unwrap();
    let staged = stage().unwrap().releases.pop_front().unwrap();
    let target = staged.operation.as_ref().unwrap();
    assert!(
        fixture
            .vault
            .relay_prepare_ssh_operation(&staged.opened, &ledger, target, Utc::now())
            .is_err()
    );
    host.check(0);
    let done = execute_release(
        &staged,
        epoch,
        &ledger,
        &mut PolicyEngine::load(),
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(done.outcome, Outcome::Released);
    host.check(1);
    assert!(
        fixture
            .vault
            .relay_load_ssh_identity(&staged.opened, &ledger, target, Utc::now())
            .is_err()
    );
    assert_eq!(
        fixture
            .vault
            .access_ring_in_project("default", &key.name)
            .unwrap(),
        AccessRing::Critical
    );
    assert!(decide_approval(&allow).is_err());
    host.check(1);
}

#[tokio::test]
async fn critical_vault_identity_needs_confirmation_and_stays_critical() {
    if !isolated("critical_vault_identity_needs_confirmation_and_stays_critical") {
        return;
    }
    let fixture = fixture();
    fixture
        .vault
        .relay_set_critical_passphrase(None, CRITICAL)
        .unwrap();
    let server =
        crate::operations::ssh::tests::spawn_success_fixture(b"synthetic-relay-secret".to_vec())
            .await;
    let identity = fixture
        .vault
        .add_classified_credential(
            AddCredentialRequest::new(
                "ssh-identity",
                CredentialType::ApiKey,
                &server.client_key_openssh,
            )
            .project(Some("default")),
            Some(AccessRing::Critical),
        )
        .unwrap()
        .id;
    let mut ssh = serde_json::to_value(&server.target).unwrap();
    ssh.as_object_mut().unwrap().remove("identity_file");
    ssh["identity_credential_id"] = json!(identity);
    let staged = stage_ssh_helper(&fixture, &ssh, "restricted-key");
    let id = staged.request_id.to_string();
    let ledger = RelayDeliveryLedger::new(Utc::now());
    let load = |staged: &Staged, now| {
        fixture.vault.relay_load_ssh_identity(
            &staged.opened,
            &ledger,
            staged.operation.as_ref().unwrap(),
            now,
        )
    };
    assert!(load(&staged, Utc::now()).is_err(), "no decision yet");
    let epoch = {
        let mut stage = bound_stage(&fixture);
        stage.approvals.insert(id.clone(), staged);
        stage.epoch
    };
    let listed = list_approvals().unwrap();
    assert_eq!(listed["approvals"][0]["tier"], "critical_operation");
    let destination = listed["approvals"][0]["destination"].as_str().unwrap();
    assert!(destination.ends_with("SSH key: ssh-identity"));
    for refused in [
        json!({"id": id, "decision": "allow"}),
        json!({"id": id, "decision": "allow", "approval_passphrase": "wrong passphrase"}),
    ] {
        assert!(decide_approval(&refused).is_err());
        assert!(stage().unwrap().releases.is_empty());
    }
    decide_approval_with(&json!({"id": id, "decision": "allow"}), Some(ALLOW_SCAN)).unwrap();
    let mut staged = stage().unwrap().releases.pop_front().unwrap();
    assert!(
        load(&staged, Utc::now() + chrono::Duration::seconds(61)).is_err(),
        "approval expired"
    );
    // A critical key without the owner's confirmation stays unavailable.
    let operation = staged.operation.as_mut().unwrap();
    operation.approve_once(Utc::now(), false);
    assert!(load(&staged, Utc::now()).is_err());
    let operation = staged.operation.as_mut().unwrap();
    operation.approve_once(Utc::now(), true);
    let completion = execute_release(
        &staged,
        epoch,
        &ledger,
        &mut PolicyEngine::load(),
        None,
        None,
    )
    .await
    .expect("one approved SSH completion");
    assert_eq!(completion.outcome, Outcome::Released);
    assert!(server.saw_secret.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(
        fixture
            .vault
            .access_ring_in_project("default", "ssh-identity")
            .unwrap(),
        AccessRing::Critical
    );
    let used: i64 = fixture
        .vault
        .db()
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE event_type='RelayOperationIdentityUsed' AND credential_name='ssh-identity' AND target_path='fixture-start'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(used, 1);
    assert!(load(&staged, Utc::now()).is_err(), "already delivered");
    server.server_task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn critical_credential_operation_needs_the_passphrase_for_one_request() {
    if !isolated("critical_credential_operation_needs_the_passphrase_for_one_request") {
        return;
    }
    let fixture = fixture();
    fixture
        .vault
        .relay_set_critical_passphrase(None, CRITICAL)
        .unwrap();
    let server =
        crate::operations::ssh::tests::spawn_success_fixture(b"synthetic-relay-secret".to_vec())
            .await;
    let ledger = RelayDeliveryLedger::new(Utc::now());
    let staged = stage_ssh_helper(&fixture, &json!(server.target), "critical-key");
    // An ordinary approval does not cover it.
    assert!(matches!(
        fixture
            .vault
            .relay_resolve(&staged.opened, RelayResolution::AllowOnce, Utc::now()),
        Err(VaultError::AuthRejected("relay approval tier unsupported"))
    ));
    let id = staged.request_id.to_string();
    let epoch = {
        let mut stage = bound_stage(&fixture);
        stage.approvals.insert(id.clone(), staged);
        stage.epoch
    };
    let listed = list_approvals().unwrap();
    assert_eq!(listed["approvals"][0]["tier"], "critical_operation");
    for refused in [
        json!({"id": id, "decision": "allow"}),
        json!({"id": id, "decision": "allow", "approval_passphrase": "wrong passphrase"}),
        json!({"id": id, "decision": "allow_24h", "approval_passphrase": CRITICAL}),
    ] {
        assert!(decide_approval(&refused).is_err());
        assert!(stage().unwrap().releases.is_empty());
    }
    decide_approval(&json!({
        "id": id, "decision": "allow", "approval_passphrase": CRITICAL
    }))
    .unwrap();
    let staged = stage().unwrap().releases.pop_front().unwrap();
    let completion = execute_release(
        &staged,
        epoch,
        &ledger,
        &mut PolicyEngine::load(),
        None,
        None,
    )
    .await
    .expect("one approved SSH completion");
    assert_eq!(completion.outcome, Outcome::Released);
    assert!(server.saw_secret.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(
        fixture
            .vault
            .access_ring_in_project("default", "critical-key")
            .unwrap(),
        AccessRing::Critical
    );
    server.server_task.abort();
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
        let staged = approved(&fixture, fixture.stage(&fixture.delivered(id, "http-key")));
        std::fs::write(&path, content).unwrap();
        let outcome = runtime
            .block_on(execute_release(
                &staged,
                epoch,
                &ledger,
                &mut policy,
                Some(&http),
                None,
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
fn a_release_without_time_to_reply_fails_before_sending() {
    if !isolated("a_release_without_time_to_reply_fails_before_sending") {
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
    let ledger = RelayDeliveryLedger::new(Utc::now());
    let mut request = cloud_request("near-expiry-request");
    request.expires_at = now_ms() as i64 + 4000;
    let sealed = fixture
        .keys
        .seal_request(
            &fixture.device.encryption_public_key,
            &context(&fixture.keys, &request),
            &RelayRequest {
                project: "default".into(),
                credential: "http-key".into(),
                action: "http.get".into(),
                target: "https://api.example.test/v1".into(),
            },
        )
        .unwrap();
    let staged = approved(
        &fixture,
        fixture.stage(&delivered_with(&fixture.keys, request, &sealed)),
    );
    let epoch = bound_stage(&fixture).epoch;
    let http = relay_http_client_builder()
        .resolve("api.example.test", "127.0.0.1:9".parse().unwrap())
        .build()
        .unwrap();
    let completion = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(execute_release(
            &staged,
            epoch,
            &ledger,
            &mut PolicyEngine::load(),
            Some(&http),
            None,
        ))
        .expect("nothing was sent, so the outcome is known");
    assert_eq!(completion.outcome, Outcome::Failed);
}

#[test]
fn every_delivered_credential_use_prompts_the_owner() {
    if !isolated("every_delivered_credential_use_prompts_the_owner") {
        return;
    }
    let fixture = fixture();
    assert!(matches!(
        fixture.stage(&fixture.delivered("routine-000001", "routine-key")),
        Staging::Approval(staged) if staged.ring == AccessRing::Routine
    ));
    assert!(matches!(
        fixture.stage(&fixture.delivered("restricted-0001", "restricted-key")),
        Staging::Approval(staged) if staged.ring == AccessRing::Restricted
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
fn relay_api_uses_the_owner_queue() {
    if !isolated("relay_api_uses_the_owner_queue") {
        return;
    }
    let fixture = fixture();
    fixture
        .vault
        .relay_set_critical_passphrase(None, CRITICAL)
        .unwrap();
    let mut stage = bound_stage(&fixture);
    let mut ids = Vec::new();
    for credential in ["routine-key", "critical-key"] {
        let request = cloud_request(&format!("api-request-{credential}"));
        let call = RelayRequest {
            project: "default".into(),
            credential: credential.into(),
            action: "api.patch".into(),
            target:
                r#"{"url":"https://api.example.test/v1","json":{"enable":true},"select":"/ok"}"#
                    .into(),
        };
        let sealed = fixture
            .keys
            .seal_request(
                &fixture.device.encryption_public_key,
                &context(&fixture.keys, &request),
                &call,
            )
            .unwrap();
        let delivered = delivered_with(&fixture.keys, request, &sealed);
        ids.push(delivered.request.id.to_string());
        apply_staging(&mut stage, delivered.request.id, fixture.stage(&delivered));
    }
    drop(stage);
    let listed = list_approvals().unwrap();
    let pending = listed["approvals"].as_array().unwrap();
    assert_eq!(pending.len(), 2);
    for (id, tier) in ids.iter().zip(["operation", "critical_operation"]) {
        let row = pending.iter().find(|r| r["id"] == *id).unwrap();
        assert_eq!(row["tier"], tier);
        assert_eq!(row["action"], "api.patch");
        assert!(row["destination"].as_str().unwrap().contains("/ok"));
        assert!(
            decide_approval(
                &json!({"id":id,"decision":"allow_24h","approval_passphrase":CRITICAL})
            )
            .is_err()
        );
    }
    decide_approval(&json!({"id":ids[0],"decision":"allow"})).unwrap();
    assert!(decide_approval(&json!({"id":ids[1],"decision":"allow"})).is_err());
    decide_approval(&json!({"id":ids[1],"decision":"deny"})).unwrap();
    assert_eq!(list_approvals().unwrap()["approvals"], json!([]));
}

#[test]
fn chunked_upload_shows_review_facts_and_opens_only_intact_chunks() {
    if !isolated("chunked_upload_shows_review_facts_and_opens_only_intact_chunks") {
        return;
    }
    use crate::cloud::relay::tests::{Reply, Server};
    use crate::core::relay::{ApiTarget, UploadMeta, seal_chunks};
    let fixture = fixture();
    let plain = b"synthetic-artifact".repeat(1000);
    let meta = UploadMeta::for_body("application/zip", &plain);
    let (source, chunks) = seal_chunks(&plain).unwrap();
    let upload_id = source.chunks().unwrap().0.to_string();
    let request = cloud_request("upload-request-00001");
    let call = RelayRequest {
        project: "default".into(),
        credential: "routine-key".into(),
        action: "api.put".into(),
        target: serde_json::to_string(&ApiTarget {
            url: "https://api.example.test/artifacts".into(),
            json: None,
            upload: Some(meta.clone()),
            select: None,
        })
        .unwrap(),
    };
    let sealed = fixture
        .keys
        .seal_upload_request(
            &fixture.device.encryption_public_key,
            &context(&fixture.keys, &request),
            &call,
            source,
        )
        .unwrap();
    let delivered = delivered_with(&fixture.keys, request, &sealed);
    let id = delivered.request.id;
    let mut stage_guard = bound_stage(&fixture);
    apply_staging(&mut stage_guard, id, fixture.stage(&delivered));
    let epoch = stage_guard.epoch;
    drop(stage_guard);

    let listed = list_approvals().unwrap();
    let row = &listed["approvals"][0];
    assert_eq!(row["action"], "api.put");
    assert_eq!(row["tier"], "operation");
    let shown: Value = serde_json::from_str(row["destination"].as_str().unwrap()).unwrap();
    assert_eq!(shown["url"], "https://api.example.test/artifacts");
    assert_eq!(
        shown["upload"],
        json!({"type": "application/zip", "size": plain.len(), "sha256": meta.sha256})
    );
    assert!(!listed.to_string().contains(&upload_id));

    decide_approval(&json!({"id": id.to_string(), "decision": "allow"})).unwrap();
    let staged = stage().unwrap().releases.pop_front().unwrap();
    let signer = VaultOwnerSigner::load().unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let mut altered = chunks[0].clone();
    altered[0] ^= 1;
    for (served, intact) in [(altered, false), (chunks[0].clone(), true)] {
        let server = Server::new(move |_| Reply::Bytes(served.clone()));
        let cloud = Some((&server.client, &signer));
        let body = runtime.block_on(upload_body(&staged, cloud));
        assert_eq!(body.is_ok(), intact);
        if let Ok(body) = body {
            assert_eq!(*body.unwrap(), plain);
            continue;
        }
        let failed = runtime
            .block_on(execute_release(
                &staged,
                epoch,
                &RelayDeliveryLedger::new(Utc::now()),
                &mut PolicyEngine::load(),
                Some(&relay_http_client_builder().build().unwrap()),
                cloud,
            ))
            .unwrap();
        assert_eq!(failed.outcome, Outcome::Failed);
    }

    // Deny the destination while the owner waits for the intact encrypted body.
    let mut policy = PolicyEngine::load();
    let server = Server::new(move |_| {
        std::fs::write(
            crate::policy::policies_path(),
            "[[policy]]\nname = 'deny'\ncredential = 'routine-key'\ndeny = true\n",
        )
        .unwrap();
        Reply::Bytes(chunks[0].clone())
    });
    let failed = runtime
        .block_on(execute_release(
            &staged,
            epoch,
            &RelayDeliveryLedger::new(Utc::now()),
            &mut policy,
            Some(&relay_http_client_builder().build().unwrap()),
            Some((&server.client, &signer)),
        ))
        .unwrap();
    assert_eq!(failed.outcome, Outcome::Failed);
    assert!(
        policy
            .evaluate("routine-key", None, "api.example.test", "/artifacts", "PUT")
            .is_some()
    );
}

#[test]
fn one_critical_approval_leaves_every_other_read_pending() {
    if !isolated("one_critical_approval_leaves_every_other_read_pending") {
        return;
    }
    let fixture = fixture();
    fixture
        .vault
        .relay_set_critical_passphrase(None, CRITICAL)
        .unwrap();
    let first = stage_critical(&fixture, "critical-read-first");
    let second = stage_critical(&fixture, "critical-read-second");
    let daily = json!({"id": first, "decision": "allow_24h", "approval_passphrase": CRITICAL});
    assert_eq!(
        decide_approval(&daily).unwrap_err()["code"],
        "invalid_input"
    );
    assert_eq!(stage().unwrap().approvals.len(), 2);

    decide_approval(&json!({"id": first, "decision": "allow", "approval_passphrase": CRITICAL}))
        .unwrap();
    let later = stage_critical(&fixture, "critical-read-later");
    let stage = stage().unwrap();
    assert_eq!(stage.releases.len(), 1);
    assert_eq!(stage.releases[0].request_id.to_string(), first);
    assert_eq!(stage.approvals.len(), 2);
    assert!(stage.approvals.contains_key(&second) && stage.approvals.contains_key(&later));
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
            assert_eq!(stage.attention_id, Some(delivered.request.id));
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
fn locked_owner_gets_pairing_notice_then_receives_one_signed_delivery() {
    if !isolated("locked_owner_gets_pairing_notice_then_receives_one_signed_delivery") {
        return;
    }
    use crate::cloud::relay::tests::{ACCOUNT, Server, connect, ok};
    use std::sync::atomic::{AtomicBool, Ordering};

    static ENDPOINT: OnceLock<(u16, Vec<u8>)> = OnceLock::new();
    let mut vault = init_pairing_vault();
    let device = vault.relay_device_ensure().unwrap();
    let delivery = Arc::new(OnceLock::<Value>::new());
    let claimed = Arc::new(AtomicBool::new(false));
    let server = Server::new({
        let device = device.clone();
        let delivery = delivery.clone();
        let claimed = claimed.clone();
        move |seen| match (seen.method.as_str(), seen.path.as_str()) {
            ("GET", "/api/v1/owner") => ok(
                200,
                json!({
                    "account": ACCOUNT,
                    "pairingPending": !claimed.load(Ordering::SeqCst),
                    "owner": {
                        "deviceId": device.device_id,
                        "signingPublicKey": device.signing_public_key,
                        "encryptionPublicKey": device.encryption_public_key,
                        "generation": 1, "presence": "locked", "claimedAt": 1,
                    },
                }),
            ),
            ("POST", "/api/v1/relay/inbox") => {
                let key = key_bytes(&device.signing_public_key);
                seen.verify(
                    "wispkey-owner-v1",
                    "inbox",
                    "X-WispKey-Owner",
                    "Signature",
                    &key,
                );
                assert_eq!(seen.json()["presence"], "unlocked");
                let requests = if claimed.swap(true, Ordering::SeqCst) {
                    vec![]
                } else {
                    vec![delivery.get().unwrap().clone()]
                };
                ok(200, json!({ "generation": 1, "requests": requests }))
            }
            _ => panic!("unexpected fixture route"),
        }
    });
    ENDPOINT
        .set((server.port, server.cert_der.clone()))
        .unwrap();
    crate::cloud::relay::TEST_CLIENT
        .set(|| {
            let (port, cert) = ENDPOINT.get().unwrap();
            connect(*port, cert)
        })
        .unwrap();

    let keys = RequesterKeys::generate().unwrap();
    let request = cloud_request("locked-pairing-0001");
    let mut relay_context = context(&keys, &request);
    relay_context.account = ACCOUNT.into();
    let intent = keys
        .seal_pair_intent(
            &device,
            server.client.origin(),
            &relay_context,
            "default",
            "Test requester",
        )
        .unwrap();
    let id = request.id.to_string();
    delivery.set(json!({
        "id": id, "clientRequestId": request.client_request_id, "ownerGeneration": 1,
        "state": "delivered", "revision": 2, "createdAt": request.created_at,
        "expiresAt": request.expires_at, "deliveredAt": request.delivered_at,
        "requesterPublicKey": keys.signing_public_key().unwrap(), "sealedRequest": intent.sealed(),
    })).unwrap();

    let handle = super::super::dispatch::handle_request;
    vault.lock().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(poll_inbox());
    assert_eq!(
        server.seen().len(),
        1,
        "the locked poll must only read the notice"
    );
    let status = handle(json!({"method":"status"}));
    assert_eq!(status["result"]["relay_pairing_waiting"], true);
    assert_eq!(status["result"]["relay_pending"], false);
    assert!(!status.to_string().contains(&id));
    assert_eq!(
        handle(json!({"method":"relay_list_approvals"}))["ok"],
        false
    );
    assert!(!claimed.load(Ordering::SeqCst));

    vault.unlock(MASTER).unwrap();
    rt.block_on(poll_inbox());
    assert!(claimed.load(Ordering::SeqCst));
    let status = handle(json!({"method":"status"}));
    assert_eq!(status["result"]["relay_pairing_waiting"], false);
    assert_eq!(status["result"]["relay_attention_id"], id);
    assert!(vault.relay_pairings().unwrap().is_empty());
    let approval = &list_approvals().unwrap()["approvals"][0];
    assert_eq!(approval["code"], intent.comparison_code());
    assert_eq!(
        decide_approval(&json!({"id":id,"decision":"allow"})).unwrap()["accepted"],
        true
    );
    assert_eq!(vault.relay_pairings().unwrap().len(), 1);
    let stage = stage().unwrap();
    let completion = stage.completions.front().unwrap();
    assert_eq!(completion.outcome, Outcome::Released);
    let sealed = URL_SAFE_NO_PAD.encode(completion.sealed.as_ref().unwrap());
    assert_eq!(
        keys.open_pair_result(&intent, &sealed).unwrap(),
        RelayPairOutcome::Paired
    );
}

fn init_pairing_vault() -> Vault {
    Vault::init(MASTER).unwrap();
    let mut vault = Vault::open().unwrap();
    vault.unlock(MASTER).unwrap();
    vault.relay_set_critical_passphrase(None, CRITICAL).unwrap();
    vault
}

fn key_bytes(base64: &str) -> [u8; 32] {
    URL_SAFE_NO_PAD.decode(base64).unwrap().try_into().unwrap()
}

#[test]
fn cloud_refusal_rolls_back_only_a_new_enrollment_and_notifies_the_owner() {
    if !isolated("cloud_refusal_rolls_back_only_a_new_enrollment_and_notifies_the_owner") {
        return;
    }
    let fixture = fixture();
    let epoch = bound_stage(&fixture).epoch;
    let approve = |keys: &RequesterKeys, request_id: &str| {
        let request = cloud_request(request_id);
        let id = request.id;
        let intent = keys
            .seal_pair_intent(
                &fixture.device,
                &fixture.binding.origin,
                &context(keys, &request),
                "default",
                "laptop",
            )
            .unwrap();
        let mut delivered = delivered_with(keys, request, intent.sealed());
        delivered.enrollment_project = Some("default".into());
        apply_staging(&mut stage().unwrap(), id, fixture.stage(&delivered));
        decide_approval(&json!({"id":id.to_string(),"decision":"allow"})).unwrap();
        stage().unwrap().completions.pop_front().unwrap()
    };
    for code in ["machine_limit_reached", "request_not_completable"] {
        let before = fixture.vault.relay_pairings().unwrap();
        let keys = RequesterKeys::generate().unwrap();
        let completion = approve(&keys, "pair-refusal-0001");
        let id = completion.request_id;
        let created = completion.created_pairing.as_ref().unwrap();
        completion.handle_rejection(epoch, &RelayError::Unconfirmed);
        assert!(
            fixture
                .vault
                .relay_pairings()
                .unwrap()
                .iter()
                .any(|p| p.id == *created && p.active)
        );
        assert!(stage().unwrap().unavailable.is_empty());
        completion.handle_rejection(
            epoch,
            &RelayError::Rejected {
                status: 409,
                code: code.into(),
            },
        );
        assert_eq!(list_approvals().unwrap()["unavailable"][0]["reason"], code);
        remove_unavailable(&json!({"id":id.to_string()})).unwrap();
        let retry = approve(&keys, "pair-refusal-0002");
        assert_ne!(retry.created_pairing.as_ref().unwrap(), created);
        let renewal = approve(&keys, "pair-refusal-0003");
        assert!(renewal.created_pairing.is_none());
        let refused = RelayError::Rejected {
            status: 409,
            code: code.into(),
        };
        renewal.handle_rejection(epoch, &refused);
        remove_unavailable(&json!({"id":renewal.request_id.to_string()})).unwrap();
        let pairings = fixture.vault.relay_pairings().unwrap();
        assert_eq!(pairings.len(), before.len() + 1);
        let retried = retry.created_pairing.as_ref().unwrap();
        assert!(pairings.iter().any(|p| p.id == *retried && p.active));
        fixture.vault.relay_revoke_pairing(retried).unwrap();
        retry.handle_rejection(epoch, &refused);
        assert!(
            fixture
                .vault
                .relay_pairings()
                .unwrap()
                .iter()
                .any(|p| p.id == *retried && !p.active)
        );
        remove_unavailable(&json!({"id":retry.request_id.to_string()})).unwrap();
    }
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
        for code in [
            "enrollment_unavailable",
            "device_key_in_use",
            "device_key_revoked",
            "machine_limit_reached",
            "request_not_completable",
        ] {
            let rejected = RelayError::Rejected {
                status: 409,
                code: code.into(),
            };
            assert_eq!(
                completion.rejected_pairing(&rejected).is_some(),
                index == 0,
                "{code}"
            );
        }
        for (status, code) in [(409, "revision_conflict"), (500, "machine_limit_reached")] {
            assert!(
                completion
                    .rejected_pairing(&RelayError::Rejected {
                        status,
                        code: code.into()
                    })
                    .is_none()
            );
        }
        assert!(
            completion
                .rejected_pairing(&RelayError::Unconfirmed)
                .is_none()
        );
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
    // A new headless invite requires its own decision, but retains the pairing.
    let (keys, _) = &intents[0];
    let before = fixture.vault.relay_pairings().unwrap();
    for (request_id, decision, expected) in [
        ("pair-renewal-0001", "deny", RelayPairOutcome::Denied),
        ("pair-renewal-0002", "allow", RelayPairOutcome::Paired),
    ] {
        let request = cloud_request(request_id);
        let intent = keys
            .seal_pair_intent(
                &fixture.device,
                &fixture.binding.origin,
                &context(keys, &request),
                "default",
                "renamed laptop",
            )
            .unwrap();
        let mut delivered = delivered_with(keys, request, intent.sealed());
        delivered.enrollment_project = Some("default".into());
        let id = delivered.request.id;
        let staging = fixture.stage(&delivered);
        assert!(matches!(staging, Staging::Pairing(_)));
        apply_staging(&mut stage().unwrap(), id, staging);
        decide_approval(&json!({ "id": id.to_string(), "decision": decision })).unwrap();
        let state = stage().unwrap();
        let completion = state.completions.back().unwrap();
        assert!(completion.created_pairing.is_none());
        let sealed = URL_SAFE_NO_PAD.encode(completion.sealed.as_ref().unwrap());
        assert_eq!(keys.open_pair_result(&intent, &sealed).unwrap(), expected);
        assert_eq!(fixture.vault.relay_pairings().unwrap(), before);
    }
    // The newly paired requester now reaches the owner for a routine credential.
    assert!(matches!(
        fixture.stage(&sealed_by(
            &intents[0].0,
            &fixture.device,
            "paired-0000001",
            "routine-key",
        )),
        Staging::Approval(_)
    ));
}

fn import_offer(f: &Fixture, id: &str, project: &str) -> DeliveredRequest {
    let file = Vault::vault_dir().join(".env.local");
    let request = cloud_request(id);
    let batch =
        crate::local_import::read_relay_import(&file, &["FIRST_KEY".into(), "PASSWORD".into()])
            .unwrap();
    assert!(!format!("{batch:?}").contains("synthetic-value"));
    let sealed = f
        .keys
        .seal_import(
            &f.device.encryption_public_key,
            &context(&f.keys, &request),
            project,
            batch,
        )
        .unwrap();
    let mut delivery = delivered_with(&f.keys, request, &sealed);
    assert!(!String::from_utf8_lossy(&delivery.sealed_request).contains("synthetic-value"));
    delivery.enrollment_project = Some(project.into());
    delivery
}

#[test]
fn enrolled_import_is_private_atomic_and_requires_one_owner_decision() {
    if !isolated("enrolled_import_is_private_atomic_and_requires_one_owner_decision") {
        return;
    }
    let mut f = fixture();
    f.vault.create_project("destination", "").unwrap();
    f.vault
        .create_partition("local-test", "", Some("destination"))
        .unwrap();
    let file = Vault::vault_dir().join(".env.local");
    let content =
        "FIRST_KEY=synthetic-value-1\nUNSELECTED=sentinel-never-sent\nPASSWORD=synthetic-value-2\n";
    std::fs::write(&file, content).unwrap();
    let offer = |id: &str, project: &str| import_offer(&f, id, project);
    failed_without_result(f.stage(&offer("wrong-project", "destination")));
    let mut delivery = offer("import-0001", "default");
    delivery.enrollment_project = None;
    failed_without_result(f.stage(&delivery));
    delivery.enrollment_project = Some("default".into());
    let id = delivery.request.id.to_string();
    apply_staging(
        &mut bound_stage(&f),
        delivery.request.id,
        f.stage(&delivery),
    );
    let view = list_approvals().unwrap();
    assert_eq!(
        view["approvals"][0]["keys"],
        json!(["FIRST_KEY", "PASSWORD"])
    );
    assert_eq!(view["approvals"][0]["agent"], "synthetic agent");
    for private in [
        "synthetic-value",
        "UNSELECTED",
        "sentinel-never-sent",
        ".env.local",
    ] {
        assert!(!view.to_string().contains(private));
    }
    let allow = |id: &str, partition: &str| json!({"id":id,"decision":"allow","project":"destination","partition":partition,"destination_confirmed":true});
    assert!(decide_approval(&json!({"id":id,"decision":"allow_24h"})).is_err());
    assert!(
        decide_approval(
            &json!({"id":id,"decision":"allow","project":"destination","partition":"local-test"})
        )
        .is_err()
    );
    assert!(decide_approval(&allow(&id, "missing")).is_err());
    assert!(
        f.vault
            .get_partition_in_project("destination", "missing")
            .is_err()
    );
    f.vault
        .add_credential(
            AddCredentialRequest::new("personal-password", CredentialType::ApiKey, "original")
                .project(Some("destination")),
        )
        .unwrap();
    assert_eq!(
        decide_approval(&allow(&id, "personal")).unwrap_err()["code"],
        "conflict"
    );
    assert!(
        f.vault
            .get_credential_in_project("destination", "personal-first-key")
            .is_err()
    );
    assert_eq!(
        f.vault
            .decrypt_credential_value_in_project("destination", "personal-password")
            .unwrap(),
        "original"
    );
    assert_eq!(
        decide_approval(&allow(&id, "local-test")).unwrap()["accepted"],
        true
    );
    assert!(decide_approval(&allow(&id, "personal")).is_err());
    failed_without_result(f.stage(&delivery));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), content);
    for (name, value) in [
        ("local-test-first-key", "synthetic-value-1"),
        ("local-test-password", "synthetic-value-2"),
    ] {
        let row = f
            .vault
            .get_credential_in_project("destination", name)
            .unwrap();
        assert_eq!(row.hosts, ["/"]);
        assert_eq!(
            f.vault
                .decrypt_credential_value_in_project("destination", name)
                .unwrap(),
            value
        );
        assert!(f.vault.get_credential_in_project("default", name).is_err());
    }
    let completion = stage().unwrap().completions.pop_front().unwrap();
    let result = f
        .keys
        .open_result(
            &f.device.signing_public_key,
            &context(&f.keys, &delivery.request),
            &URL_SAFE_NO_PAD.encode(completion.sealed.unwrap()),
        )
        .unwrap();
    assert_eq!(result.body(), Some(crate::core::relay::IMPORTED));
    let denied = offer("import-deny", "default");
    apply_staging(&mut bound_stage(&f), denied.request.id, f.stage(&denied));
    decide_approval(&json!({"id":denied.request.id.to_string(),"decision":"deny"})).unwrap();
    failed_without_result(f.stage(&denied));
    assert_eq!(
        stage().unwrap().completions.pop_front().unwrap().outcome,
        Outcome::Denied
    );
    let stale = offer("import-stale", "default");
    apply_staging(&mut bound_stage(&f), stale.request.id, f.stage(&stale));
    Vault::lock_session().unwrap();
    f.vault.unlock(MASTER).unwrap();
    let mut params = allow(&stale.request.id.to_string(), "personal");
    params["project"] = json!("default");
    assert!(decide_approval(&params).is_err());
    assert!(
        f.vault
            .get_credential_in_project("default", "personal-first-key")
            .is_err()
    );
}

#[test]
fn relay_import_selects_only_named_values_without_modifying_the_source() {
    use crate::local_import::read_relay_import;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(".env.local");
    let source = "export SECRET='synthetic value'\r\nOMIT=never-send\r\n";
    std::fs::write(&path, source).unwrap();
    let keys = ["SECRET".into()];
    let batch = read_relay_import(&path, &keys).unwrap();
    assert_eq!(batch.0, vec![("SECRET".into(), "synthetic value".into())]);
    for invalid in [
        vec![],
        vec!["MISSING".into()],
        vec!["SECRET".into(), "SECRET".into()],
    ] {
        assert!(read_relay_import(&path, &invalid).is_err());
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    let sample = dir.path().join(".env.example");
    std::fs::write(&sample, source).unwrap();
    assert!(read_relay_import(&sample, &keys).is_err());
    #[cfg(unix)]
    {
        let link = dir.path().join(".env.link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read_relay_import(&link, &keys).is_err());
    }
    for invalid in ["SECRET=a\nSECRET=b", "SECRET=", "SECRET='private-canary"] {
        std::fs::write(&path, invalid).unwrap();
        let err = read_relay_import(&path, &keys).unwrap_err();
        assert!(!err.to_string().contains("private-canary"));
    }
}

#[test]
fn relay_import_preserves_single_quoted_trailing_backslash() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(".env.local");
    let content = "CACHE_DIR='C:\\cache\\'\r\nAPI_TOKEN=synthetic\r\n";
    std::fs::write(&path, content).unwrap();
    for (key, value) in [("CACHE_DIR", "C:\\cache\\"), ("API_TOKEN", "synthetic")] {
        let batch = crate::local_import::read_relay_import(&path, &[key.into()]).unwrap();
        assert_eq!(batch.0, [(key.into(), value.into())]);
    }
    assert_eq!(std::fs::read_to_string(path).unwrap(), content);
}

#[test]
fn relay_import_decodes_escaped_apostrophes_before_comments() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(".env.local");
    for (source, expected) in [
        (r"API_TOKEN='can\' # wait' # outside", "can' # wait"),
        (r"API_TOKEN='can\'#wait'", "can'#wait"),
        (r"API_TOKEN='Let\'s go!'", "Let's go!"),
        (r"API_TOKEN='C:\cache\' # outside", "C:\\cache\\"),
        (r"API_TOKEN='C:\users\O\'Brien\'", "C:\\users\\O'Brien\\"),
        ("OTHER='Let\\'s go!'\r\nAPI_TOKEN=synthetic", "synthetic"),
        (
            "OTHER='it\\'s multiline\nAPI_TOKEN=hidden\nend'\nAPI_TOKEN=real",
            "real",
        ),
    ] {
        std::fs::write(&path, source).unwrap();
        let batch = crate::local_import::read_relay_import(&path, &["API_TOKEN".into()]).unwrap();
        assert_eq!(batch.0, [("API_TOKEN".into(), expected.into())]);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    }
}

#[test]
fn relay_import_reads_complete_assignments_only() {
    use crate::local_import::read_relay_import;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(".env.local");
    let selected = ["REAL".into()];
    for prefix in [
        "",
        "plain",
        "plain:",
        "plain:\"first\":'second'#",
        "\"first\":\\\n",
        "\"first\":\\\r\n",
        "plain:\\\n",
        "\"first\":'second'#",
        "'C:\\'#",
        "\"first\"\\\n#",
        "\"first\"\\ #",
    ] {
        for quote in ["'", "\"", "`"] {
            let hidden = format!(
                "export OTHER = {prefix}{quote}start\r\nREAL=hidden\r\nend{quote} # tail\r\n"
            );
            std::fs::write(&path, &hidden).unwrap();
            assert!(read_relay_import(&path, &selected).is_err());
            std::fs::write(&path, format!("{hidden}REAL={quote}one\r\ntwo{quote}\r\n")).unwrap();
            let batch = read_relay_import(&path, &selected).unwrap();
            assert_eq!(batch.0, [("REAL".into(), "one\r\ntwo".into())]);
        }
    }
    for other in [
        "OTHER=\"first\"\\\\",
        "OTHER=\"first\" # don't continue\\",
        "OTHER=\"first\" \\\n# don't continue\\",
        "OTHER=don't",
        "OTHER='C:\\'#'x'",
    ] {
        std::fs::write(&path, format!("{other}\nREAL=top")).unwrap();
        assert_eq!(
            read_relay_import(&path, &selected).unwrap().0,
            [("REAL".into(), "top".into())]
        );
    }
    for source in [
        "OTHER=\"first\"\\\nREAL=hidden\n",
        "OTHER='C:\\':'x\nREAL=hidden\ny'\n",
        "OTHER=\"first\":'C:\\'#'\nREAL=hidden\nlast'\n",
        "OTHER=\"first\":'dir\\'p'\nREAL=hidden\nlast'\n",
        "OTHER=plain'x\nREAL=hidden\nB=y'suffix\n",
        "OTHER=plain'x\nREAL=hidden\n# it's\n",
        "OTHER='unclosed\nREAL=hidden\n",
        "OTHER=\"unclosed\\\"\nREAL=hidden\n",
        "REAL='one\ntwo'\nREAL=duplicate",
    ] {
        std::fs::write(&path, source).unwrap();
        assert!(read_relay_import(&path, &selected).is_err());
    }
    for source in [
        "OTHER=plain:'x\nREAL=hidden\ny'\n",
        "OTHER=plain\\\nREAL=hidden\n",
    ] {
        std::fs::write(&path, source).unwrap();
        assert!(read_relay_import(&path, &["OTHER".into(), "REAL".into()]).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    }
}

#[test]
fn relay_import_detects_first_assignment_after_bom() {
    use crate::local_import::read_relay_import;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(".env");
    std::fs::write(&path, "\u{feff}export FIRST=one\r\nSECOND=two").unwrap();
    let batch = read_relay_import(&path, &["FIRST".into()]).unwrap();
    assert_eq!(batch.0, [("FIRST".into(), "one".into())]);
    std::fs::write(&path, "\u{feff}FIRST=one\nFIRST=two").unwrap();
    assert!(read_relay_import(&path, &["FIRST".into()]).is_err());
}

#[test]
fn relay_import_pins_a_nonexpiring_session() {
    if !isolated("relay_import_pins_a_nonexpiring_session") {
        return;
    }
    let mut f = fixture();
    f.vault.unlock_with_timeout(MASTER, Some(0)).unwrap();
    assert!(f.vault.operation_session_binding().is_err());
    std::fs::write(
        Vault::vault_dir().join(".env.local"),
        "FIRST_KEY=a\nPASSWORD=b",
    )
    .unwrap();
    let offer = import_offer(&f, "zero-timeout", "default");
    apply_staging(&mut bound_stage(&f), offer.request.id, f.stage(&offer));
    let allow = |id: uuid::Uuid| json!({"id":id.to_string(),"decision":"allow","project":"default","partition":"personal","destination_confirmed":true});
    assert_eq!(
        list_approvals().unwrap()["approvals"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    Vault::lock_session().unwrap();
    f.vault.unlock_with_timeout(MASTER, Some(0)).unwrap();
    assert!(decide_approval(&allow(offer.request.id)).is_err());
    let fresh = import_offer(&f, "zero-timeout-fresh", "default");
    apply_staging(&mut bound_stage(&f), fresh.request.id, f.stage(&fresh));
    assert_eq!(
        decide_approval(&allow(fresh.request.id)).unwrap()["accepted"],
        true
    );
}

#[test]
fn relay_import_distinguishes_unicode_partitions() {
    if !isolated("relay_import_distinguishes_unicode_partitions") {
        return;
    }
    let f = fixture();
    std::fs::write(
        Vault::vault_dir().join(".env.local"),
        "FIRST_KEY=a\nPASSWORD=b",
    )
    .unwrap();
    for (i, name) in ["開発", "本番"].iter().enumerate() {
        let partition = f.vault.create_partition(name, "", Some("default")).unwrap();
        let offer = import_offer(&f, &format!("unicode-{i}"), "default");
        apply_staging(&mut bound_stage(&f), offer.request.id, f.stage(&offer));
        let params = json!({"id":offer.request.id.to_string(),"decision":"allow","project":"default","partition":name,"destination_confirmed":true});
        assert_eq!(decide_approval(&params).unwrap()["accepted"], true);
        let saved = f
            .vault
            .get_credential_in_project("default", &format!("partition-{}-first-key", partition.id))
            .unwrap();
        assert_eq!(saved.partition_id.as_deref(), Some(partition.id.as_str()));
    }
}

const ALLOW_SCAN: TouchIdScan = |_, _| Ok(());

/// Stages one critical HTTPS request and returns its ID.
fn stage_critical(fixture: &Fixture, client_request_id: &str) -> String {
    let delivered = fixture.delivered(client_request_id, "critical-key");
    let staging = fixture.stage(&delivered);
    apply_staging(&mut bound_stage(fixture), delivered.request.id, staging);
    delivered.request.id.to_string()
}

#[test]
fn touch_id_approves_a_critical_request_without_a_passphrase() {
    if !isolated("touch_id_approves_a_critical_request_without_a_passphrase") {
        return;
    }
    let fixture = fixture();
    let id = stage_critical(&fixture, "touch-once");
    let allow = json!({"id": id, "decision": "allow"});

    let cancelled: TouchIdScan = |_, _| Err(VaultError::AuthRejected("synthetic cancel"));
    assert_eq!(
        decide_approval_with(&allow, Some(cancelled)).unwrap_err()["code"],
        "rejected"
    );
    // An explicit passphrase never falls back to a scan.
    let unexpected: TouchIdScan = |_, _| panic!("no scan expected");
    for passphrase in [json!("wrong synthetic phrase"), json!(""), Value::Null] {
        let refused = json!({"id": id, "decision": "allow", "approval_passphrase": passphrase});
        assert!(decide_approval_with(&refused, Some(unexpected)).is_err());
    }
    assert_eq!(
        decide_approval_with(&allow, None).unwrap_err()["code"],
        "invalid_input"
    );
    {
        let stage = stage().unwrap();
        assert!(stage.approvals.contains_key(&id) && stage.releases.is_empty());
    }

    let once: TouchIdScan = |_, reason| {
        assert_eq!(
            reason,
            "Approve critical-key for https://api.example.test/v1"
        );
        Ok(())
    };
    decide_approval_with(&allow, Some(once)).unwrap();
    assert_eq!(stage().unwrap().releases.len(), 1);

    let denied = stage_critical(&fixture, "touch-deny");
    decide_approval_with(&json!({"id": denied, "decision": "deny"}), Some(unexpected)).unwrap();

    // The first scan does not cover the next request, and no scan covers a day.
    let next = stage_critical(&fixture, "touch-next");
    assert!(
        decide_approval_with(
            &json!({"id": next, "decision": "allow_24h"}),
            Some(unexpected)
        )
        .is_err()
    );
    {
        let stage = stage().unwrap();
        assert_eq!(stage.releases.len(), 1);
        assert!(stage.approvals.contains_key(&next));
    }
    let before = Vault::session_metadata().unwrap();
    #[cfg(target_os = "macos")]
    {
        let declined: TouchIdScan = |_, _| {
            Err(VaultError::AuthRejected(
                crate::core::touch_id::SCAN_DECLINED,
            ))
        };
        let request = json!({"id": next, "decision": "allow"});
        assert_eq!(
            decide_approval_with(&request, Some(declined)).unwrap_err()["code"],
            "touch_id_declined"
        );
        assert!(stage().unwrap().approvals.contains_key(&next));
    }
    let password = json!({"id":next,"decision":"allow","master_password":MASTER});
    for (field, input) in [
        ("verified", json!(true)),
        ("approval_passphrase", json!(CRITICAL)),
        ("touch_id", Value::Null),
        ("master_password", Value::Null),
    ] {
        let mut ambiguous = password.clone();
        ambiguous[field] = input;
        assert_eq!(
            decide_approval_with(&ambiguous, Some(unexpected)).unwrap_err()["code"],
            "invalid_input"
        );
        assert!(stage().unwrap().approvals.contains_key(&next));
    }
    decide_approval_with(&password, Some(unexpected)).unwrap();
    assert_eq!(Vault::session_metadata().unwrap(), before);
    assert!(decide_approval_with(&password, Some(unexpected)).is_err());
    assert_eq!(stage().unwrap().releases.len(), 2);
}

#[test]
fn a_change_during_the_touch_id_scan_stops_the_approval() {
    if !isolated("a_change_during_the_touch_id_scan_stops_the_approval") {
        return;
    }
    let mut fixture = fixture();
    fixture
        .vault
        .relay_set_critical_passphrase(None, CRITICAL)
        .unwrap();
    // The scan holds no stage lock, so the request can leave while it waits.
    let withdrawn: TouchIdScan = |_, _| {
        stage().unwrap().approvals.clear();
        Ok(())
    };
    let passphrase_changed: TouchIdScan = |vault, _| {
        vault.relay_set_critical_passphrase(Some(CRITICAL), "another synthetic passphrase")
    };
    let locked: TouchIdScan = |_, _| Vault::lock_session();
    for (name, change) in [
        ("touch-withdrawn", withdrawn),
        ("touch-passphrase", passphrase_changed),
        ("touch-locked", locked),
    ] {
        let id = stage_critical(&fixture, name);
        let allow = json!({"id": id, "decision": "allow"});
        assert!(
            decide_approval_with(&allow, Some(change)).is_err(),
            "{name}"
        );
        assert!(stage().unwrap().releases.is_empty(), "{name}");
    }

    fixture.vault.unlock(MASTER).unwrap();
    let opened = |name| match fixture.stage(&fixture.delivered(name, "critical-key")) {
        Staging::Approval(staged) => staged.opened,
        _ => panic!("expected a pending approval"),
    };
    let (first, second) = (opened("touch-first"), opened("touch-second"));
    let approval = fixture
        .vault
        .relay_touch_id_request(&first)
        .unwrap()
        .scan(|| Ok(()))
        .unwrap();
    let confirmation = CriticalConfirmation::TouchId(&approval);
    let resolve = |opened| {
        fixture
            .vault
            .relay_resolve_critical(opened, confirmation, Utc::now())
    };
    assert!(matches!(
        resolve(&second),
        Err(VaultError::AuthRejected(
            "Touch ID approved a different request"
        ))
    ));
    assert_eq!(
        resolve(&first).unwrap().reason,
        "critical Touch ID verified"
    );
}

#[test]
fn touch_id_prompt_text_is_short_and_keeps_its_order() {
    assert_eq!(prompt_text("key\n\u{202e}name\u{200b}"), "keyname");
    assert_eq!(
        prompt_text(&"a".repeat(121)),
        format!("{}…", "a".repeat(120))
    );
}

const LOCAL_SECRET: &str = "synthetic-local-secret";

/// A plain HTTP service on loopback. It records each request it receives.
struct LocalService {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

impl LocalService {
    /// An empty reply closes the connection without an answer.
    fn start(reply: String) -> Self {
        Self::delayed(reply, std::time::Duration::ZERO)
    }

    fn delayed(reply: String, delay: std::time::Duration) -> Self {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let (mut head, mut chunk) = (Vec::new(), [0; 1024]);
                while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut chunk) {
                        Ok(read) if read > 0 => head.extend_from_slice(&chunk[..read]),
                        _ => break,
                    }
                }
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&head).to_ascii_lowercase());
                std::thread::sleep(delay);
                let _ = stream.write_all(reply.as_bytes());
            }
        });
        Self { port, seen }
    }

    fn replying(status: &str) -> Self {
        Self::start(format!(
            "HTTP/1.1 {status}\r\ncontent-length: 14\r\nconnection: close\r\n\r\nprivate-answer"
        ))
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

fn add_local(fixture: &Fixture, name: &str, hosts: Option<&str>, ring: AccessRing) {
    fixture
        .vault
        .add_classified_credential(
            AddCredentialRequest::new(name, CredentialType::BearerToken, LOCAL_SECRET)
                .hosts(hosts)
                .project(Some("default")),
            Some(ring),
        )
        .unwrap();
}

/// Writes the owner's one-entry catalog for `GET /v1/health` on `port`.
fn write_local_catalog(fixture: &Fixture, credential: &str, port: u16) {
    let credential = fixture
        .vault
        .get_credential_in_project("default", credential)
        .unwrap();
    let requester = fixture.keys.signing_public_key().unwrap();
    let catalog = json!({
        "version": 2,
        "operation": [{
            "id": "local-health", "kind": "http-loopback", "project_id": "default",
            "credential_id": credential.id,
            "requester_principal": format!("relay:{requester}"),
            "environment_id": "fixture", "target_id": "local-service",
            "expires_at": "2099-01-01T00:00:00Z", "max_grant_seconds": 60,
            "max_runtime_seconds": 10, "connect_timeout_seconds": 2, "max_concurrency": 1,
            "http": {"address": "127.0.0.1", "port": port, "method": "GET", "path": "/v1/health"}
        }]
    });
    let path = crate::operations::runtime::catalog_path();
    let _ = std::fs::remove_file(&path);
    crate::secure_files::write_private(&path, toml::to_string(&catalog).unwrap().as_bytes())
        .unwrap();
}

fn stage_named(
    fixture: &Fixture,
    keys: &RequesterKeys,
    id: &str,
    credential: &str,
    action: &str,
    target: &str,
) -> Staging {
    let request = cloud_request(id);
    let sealed = keys
        .seal_request(
            &fixture.device.encryption_public_key,
            &context(keys, &request),
            &RelayRequest {
                project: "default".into(),
                credential: credential.into(),
                action: action.into(),
                target: target.into(),
            },
        )
        .unwrap();
    fixture.stage(&delivered_with(keys, request, &sealed))
}

fn stage_local(fixture: &Fixture, id: &str, credential: &str) -> Staging {
    stage_named(
        fixture,
        &fixture.keys,
        id,
        credential,
        crate::core::relay::HTTP_OPERATION_ACTION,
        "local-health",
    )
}

/// `None` means that the owner reports no result, so the outcome is unknown.
fn run_release(staged: &Staged, ledger: &RelayDeliveryLedger) -> Option<Completion> {
    let epoch = stage().unwrap().epoch;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(execute_release(
            staged,
            epoch,
            ledger,
            &mut PolicyEngine::load(),
            None,
            None,
        ))
}

fn failed_unsealed(completion: Option<Completion>, case: &str) {
    let completion = completion.expect(case);
    assert_eq!(completion.outcome, Outcome::Failed, "{case}");
    assert!(completion.sealed.is_none(), "{case}");
}

#[test]
fn loopback_operation_sends_one_reviewed_request_per_approval() {
    if !isolated("loopback_operation_sends_one_reviewed_request_per_approval") {
        return;
    }
    let fixture = fixture();
    let service = LocalService::replying("200 OK");
    add_local(
        &fixture,
        "local-key",
        Some("127.0.0.1"),
        AccessRing::Routine,
    );
    write_local_catalog(&fixture, "local-key", service.port);
    let ledger = RelayDeliveryLedger::new(Utc::now());

    let lookup = cloud_request("references-000001");
    let ctx = context(&fixture.keys, &lookup);
    let sealed = fixture
        .keys
        .seal_request(
            &fixture.device.encryption_public_key,
            &ctx,
            &RelayRequest::references("default".into(), None),
        )
        .unwrap();
    let mut lookup = delivered_with(&fixture.keys, lookup, &sealed);
    lookup.enrollment_project = Some("default".into());
    let Staging::Complete(reply) = fixture.stage(&lookup) else {
        panic!("lookup should complete without a release")
    };
    let sealed = URL_SAFE_NO_PAD.encode(reply.sealed.unwrap());
    let listed = fixture
        .keys
        .open_result(&fixture.device.signing_public_key, &ctx, &sealed)
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(listed.body().unwrap()).unwrap()["operations"],
        json!([{"credential": "local-key", "operation": "local-health", "action": "http"}])
    );

    for round in 1..=2 {
        let Staging::Approval(staged) =
            stage_local(&fixture, &format!("local-request-{round}"), "local-key")
        else {
            panic!("each request must wait for the owner");
        };
        failed_unsealed(run_release(&staged, &ledger), "no approval");
        assert_eq!(service.seen().len(), round - 1);
        let id = staged.request_id.to_string();
        bound_stage(&fixture).approvals.insert(id.clone(), *staged);
        let listed = list_approvals().unwrap();
        assert_eq!(listed["approvals"][0]["tier"], "operation");
        assert_eq!(
            listed["approvals"][0]["destination"],
            format!(
                "local-health on local-service (GET http://127.0.0.1:{}/v1/health)",
                service.port
            )
        );
        assert!(!listed.to_string().contains(LOCAL_SECRET));
        assert!(decide_approval(&json!({"id": id, "decision": "allow_24h"})).is_err());
        decide_approval(&json!({"id": id, "decision": "allow"})).unwrap();
        let staged = stage().unwrap().releases.pop_front().unwrap();

        let completion = run_release(&staged, &ledger).unwrap();
        assert_eq!(completion.outcome, Outcome::Released);
        let result = fixture
            .keys
            .open_result(
                &fixture.device.signing_public_key,
                staged.opened.context(),
                &URL_SAFE_NO_PAD.encode(completion.sealed.unwrap()),
            )
            .unwrap();
        assert_eq!(result.body(), Some(operation_relay::SUCCESS_BODY));
        failed_unsealed(run_release(&staged, &ledger), "replay");
        let restarted = RelayDeliveryLedger::new(Utc::now());
        failed_unsealed(run_release(&staged, &restarted), "replay after restart");

        let seen = service.seen();
        assert_eq!(seen.len(), round);
        let head = seen.last().unwrap();
        assert!(head.starts_with("get /v1/health http/1.1\r\n"));
        assert!(head.contains(&format!("host: 127.0.0.1:{}\r\n", service.port)));
        assert_eq!(head.matches(LOCAL_SECRET).count(), 1);
        assert!(head.contains(&format!("authorization: bearer {LOCAL_SECRET}\r\n")));

        let events: Vec<_> =
            crate::audit::query_combined_log_range(Some(fixture.vault.db()), None, None, None)
                .into_iter()
                .filter(|entry| entry.target_path == Some(format!("local-health/{id}")))
                .collect();
        for expected in [
            "RelayHttpRequested",
            "RelayHttpApproved",
            "RelayHttpSucceeded",
        ] {
            assert!(events.iter().any(|entry| entry.event_type == expected));
        }
        assert!(events.iter().all(|entry| {
            entry.event_type.starts_with("RelayHttp") && entry.credential_name.is_none()
        }));
    }
}

#[test]
fn loopback_late_success_is_unknown_after_approval_expires() {
    if !isolated("loopback_late_success_is_unknown_after_approval_expires") {
        return;
    }
    let fixture = fixture();
    add_local(
        &fixture,
        "local-key",
        Some("127.0.0.1"),
        AccessRing::Routine,
    );
    let service = LocalService::delayed(
        "HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".into(),
        std::time::Duration::from_secs(3),
    );
    write_local_catalog(&fixture, "local-key", service.port);
    let ledger = RelayDeliveryLedger::new(Utc::now());
    let mut staged = approved(&fixture, stage_local(&fixture, "local-late", "local-key"));
    // Two seconds remain on the 60-second approval, within a 10-second runtime.
    staged
        .operation
        .as_mut()
        .unwrap()
        .approve_once(Utc::now() - chrono::Duration::seconds(58), false);
    let result = run_release(&staged, &ledger);
    assert_eq!(service.seen().len(), 1);
    assert!(result.is_none(), "a late response cannot confirm delivery");
}

#[test]
fn loopback_operation_reports_only_success_and_follows_no_redirect() {
    if !isolated("loopback_operation_reports_only_success_and_follows_no_redirect") {
        return;
    }
    let fixture = fixture();
    add_local(
        &fixture,
        "local-key",
        Some("127.0.0.1"),
        AccessRing::Routine,
    );
    let ledger = RelayDeliveryLedger::new(Utc::now());
    let elsewhere = LocalService::replying("200 OK");
    let redirect = LocalService::start(format!(
        "HTTP/1.1 307 X\r\nlocation: http://127.0.0.1:{}/stolen\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        elsewhere.port
    ));
    let refused = LocalService::replying("401 Unauthorized");
    let silent = LocalService::start(String::new());
    let send = |id: &str, port: u16| {
        write_local_catalog(&fixture, "local-key", port);
        let staged = approved(&fixture, stage_local(&fixture, id, "local-key"));
        run_release(&staged, &ledger)
    };
    failed_unsealed(send("local-redirect", redirect.port), "redirect");
    failed_unsealed(send("local-refused", refused.port), "status");
    assert!(
        send("local-silent", silent.port).is_none(),
        "the service may have acted, so the outcome is unknown"
    );
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    failed_unsealed(send("local-closed", closed), "unreachable");
    for service in [&redirect, &refused, &silent] {
        assert_eq!(service.seen().len(), 1);
    }
    assert!(elsewhere.seen().is_empty());
}

#[test]
fn loopback_operation_refuses_everything_the_owner_did_not_catalog() {
    if !isolated("loopback_operation_refuses_everything_the_owner_did_not_catalog") {
        return;
    }
    use crate::core::relay::{HTTP_OPERATION_ACTION, SSH_OPERATION_ACTION};
    let fixture = fixture();
    let service = LocalService::replying("200 OK");
    let ledger = RelayDeliveryLedger::new(Utc::now());
    add_local(
        &fixture,
        "local-key",
        Some("127.0.0.1"),
        AccessRing::Routine,
    );
    write_local_catalog(&fixture, "local-key", service.port);

    // The requester signs only the cataloged name, action and credential.
    let url = format!("http://127.0.0.1:{}/v1/health", service.port);
    for (index, (credential, action, target)) in [
        ("local-key", HTTP_OPERATION_ACTION, url.as_str()),
        ("local-key", HTTP_OPERATION_ACTION, "local-health/../admin"),
        ("local-key", HTTP_OPERATION_ACTION, "unknown-operation"),
        ("local-key", SSH_OPERATION_ACTION, "local-health"),
        ("routine-key", HTTP_OPERATION_ACTION, "local-health"),
        ("missing-key", HTTP_OPERATION_ACTION, "local-health"),
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("local-uncataloged-{index}");
        match stage_named(&fixture, &fixture.keys, &id, credential, action, target) {
            Staging::Complete(completion) | Staging::Unavailable(_, completion) => {
                failed_unsealed(Some(completion), &id);
            }
            _ => panic!("{id} must not reach the owner"),
        }
    }
    // An ordinary relay read cannot name the loopback service.
    let read = stage_named(
        &fixture,
        &fixture.keys,
        "local-plain-read",
        "local-key",
        "http.get",
        &url,
    );
    if let Staging::Approval(staged) = read {
        let staged = approved(&fixture, Staging::Approval(staged));
        let http = relay_http_client_builder().build().unwrap();
        let epoch = stage().unwrap().epoch;
        let completion = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(execute_release(
                &staged,
                epoch,
                &ledger,
                &mut PolicyEngine::load(),
                Some(&http),
                None,
            ));
        failed_unsealed(completion, "plain read");
    }
    // Another paired requester is not the cataloged one.
    let other = RequesterKeys::generate().unwrap();
    let pair = sealed_by(&other, &fixture.device, "pair-request-000002", "local-key");
    let opened = fixture
        .vault
        .relay_open_request(
            &context(&other, &pair.request),
            &URL_SAFE_NO_PAD.encode(&pair.sealed_request),
            now_ms(),
        )
        .unwrap();
    fixture
        .vault
        .relay_pair(&opened, "default", "other agent")
        .unwrap();
    failed_without_result(stage_named(
        &fixture,
        &other,
        "local-other-requester",
        "local-key",
        HTTP_OPERATION_ACTION,
        "local-health",
    ));

    // Only a credential that lists this exact address may go to it.
    for (index, hosts) in [
        None,
        Some("*"),
        Some("127.0.0.*"),
        Some("localhost"),
        Some("127.0.0.2"),
        Some("api.example.test"),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("scope-key-{index}");
        add_local(&fixture, &name, hosts, AccessRing::Routine);
        write_local_catalog(&fixture, &name, service.port);
        let staged = approved(
            &fixture,
            stage_local(&fixture, &format!("local-scope-{index}"), &name),
        );
        failed_unsealed(run_release(&staged, &ledger), &name);
    }

    // The reviewed target cannot change before or after the decision.
    write_local_catalog(&fixture, "local-key", 9);
    let Staging::Approval(staged) = stage_local(&fixture, "local-changed-1", "local-key") else {
        panic!("expected an owner prompt");
    };
    let id = staged.request_id.to_string();
    bound_stage(&fixture).approvals.insert(id.clone(), *staged);
    write_local_catalog(&fixture, "local-key", service.port);
    assert!(decide_approval(&json!({"id": id, "decision": "allow"})).is_err());
    clear_relay();
    write_local_catalog(&fixture, "local-key", 9);
    let staged = approved(
        &fixture,
        stage_local(&fixture, "local-changed-2", "local-key"),
    );
    write_local_catalog(&fixture, "local-key", service.port);
    failed_unsealed(run_release(&staged, &ledger), "changed after approval");

    // The latest owner policy applies at release.
    let staged = approved(&fixture, stage_local(&fixture, "local-policy", "local-key"));
    std::fs::write(
        crate::policy::policies_path(),
        "[[policy]]\nname = 'deny'\ncredential = 'local-key'\ndeny = true\n",
    )
    .unwrap();
    failed_unsealed(run_release(&staged, &ledger), "policy");
    assert!(service.seen().is_empty());
}

#[test]
fn named_transfer_reports_a_missing_catalog_apart_from_an_invalid_one() {
    if !isolated("named_transfer_reports_a_missing_catalog_apart_from_an_invalid_one") {
        return;
    }
    let fixture = fixture();
    let path = crate::operations::runtime::catalog_path();
    for (index, (contents, check, reason)) in [
        (
            None,
            "operation catalog is missing",
            "operation catalog is missing",
        ),
        (
            Some(""),
            "operation catalog is unavailable or unsafe",
            "operation catalog is unavailable or unsafe",
        ),
        (
            Some("version = "),
            "invalid SSH configuration",
            "invalid catalog",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        if let Some(contents) = contents {
            let _ = std::fs::remove_file(&path);
            crate::secure_files::write_private(&path, contents.as_bytes()).unwrap();
        }
        let preflight = crate::operations::check_ssh(&path, "fixture-upload", None, None);
        assert_eq!(preflight.err(), Some(check));
        failed_without_result(stage_named(
            &fixture,
            &fixture.keys,
            &format!("catalog-state-{index}"),
            "restricted-key",
            crate::core::relay::OperationAction::Upload.wire(),
            "fixture-upload",
        ));
        let events: Vec<_> =
            crate::audit::query_combined_log_range(Some(fixture.vault.db()), None, None, None)
                .into_iter()
                .filter(|entry| {
                    entry
                        .target_path
                        .as_deref()
                        .is_some_and(|target| target.starts_with("fixture-upload/"))
                })
                .collect();
        // One refusal per request, and the owner was never prompted.
        assert_eq!(events.len(), index + 1);
        assert!(
            events
                .iter()
                .all(|entry| entry.event_type == "RelaySshFailed")
        );
        assert_eq!(
            events
                .iter()
                .filter(|entry| entry.deny_reason.as_deref() == Some(reason))
                .count(),
            1
        );
    }
}

#[test]
fn loopback_operation_with_a_critical_credential_needs_the_passphrase_each_time() {
    if !isolated("loopback_operation_with_a_critical_credential_needs_the_passphrase_each_time") {
        return;
    }
    let fixture = fixture();
    fixture
        .vault
        .relay_set_critical_passphrase(None, CRITICAL)
        .unwrap();
    let service = LocalService::replying("204 No Content");
    add_local(
        &fixture,
        "local-key",
        Some("127.0.0.1"),
        AccessRing::Critical,
    );
    write_local_catalog(&fixture, "local-key", service.port);
    let ledger = RelayDeliveryLedger::new(Utc::now());
    for round in 1..=2 {
        let staging = stage_local(&fixture, &format!("local-critical-{round}"), "local-key");
        let Staging::Approval(staged) = staging else {
            panic!("expected an owner prompt");
        };
        let id = staged.request_id.to_string();
        bound_stage(&fixture).approvals.insert(id.clone(), *staged);
        let listed = list_approvals().unwrap();
        assert_eq!(listed["approvals"][0]["tier"], "critical_operation");
        for refused in [
            json!({"id": id, "decision": "allow"}),
            json!({"id": id, "decision": "allow", "approval_passphrase": "wrong passphrase"}),
            json!({"id": id, "decision": "allow_24h", "approval_passphrase": CRITICAL}),
        ] {
            assert!(decide_approval(&refused).is_err());
            assert!(stage().unwrap().releases.is_empty());
        }
        decide_approval(&json!({"id": id, "decision": "allow", "approval_passphrase": CRITICAL}))
            .unwrap();
        let staged = stage().unwrap().releases.pop_front().unwrap();
        let completion = run_release(&staged, &ledger).unwrap();
        assert_eq!(completion.outcome, Outcome::Released);
        assert_eq!(service.seen().len(), round);
    }
}
