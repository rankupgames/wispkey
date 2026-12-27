use super::*;
use crate::core::AddCredentialRequest;
use crate::core::relay::{
    RelayContext, RelayRequest, RelayResolution, RequesterKeys, SSH_OPERATION_ACTION,
};
use crate::operations::ssh::tests::{HelperFixture, spawn_helper_fixture};
use serde_json::json;

const MASTER: &str = "synthetic-owner-master";
const FLAG: &str = "WISPKEY_OPERATION_RELAY_CHILD";
const VALUES: [(&str, &str); 3] = [
    ("build-login", "synthetic-owner:synthetic-password"),
    ("read-token", "synthetic-token-one"),
    ("source-token", "synthetic-token-two"),
];

/// Runs the named test in a child process with an isolated vault and session.
fn isolated(name: &str) -> bool {
    if std::env::var_os(FLAG).is_some() {
        return true;
    }
    let directory = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "--include-ignored",
            &format!("modules::operations::relay::tests::{name}"),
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
        "isolated relay test failed: {name}"
    );
    false
}

struct Fixture {
    vault: Vault,
    keys: RequesterKeys,
    helper: HelperFixture,
    ledger: RelayDeliveryLedger,
}

async fn fixture() -> Fixture {
    fixture_with_protocol(2).await
}

async fn fixture_with_protocol(version: u8) -> Fixture {
    Vault::init(MASTER).unwrap();
    let mut vault = Vault::open().unwrap();
    vault.unlock(MASTER).unwrap();
    for (name, value) in VALUES {
        let credential_type = if version == 2 && value.contains(':') {
            CredentialType::BasicAuth
        } else {
            CredentialType::BearerToken
        };
        vault
            .add_classified_credential(
                AddCredentialRequest::new(name, credential_type, value).project(Some("default")),
                Some(AccessRing::Restricted),
            )
            .unwrap();
    }
    let keys = RequesterKeys::generate().unwrap();
    let helper = ssh::tests::spawn_versioned_helper(VALUES.len(), version).await;
    let fixture = Fixture {
        vault,
        keys,
        helper,
        ledger: RelayDeliveryLedger::new(Utc::now()),
    };
    fixture.write_catalog(&fixture.helper.config_sha256);
    let pairing = fixture.open("pairing-000001");
    fixture
        .vault
        .relay_pair(&pairing, "default", "synthetic agent")
        .unwrap();
    fixture
}

impl Fixture {
    fn write_catalog(&self, config_sha256: &str) {
        self.write_catalog_for(&json!(self.helper.target), config_sha256);
    }

    fn write_catalog_for(&self, ssh: &serde_json::Value, config_sha256: &str) {
        self.write_bindings(ssh, config_sha256, VALUES.len());
    }

    fn write_bindings(&self, ssh: &serde_json::Value, config_sha256: &str, count: usize) {
        let bindings: Vec<_> = VALUES[..count]
            .iter()
            .map(|(name, value)| {
                json!({
                    "name": name,
                    "credential_id": self.credential_id(name),
                    "type": if value.contains(':') { "basic_auth" } else { "bearer_token" }
                })
            })
            .collect();
        let catalog = json!({
            "version": 2,
            "operation": [{
                "id": "fixture-dispatch", "kind": "ssh-credential-set", "project_id": "default",
                "credential_id": self.credential_id("build-login"),
                "requester_principal": format!("relay:{}", self.keys.signing_public_key().unwrap()),
                "environment_id": "fixture", "target_id": "fixture-host",
                "expires_at": "2099-01-01T00:00:00Z", "max_grant_seconds": 60,
                "max_runtime_seconds": 30, "connect_timeout_seconds": 10, "max_concurrency": 1,
                "ssh": ssh,
                "credential_set": { "helper_config_sha256": config_sha256, "binding": bindings }
            }]
        });
        std::fs::remove_file(runtime::catalog_path()).ok();
        crate::secure_files::write_private(
            &runtime::catalog_path(),
            toml::to_string(&catalog).unwrap().as_bytes(),
        )
        .unwrap();
    }

    fn credential_id(&self, name: &str) -> String {
        self.vault
            .get_credential_in_project("default", name)
            .unwrap()
            .id
    }

    fn open(&self, client_request_id: &str) -> OpenedRelayRequest {
        self.open_for(client_request_id, "build-login", SSH_OPERATION_ACTION)
    }

    fn open_for(
        &self,
        client_request_id: &str,
        credential: &str,
        action: &str,
    ) -> OpenedRelayRequest {
        let now_ms = Utc::now().timestamp_millis() as u64;
        let context = RelayContext {
            account: "acct_synthetic".into(),
            owner_generation: 1,
            requester_signing_key: self.keys.signing_public_key().unwrap(),
            client_request_id: format!("{client_request_id}-synthetic"),
            expires_at_ms: now_ms + 5 * 60 * 1000,
        };
        let sealed = self
            .keys
            .seal_request(
                &self
                    .vault
                    .relay_device_ensure()
                    .unwrap()
                    .encryption_public_key,
                &context,
                &RelayRequest {
                    project: "default".into(),
                    credential: credential.into(),
                    action: action.into(),
                    target: "fixture-dispatch".into(),
                },
            )
            .unwrap();
        self.vault
            .relay_open_request(&context, &sealed, now_ms)
            .unwrap()
    }

    fn load(&self, opened: &OpenedRelayRequest) -> Result<ApprovedTarget, &'static str> {
        let view = self.vault.relay_inspect(opened, Utc::now()).unwrap();
        ApprovedTarget::load(&self.vault, &view)
    }

    fn approve(&self, client_request_id: &str) -> (OpenedRelayRequest, ApprovedTarget) {
        self.approve_for(client_request_id, "build-login", SSH_OPERATION_ACTION)
    }

    fn approve_for(
        &self,
        client_request_id: &str,
        credential: &str,
        action: &str,
    ) -> (OpenedRelayRequest, ApprovedTarget) {
        let opened = self.open_for(client_request_id, credential, action);
        self.vault.relay_authorize(&opened, Utc::now()).unwrap();
        let mut target = self.load(&opened).unwrap();
        let now = Utc::now();
        self.vault
            .relay_resolve(&opened, RelayResolution::AllowOnce, now)
            .unwrap();
        target.approve_once(now, false);
        (opened, target)
    }

    async fn execute(
        &self,
        opened: &OpenedRelayRequest,
        target: &ApprovedTarget,
    ) -> ssh::SshOutcome {
        target
            .execute(
                opened,
                &uuid::Uuid::new_v4(),
                &self.ledger,
                &PolicyEngine::load(),
                || Ok(()),
            )
            .await
    }
}

#[tokio::test]
async fn owner_audit_distinguishes_session_and_host_key_failures() {
    if !isolated("owner_audit_distinguishes_session_and_host_key_failures") {
        return;
    }
    let fixture = fixture().await;
    let mut ssh = json!(fixture.helper.target);
    ssh["host_key_sha256"] = json!("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    fixture.write_catalog_for(&ssh, &fixture.helper.config_sha256);
    for (request, session, expected) in [
        (
            "session-0001",
            Err("synthetic-private-error"),
            "session_unavailable",
        ),
        ("hostkey-0002", Ok(()), "host_key_rejected"),
    ] {
        let (opened, target) = fixture.approve(request);
        let attempt = uuid::Uuid::new_v4();
        assert_eq!(
            target
                .execute(
                    &opened,
                    &attempt,
                    &fixture.ledger,
                    &PolicyEngine::load(),
                    || session,
                )
                .await,
            ssh::SshOutcome::FailedChild
        );
        let reason: String = fixture.vault.db().query_row(
            "SELECT deny_reason FROM audit_log WHERE event_type='RelaySshFailed' AND target_path=?1",
            [format!("fixture-dispatch/{attempt}")], |row| row.get(0)
        ).unwrap();
        assert_eq!(reason, expected);
        assert!(!fixture.helper.dispatched());
    }
}

#[tokio::test]
async fn one_approval_releases_the_complete_set_once() {
    if !isolated("one_approval_releases_the_complete_set_once") {
        return;
    }
    let fixture = fixture().await;
    let listed = references(
        "default",
        &fixture.keys.signing_public_key().unwrap(),
        Utc::now(),
    )
    .unwrap();
    assert_eq!(
        listed,
        [(
            fixture.credential_id("build-login"),
            "fixture-dispatch".to_string(),
            Some(CredentialType::BasicAuth),
        )]
    );
    let opened = fixture.open("unapproved-001");
    let unapproved = fixture.load(&opened).unwrap();
    assert_eq!(
        fixture.execute(&opened, &unapproved).await,
        ssh::SshOutcome::FailedChild
    );

    assert_one_delivery(&fixture, VALUES.len()).await;
}

#[tokio::test]
async fn registry_login_releases_only_the_pinned_bindings_once() {
    if !isolated("registry_login_releases_only_the_pinned_bindings_once") {
        return;
    }
    let mut fixture = fixture().await;
    for count in [1, 2] {
        fixture.helper = spawn_helper_fixture(count).await;
        fixture.write_bindings(
            &json!(fixture.helper.target),
            &fixture.helper.config_sha256,
            count,
        );
        assert_one_delivery(&fixture, count).await;
    }
}

async fn assert_one_delivery(fixture: &Fixture, count: usize) {
    let (opened, target) = fixture.approve(&format!("dispatch-{count:06}"));
    let destination = target.destination();
    for (index, (name, value)) in VALUES.iter().enumerate() {
        assert_eq!(destination.contains(name), index < count);
        assert!(!destination.contains(value));
    }

    let releases = || {
        crate::audit::query_log(fixture.vault.db(), 50, None, None)
            .into_iter()
            .filter(|entry| entry.event_type == "RelayCredentialReleased")
            .filter_map(|entry| entry.credential_name)
            .collect::<Vec<_>>()
    };
    let before = releases().len();
    assert_eq!(
        fixture.execute(&opened, &target).await,
        ssh::SshOutcome::Succeeded
    );
    assert!(fixture.helper.dispatched());

    // A new attempt ID cannot reuse the decision after its delivery.
    fixture.helper.clear_observed();
    assert_eq!(
        fixture.execute(&opened, &target).await,
        ssh::SshOutcome::FailedChild
    );
    assert!(!fixture.helper.dispatched());
    let released = releases();
    assert_eq!(released.len(), before + count);
    for (name, _) in &VALUES[..count] {
        assert!(released[..count].iter().any(|released| released == name));
    }
}

fn vault_identity(fixture: &Fixture) -> serde_json::Value {
    fixture
        .vault
        .add_classified_credential(
            AddCredentialRequest::new(
                "ssh-identity",
                CredentialType::ApiKey,
                &fixture.helper.client_key_openssh,
            )
            .project(Some("default")),
            Some(AccessRing::Restricted),
        )
        .unwrap();
    let mut ssh = json!(fixture.helper.target);
    ssh.as_object_mut().unwrap().remove("identity_file");
    ssh["identity_credential_id"] = json!(fixture.credential_id("ssh-identity"));
    ssh
}

#[tokio::test]
async fn token_profile_changes_invalidate_approval_before_dispatch() {
    if !isolated("token_profile_changes_invalidate_approval_before_dispatch") {
        return;
    }
    let fixture = fixture_with_protocol(3).await;
    let ssh = vault_identity(&fixture);
    fixture.write_catalog_for(&ssh, &fixture.helper.config_sha256);
    let path = runtime::catalog_path();
    let raw = identity::read_private_catalog(&path)
        .unwrap()
        .replace("basic_auth", "bearer_token")
        .replace(
            "[operation.credential_set]",
            "[operation.credential_set]\nhelper_version = 3",
        );
    std::fs::write(&path, raw).unwrap();
    let profile_path = Vault::vault_dir().join("ssh-profiles.toml");
    let profile = json!({"version":3,"profile":[{
        "id":"fixture-dispatch", "project_id":"default",
        "requester_principal": format!("relay:{}",fixture.keys.signing_public_key().unwrap()),
        "expires_at":"2099-01-01T00:00:00Z", "max_grant_seconds":60,
        "ssh":ssh, "helper_config_sha256":fixture.helper.config_sha256,
        "allow":[{"kind":"exec","program":fixture.helper.program(),"args":["3"]}]
    }]});
    let raw = toml::to_string(&profile).unwrap();
    let check = || crate::operations::check_ssh(&path, "fixture-dispatch", None, None);
    let list = || {
        references(
            "default",
            &fixture.keys.signing_public_key().unwrap(),
            Utc::now(),
        )
    };
    assert!(check().is_err());
    assert!(list().is_err());
    let opened = fixture.open("missing-profile");
    assert!(fixture.load(&opened).is_err());
    crate::secure_files::write_private(&profile_path, raw.as_bytes()).unwrap();
    assert!(check().is_ok());
    assert_eq!(list().unwrap().len(), 1);
    for (field, value) in [
        ("project_id", json!("00000000-0000-4000-8000-000000000001")),
        ("max_grant_seconds", json!(59)),
        ("helper_config_sha256", json!("0".repeat(64))),
        (
            "requester_principal",
            json!("instance:00000000-0000-4000-8000-000000000001"),
        ),
    ] {
        let mut mismatch = profile.clone();
        mismatch["profile"][0][field] = value;
        std::fs::write(&profile_path, toml::to_string(&mismatch).unwrap()).unwrap();
        assert!(check().is_err());
        assert!(list().is_err());
        assert!(fixture.load(&opened).is_err());
    }
    std::fs::write(&profile_path, &raw).unwrap();
    let (opened, target) = fixture.approve("changed-profile");
    assert!(target.destination().contains("fixed-child"));
    let mut changed = profile.clone();
    changed["profile"][0]["allow"][0]["args"] = json!(["2"]);
    std::fs::write(&profile_path, toml::to_string(&changed).unwrap()).unwrap();
    assert!(target.recheck(&fixture.vault, &opened).is_err());
    assert_eq!(
        fixture.execute(&opened, &target).await,
        ssh::SshOutcome::FailedChild
    );
    assert!(!fixture.helper.dispatched());
    std::fs::write(&profile_path, raw).unwrap();
    assert_one_delivery(&fixture, 3).await;
}

#[tokio::test]
async fn vault_identity_opens_the_set_until_the_key_changes() {
    if !isolated("vault_identity_opens_the_set_until_the_key_changes") {
        return;
    }
    let fixture = fixture().await;
    let ssh = vault_identity(&fixture);
    fixture.write_catalog_for(&ssh, &fixture.helper.config_sha256);

    let (opened, target) = fixture.approve("dispatch-000004");
    assert!(target.destination().contains("SSH key: ssh-identity"));
    assert_eq!(
        fixture.execute(&opened, &target).await,
        ssh::SshOutcome::Succeeded
    );
    assert!(fixture.helper.dispatched());
    fixture.helper.clear_observed();

    // The loader refuses a changed key or credential, and a deadline that
    // passed while it waited, without the caller's own recheck.
    let now = Utc::now();
    let load = |opened: &OpenedRelayRequest, target: &ApprovedTarget| {
        fixture
            .vault
            .relay_load_ssh_identity(opened, &fixture.ledger, target, now)
            .map(|_| ())
            .map_err(release_error)
    };
    let (opened, mut target) = fixture.approve("dispatch-000006");
    assert_eq!(load(&opened, &target), Ok(()));
    let approved_until = target.approved_until.replace(Utc::now());
    assert_eq!(
        load(&opened, &target),
        Err("relay operation approval expired")
    );
    target.approved_until = approved_until;
    for (name, reason) in [
        ("ssh-identity", "relay operation identity changed"),
        ("build-login", "relay credential changed"),
    ] {
        let (opened, target) = fixture.approve(&format!("changed-{name}"));
        assert_eq!(load(&opened, &target), Ok(()));
        fixture
            .vault
            .set_access_ring("default", name, AccessRing::Critical, None)
            .unwrap();
        assert_eq!(load(&opened, &target), Err(reason));
        fixture
            .vault
            .set_access_ring("default", name, AccessRing::Restricted, Some(MASTER))
            .unwrap();
    }

    // A changed key is not the approved one.
    let (opened, target) = fixture.approve("dispatch-000005");
    fixture
        .vault
        .db()
        .execute(
            "UPDATE credentials SET updated_at=?1 WHERE name='ssh-identity'",
            [Utc::now().to_rfc3339()],
        )
        .unwrap();
    assert_eq!(
        fixture.execute(&opened, &target).await,
        ssh::SshOutcome::FailedChild
    );
    assert!(!fixture.helper.dispatched());
}

#[tokio::test]
async fn changed_build_request_denies_release() {
    if !isolated("changed_build_request_denies_release") {
        return;
    }
    let fixture = fixture().await;
    let (opened, target) = fixture.approve("dispatch-000008");
    fixture.helper.change_request();
    assert_eq!(
        fixture.execute(&opened, &target).await,
        ssh::SshOutcome::FailedChild
    );
    assert!(!fixture.helper.dispatched());
    assert!(
        crate::audit::query_log(fixture.vault.db(), 50, None, None)
            .iter()
            .all(|entry| entry.event_type != "RelayCredentialReleased")
    );
}

#[tokio::test]
async fn helper_with_another_configuration_receives_nothing() {
    if !isolated("helper_with_another_configuration_receives_nothing") {
        return;
    }
    let fixture = fixture().await;
    fixture.write_catalog(&"0".repeat(64));
    let (opened, target) = fixture.approve("dispatch-000002");
    assert_eq!(
        fixture.execute(&opened, &target).await,
        ssh::SshOutcome::FailedChild
    );
    assert!(!fixture.helper.dispatched());
    // The refusal happened before the vault released or claimed anything.
    assert!(
        fixture
            .vault
            .relay_prepare_ssh_credential_set(
                &opened,
                &fixture.ledger,
                &target,
                &target.credential_set.as_ref().unwrap().reviewed,
                Utc::now(),
            )
            .is_ok()
    );
}

#[tokio::test]
async fn changed_secondary_credential_stops_the_complete_set() {
    if !isolated("changed_secondary_credential_stops_the_complete_set") {
        return;
    }
    let fixture = fixture().await;
    let (opened, target) = fixture.approve("dispatch-000003");
    fixture
        .vault
        .remove_credential_in_project("default", "source-token")
        .unwrap();
    let refused = |fixture: &Fixture| {
        fixture
            .vault
            .relay_prepare_ssh_credential_set(
                &opened,
                &fixture.ledger,
                &target,
                &target.credential_set.as_ref().unwrap().reviewed,
                Utc::now(),
            )
            .is_err()
    };
    assert!(refused(&fixture));
    assert_eq!(
        fixture.execute(&opened, &target).await,
        ssh::SshOutcome::FailedChild
    );
    assert!(!fixture.helper.dispatched());

    // The same name with another type or project is not the approved set.
    for (project, credential_type, ring) in [
        ("default", CredentialType::ApiKey, AccessRing::Restricted),
        ("other", CredentialType::BearerToken, AccessRing::Restricted),
    ] {
        if project == "other" {
            fixture.vault.create_project("other", "").unwrap();
        }
        let credential = fixture
            .vault
            .add_classified_credential(
                AddCredentialRequest::new("source-token", credential_type, "synthetic-other")
                    .project(Some(project)),
                Some(ring),
            )
            .unwrap();
        assert!(
            fixture
                .vault
                .relay_credential_binding(
                    "default",
                    &credential.id,
                    CredentialType::BearerToken,
                    Utc::now()
                )
                .is_err(),
            "{project} {ring:?}"
        );
        fixture
            .vault
            .remove_credential_in_project(project, "source-token")
            .unwrap();
    }

    // A credential change after approval also stops the release.
    let (opened, target) = {
        fixture
            .vault
            .add_classified_credential(
                AddCredentialRequest::new(
                    "source-token",
                    CredentialType::BearerToken,
                    "synthetic-token-two",
                )
                .project(Some("default")),
                Some(AccessRing::Routine),
            )
            .unwrap();
        fixture.write_catalog(&fixture.helper.config_sha256);
        fixture.approve("dispatch-000004")
    };
    fixture
        .vault
        .rotate_wisp_token_in_project("default", "source-token")
        .unwrap();
    assert!(target.recheck(&fixture.vault, &opened).is_err());
    assert_eq!(
        fixture.execute(&opened, &target).await,
        ssh::SshOutcome::FailedChild
    );
    assert!(!fixture.helper.dispatched());
}

#[tokio::test]
async fn critical_member_needs_the_passphrase_for_the_complete_set() {
    if !isolated("critical_member_needs_the_passphrase_for_the_complete_set") {
        return;
    }
    let fixture = fixture().await;
    assert!(
        !fixture
            .load(&fixture.open("noncritical-01"))
            .unwrap()
            .needs_passphrase()
    );
    fixture
        .vault
        .set_access_ring("default", "source-token", AccessRing::Critical, None)
        .unwrap();
    let (opened, mut target) = fixture.approve("dispatch-000007");
    assert!(target.needs_passphrase());
    let refused = fixture
        .vault
        .relay_prepare_ssh_credential_set(
            &opened,
            &fixture.ledger,
            &target,
            &target.credential_set.as_ref().unwrap().reviewed,
            Utc::now(),
        )
        .map(|_| ())
        .map_err(release_error);
    assert_eq!(refused, Err("relay critical credential needs passphrase"));
    assert_eq!(
        fixture.execute(&opened, &target).await,
        ssh::SshOutcome::FailedChild
    );
    assert!(!fixture.helper.dispatched());

    target.approve_once(Utc::now(), true);
    assert_eq!(
        fixture.execute(&opened, &target).await,
        ssh::SshOutcome::Succeeded
    );
    assert!(fixture.helper.dispatched());
    assert_eq!(
        fixture
            .vault
            .access_ring_in_project("default", "source-token")
            .unwrap(),
        AccessRing::Critical
    );
}

#[tokio::test]
#[ignore = "requires WISPKEY_TEST_SFTP_SERVER pointing to a local OpenSSH sftp-server"]
async fn synthetic_sftp_roundtrip() {
    use crate::core::relay::OperationAction;
    if !isolated("synthetic_sftp_roundtrip") {
        return;
    }
    let mut fixture = fixture().await;
    let root = tempfile::tempdir().unwrap();
    let remote = root.path().canonicalize().unwrap();
    fixture.helper = ssh::tests::sftp_fixture(remote.clone()).await;
    let mut ssh = vault_identity(&fixture);
    ssh.as_object_mut().unwrap().remove("helper_path");
    let local = Vault::vault_dir().join("ssh-files/fixture-dispatch");
    std::fs::create_dir_all(&local).unwrap();
    let data = b"synthetic file contents";
    std::fs::write(local.join("sample"), data).unwrap();
    let key = fixture.credential_id("ssh-identity");
    let requester = format!("relay:{}", fixture.keys.signing_public_key().unwrap());
    let profile = json!({"version":3,"profile":[{
        "id":"fixture-dispatch", "project_id":"default", "requester_principal":requester,
        "expires_at":"2099-01-01T00:00:00Z", "max_grant_seconds":60,
        "ssh":ssh,
        "allow":[{"kind":"upload","root":remote,"overwrite":true},{"kind":"download","root":remote}]
    }]});
    crate::secure_files::write_private(
        &Vault::vault_dir().join("ssh-profiles.toml"),
        toml::to_string(&profile).unwrap().as_bytes(),
    )
    .unwrap();
    let configure = |direction: &str, overwrite: bool, digest: &str| {
        let catalog = json!({"version":2,"operation":[{
            "id":"fixture-dispatch", "kind":"sftp", "project_id":"default", "credential_id":key,
            "requester_principal":requester, "environment_id":"fixture", "target_id":"test-host",
            "expires_at":"2099-01-01T00:00:00Z", "max_grant_seconds":60,"max_runtime_seconds":30,
            "connect_timeout_seconds":10,"max_concurrency":1, "ssh":ssh,
            "transfer":{"direction":direction,"remote_root":remote,"overwrite":overwrite,
            "files":[{"path":"sample","size":data.len(),"sha256":digest}]}
        }]});
        crate::secure_files::write_private(
            &runtime::catalog_path(),
            toml::to_string(&catalog).unwrap().as_bytes(),
        )
        .unwrap();
    };
    let digest = crate::operations::credential_set::sha256_hex(data);
    configure("upload", false, &digest);
    for (n, action) in [
        OperationAction::Exec,
        OperationAction::Download,
        OperationAction::UploadOverwrite,
    ]
    .into_iter()
    .enumerate()
    {
        let request = fixture.open_for(&format!("sftp-wrong-{n}"), "ssh-identity", action.wire());
        assert!(fixture.load(&request).is_err());
    }
    let (request, approval) = fixture.approve_for(
        "sftp-upload-001",
        "ssh-identity",
        OperationAction::Upload.wire(),
    );
    assert_eq!(
        fixture.execute(&request, &approval).await,
        ssh::SshOutcome::Succeeded
    );
    assert!(std::fs::read(remote.join("sample")).unwrap() == data);
    assert_ne!(
        fixture.execute(&request, &approval).await,
        ssh::SshOutcome::Succeeded
    );
    std::fs::write(remote.join("sample"), b"existing").unwrap();
    let (request, approval) = fixture.approve_for(
        "sftp-refuse-002",
        "ssh-identity",
        OperationAction::Upload.wire(),
    );
    assert_ne!(
        fixture.execute(&request, &approval).await,
        ssh::SshOutcome::Succeeded
    );
    assert!(std::fs::read(remote.join("sample")).unwrap() == b"existing");
    let (stale, prior) = fixture.approve_for(
        "sftp-stale-006",
        "ssh-identity",
        OperationAction::Upload.wire(),
    );
    configure("upload", true, &digest);
    assert_ne!(
        fixture.execute(&stale, &prior).await,
        ssh::SshOutcome::Succeeded
    );
    assert!(std::fs::read(remote.join("sample")).unwrap() == b"existing");

    let configure_tree = |direction: &str, overwrite: bool, second: &str| {
        configure(direction, overwrite, &digest);
        let mut catalog: toml::Value =
            toml::from_str(&std::fs::read_to_string(runtime::catalog_path()).unwrap()).unwrap();
        let files = catalog["operation"][0]["transfer"]["files"]
            .as_array_mut()
            .unwrap();
        let mut nested = files[0].clone();
        nested["path"] = "nested/second".into();
        nested["sha256"] = second.into();
        files.push(nested);
        crate::secure_files::write_private(
            &runtime::catalog_path(),
            toml::to_string(&catalog).unwrap().as_bytes(),
        )
        .unwrap();
    };
    std::fs::create_dir(local.join("nested")).unwrap();
    std::fs::write(local.join("nested/second"), data).unwrap();
    configure_tree("upload", true, &"0".repeat(64));
    let (request, approval) = fixture.approve_for(
        "sftp-invalid-tree",
        "ssh-identity",
        OperationAction::UploadOverwrite.wire(),
    );
    assert_ne!(
        fixture.execute(&request, &approval).await,
        ssh::SshOutcome::Succeeded
    );
    assert!(std::fs::read(remote.join("sample")).unwrap() == b"existing");
    assert_eq!(std::fs::read_dir(&remote).unwrap().count(), 1);
    configure_tree("upload", true, &digest);
    let (request, approval) = fixture.approve_for(
        "sftp-overwrite-003",
        "ssh-identity",
        OperationAction::UploadOverwrite.wire(),
    );
    assert_eq!(
        fixture.execute(&request, &approval).await,
        ssh::SshOutcome::Succeeded
    );
    assert!(std::fs::read(remote.join("nested/second")).unwrap() == data);
    std::fs::remove_file(local.join("nested/second")).unwrap();
    std::fs::remove_dir(local.join("nested")).unwrap();
    std::fs::remove_file(local.join("sample")).unwrap();
    configure("download", false, &"0".repeat(64));
    let (request, approval) = fixture.approve_for(
        "sftp-bad-004",
        "ssh-identity",
        OperationAction::Download.wire(),
    );
    assert_ne!(
        fixture.execute(&request, &approval).await,
        ssh::SshOutcome::Succeeded
    );
    assert!(!local.join("sample").exists());
    configure_tree("download", false, &digest);
    let (request, approval) = fixture.approve_for(
        "sftp-download-005",
        "ssh-identity",
        OperationAction::Download.wire(),
    );
    assert_eq!(
        fixture.execute(&request, &approval).await,
        ssh::SshOutcome::Succeeded
    );
    assert!(std::fs::read(local.join("sample")).unwrap() == data);

    assert!(std::fs::read(local.join("nested/second")).unwrap() == data);
    configure("download", true, &digest);
    let denied = fixture.open_for(
        "sftp-scope-007",
        "ssh-identity",
        OperationAction::DownloadOverwrite.wire(),
    );
    assert!(fixture.load(&denied).is_err());
    configure("download", false, &digest);
    std::fs::remove_file(local.join("sample")).unwrap();
    std::fs::rename(remote.join("sample"), remote.join("other")).unwrap();
    std::os::unix::fs::symlink(remote.join("other"), remote.join("sample")).unwrap();
    let (request, approval) = fixture.approve_for(
        "sftp-link-008",
        "ssh-identity",
        OperationAction::Download.wire(),
    );
    assert_ne!(
        fixture.execute(&request, &approval).await,
        ssh::SshOutcome::Succeeded
    );
    assert!(!local.join("sample").exists());
    std::fs::remove_file(remote.join("sample")).unwrap();
    std::os::unix::fs::symlink(remote.join("other"), local.join("sample")).unwrap();
    configure("upload", false, &digest);
    let (request, approval) = fixture.approve_for(
        "sftp-link-009",
        "ssh-identity",
        OperationAction::Upload.wire(),
    );
    assert_ne!(
        fixture.execute(&request, &approval).await,
        ssh::SshOutcome::Succeeded
    );
    assert!(!remote.join("sample").exists());
}
