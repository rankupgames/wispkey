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
    Vault::init(MASTER).unwrap();
    let mut vault = Vault::open().unwrap();
    vault.unlock(MASTER).unwrap();
    for (name, value) in VALUES {
        let credential_type = if value.contains(':') {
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
    let helper = spawn_helper_fixture(VALUES.len()).await;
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
                    credential: "build-login".into(),
                    action: SSH_OPERATION_ACTION.into(),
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
        let opened = self.open(client_request_id);
        self.vault.relay_authorize(&opened, Utc::now()).unwrap();
        let mut target = self.load(&opened).unwrap();
        let now = Utc::now();
        self.vault
            .relay_resolve(&opened, RelayResolution::AllowOperation, now)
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
            .execute(opened, &uuid::Uuid::new_v4(), &self.ledger, || Ok(()))
            .await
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
            CredentialType::BasicAuth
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

#[tokio::test]
async fn vault_identity_opens_the_set_until_the_key_changes() {
    if !isolated("vault_identity_opens_the_set_until_the_key_changes") {
        return;
    }
    let fixture = fixture().await;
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
