//! Two-installation transfer acceptance: separate vault processes and a
//! synthetic TLS Cloud. The old owner signs one transfer offer; the
//! replacement claims generation 2 with both proofs.

use super::*;
use crate::cloud::relay::tests::{ACCOUNT, Reply, Seen, Server, connect, ok};
use crate::cloud::relay::{Owner, OwnerPresence};
use crate::core::relay::RelayDevicePublic;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MASTER: &str = "synthetic-transfer-master";
const CRITICAL: &str = "synthetic transfer passphrase";
const ROLE: &str = "WISPKEY_TRANSFER_ROLE";
const EXCHANGE: &str = "WISPKEY_TRANSFER_EXCHANGE";
const PORT: &str = "WISPKEY_TRANSFER_PORT";
const CERT: &str = "WISPKEY_TRANSFER_CERT";
const TEST: &str =
    "modules::owner_ipc::relay::transfer_acceptance::two_installations_settle_a_signed_transfer";
const REQUEST_ID: &str = "5b0f6a1e-2c3d-4e5f-8a9b-0c1d2e3f4a5b";
const OWNER_PROOF: &str = "wispkey-owner-v1";
const OWNER_HEADER: &str = "X-WispKey-Owner";

/// Synthetic Cloud state for one request and one owner binding.
#[derive(Default)]
struct Cloud {
    owner: Option<Value>,
    created: Vec<Value>,
    state: &'static str,
    revision: u64,
    sealed_result: Option<String>,
    outcomes: Vec<Value>,
    claims: Vec<Value>,
}

fn request_wire(cloud: &Cloud) -> Value {
    let created = &cloud.created[0];
    json!({
        "id": REQUEST_ID,
        "clientRequestId": created["clientRequestId"],
        "ownerGeneration": created["ownerGeneration"],
        "state": cloud.state,
        "revision": cloud.revision,
        "createdAt": 1,
        "expiresAt": created["expiresAt"],
        "deliveredAt": null,
        "sealedResult": cloud.sealed_result,
    })
}

fn handle(cloud: &Mutex<Cloud>, seen: &Seen) -> Reply {
    let mut cloud = cloud.lock().unwrap();
    let owner = cloud.owner.as_ref().expect("owner before traffic");
    let owner_key: [u8; 32] = URL_SAFE_NO_PAD
        .decode(owner["signingPublicKey"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let request_path = format!("/api/v1/relay/requests/{REQUEST_ID}");
    match (seen.method.as_str(), seen.path.as_str()) {
        ("GET", "/api/v1/owner") => ok(200, json!({"account": ACCOUNT, "owner": owner})),
        ("POST", "/api/v1/relay/requests") => {
            cloud.created.push(seen.json());
            cloud.state = "pending";
            cloud.revision = 1;
            ok(201, request_wire(&cloud))
        }
        ("POST", "/api/v1/relay/inbox") => {
            seen.verify(OWNER_PROOF, "inbox", OWNER_HEADER, "Signature", &owner_key);
            assert_eq!(
                seen.json(),
                json!({"generation": 1, "presence": "unlocked"})
            );
            assert_eq!(cloud.state, "pending");
            cloud.state = "delivered";
            cloud.revision += 1;
            let mut delivered = request_wire(&cloud);
            delivered["requesterPublicKey"] = cloud.created[0]["requesterPublicKey"].clone();
            delivered["sealedRequest"] = cloud.created[0]["sealedRequest"].clone();
            ok(200, json!({"generation": 1, "requests": [delivered]}))
        }
        ("GET", path) if path == request_path => ok(200, request_wire(&cloud)),
        ("POST", path) if path == format!("{request_path}/outcome") => {
            seen.verify(
                OWNER_PROOF,
                "outcome",
                OWNER_HEADER,
                "Signature",
                &owner_key,
            );
            let body = seen.json();
            assert_eq!(body["expectedRevision"], cloud.revision);
            cloud.outcomes.push(body.clone());
            cloud.state = "released";
            cloud.revision += 1;
            cloud.sealed_result = body["sealedResult"].as_str().map(str::to_owned);
            ok(200, request_wire(&cloud))
        }
        ("POST", "/api/v1/owner/claim") => {
            let body = seen.json();
            let replacement: [u8; 32] = URL_SAFE_NO_PAD
                .decode(body["signingPublicKey"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            seen.verify(
                OWNER_PROOF,
                "transfer",
                OWNER_HEADER,
                "Signature",
                &owner_key,
            );
            seen.verify(
                OWNER_PROOF,
                "transfer-replacement",
                OWNER_HEADER,
                "Replacement-Signature",
                &replacement,
            );
            assert_eq!(body["mode"], "transfer");
            assert_eq!(body["generation"], 1);
            cloud.claims.push(body.clone());
            let owner = json!({
                    "generation": 2,
                    "deviceId": body["deviceId"],
                    "signingPublicKey": body["signingPublicKey"],
                    "encryptionPublicKey": body["encryptionPublicKey"],
                    "presence": "unlocked",
                    "claimedAt": 2,
                    "lastSeenAt": null,
            });
            cloud.owner = Some(owner.clone());
            ok(200, owner)
        }
        _ => Reply::Json(
            404,
            json!({"success": false, "error": {"code": "not_found"}}),
        ),
    }
}

/// `RelayClient::load` reads this in child processes; it trusts only the
/// synthetic Cloud certificate.
fn cloud_client() -> RelayClient {
    let port = std::env::var(PORT).unwrap().parse().unwrap();
    let cert = URL_SAFE_NO_PAD
        .decode(std::env::var(CERT).unwrap())
        .unwrap();
    connect(port, &cert)
}

fn run(role: &str, vault: &Path, exchange: &Path, server: &Server) -> std::process::Command {
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", TEST, "--nocapture"])
        .env(ROLE, role)
        .env(EXCHANGE, exchange)
        .env(PORT, server.port.to_string())
        .env(CERT, URL_SAFE_NO_PAD.encode(&server.cert_der))
        .env("WISPKEY_VAULT_PATH", vault)
        .env("WISPKEY_PROTECTOR", "file")
        .env("WISPKEY_SESSION_TIMEOUT", "30");
    command
}

fn check(output: std::process::Output, role: &str) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for canary in [MASTER, CRITICAL] {
        assert!(
            !stdout.contains(canary) && !stderr.contains(canary),
            "{role} leaked a secret"
        );
    }
    assert!(output.status.success(), "{role}: {stdout} {stderr}",);
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(120);
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn init_vault() -> Vault {
    Vault::init(MASTER).unwrap();
    let mut vault = Vault::open().unwrap();
    vault.unlock(MASTER).unwrap();
    vault
}

fn owner_binding() -> OwnerBinding {
    OwnerBinding {
        origin: cloud_client().origin().to_owned(),
        account: ACCOUNT.into(),
        generation: 1,
    }
}

fn exchange(name: &str) -> PathBuf {
    PathBuf::from(std::env::var(EXCHANGE).unwrap()).join(name)
}

fn write_device(name: &str, device: &RelayDevicePublic) {
    let wire = json!({
        "deviceId": device.device_id,
        "signingPublicKey": device.signing_public_key,
        "encryptionPublicKey": device.encryption_public_key,
    });
    std::fs::write(exchange(name), wire.to_string()).unwrap();
}

fn read_device(path: &Path) -> RelayDevicePublic {
    let wire: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let field = |name: &str| wire[name].as_str().unwrap().to_owned();
    RelayDevicePublic {
        device_id: field("deviceId"),
        signing_public_key: field("signingPublicKey"),
        encryption_public_key: field("encryptionPublicKey"),
    }
}

#[test]
fn two_installations_settle_a_signed_transfer() {
    if let Ok(role) = std::env::var(ROLE) {
        crate::cloud::relay::TEST_CLIENT
            .set(cloud_client)
            .unwrap_or_else(|_| panic!("test client already set"));
        match role.as_str() {
            "old-setup" => old_setup(),
            "replacement" => replacement(),
            "old-confirm" => old_confirm(),
            "old-restart" => old_restart(),
            other => panic!("unknown role {other}"),
        }
        return;
    }

    let cloud = Arc::new(Mutex::new(Cloud::default()));
    let server = Server::new({
        let cloud = cloud.clone();
        move |seen| handle(&cloud, seen)
    });
    let root = tempfile::tempdir().unwrap();
    let (old, new, shared) = (
        root.path().join("old"),
        root.path().join("new"),
        root.path().join("exchange"),
    );
    for directory in [&old, &new, &shared] {
        std::fs::create_dir(directory).unwrap();
    }

    check(
        run("old-setup", &old, &shared, &server).output().unwrap(),
        "old-setup",
    );
    let owner = read_device(&shared.join("owner.json"));
    cloud.lock().unwrap().owner = Some(json!({
        "generation": 1,
        "deviceId": owner.device_id,
        "signingPublicKey": owner.signing_public_key,
        "encryptionPublicKey": owner.encryption_public_key,
        "presence": "unlocked",
        "claimedAt": 1,
        "lastSeenAt": null,
    }));

    let mut replacement = run("replacement", &new, &shared, &server)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    wait_for("the transfer request", || {
        if replacement.try_wait().unwrap().is_some() {
            return true;
        }
        !cloud.lock().unwrap().created.is_empty()
    });
    if replacement.try_wait().unwrap().is_some() {
        check(replacement.wait_with_output().unwrap(), "replacement");
        unreachable!("the replacement exited before settlement");
    }
    check(
        run("old-confirm", &old, &shared, &server).output().unwrap(),
        "old-confirm",
    );
    check(replacement.wait_with_output().unwrap(), "replacement");
    check(
        run("old-restart", &old, &shared, &server).output().unwrap(),
        "old-restart",
    );

    let read = |name: &str| std::fs::read_to_string(shared.join(name)).unwrap();
    assert_eq!(read("old-code"), read("replacement-code"));
    let replacement_device = read_device(&shared.join("replacement.json"));
    let cloud = cloud.lock().unwrap();
    assert_eq!(
        cloud.created.len(),
        1,
        "a wrong passphrase created a request"
    );
    assert_eq!(
        cloud.outcomes.len(),
        1,
        "the old owner sent another outcome"
    );
    assert_eq!(cloud.outcomes[0]["state"], "released");
    assert_eq!(cloud.claims.len(), 1);
    assert_eq!(cloud.claims[0]["deviceId"], replacement_device.device_id);
    assert_eq!(
        cloud.claims[0]["signingPublicKey"],
        replacement_device.signing_public_key
    );
    assert_ne!(
        replacement_device.signing_public_key,
        owner.signing_public_key
    );
}

/// Old installation: a vault with an active relay device bound as owner
/// generation 1.
fn old_setup() {
    let vault = init_vault();
    vault.relay_set_critical_passphrase(None, CRITICAL).unwrap();
    let device = vault.relay_device_ensure().unwrap();
    write_device("owner.json", &device);
}

/// Replacement installation: stages the intent, rejects a wrong local
/// passphrase without a request, then submits and accepts the signed offer.
fn replacement() {
    let vault = init_vault();
    let device = vault.relay_device_ensure().unwrap();
    vault.relay_set_critical_passphrase(None, CRITICAL).unwrap();
    write_device("replacement.json", &device);
    let owner = read_device(&exchange("owner.json"));
    let key =
        |value: &str| -> [u8; 32] { URL_SAFE_NO_PAD.decode(value).unwrap().try_into().unwrap() };
    let old_owner = Owner {
        generation: 1,
        device_id: owner.device_id.clone(),
        signing_public_key: key(&owner.signing_public_key),
        encryption_public_key: key(&owner.encryption_public_key),
        presence: OwnerPresence::Unlocked,
        claimed_at: 1,
        last_seen_at: None,
    };
    let (issued_at, _) = Vault::session_metadata().unwrap();
    let replacement = Arc::new(
        ReplacementTransfer::stage(cloud_client(), ACCOUNT.into(), old_owner, issued_at).unwrap(),
    );
    let id = replacement.context().client_request_id.clone();
    std::fs::write(
        exchange("replacement-code"),
        replacement.preview()["code"].as_str().unwrap(),
    )
    .unwrap();
    let epoch = stage().unwrap().epoch;
    finish_sign_in(epoch, Ok(SignInOutcome::Replacement(replacement)));
    let (sender, mut receiver) = mpsc::channel(1);
    *JOBS.lock().unwrap() = Some(sender);

    let params = |password| json!({"id": id, "approval_passphrase": password});
    assert_eq!(
        prepare_transfer(&params("wrong synthetic phrase")).unwrap_err()["code"],
        "rejected"
    );
    assert!(
        receiver.try_recv().is_err(),
        "a wrong passphrase queued a request"
    );
    assert_eq!(
        prepare_transfer(&params(CRITICAL)).unwrap()["accepted"],
        true
    );
    let Ok(Job::Transfer {
        epoch: submitted,
        replacement,
        sealed,
    }) = receiver.try_recv()
    else {
        panic!("expected one transfer job");
    };
    let binding = runtime()
        .block_on(replacement.submit(submitted, &sealed))
        .unwrap();
    assert_eq!(
        binding,
        OwnerBinding {
            generation: 2,
            ..owner_binding()
        }
    );
    finish_replacement(submitted, Ok(binding.clone()));
    assert_eq!(stage().unwrap().owner.as_ref(), Some(&binding));
    let settings = super::super::settings::get_settings_response(false).unwrap();
    assert_eq!(
        settings["relay"],
        json!({"role":"owner","state":"connected"})
    );
    let pause = super::super::settings::set_settings_response(&json!({"relay_enabled":false}));
    assert_eq!(pause.unwrap_err()["code"], "unsupported");
}

/// Old installation: stages the delivered intent, shows the comparison code,
/// confirms and sends the signed offer as the request outcome.
fn old_confirm() {
    let vault = Vault::open_with_session().unwrap();
    let binding = owner_binding();
    assert!(current_binding().is_none());
    let (sender, mut receiver) = mpsc::channel(4);
    *JOBS.lock().unwrap() = Some(sender);
    let rt = runtime();
    rt.block_on(poll_inbox());
    assert_eq!(current_binding().unwrap().1, binding);
    assert_eq!(
        approval_attention().unwrap().unwrap().to_string(),
        REQUEST_ID
    );
    {
        let stage = stage().unwrap();
        let (id, staged) = stage
            .transfer
            .as_ref()
            .expect("signed inbox delivered the transfer");
        assert_eq!(id, REQUEST_ID);
        std::fs::write(exchange("old-code"), staged.intent.comparison_code()).unwrap();
    }
    assert_eq!(
        confirm_transfer(&json!({"id": REQUEST_ID})).unwrap()["accepted"],
        true
    );
    assert!(matches!(receiver.try_recv(), Ok(Job::Drain)));
    assert!(approval_attention().unwrap().is_none());
    {
        let stage = stage().unwrap();
        assert!(stage.releases_fenced());
        assert!(matches!(stage.completions[0].outcome, Outcome::Released));
    }
    rt.block_on(drain(
        &RelayDeliveryLedger::new(Utc::now()),
        &mut PolicyEngine::load(),
        None,
    ));
    assert!(vault.relay_release_paused_for_transfer(ACCOUNT, 1).unwrap());
}

/// Old installation after a restart: the stored pause fences releases for
/// the old binding, so it cannot release on behalf of generation 1.
fn old_restart() {
    let vault = Vault::open_with_session().unwrap();
    let releases_paused = vault.relay_release_paused_for_transfer(ACCOUNT, 1).unwrap();
    assert!(releases_paused, "the signed pause did not persist");
    let epoch = stage().unwrap().epoch;
    finish_sign_in(
        epoch,
        Ok(SignInOutcome::Owner {
            binding: owner_binding(),
            releases_paused,
        }),
    );
    {
        let stage = stage().unwrap();
        assert!(stage.releases_fenced());
        assert!(stage.releases.is_empty() && stage.completions.is_empty());
    }
    runtime().block_on(poll_inbox());
    assert!(
        current_binding().is_none(),
        "old generation retained owner authority"
    );
}
