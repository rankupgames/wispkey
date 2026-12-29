//! Two independent vaults, separate process sessions and a TLS loopback broker.
use super::*;
mod fixture;
use crate::core::{
    AddCredentialRequest, CredentialType, ExistingLoginInput, ExistingLoginMode, LIFECYCLE_ACTIVE,
    access_ring::AccessRing,
    auth::{AuthRegistration, ProviderExpiry},
    relay::access::{Right, Scope, Session},
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as URL;
use fixture::{Broker, Endpoint};
use serde_json::Value;
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
};

const PASS: &str = "synthetic owner partition passphrase";
const PASSWORD: &str = "synthetic owner session password";
const STEP: &str = "synthetic owner presence proof";
const MARKER: &str = "synthetic owner api value";
const REPLACED: &str = "synthetic owner replacement";
const LOGIN: &str = "synthetic owner login";
const EDIT: &str = "synthetic edited login";
const PROJECT: &str = "default";
const PART: &str = "personal";
const ORIGIN: &str = "https://api.example";

fn safe(bytes: &[u8]) {
    for s in [
        PASS,
        PASSWORD,
        STEP,
        MARKER,
        LOGIN,
        EDIT,
        REPLACED,
        "oat_synthetic_sync_fixture",
    ] {
        assert!(
            !bytes.windows(s.len()).any(|x| x == s.as_bytes()),
            "fixture material disclosed"
        );
    }
}

fn active() -> Vault {
    Vault::init(PASSWORD).unwrap();
    let mut v = Vault::open().unwrap();
    v.unlock(PASSWORD).unwrap();
    v
}
fn live(pin: &Scope) -> (tokio::sync::watch::Sender<Option<Scope>>, Session) {
    let (tx, rx) = tokio::sync::watch::channel(Some(pin.clone()));
    (tx, Session::bind(pin.clone(), rx).unwrap())
}

fn add(v: &Vault, name: &str) {
    v.add_classified_credential(
        AddCredentialRequest::new(name, CredentialType::BearerToken, MARKER)
            .hosts(Some("api.example"))
            .partition(Some(PART))
            .project(Some(PROJECT)),
        Some(AccessRing::Routine),
    )
    .unwrap();
}

fn provision(v: &Vault) -> Broker {
    let device = v.relay_device_ensure().unwrap();
    v.relay_set_critical_passphrase(None, STEP).unwrap();
    let uuid = || uuid::Uuid::new_v4().to_string();
    let server = Broker::new(Scope {
        issuer: "https://issuer.example".into(),
        resource: String::new(),
        account: "user_fixture".into(),
        client: "synthetic-cli".into(),
        vault: uuid(),
        project: uuid(),
        partition: uuid(),
        root: device.signing_public_key,
        epoch: 1,
        policy_revision: 1,
    });
    add(v, "token");
    add(v, "identity");
    v.register_auth(
        PROJECT,
        "identity",
        AuthRegistration {
            provider: "synthetic".into(),
            account: "test".into(),
            origins: vec![ORIGIN.into()],
            provider_expiry: ProviderExpiry::NonExpiring,
            use_until: Some(chrono::Utc::now() + chrono::Duration::hours(1)),
        },
    )
    .unwrap();
    let payload = json!({"username":"test","password":LOGIN}).to_string();
    let mut request = AddCredentialRequest::new("login", CredentialType::WebsiteLogin, &payload)
        .hosts(Some("api.example"))
        .partition(Some(PART))
        .project(Some(PROJECT));
    request.origin = Some(ORIGIN);
    request.lifecycle_state = Some(LIFECYCLE_ACTIVE);
    v.add_classified_credential(request, Some(AccessRing::Routine))
        .unwrap();
    server
}

fn replace(v: &Vault, secret: &str) {
    v.prepare_value_update(PROJECT, PART, "token")
        .unwrap()
        .commit(secret)
        .unwrap();
}
fn check_login(v: &Vault, expected: &str) {
    let data: Value =
        serde_json::from_str(&v.decrypt_credential_for_transfer(PROJECT, "login").unwrap())
            .unwrap();
    assert!(data["password"] == expected && v.get_credential("login").unwrap().origin == ORIGIN);
}
// Advance the private test schedule, keeping authorization and expiry clocks real.
fn due(v: &Vault) {
    let id = v.sync_opt_ins().unwrap().pop().unwrap();
    let data = v.sync_preferences(&id).unwrap().unwrap();
    let mut s = Schedule::decode(&data).unwrap();
    s.retry_at = 0;
    v.save_sync_preferences(&id, Some(&data), &s.encode().unwrap(), None)
        .unwrap();
}
async fn step(v: &Vault, client: &mut CloudClient) -> Status {
    due(v);
    client.background_cycle(v).await.unwrap();
    let mut rows = client.background_status(v).unwrap();
    assert_eq!(rows.len(), 1);
    safe(&serde_json::to_vec(&rows).unwrap());
    rows.pop().unwrap()
}

#[derive(Serialize, Deserialize)]
enum Task {
    Join,
    Answer(Signed, Signed),
    Enable(Box<SyncTicket>),
    Follow,
    Edit,
    Conflict,
    Resolve(String),
    Observe(u8),
    Revoked,
    Denied,
}

fn child_test(name: &str, path: &std::path::Path, request: Option<&(Endpoint, Task)>) -> Value {
    let prefix = module_path!().split_once("::").unwrap().1;
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", &format!("{prefix}::{name}"), "--nocapture"])
        .env("WISPKEY_VAULT_PATH", path)
        .env("WISPKEY_SESSION_TIMEOUT", "30")
        .env("WISPKEY_PROTECTOR", "file")
        .env_remove("WISPKEY_PASSWORD")
        .env_remove("WISPKEY_PROJECT")
        .env("WK_SYNTHETIC_BACKGROUND", name)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if request.is_some() || name == "polling_latency" {
        cmd.arg("--ignored");
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(r) = request {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(r).unwrap())
            .unwrap();
    }
    let output = child.wait_with_output().unwrap();
    safe(&output.stdout);
    safe(&output.stderr);
    assert!(
        output.status.success(),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let out = String::from_utf8(output.stdout).unwrap();
    assert!(out.contains("1 passed"));
    if request.is_none() {
        for line in out.lines().filter(|l| l.starts_with("propagation ")) {
            println!("{line}");
        }
        return Value::Null;
    }
    serde_json::from_str(
        out.lines()
            .find_map(|line| line.strip_prefix("result="))
            .unwrap(),
    )
    .unwrap()
}

#[tokio::test]
#[ignore = "peer commands are invoked by the isolated paired test"]
async fn peer() {
    assert_eq!(std::env::var("WK_SYNTHETIC_BACKGROUND").unwrap(), "peer");
    let mut buf = Vec::new();
    std::io::stdin()
        .take(1 << 18)
        .read_to_end(&mut buf)
        .unwrap();
    let (api, task): (Endpoint, Task) = serde_json::from_slice(&buf).unwrap();
    let v = if matches!(task, Task::Join) {
        active()
    } else {
        Vault::open_with_session().unwrap()
    };
    let mut client = api.client();
    let (_tx, session) = live(&api.pin);
    let result = match task {
        Task::Join => {
            client
                .synchronize_partition(&v, PART, PASS, SyncMode::Pull, None)
                .await
                .unwrap();
            check_login(&v, LOGIN);
            assert!(client.background_status(&v).unwrap().is_empty());
            json!(
                session
                    .propose(&v, "Second owner", &[Right::Replicate])
                    .unwrap()
            )
        }
        Task::Answer(r, c) => json!(session.answer(&v, &r, &c).unwrap()),
        Task::Enable(t) => {
            client.enable_background(&v, PART, *t, PASS).await.unwrap();
            assert_eq!(
                client.background_status(&v).unwrap()[0].state,
                Health::Pending
            );
            Value::Null
        }
        Task::Follow => {
            let status = step(&v, &mut client).await;
            if status.state == Health::Acknowledged {
                assert!(v.decrypt_credential_value("token").unwrap() == REPLACED);
                assert!(v.get_credential("temporary").is_ok());
                let identity = v.get_credential("identity").unwrap();
                let auth = v.auth_metadata_for_id(&identity.id).unwrap().unwrap();
                assert!(auth.use_until.is_some() && auth.revoked_at.is_none());
                assert_eq!(
                    v.transport_access_ring(&identity.id).unwrap(),
                    AccessRing::Routine
                );
                json!({"status":status,"auth":auth.id})
            } else {
                assert!(v.decrypt_credential_value("token").unwrap() == MARKER);
                json!({"status":status})
            }
        }
        Task::Edit => {
            v.remove_credential("temporary").unwrap();
            v.prepare_existing_login(PROJECT, PART, "login", ORIGIN, ExistingLoginMode::Update)
                .unwrap()
                .commit(&ExistingLoginInput::new("test".into(), EDIT.into()).unwrap())
                .unwrap();
            v.rotate_wisp_token("token").unwrap();
            json!(step(&v, &mut client).await)
        }
        Task::Conflict => {
            replace(&v, "synthetic-conflict");
            assert_eq!(step(&v, &mut client).await.state, Health::Conflict);
            assert!(v.decrypt_credential_value("token").unwrap() == "synthetic-conflict");
            json!(step(&v, &mut client).await)
        }
        Task::Resolve(revision) => {
            let result = client
                .synchronize_partition(&v, PART, PASS, SyncMode::Sync, Some(("remote", &revision)))
                .await
                .unwrap();
            let path = result.recovery_path.unwrap();
            let bytes = std::fs::read(path).unwrap();
            safe(&bytes);
            let recovered: Snapshot =
                crate::bundle::decrypt_payload_bytes(MAGIC, &bytes, PASS, MAX_BYTES as u64)
                    .unwrap();
            assert!(
                serde_json::to_value(recovered).unwrap()["credentials"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["value"] == "synthetic-conflict")
            );
            json!(result.remote_revision)
        }
        Task::Revoked => {
            let status = step(&v, &mut client).await;
            assert!(v.decrypt_credential_value("identity").is_err());
            json!(status)
        }
        Task::Observe(sample) => json!(wait_for(&v, &mut client, sample).await),
        Task::Denied => json!(step(&v, &mut client).await),
    };
    println!("result={result}");
}

#[test]
fn paired_polling() {
    if std::env::var("WK_SYNTHETIC_BACKGROUND").as_deref() != Ok("paired_polling") {
        let dir = tempfile::tempdir().unwrap();
        child_test("paired_polling", dir.path(), None);
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(pair(false));
}

#[test]
#[ignore = "ten real poll intervals against the two-process HTTPS fixture"]
fn polling_latency() {
    if std::env::var("WK_SYNTHETIC_BACKGROUND").as_deref() != Ok("polling_latency") {
        let dir = tempfile::tempdir().unwrap();
        child_test("polling_latency", dir.path(), None);
        return;
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(pair(true));
}

// Exercise the actual due times on disk. A restart must not imply that the
// last acknowledged revision is fresh or reset a failed attempt's backoff.
async fn wait_for(v: &Vault, c: &mut CloudClient, sample: u8) -> String {
    let end = Instant::now() + Duration::from_secs(48);
    loop {
        c.background_cycle(v).await.unwrap();
        let status = c.background_status(v).unwrap().pop().unwrap();
        if status.state == Health::Acknowledged
            && v.decrypt_credential_value("token").unwrap() == format!("synthetic sample {sample}")
        {
            return status.acknowledged_revision.unwrap();
        }
        assert!(
            Instant::now() < end,
            "confirmation timeout {:?}",
            status.state
        );
        tokio::time::sleep(TICK).await;
    }
}

async fn measure(a: &Vault, client: &mut CloudClient, peer: impl Fn(Task) -> Value) {
    const SAMPLES: u8 = 10;
    let mut ms = Vec::new();
    for sample in 0..SAMPLES {
        let start = Instant::now();
        replace(a, &format!("synthetic sample {sample}"));
        let confirmed = wait_for(a, client, sample).await;
        assert_eq!(peer(Task::Observe(sample)), confirmed);
        ms.push(start.elapsed().as_millis());
    }
    ms.sort_unstable();
    let p95 = ms[(95 * ms.len()).div_ceil(100) - 1];
    println!(
        "propagation healthy_samples={} poll_s={POLL} p95_ms={p95} samples_ms={ms:?}",
        ms.len()
    );
    assert!(p95 < 45_000);
}

async fn pair(benchmark: bool) {
    let a = active();
    let broker = provision(&a);
    let api = &broker.endpoint;
    let mut client = api.client();
    let b = tempfile::tempdir().unwrap();
    let peer = |task| child_test("peer", b.path(), Some(&(api.clone(), task)));
    client.background_cycle(&a).await.unwrap();
    assert_eq!(broker.state.lock().unwrap().requests, 0);
    assert!(!Vault::background_due_check().unwrap());
    let base = client
        .synchronize_partition(&a, PART, PASS, SyncMode::Push, None)
        .await
        .unwrap()
        .remote_revision
        .unwrap();
    let request: Signed = serde_json::from_value(peer(Task::Join)).unwrap();
    let (_tx, s) = live(&api.pin);
    let challenge = s.challenge(&a, &request).unwrap();
    let answer: Signed =
        serde_json::from_value(peer(Task::Answer(request.clone(), challenge.clone()))).unwrap();
    s.approve(
        &a,
        &request,
        &challenge,
        &answer,
        &request.fingerprint(),
        STEP,
    )
    .unwrap();
    broker.state.lock().unwrap().automatic_only = true;
    // The partition passphrase cannot stand in for a fresh owner approval.
    assert!(
        client
            .approve_background(&a, &s, &request, PART, PASS)
            .is_err()
    );
    let ticket = client
        .approve_background(&a, &s, &request, PART, STEP)
        .unwrap();
    broker.register(&ticket);
    assert!(
        client
            .enable_background(&a, PART, ticket.clone(), PASS)
            .await
            .is_err()
    );
    peer(Task::Enable(Box::new(ticket)));

    let (_tx, s) = live(&api.pin);
    let req = s.propose(&a, "First owner", &[Right::Replicate]).unwrap();
    let challenge = s.challenge(&a, &req).unwrap();
    let answer = s.answer(&a, &req, &challenge).unwrap();
    let approval = s
        .approve(&a, &req, &challenge, &answer, &req.fingerprint(), STEP)
        .unwrap();
    let ticket = client.approve_background(&a, &s, &req, PART, STEP).unwrap();
    broker.register(&ticket);
    broker.state.lock().unwrap().transcript = Some(json!({
        "scope":api.pin,"request":URL.encode(req.as_bytes()),"challenge":URL.encode(challenge.as_bytes()),
        "answer":URL.encode(answer.as_bytes()),"approval":URL.encode(approval.as_bytes())
    }));
    assert!(
        client
            .enable_background(&a, PART, ticket.clone(), "incorrect-partition-key")
            .await
            .is_err()
    );
    assert!(a.sync_opt_ins().unwrap().is_empty());
    client
        .enable_background(&a, PART, ticket, PASS)
        .await
        .unwrap();
    assert!(Vault::background_due_check().unwrap());
    let first = step(&a, &mut client).await;
    assert_eq!(first.state, Health::Acknowledged);
    assert_eq!(first.acknowledged_revision.as_ref(), Some(&base));
    if benchmark {
        return measure(&a, &mut client, peer).await;
    }
    let t = Instant::now();
    add(&a, "temporary");
    replace(&a, REPLACED);
    assert_eq!(
        client.background_status(&a).unwrap()[0].state,
        Health::Pending
    );
    broker.state.lock().unwrap().lost = true;
    let pending = step(&a, &mut client).await;
    assert_eq!(pending.state, Health::ReconciliationRequired);
    assert_eq!(pending.acknowledged_revision.as_ref(), Some(&base));
    let count = broker.state.lock().unwrap().uploads.len();
    let calls = broker.state.lock().unwrap().requests;
    let reported = client
        .synchronize_partition(&a, PART, PASS, SyncMode::Sync, None)
        .await;
    assert!(
        matches!(reported,Err(CloudError::ApiError(ref message)) if message.starts_with("pending upload"))
    );
    assert_eq!(broker.state.lock().unwrap().requests, calls);
    // A newly approved job for this same partition cannot inherit the old write.
    let id = a.sync_opt_ins().unwrap().pop().unwrap();
    let encoded = a.sync_preferences(&id).unwrap().unwrap();
    let mut replacement = Schedule::decode(&encoded).unwrap();
    replacement.generation = uuid::Uuid::new_v4().to_string();
    let job = Automatic {
        vault: &a,
        schedule: &replacement,
        id: &id,
    };
    let state = client.load_state(&a, PROJECT, PART).unwrap();
    assert!(
        !state
            .pending
            .unwrap()
            .body
            .eligible(job.transfer(&|| Ok(())))
    );
    let new = step(&a, &mut client).await;
    assert_eq!(new.state, Health::Acknowledged);
    assert_eq!(broker.state.lock().unwrap().uploads.len(), count);
    let current = new.acknowledged_revision.unwrap();
    assert_ne!(current, base);
    broker.state.lock().unwrap().unavailable = true;
    let res = peer(Task::Follow);
    assert_eq!(res["status"]["state"], "offline");
    broker.state.lock().unwrap().unavailable = false;
    broker.state.lock().unwrap().corrupt = true;
    assert_eq!(peer(Task::Follow)["status"]["acknowledged_revision"], base);
    broker.state.lock().unwrap().corrupt = false;
    let res = peer(Task::Follow);
    assert_eq!(res["status"]["acknowledged_revision"], current);
    let identity = a.get_credential("identity").unwrap();
    assert_eq!(
        res["auth"],
        a.auth_metadata_for_id(&identity.id).unwrap().unwrap().id
    );
    println!(
        "propagation interrupted_and_recovered_ms={}",
        t.elapsed().as_millis()
    );
    let t = Instant::now();
    let old_token = a.get_credential("token").unwrap().wisp_token;
    let edit = peer(Task::Edit);
    assert_eq!(edit["state"], "acknowledged");
    // A sign-out or account replacement while the final signed decision
    // travels to the client must stop its local commit.
    let saved = client.config.clone();
    broker.state.lock().unwrap().on_commit = Some(Box::new(|| {
        save_config(&CloudConfig::default()).unwrap();
    }));
    assert_eq!(step(&a, &mut client).await.state, Health::StalePolicy);
    check_login(&a, LOGIN);
    save_config(&saved).unwrap();
    // Lock during the same boundary. Reopen under a new session and retry.
    broker.state.lock().unwrap().on_commit = Some(Box::new(|| {
        Vault::open_with_session().unwrap().lock().unwrap();
    }));
    due(&a);
    assert!(client.background_cycle(&a).await.is_err());
    assert_eq!(summary(&saved).unwrap(), json!({"state":"locked"}));
    drop(a);
    let mut a = Vault::open().unwrap();
    a.unlock(PASSWORD).unwrap();
    check_login(&a, LOGIN);
    assert_eq!(step(&a, &mut client).await.state, Health::Acknowledged);
    check_login(&a, EDIT);
    assert!(a.get_credential("temporary").is_err());
    assert!(a.get_credential("token").unwrap().wisp_token != old_token);
    println!(
        "propagation edited_with_session_interruptions_ms={}",
        t.elapsed().as_millis()
    );

    replace(&a, MARKER);
    broker.state.lock().unwrap().suppress_write = true;
    assert_eq!(
        step(&a, &mut client).await.state,
        Health::ReconciliationRequired
    );
    let result = step(&a, &mut client).await;
    let ids = broker.state.lock().unwrap().uploads.clone();
    assert!(ids.len() >= 2 && ids[ids.len() - 2] == ids[ids.len() - 1]);
    let chosen = result.acknowledged_revision.unwrap();
    assert_eq!(peer(Task::Conflict)["state"], "conflict");
    broker.state.lock().unwrap().automatic_only = false;
    assert_eq!(peer(Task::Resolve(chosen.clone())), chosen);
    broker.state.lock().unwrap().automatic_only = true;
    a.revoke_auth(PROJECT, "identity").unwrap();
    let t = Instant::now();
    assert_eq!(step(&a, &mut client).await.state, Health::Acknowledged);
    assert_eq!(peer(Task::Revoked)["state"], "acknowledged");
    println!(
        "propagation credential_revocation_ms={}",
        t.elapsed().as_millis()
    );

    let (_tx, session) = live(&api.pin);
    session.revoke(&a, &request).unwrap();
    let t = Instant::now();
    assert_eq!(peer(Task::Denied)["state"], "stale_policy");
    println!("propagation device_denial_ms={}", t.elapsed().as_millis());
    let old = client.config.clone();
    let mut other = old.clone();
    other.user_id = Some("different".into());
    save_config(&other).unwrap();
    let before = broker.state.lock().unwrap().requests;
    assert_eq!(step(&a, &mut client).await.state, Health::StalePolicy);
    assert_eq!(broker.state.lock().unwrap().requests, before);
    save_config(&old).unwrap();
    let queued = a.sync_preferences(&id).unwrap().unwrap();
    let delayed = Schedule::decode(&queued).unwrap();
    client.disable_background(&a, PART).unwrap();
    assert!(
        client
            .lease(&a, &delayed, &id, Some(&queued))
            .await
            .is_err()
    );
    assert!(
        a.save_sync_preferences(&id, Some(&queued), &queued, None)
            .is_err()
    );
    assert_eq!(broker.state.lock().unwrap().requests, before);
    // Re-enable with current consent before checking the live ring again.
    client
        .enable_background(&a, PART, delayed.ticket, PASS)
        .await
        .unwrap();
    let before = broker.state.lock().unwrap().requests;
    a.set_access_ring(PROJECT, "token", AccessRing::Restricted, None)
        .unwrap();
    assert_eq!(step(&a, &mut client).await.state, Health::StalePolicy);
    assert_eq!(broker.state.lock().unwrap().requests, before);
    client.disable_background(&a, PART).unwrap();
    client.background_cycle(&a).await.unwrap();
    assert_eq!(broker.state.lock().unwrap().requests, before);
    assert!(a.sync_opt_ins().unwrap().is_empty());
    safe(&std::fs::read(Vault::vault_dir().join("vault.db")).unwrap());
    let mut v = Vault::open_with_session().unwrap();
    v.lock().unwrap();
    assert!(!Vault::background_due_check().unwrap());
    assert!(cycle().await.is_err());
    assert_eq!(summary(&old).unwrap(), json!({"state":"disabled"}));
}
