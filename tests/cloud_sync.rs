mod common;
#[path = "cloud_sync/paired.rs"]
mod paired;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use common::*;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::Read,
    net::TcpListener,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

const SECRET: &str = "synthetic-cloud-secret-canary";
const SESSION: &str = "oat_synthetic_session_canary";
const SECOND_SESSION: &str = "oat_synthetic_second_session_canary";

fn hash(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

struct Record {
    owner: &'static str,
    metadata: Value,
    bytes: Vec<u8>,
}
#[derive(Default)]
struct ServerState {
    records: BTreeMap<String, Record>,
    issued_at: i64,
    api_origin: String,
    uploads: Vec<Value>,
    requests: Vec<(String, String)>,
    upload_failure: Option<u16>,
    paired_conflict: Option<&'static str>,
    expired: bool,
    corrupt: bool,
    before_download: Option<Box<dyn FnOnce() + Send>>,
    before_upload_ack: Option<Box<dyn FnOnce() + Send>>,
}
struct Server {
    url: String,
    state: Arc<Mutex<ServerState>>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Server {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(Mutex::new(ServerState {
            issued_at: chrono::Utc::now().timestamp(),
            api_origin: url.clone(),
            ..ServerState::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let state_worker = state.clone();
        let stop_worker = stop.clone();
        let worker = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    while !stop_worker.load(Ordering::Relaxed) {
                        if let Ok(Ok((stream, _))) =
                            tokio::time::timeout(Duration::from_millis(25), listener.accept()).await
                        {
                            let state = state_worker.clone();
                            tokio::spawn(async move {
                                let service = hyper::service::service_fn(move |request| {
                                    handle(request, state.clone())
                                });
                                let _ = hyper::server::conn::http1::Builder::new()
                                    .keep_alive(false)
                                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                                    .await;
                            });
                        }
                    }
                });
        });
        Self {
            url,
            state,
            stop,
            worker: Some(worker),
        }
    }
    fn configure(&self, path: &Path) {
        self.configure_account(path, "fixture-account", SESSION);
    }
    fn configure_account(&self, path: &Path, account: &str, session: &str) {
        let issued_at = self.state.lock().unwrap().issued_at;
        let expires_at = issued_at + 3600;
        let resource = format!("{}/api/v1", self.url);
        let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
        hash.update(b"wispkey-cloud-oauth-v1");
        for value in [
            session,
            "https://issuer.example",
            "fixture-client",
            &self.url,
            &resource,
            account,
            "opaque",
        ] {
            hash.update(&(value.len() as u64).to_be_bytes());
            hash.update(value.as_bytes());
        }
        hash.update(&issued_at.to_be_bytes());
        hash.update(&expires_at.to_be_bytes());
        let binding_sha256 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash.finish());
        write_private_test_file(&path.join("cloud.json"), &json!({"api_url":self.url,"clerk_session_token":session,"user_id":account,"org_id":null,"tier":"Cloud","last_sync":null,
            "oauth_session":{"issuer":"https://issuer.example","client_id":"fixture-client","api_origin":self.url,"resource":format!("{}/api/v1",self.url),"account_id":account,"issued_at":issued_at,"expires_at":expires_at,"token_format":"opaque","binding_sha256":binding_sha256}}).to_string());
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.worker.take().unwrap().join().unwrap();
    }
}

async fn handle(
    request: hyper::Request<hyper::body::Incoming>,
    state: Arc<Mutex<ServerState>>,
) -> std::io::Result<hyper::Response<http_body_util::Full<bytes::Bytes>>> {
    use http_body_util::BodyExt;
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let headers: BTreeMap<String, String> = request
        .headers()
        .iter()
        .map(|(key, value)| (key.as_str().to_owned(), value.to_str().unwrap().to_owned()))
        .collect();
    let body = request
        .into_body()
        .collect()
        .await
        .map_err(std::io::Error::other)?
        .to_bytes();
    let mut state = state.lock().unwrap();
    state.requests.push((method.clone(), path.clone()));
    let authorization = headers.get("authorization").map(String::as_str);
    let owner = if authorization == Some(format!("Bearer {SESSION}").as_str()) {
        Some("fixture-account")
    } else if authorization == Some(format!("Bearer {SECOND_SESSION}").as_str()) {
        Some("second-account")
    } else {
        None
    };
    if state.expired || owner.is_none() {
        return reply(
            401,
            &json!({"error":format!("{SECRET} {SESSION}")})
                .to_string()
                .into_bytes(),
            None,
        );
    }
    let owner = owner.unwrap();
    if path == "/api/v1/billing/status" {
        return reply(
            200,
            &json!({"success":true,"data":{"clerkUserId":owner,"sessionClaims":{"sub":owner,"plan":"cloud","features":["cloud_sync"]},
                "oauth":{"issuer":"https://issuer.example","clientId":"fixture-client","resource":format!("{}/api/v1",state.api_origin),"issuedAt":state.issued_at,"expiresAt":state.issued_at+3600,"tokenFormat":"opaque"}}})
                .to_string()
                .into_bytes(),
            None,
        );
    }
    if path == "/api/v1/partitions" {
        let rows: Vec<_> = state
            .records
            .values()
            .filter(|record| record.owner == owner)
            .map(|record| record.metadata.clone())
            .collect();
        return reply(200, &json!({"data":rows}).to_string().into_bytes(), None);
    }
    let id = path
        .trim_start_matches("/api/v1/partitions/")
        .split('/')
        .next()
        .unwrap()
        .to_owned();
    if state
        .records
        .get(&id)
        .is_some_and(|record| record.owner != owner)
    {
        return reply(404, b"missing", None);
    }
    if path.ends_with("/payload")
        && let Some(callback) = state.before_download.take()
    {
        callback();
    }
    if method == "PUT" {
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert!(!body.to_string().contains(SECRET));
        assert!(!body.to_string().contains("test-password"));
        state.uploads.push(body.clone());
        if let Some(record) = state.records.get(&id) {
            if record.metadata["last_mutation_id"] == body["mutationId"] {
                return reply(
                    200,
                    &json!({"data":record.metadata}).to_string().into_bytes(),
                    None,
                );
            }
            if headers.get("if-match")
                != Some(&format!(
                    "\"{}\"",
                    record.metadata["revision"].as_str().unwrap()
                ))
            {
                return reply(409, b"conflict", None);
            }
        } else if headers.get("if-none-match").map(String::as_str) != Some("*") {
            return reply(409, b"conflict", None);
        }
        let bytes = BASE64
            .decode(body["encryptedPayloadBase64"].as_str().unwrap())
            .unwrap();
        assert_eq!(hash(&bytes), body["contentHash"]);
        let metadata = json!({"id":id,"revision":uuid::Uuid::new_v4().to_string(),"content_hash":hash(&bytes),"size_bytes":bytes.len(),"last_mutation_id":body["mutationId"]});
        state.records.insert(
            id,
            Record {
                owner,
                metadata: metadata.clone(),
                bytes,
            },
        );
        if let Some(callback) = state.before_upload_ack.take() {
            callback();
        }
        if let Some(status) = state.upload_failure.take() {
            if status == 0 {
                return Err(std::io::Error::other("synthetic lost acknowledgement"));
            }
            return reply(status, format!("{SECRET} {SESSION}").as_bytes(), None);
        }
        reply(
            200,
            &json!({"data":metadata}).to_string().into_bytes(),
            None,
        )
    } else if let Some(record) = state.records.get(&id) {
        let mut response = if path.ends_with("/payload") {
            let revision = format!("\"{}\"", record.metadata["revision"].as_str().unwrap());
            if headers.get("if-match") != Some(&revision) {
                return reply(409, b"conflict", None);
            }
            let mut bytes = record.bytes.clone();
            if state.corrupt {
                let last = bytes.len() - 1;
                bytes[last] ^= 1;
            }
            reply(200, &bytes, Some(&revision))?
        } else {
            reply(
                200,
                &json!({"data":record.metadata}).to_string().into_bytes(),
                None,
            )?
        };
        if let Some(stamp) = headers.get("x-wispkey-sync-time") {
            let headers = response.headers_mut();
            headers.insert("x-wispkey-sync-time", stamp.parse().unwrap());
            if let Some(conflict) = state.paired_conflict {
                headers.insert("x-wispkey-sync-conflict", conflict.parse().unwrap());
            }
        }
        Ok(response)
    } else {
        reply(404, b"missing", None)
    }
}
fn reply(
    status: u16,
    bytes: &[u8],
    etag: Option<&str>,
) -> std::io::Result<hyper::Response<http_body_util::Full<bytes::Bytes>>> {
    let mut response = hyper::Response::builder().status(status);
    if let Some(etag) = etag {
        response = response.header("ETag", etag);
    }
    Ok(response
        .body(http_body_util::Full::new(bytes::Bytes::copy_from_slice(
            bytes,
        )))
        .unwrap())
}

fn add(path: &Path, name: &str, value: &str, partition: &str) {
    let input = path.join("input.txt");
    write_private_test_file(&input, value);
    run_wispkey_json(
        path,
        &[
            "--format",
            "json",
            "add",
            "--ring",
            "routine",
            name,
            "--value-file",
            input.to_str().unwrap(),
            "--partition",
            partition,
        ],
    );
}
fn transfer(path: &Path, command: &str) -> Value {
    run_wispkey_bundle_json(path, &["--format", "json", "cloud", command, "personal"])
}
fn status(path: &Path) -> Value {
    run_wispkey_json(path, &["--format", "json", "cloud", "status", "--remote"])
}
fn verify_secret(path: &Path, name: &str, expected: &str) {
    let output = wispkey_bin()
        .args(["exec", "--credential", name, "--stdin", "--"])
        .arg(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "decrypted_cloud_secret_child"])
        .env("WISPKEY_VAULT_PATH", path)
        .env("WISPKEY_PASSWORD", "test-password")
        .env("WISPKEY_PROTECTOR", "file")
        .env("WK_EXPECTED_HASH", hash(format!("{expected}\n").as_bytes()))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "secret handoff validation failed: {} {}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
}
#[test]
#[ignore = "invoked by cloud round-trip tests with synthetic stdin and expected digest"]
fn decrypted_cloud_secret_child() {
    let mut bytes = Vec::new();
    std::io::stdin().read_to_end(&mut bytes).unwrap();
    assert!(
        hash(&bytes) == std::env::var("WK_EXPECTED_HASH").unwrap(),
        "decrypted secret digest differs"
    );
}
pub const TEST_BUNDLE_PASSPHRASE: &str = "test-bundle-passphrase";
fn run_wispkey_bundle(vault_dir: &Path, args: &[&str]) -> std::process::Output {
    run_wispkey_with_bundle_passphrase(vault_dir, args, TEST_BUNDLE_PASSPHRASE)
}

fn run_wispkey_with_bundle_passphrase(
    vault_dir: &Path,
    args: &[&str],
    passphrase: &str,
) -> std::process::Output {
    wispkey_bin()
        .args(args)
        .env("WISPKEY_VAULT_PATH", vault_dir)
        .env("WISPKEY_PASSWORD", "test-password")
        .env("WISPKEY_BUNDLE_PASSPHRASE", passphrase)
        .env("WISPKEY_PROTECTOR", "file")
        .output()
        .expect("failed to run wispkey")
}

fn run_wispkey_bundle_json(vault_dir: &Path, args: &[&str]) -> Value {
    let output = run_wispkey_bundle(vault_dir, args);
    output_json(args, output)
}

#[test]
fn bidirectional_sync_acknowledges_only_identical_divergent_snapshots() {
    let server = Server::new();
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    for dir in [&first, &second] {
        init_vault(dir.path());
        server.configure(dir.path());
    }
    add(first.path(), "base-key", SECRET, "personal");
    transfer(first.path(), "push");
    transfer(second.path(), "pull");
    for dir in [&first, &second] {
        run_wispkey_json(
            dir.path(),
            &[
                "--format",
                "json",
                "ring",
                "base-key",
                "--set",
                "restricted",
            ],
        );
    }
    transfer(first.path(), "push");
    let uploads = server.state.lock().unwrap().uploads.len();
    // Manual pull keeps its explicit conflict even for identical content.
    assert!(
        !run_wispkey_bundle(second.path(), &["cloud", "pull", "personal"])
            .status
            .success()
    );
    assert_eq!(status(second.path())["partitions"][0]["conflict"], true);
    assert!(
        !run_wispkey_with_bundle_passphrase(
            second.path(),
            &["cloud", "sync"],
            "wrong-passphrase-here"
        )
        .status
        .success()
    );
    assert_eq!(status(second.path())["partitions"][0]["conflict"], true);
    let synced = run_wispkey_bundle_json(second.path(), &["--format", "json", "cloud", "sync"]);
    assert_eq!(synced["partitions"][0]["outcome"], "unchanged");
    assert_eq!(synced["partitions"][0]["local_changes_pending"], false);
    assert_eq!(server.state.lock().unwrap().uploads.len(), uploads);
    let report = status(second.path());
    assert_eq!(report["partitions"][0]["conflict"], false);
    assert_eq!(report["partitions"][0]["remote_changes_pending"], false);
    assert_eq!(report["partitions"][0]["local_changes_pending"], false);

    // Any real difference, including only the access ring, still conflicts.
    run_wispkey_json(
        first.path(),
        &["--format", "json", "ring", "base-key", "--set", "critical"],
    );
    transfer(first.path(), "push");
    add(
        second.path(),
        "local-change",
        "synthetic-local-change",
        "personal",
    );
    assert!(
        !run_wispkey_bundle(second.path(), &["cloud", "sync"])
            .status
            .success()
    );
    assert_eq!(status(second.path())["partitions"][0]["conflict"], true);
    verify_secret(second.path(), "local-change", "synthetic-local-change");
}

fn journal(path: &Path) -> Value {
    let db = rusqlite::Connection::open(path.join("vault.db")).unwrap();
    let raw: String = db
        .query_row(
            "SELECT value FROM vault_meta WHERE key LIKE 'cloud_sync_v1:%'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    serde_json::from_str(&raw).unwrap()
}

#[test]
fn mismatched_sync_journal_cannot_redirect_a_transfer() {
    let server = Server::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    init_vault(path);
    server.configure(path);
    add(path, "base-key", SECRET, "personal");
    transfer(path, "push");
    let original = journal(path);
    let db = rusqlite::Connection::open(path.join("vault.db")).unwrap();
    server.state.lock().unwrap().requests.clear();
    for field in ["project", "partition", "remote_id"] {
        let mut changed = original.clone();
        changed[field] = json!("other");
        assert_eq!(
            db.execute(
                "UPDATE vault_meta SET value=?1 WHERE key GLOB 'cloud_sync_v1:*'",
                [changed.to_string()],
            )
            .unwrap(),
            1
        );
        for args in [&["cloud", "sync"][..], &["cloud", "push", "personal"]] {
            let result = run_wispkey_bundle(path, args);
            assert!(!result.status.success());
            assert!(String::from_utf8_lossy(&result.stderr).contains("invalid_sync_state"));
        }
        assert!(journal(path) == changed);
    }
    assert!(server.state.lock().unwrap().requests.is_empty());
    verify_secret(path, "base-key", SECRET);
}

#[test]
fn ciphertext_download_checks_sign_in_before_publishing_without_a_vault() {
    let server = Server::new();
    let source = tempfile::tempdir().unwrap();
    init_vault(source.path());
    server.configure(source.path());
    add(source.path(), "base-key", SECRET, "personal");
    transfer(source.path(), "push");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let output = path.join("encrypted.wkcs");
    let args = [
        "cloud",
        "pull",
        "personal",
        "--project",
        "default",
        "--download-to",
        output.to_str().unwrap(),
    ];
    server.configure(path);
    let target = path.to_owned();
    server.state.lock().unwrap().before_download = Some(Box::new(move || {
        assert!(run_wispkey(&target, &["cloud", "logout"]).status.success());
    }));
    let result = run_wispkey(path, &args);
    assert!(server.state.lock().unwrap().before_download.is_none());
    assert!(!result.status.success());
    assert!(!output.exists());
    server.configure(path);
    assert!(run_wispkey(path, &args).status.success());
    assert!(std::fs::read(output).unwrap().starts_with(b"WKCS"));
    assert!(!path.join("vault.db").exists());
}

#[test]
fn expired_cloud_session_stops_manual_transfers_before_contact() {
    let server = Server::new();
    let dir = tempfile::tempdir().unwrap();
    init_vault(dir.path());
    server.state.lock().unwrap().issued_at -= 7200;
    server.configure(dir.path());
    add(dir.path(), "unsent", SECRET, "personal");
    for args in [
        &["cloud", "sync"][..],
        &["cloud", "push", "personal"],
        &["cloud", "pull", "personal"],
    ] {
        let result = run_wispkey_bundle(dir.path(), args);
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("cloud_session_expired"));
    }
    assert!(server.state.lock().unwrap().requests.is_empty());
    verify_secret(dir.path(), "unsent", SECRET);
}

#[test]
fn manual_download_rechecks_authority_before_applying_or_acknowledging() {
    let server = Server::new();
    let source = tempfile::tempdir().unwrap();
    let destination = tempfile::tempdir().unwrap();
    for dir in [&source, &destination] {
        init_vault(dir.path());
        server.configure(dir.path());
    }
    add(source.path(), "base-key", SECRET, "personal");
    transfer(source.path(), "push");
    let path = destination.path();
    transfer(path, "pull");
    let before = journal(path);
    add(source.path(), "new-key", "synthetic-new", "personal");
    transfer(source.path(), "push");
    assert!(
        run_wispkey(path, &["project", "create", "other"])
            .status
            .success()
    );

    for (change, command) in [
        (&["lock"][..], &["cloud", "pull", "personal"][..]),
        (&["unlock", "--timeout", "30"], &["cloud", "sync"]),
        (&["project", "use", "other"], &["cloud", "pull", "personal"]),
        (&["cloud", "logout"], &["cloud", "sync"]),
    ] {
        let target = path.to_owned();
        server.state.lock().unwrap().before_download = Some(Box::new(move || {
            assert!(run_wispkey(&target, change).status.success());
        }));
        let result = run_wispkey_bundle(path, command);
        assert!(server.state.lock().unwrap().before_download.is_none());
        assert!(
            !result.status.success(),
            "accepted download after {change:?}"
        );
        if change == ["lock"] {
            assert!(!path.join("session").exists());
            assert!(run_wispkey(path, &["unlock"]).status.success());
        } else if change[0] == "project" {
            assert!(
                run_wispkey(path, &["project", "use", "default"])
                    .status
                    .success()
            );
        }
        assert!(journal(path) == before, "journal changed after {change:?}");
        let list = run_wispkey_json(path, &["--format", "json", "list"]);
        assert_eq!(credential_names(&list), vec!["base-key"]);
    }
    server.configure(path);
    transfer(path, "pull");
    verify_secret(path, "new-key", "synthetic-new");
}

#[test]
fn manual_upload_keeps_pending_mutation_when_the_session_changes_before_receipt() {
    let server = Server::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    init_vault(path);
    server.configure(path);
    add(path, "base-key", SECRET, "personal");
    let target = path.to_owned();
    server.state.lock().unwrap().before_upload_ack = Some(Box::new(move || {
        assert!(run_wispkey(&target, &["lock"]).status.success());
    }));
    let result = run_wispkey_bundle(path, &["cloud", "push", "personal"]);
    assert!(!result.status.success());
    assert!(!path.join("session").exists());
    let state = journal(path);
    assert!(state["revision"].is_null() && state["pending"].is_object());
    assert!(run_wispkey(path, &["unlock"]).status.success());
    transfer(path, "push");
    assert!(journal(path)["pending"].is_null());
    let state = server.state.lock().unwrap();
    assert_eq!(state.uploads.len(), 2);
    assert!(state.uploads[0] == state.uploads[1]);
}

#[test]
fn changed_ring_never_replays_an_uncertain_upload_with_the_old_policy() {
    for committed in [true, false] {
        let server = Server::new();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        init_vault(path);
        server.configure(path);
        add(path, "base-key", SECRET, "personal");
        server.state.lock().unwrap().upload_failure = Some(0);
        assert!(
            !run_wispkey_bundle(path, &["cloud", "push", "personal"])
                .status
                .success()
        );
        let pending = journal(path)["pending"].clone();
        assert!(pending.is_object());
        if !committed {
            // Simulate an interrupted first write with no remote revision.
            server.state.lock().unwrap().records.clear();
        }
        run_wispkey_json(
            path,
            &[
                "--format",
                "json",
                "ring",
                "base-key",
                "--set",
                "restricted",
            ],
        );
        let retry = run_wispkey_bundle(path, &["--format", "json", "cloud", "sync"]);
        assert_eq!(
            server.state.lock().unwrap().uploads.len(),
            1,
            "sent the old ring again"
        );
        if committed {
            let result = output_json(&["cloud", "sync"], retry);
            assert_eq!(result["partitions"][0]["local_changes_pending"], true);
            assert!(journal(path)["pending"].is_null());
        } else {
            assert!(!retry.status.success());
            assert_eq!(status(path)["partitions"][0]["conflict"], true);
            assert!(journal(path)["pending"] == pending);
            run_wispkey_bundle_json(
                path,
                &[
                    "--format",
                    "json",
                    "cloud",
                    "resolve",
                    "personal",
                    "--keep",
                    "local",
                    "--remote-revision",
                    "absent",
                ],
            );
            assert!(journal(path)["pending"].is_null());
            let state = server.state.lock().unwrap();
            assert_eq!(state.uploads.len(), 2);
            assert!(state.uploads[0]["mutationId"] != state.uploads[1]["mutationId"]);
        }
    }
}

const DEVICE_FILES: [&str; 4] = [
    "cloud-auto.json",
    "cloud-auto-checkpoint.json",
    "analytics-id",
    "analytics-day",
];

#[test]
fn backup_cannot_claim_device_files_before_opt_in() {
    let dir = tempfile::tempdir().unwrap();
    init_vault(dir.path());
    for file in DEVICE_FILES
        .into_iter()
        .chain(["CLOUD-AUTO.JSON", "Analytics-ID"])
    {
        let output = dir.path().join(file);
        let result = run_wispkey_bundle(
            dir.path(),
            &["backup", "create", "--output", output.to_str().unwrap()],
        );
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("protected active-vault file"));
        assert!(!output.exists());
    }
}

#[cfg(unix)]
#[test]
fn doctor_reports_exposed_device_files() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    init_vault(dir.path());
    for file in DEVICE_FILES {
        let path = dir.path().join(file);
        std::fs::write(&path, b"synthetic").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let result = run_wispkey(dir.path(), &["--format", "json", "doctor"]);
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    let check = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "vault.permissions")
        .unwrap();
    assert_eq!(check["status"], "fail");
    let message = check["message"].as_str().unwrap();
    assert!(DEVICE_FILES.iter().all(|name| message.contains(name)));
}

#[test]
fn opting_out_preserves_an_existing_archive_at_an_analytics_path() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    init_vault(path);
    let file = path.join("fixture.wkbackup");
    assert!(
        run_wispkey_bundle(
            path,
            &["backup", "create", "--output", file.to_str().unwrap()]
        )
        .status
        .success()
    );
    let archive = std::fs::read(&file).unwrap();
    let id = path.join("analytics-id");
    write_private_test_file(&id, &uuid::Uuid::new_v4().to_string());
    for name in ["analytics-day", "analytics-id"] {
        let target = path.join(name);
        std::fs::rename(&file, &target).unwrap();
        let result = run_wispkey(path, &["analytics", "off"]);
        assert!(!result.status.success());
        assert!(std::fs::read(&target).unwrap() == archive);
        std::fs::rename(&target, &file).unwrap();
        assert!(!id.exists());
    }
}

#[cfg(feature = "experimental-sync")]
mod automatic {
    use super::*;
    use std::io::Write;
    use std::process::Stdio;

    fn prepared() -> (Server, tempfile::TempDir, String) {
        let server = Server::new();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        init_vault(path);
        server.configure(path);
        add(path, "base-key", SECRET, "personal");
        transfer(path, "push");
        let key = prepare_key(path, "personal");
        (server, dir, key)
    }

    fn prepare_args(partition: &str) -> [&str; 6] {
        [
            "cloud",
            "auto",
            "prepare",
            partition,
            "--project",
            "default",
        ]
    }

    fn prepare_key(path: &Path, partition: &str) -> String {
        let args = [&["--format", "json"][..], &prepare_args(partition)].concat();
        let response = run_wispkey_json(path, &args);
        assert_eq!(response["state"], "prepared");
        response["request"]
            .as_str()
            .unwrap()
            .split('.')
            .nth(4)
            .unwrap()
            .to_owned()
    }

    // The loopback fixture echoes the paired request timestamp. The local Worker
    // suite separately exercises operator approval and signed requests.
    fn enable(path: &Path) {
        let mut child = wispkey_bin()
            .env("WISPKEY_VAULT_PATH", path)
            .env("WISPKEY_PROTECTOR", "file")
            .args(["cloud", "auto", "on"])
            .args(["personal", "--project", "default"])
            .arg("--bundle-passphrase-stdin")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(TEST_BUNDLE_PASSPHRASE.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }

    fn enabled() -> (Server, tempfile::TempDir) {
        let (server, dir, _) = prepared();
        enable(dir.path());
        server.state.lock().unwrap().requests.clear();
        (server, dir)
    }

    #[test]
    fn cancel_prepared_sync_and_choose_another_partition_after_restart() {
        let (server, dir, original) = prepared();
        let path = dir.path();
        assert!(
            run_wispkey(path, &["partition", "create", "other"])
                .status
                .success()
        );
        add(path, "second", SECRET, "other");
        run_wispkey_bundle_json(path, &["--format", "json", "cloud", "push", "other"]);
        server.state.lock().unwrap().requests.clear();
        let status = || run_wispkey_json(path, &["--format", "json", "cloud", "auto", "status"]);
        let off = || run_wispkey_json(path, &["--format", "json", "cloud", "auto", "off"]);
        let switch = || run_wispkey(path, &prepare_args("other"));
        assert!(!switch().status.success());
        let lock = std::fs::File::open(path.join("cloud-sync.lock")).unwrap();
        lock.try_lock().unwrap();
        assert!(
            !run_wispkey(path, &["cloud", "auto", "off"])
                .status
                .success()
        );
        drop(lock);
        assert_eq!(status()["partition"], "personal");
        assert_eq!(status()["enabled"], false);
        assert_eq!(off(), json!({"state":"disabled"}));
        assert_eq!(status(), json!({"state":"disabled"}));
        assert_eq!(off(), json!({"state":"disabled"}));
        assert!(!path.join("cloud-auto-checkpoint.json").exists());
        assert!(
            !run_wispkey(path, &["cloud", "auto", "once"])
                .status
                .success()
        );
        assert_eq!(prepare_key(path, "other"), original);
        assert_eq!(status()["partition"], "other");
        off();
        assert_eq!(prepare_key(path, "personal"), original);
        assert!(server.state.lock().unwrap().requests.is_empty());

        enable(path);
        // Once paired, even a repeated stop must preserve the binding.
        assert_eq!(off()["enabled"], false);
        assert_eq!(off()["partition"], "personal");
        assert!(!switch().status.success());
        enable(path);
        assert_eq!(status()["enabled"], true);
    }

    #[test]
    fn cancelled_setup_keeps_the_key_bound_to_the_account_and_deployment() {
        let (server, dir, original) = prepared();
        let path = dir.path();
        run_wispkey_json(path, &["--format", "json", "cloud", "auto", "off"]);
        let other = Server::new();
        for (deployment, account, session) in [
            (&server, "second-account", SECOND_SESSION),
            (&other, "fixture-account", SESSION),
        ] {
            deployment.configure_account(path, account, session);
            transfer(path, "push");
            let attempt = run_wispkey(path, &prepare_args("personal"));
            assert!(!attempt.status.success());
            assert!(
                String::from_utf8_lossy(&attempt.stderr).contains("automatic sync policy is stale")
            );
        }
        server.configure(path);
        assert_eq!(prepare_key(path, "personal"), original);
    }

    #[test]
    fn cancellation_cannot_overwrite_an_unexpected_checkpoint() {
        let (server, dir, _) = prepared();
        let path = dir.path();
        let checkpoint = path.join("cloud-auto-checkpoint.json");
        write_private_test_file(&checkpoint, "interrupted");
        let before = std::fs::read(path.join("cloud-auto.json")).unwrap();
        server.state.lock().unwrap().requests.clear();
        let attempt = run_wispkey(path, &["cloud", "auto", "off"]);
        assert!(!attempt.status.success());
        assert!(before == std::fs::read(path.join("cloud-auto.json")).unwrap());
        assert_eq!(std::fs::read_to_string(checkpoint).unwrap(), "interrupted");
        assert!(server.state.lock().unwrap().requests.is_empty());
    }

    #[test]
    fn busy_sync_preserves_the_existing_checkpoint() {
        let (server, dir) = enabled();
        let path = dir.path();
        let checkpoint = || std::fs::read(path.join("cloud-auto-checkpoint.json")).unwrap();
        let before = checkpoint();
        let lock = std::fs::File::open(path.join("cloud-sync.lock")).unwrap();
        lock.try_lock().unwrap();
        let attempt = run_wispkey(path, &["cloud", "auto", "once"]);
        assert!(!attempt.status.success());
        assert!(String::from_utf8_lossy(&attempt.stderr).contains("sync_already_running"));
        assert!(server.state.lock().unwrap().requests.is_empty());
        assert!(checkpoint() == before, "a busy lock changed the checkpoint");
    }

    #[test]
    fn paired_conflicts_are_consistent_in_status_and_journal() {
        let (server, dir) = enabled();
        for side in ["peer", "local"] {
            server.state.lock().unwrap().paired_conflict = Some(side);
            let attempt = run_wispkey(dir.path(), &["--format", "json", "cloud", "auto", "once"]);
            assert!(!attempt.status.success());
            let reply: Value = serde_json::from_slice(&attempt.stdout).unwrap();
            assert_eq!(reply["status"]["state"], "conflict");
            assert_eq!(reply["status"]["peer_conflict"], side == "peer");
            assert_eq!(journal(dir.path())["last_error"], "conflict");
        }
    }

    #[test]
    fn revoke_stops_local_sync_before_rejecting_a_changed_project() {
        let (server, dir) = enabled();
        let path = dir.path();
        for action in ["create", "use"] {
            assert!(
                run_wispkey(path, &["project", action, "other"])
                    .status
                    .success()
            );
        }
        assert!(
            !run_wispkey(path, &["cloud", "auto", "revoke"])
                .status
                .success()
        );
        assert!(server.state.lock().unwrap().requests.is_empty());
        assert!(
            run_wispkey(path, &["project", "use", "default"])
                .status
                .success()
        );
        let status = run_wispkey_json(path, &["--format", "json", "cloud", "auto", "status"]);
        assert_eq!(status["state"], "disabled");
        assert_eq!(status["enabled"], false);
    }
}

#[cfg(not(feature = "experimental-sync"))]
#[test]
fn watch_and_automatic_sync_are_unavailable_without_experimental_feature() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        &["cloud", "watch", "personal", "--for-seconds", "1"][..],
        &["cloud", "auto", "status"],
    ] {
        let output = run_wispkey(dir.path(), args);
        assert!(!output.status.success());
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(
            diagnostic.contains("unrecognized subcommand")
                || diagnostic.contains("experimental-sync")
        );
    }
    assert!(!dir.path().join("vault.db").exists());
}

#[cfg(feature = "experimental-sync")]
mod foreground_watch {
    use super::*;
    use std::process::{Child, Command, Output, Stdio};
    use std::time::Instant;

    fn command(path: &Path, args: &[&str]) -> Command {
        let mut command = wispkey_bin();
        command
            .args(args)
            .env("WISPKEY_VAULT_PATH", path)
            // Intentionally present: watch must never use this to unlock a vault.
            .env("WISPKEY_PASSWORD", "test-password")
            .env("WISPKEY_PROTECTOR", "file")
            .env_remove("WISPKEY_BUNDLE_PASSPHRASE")
            .env_remove("WISPKEY_PROJECT")
            .env_remove("WISPKEY_SESSION_TIMEOUT")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn initialize(server: &Server, path: &Path) {
        let output = command(path, &["init"]).output().unwrap();
        assert_success(&output);
        server.configure(path);
        write_private_test_file(&path.join("watch-passphrase"), TEST_BUNDLE_PASSPHRASE);
    }

    fn wait_for_child_exit(
        child: &mut Child,
        timeout: Duration,
    ) -> Option<std::process::ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = child.try_wait().expect("poll child") {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn finish(child: &mut ChildGuard) -> Output {
        let status = wait_for_child_exit(&mut child.0, Duration::from_secs(20))
            .expect("bounded foreground watch failed to terminate");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        child
            .0
            .stdout
            .take()
            .unwrap()
            .read_to_end(&mut stdout)
            .unwrap();
        child
            .0
            .stderr
            .take()
            .unwrap()
            .read_to_end(&mut stderr)
            .unwrap();
        Output {
            status,
            stdout,
            stderr,
        }
    }

    fn assert_success(output: &Output) {
        assert!(
            output.status.success(),
            "command failed\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_redacted(output);
    }

    fn assert_redacted(output: &Output) {
        for bytes in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(bytes);
            for secret in [
                SECRET,
                SESSION,
                SECOND_SESSION,
                "test-password",
                TEST_BUNDLE_PASSPHRASE,
            ] {
                assert!(
                    !text.contains(secret),
                    "watch output disclosed synthetic secret material"
                );
            }
        }
    }

    fn tracked_pair() -> (Server, tempfile::TempDir, tempfile::TempDir) {
        let server = Server::new();
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        for dir in [&first, &second] {
            initialize(&server, dir.path());
        }
        add(first.path(), "base-key", SECRET, "personal");
        transfer(first.path(), "push");
        transfer(second.path(), "pull");
        (server, first, second)
    }

    #[test]
    fn session_watch_autosyncs_only_selected_partitions_and_stops_on_lock() {
        let (server, first, _second) = tracked_pair();
        for partition in ["shared", "excluded"] {
            assert_success(
                &command(first.path(), &["partition", "create", partition])
                    .output()
                    .unwrap(),
            );
            add(first.path(), partition, SECRET, partition);
            run_wispkey_bundle_json(
                first.path(),
                &["--format", "json", "cloud", "push", partition],
            );
        }
        let before = server.state.lock().unwrap().requests.len();
        let mut watcher = ChildGuard(
            command(
                first.path(),
                &[
                    "cloud",
                    "watch",
                    "personal",
                    "shared",
                    "--bundle-passphrase-file",
                    first.path().join("watch-passphrase").to_str().unwrap(),
                ],
            )
            .spawn()
            .unwrap(),
        );
        let startup = Instant::now() + Duration::from_secs(10);
        while server.state.lock().unwrap().requests[before..]
            .iter()
            .filter(|(method, path)| method == "GET" && path.starts_with("/api/v1/partitions/"))
            .count()
            < 2
        {
            assert!(
                Instant::now() < startup,
                "selected scopes never started polling"
            );
            assert!(
                watcher.0.try_wait().unwrap().is_none(),
                "watch exited at startup"
            );
            thread::sleep(Duration::from_millis(25));
        }
        for partition in ["personal", "shared", "excluded"] {
            add(
                first.path(),
                &format!("{partition}-saved"),
                SECRET,
                partition,
            );
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let report = status(first.path());
            let partitions = report["partitions"].as_array().unwrap();
            assert_eq!(partitions.len(), 3);
            if partitions.iter().all(|row| {
                row["local_changes_pending"] == (row["partition"] == "excluded")
                    && row["remote_changes_pending"] == false
            }) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "selected saves never reached Cloud"
            );
            assert!(
                watcher.0.try_wait().unwrap().is_none(),
                "watch exited before saves"
            );
            thread::sleep(Duration::from_millis(100));
        }
        assert_success(&command(first.path(), &["lock"]).output().unwrap());
        let output = finish(&mut watcher);
        assert!(!output.status.success());
        assert_redacted(&output);
        assert_eq!(server.state.lock().unwrap().uploads.len(), 5);
    }
    fn watch_command(path: &Path, seconds: &str) -> Command {
        command(
            path,
            &[
                "--format",
                "json",
                "cloud",
                "watch",
                "personal",
                "--bundle-passphrase-file",
                path.join("watch-passphrase").to_str().unwrap(),
                "--for-seconds",
                seconds,
            ],
        )
    }

    fn watch(path: &Path) -> Output {
        let mut child = ChildGuard(watch_command(path, "5").spawn().unwrap());
        finish(&mut child)
    }

    #[test]
    fn upload_deadline_preserves_pending_ciphertext_for_manual_reconciliation() {
        let (server, first, _second) = tracked_pair();
        add(
            first.path(),
            "local-edit",
            "synthetic-local-edit",
            "personal",
        );
        let (accepted, upload_started) = std::sync::mpsc::sync_channel(1);
        let (release, blocked) = std::sync::mpsc::sync_channel(1);
        server.state.lock().unwrap().before_upload_ack = Some(Box::new(move || {
            accepted
                .send(())
                .expect("watch test must observe the upload");
            blocked
                .recv_timeout(Duration::from_secs(25))
                .expect("watch test must release the acknowledgement after the deadline");
        }));
        let before = journal(first.path());
        // Allow time for debug-build encryption, then keep the real acknowledgement
        // blocked until the CLI reaches its deadline.
        let mut child = ChildGuard(watch_command(first.path(), "15").spawn().unwrap());
        upload_started
            .recv_timeout(Duration::from_secs(20))
            .expect("deadline test did not submit a real upload");
        let stopped = finish(&mut child);
        release
            .send(())
            .expect("watch must finish while its upload acknowledgement is held");
        assert_success(&stopped);
        let report: Value = serde_json::from_slice(&stopped.stdout).unwrap();
        assert_eq!(report["watch"]["stopped"], "duration");
        assert_eq!(report["watch"]["reconciliation_required"], true);
        assert_eq!(journal(first.path())["revision"], before["revision"]);
        assert!(!journal(first.path())["pending"].is_null());
        let uploads = server.state.lock().unwrap().uploads.len();
        assert_eq!(uploads, 2, "fixture never accepted the uncertain upload");
        let rejected = watch(first.path());
        assert!(
            !rejected.status.success(),
            "watch silently enrolled an uncertain baseline"
        );
        assert_redacted(&rejected);
        assert_eq!(server.state.lock().unwrap().uploads.len(), uploads);
        transfer(first.path(), "push");
        assert!(journal(first.path())["pending"].is_null());
        let state = server.state.lock().unwrap();
        assert_eq!(state.uploads.len(), uploads + 1);
        assert_eq!(
            state.uploads[1], state.uploads[2],
            "manual reconciliation changed uncertain ciphertext"
        );
    }
}
