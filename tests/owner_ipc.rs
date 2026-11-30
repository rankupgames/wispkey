#[path = "common/owner_ipc_capture.rs"]
mod capture;
mod common;

use capture::PhaseCapture;

use common::*;
use serde_json::json;
use std::io::Read;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use wispkey::owner_ipc;

struct OwnerServer {
    child: ChildGuard,
    logs: Arc<Mutex<Vec<u8>>>,
    reader: Option<thread::JoinHandle<()>>,
    phases: Arc<Mutex<PhaseCapture>>,
}

impl OwnerServer {
    fn stop(&mut self) {
        let _ = self.child.0.kill();
        let _ = self.child.0.wait();
        if let Some(reader) = self.reader.take() {
            reader.join().expect("server log reader");
        }
    }

    fn captured_logs(&mut self) -> String {
        self.stop();
        String::from_utf8_lossy(&self.logs.lock().unwrap()).into_owned()
    }

    fn report_phase_baseline(&mut self) {
        self.stop();
        let (_, report) = self.phases.lock().unwrap().snapshot_since(0);
        if !report.is_empty() {
            eprintln!("{report}");
        }
    }
}

impl Drop for OwnerServer {
    fn drop(&mut self) {
        let failing = thread::panicking();
        let before_cleanup = if failing {
            let (index, report) = self
                .phases
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .snapshot_since(0);
            eprintln!(
                "owner IPC failure phases before cleanup (server_pid={}):\n{report}",
                self.child.0.id()
            );
            index
        } else {
            0
        };
        self.stop();
        if failing {
            let (_, report) = self
                .phases
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .snapshot_since(before_cleanup);
            if !report.is_empty() {
                eprintln!(
                    "owner IPC failure phases after drain (server_pid={}):\n{report}",
                    self.child.0.id()
                );
            }
        }
    }
}

fn start_owner_ipc(vault_dir: &std::path::Path) -> OwnerServer {
    let started = Instant::now();
    let mut child = ChildGuard(
        wispkey_bin()
            .args(["tray", "--ipc-only"])
            .env("WISPKEY_VAULT_PATH", vault_dir)
            .env("WISPKEY_PASSWORD", "test-password")
            .env("WISPKEY_PROTECTOR", "file")
            .env("WISPKEY_OWNER_IPC_DIAGNOSTICS", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn owner ipc"),
    );
    let mut stderr = child.0.stderr.take().expect("server stderr");
    let logs = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&logs);
    let phases = Arc::new(Mutex::new(PhaseCapture::new(child.0.id())));
    let captured_phases = Arc::clone(&phases);
    let reader = thread::spawn(move || {
        let mut buffer = [0; 4096];
        while let Ok(size) = stderr.read(&mut buffer) {
            if size == 0 {
                break;
            }
            captured_phases.lock().unwrap().feed(&buffer[..size]);
            // Keep draining even after reaching the capture limit. An unread
            // pipe can block tracing before the server handles a request.
            let mut logs = captured.lock().unwrap();
            let keep = size.min(262_144_usize.saturating_sub(logs.len()));
            logs.extend_from_slice(&buffer[..keep]);
        }
    });
    let server = OwnerServer {
        child,
        logs,
        reader: Some(reader),
        phases,
    };
    wait_for_owner_info(vault_dir);
    eprintln!(
        "owner IPC readiness: {} ms (server_pid={})",
        started.elapsed().as_millis(),
        server.child.0.id()
    );
    server
}

async fn owner_call(vault_dir: &std::path::Path, request: serde_json::Value) -> serde_json::Value {
    let path = vault_dir.join("owner.sock");
    let started = Instant::now();
    owner_ipc::call(&path, request)
        .await
        .unwrap_or_else(|error| {
            let server_pid = std::fs::read(vault_dir.join("owner.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<owner_ipc::OwnerEndpoint>(&bytes).ok())
                .map_or(0, |endpoint| endpoint.pid);
            panic!(
                "owner IPC request failed after {} ms (server_pid={server_pid}): {error}",
                started.elapsed().as_millis()
            )
        })
}

async fn raw_owner_connection(
    vault_dir: &std::path::Path,
) -> impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin {
    #[cfg(unix)]
    {
        tokio::net::UnixStream::connect(vault_dir.join("owner.sock"))
            .await
            .expect("connect raw owner client")
    }
    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ClientOptions;
        use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;

        let metadata: owner_ipc::OwnerEndpoint = serde_json::from_slice(
            &std::fs::read(vault_dir.join("owner.json")).expect("owner metadata"),
        )
        .expect("decode owner metadata");
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut retry = tokio::time::interval(Duration::from_millis(10));
            loop {
                retry.tick().await;
                match ClientOptions::new().open(&metadata.endpoint) {
                    Ok(client) => return client,
                    Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {}
                    Err(error) => panic!("connect raw owner client: {error}"),
                }
            }
        })
        .await
        .expect("raw owner connection deadline")
    }
}

async fn abandon_owner_response(vault_dir: &std::path::Path, mut request: serde_json::Value) {
    use tokio::io::AsyncWriteExt;

    // The echoed ID exceeds transport buffers, so receipt cannot complete before
    // this client closes without reading. No handler delay or test hook is used.
    request["id"] = json!("x".repeat(2 * 1024 * 1024));
    let mut encoded = serde_json::to_vec(&request).expect("encode raw request");
    encoded.push(b'\n');
    let mut client = raw_owner_connection(vault_dir).await;
    tokio::time::timeout(Duration::from_secs(5), client.write_all(&encoded))
        .await
        .expect("raw request write deadline")
        .expect("write raw request");
    drop(client);
}

#[tokio::test]
async fn abandoned_response_keeps_the_server_and_completed_mutation() {
    let dir = tempfile::tempdir().expect("vault dir");
    init_vault(dir.path());
    let mut server = start_owner_ipc(dir.path());
    abandon_owner_response(
        dir.path(),
        json!({"method":"create_project","params":{
            "name":"abandoned-response-fixture","destination_confirmed":true
        }}),
    )
    .await;
    let listed = tokio::time::timeout(
        Duration::from_secs(7),
        owner_call(dir.path(), json!({"method":"list_projects"})),
    )
    .await
    .expect("owner server did not accept a client after a dropped response");
    assert_eq!(listed["ok"], true, "{listed}");
    assert!(
        listed["result"]["projects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|project| project["name"] == "abandoned-response-fixture")
    );
    assert!(server.child.0.try_wait().expect("server state").is_none());
    assert!(
        server
            .captured_logs()
            .contains("owner ipc response delivery failed")
    );
}

#[tokio::test]
async fn abandoned_shutdown_response_still_exits_successfully() {
    let dir = tempfile::tempdir().expect("vault dir");
    let mut server = start_owner_ipc(dir.path());
    abandon_owner_response(dir.path(), json!({"method":"shutdown"})).await;
    let status = tokio::time::timeout(Duration::from_secs(7), async {
        let mut poll = tokio::time::interval(Duration::from_millis(10));
        loop {
            poll.tick().await;
            if let Some(status) = server.child.0.try_wait().expect("server state") {
                return status;
            }
        }
    })
    .await
    .expect("shutdown did not stop the server after its client disconnected");
    assert!(status.success(), "shutdown exit status: {status}");
    assert!(!dir.path().join("owner.json").exists());
    assert!(
        server
            .captured_logs()
            .contains("owner ipc response delivery failed")
    );
}

#[tokio::test]
async fn partial_request_times_out_and_releases_the_serial_listener() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().expect("vault dir");
    let _server = start_owner_ipc(dir.path());
    let mut client = raw_owner_connection(dir.path()).await;
    client
        .write_all(b"{\"method\":")
        .await
        .expect("partial request");
    let closed = tokio::time::timeout(Duration::from_secs(12), client.read(&mut [0u8; 1]))
        .await
        .expect("partial owner request kept the serial listener beyond its deadline");
    match closed {
        Ok(bytes) => assert_eq!(bytes, 0, "timed-out connection must close"),
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe),
    }
    assert_eq!(
        tokio::time::timeout(
            Duration::from_secs(7),
            owner_call(dir.path(), json!({"method":"status"})),
        )
        .await
        .expect("listener did not recover after closing a partial request")["ok"],
        true
    );
}

#[tokio::test]
async fn external_lock_discards_staged_imports_without_status_polling() {
    let dir = tempfile::tempdir().expect("vault dir");
    init_vault(dir.path());
    let _server = start_owner_ipc(dir.path());
    let source = dir.path().join(".env.external-lock-fixture");
    write_private_test_file(&source, "FIXTURE_API_KEY=external-lock-staged-value\n");
    let mut plans = Vec::new();
    for _ in 0..4 {
        let preview = owner_call(
            dir.path(),
            json!({"method":"import_preview","params":{
                "paths":[source],"project":"external-lock-fixture"
            }}),
        )
        .await;
        assert_eq!(preview["ok"], true, "{preview}");
        plans.push(preview["result"]["plan_id"].clone());
    }
    assert!(run_wispkey(dir.path(), &["lock"]).status.success());
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    let mut discarded = false;
    for plan in plans {
        interval.tick().await;
        // Cancellation runs without opening the vault or consulting session
        // validity, so only housekeeping can have removed this untouched plan.
        let response = owner_call(
            dir.path(),
            json!({"method":"import_cancel","params":{
                "plan_id":plan
            }}),
        )
        .await;
        if response["error"]["code"] == "plan_unavailable" {
            discarded = true;
        } else {
            assert!(!discarded, "housekeeping must discard every staged plan");
            assert_eq!(response["result"]["cancelled"], true, "{response}");
        }
    }
    assert!(
        discarded,
        "external lock left staged plans available for every bounded probe"
    );
}

#[tokio::test]
async fn desktop_initializes_once_and_shares_cli_lock_state() {
    let dir = tempfile::tempdir().expect("vault dir");
    let mut server = start_owner_ipc(dir.path());
    let status = owner_call(dir.path(), json!({"id":"status","method":"status"})).await;
    assert_eq!(status["result"]["initialized"], false);
    let mismatch = owner_call(
        dir.path(),
        json!({"id":"create","method":"initialize","params":{
            "password":"test-password", "password_confirmation":"different-fixture-password"
        }}),
    )
    .await;
    assert_eq!(mismatch["error"]["code"], "invalid_input");
    assert!(!dir.path().join("vault.db").exists());
    let initialized = owner_call(
        dir.path(),
        json!({"id":"create","method":"initialize","params":{
            "password":"test-password", "password_confirmation":"test-password"
        }}),
    )
    .await;
    assert_eq!(
        initialized["result"]["session_active"], true,
        "{initialized}"
    );
    let duplicate = owner_call(dir.path(), json!({"id":"again","method":"initialize","params":{
        "password":"replacement-fixture-password", "password_confirmation":"replacement-fixture-password"
    }})).await;
    assert_eq!(duplicate["error"]["code"], "already_initialized");
    let locked = owner_call(dir.path(), json!({"id":"lock","method":"lock"})).await;
    assert_eq!(locked["result"]["session_active"], false);
    let wrong = owner_call(
        dir.path(),
        json!({"id":"wrong","method":"unlock","params":{"password":"wrong-fixture-password"}}),
    )
    .await;
    assert_eq!(wrong["error"]["code"], "unauthorized");
    let unlocked = owner_call(dir.path(), json!({"id":"unlock","method":"unlock","params":{"password":"test-password","remember":true}})).await;
    assert_eq!(unlocked["result"]["session_active"], true, "{unlocked}");
    assert!(dir.path().join("session-protector").exists());
    let cli_status = wispkey_bin()
        .arg("status")
        .env("WISPKEY_VAULT_PATH", dir.path())
        .output()
        .expect("CLI status");
    assert!(cli_status.status.success());
    let logs = server.captured_logs();
    for value in [
        "test-password",
        "wrong-fixture-password",
        "replacement-fixture-password",
    ] {
        assert!(!logs.contains(value));
    }
}

#[tokio::test]
async fn desktop_import_review_is_metadata_only_and_commit_is_consumed() {
    let dir = tempfile::tempdir().expect("vault dir");
    init_vault(dir.path());
    let mut server = start_owner_ipc(dir.path());
    let source = dir.path().join(".env.desktop-fixture");
    let content = "FIXTURE_API_KEY=desktop-import-canary-value\nPORT=8123\n";
    std::fs::write(&source, content).expect("fixture source");
    for params in [
        json!({"paths":[source],"project":7}),
        json!({"paths":[source],"directory":dir.path(),"project":"desktop-fixture"}),
    ] {
        let rejected = owner_call(
            dir.path(),
            json!({"id":"invalid-preview","method":"import_preview","params":params}),
        )
        .await;
        assert_eq!(rejected["error"]["code"], "invalid_input");
    }
    let preview = owner_call(
        dir.path(),
        json!({"id":"preview","method":"import_preview","params":{
            "paths":[source],"project":"desktop-fixture"
        }}),
    )
    .await;
    assert_eq!(preview["ok"], true, "{preview}");
    let result = &preview["result"];
    assert!(!result.to_string().contains("desktop-import-canary-value"));
    assert!(!result.to_string().contains("wk_"));
    let item = result["items"]
        .as_array()
        .expect("preview items")
        .iter()
        .find(|item| item["key"] == "FIXTURE_API_KEY")
        .expect("secret key");
    let commit = json!({"id":"commit","method":"import_commit","params":{
        "plan_id":result["plan_id"],"project":"desktop-fixture", "environment":"desktop-fixture", "destination_confirmed":true,
        "items":result["items"].as_array().unwrap().iter().map(|row| json!({
            "id":row["id"],"environment":row["environment"],"selected":row["id"] == item["id"],"hosts":"api.example.test","action":"keep"
        })).collect::<Vec<_>>(), "rewrite_http":false
    }});
    let saved = owner_call(dir.path(), commit.clone()).await;
    assert_eq!(saved["ok"], true, "{saved}");
    assert_eq!(saved["result"]["imported"], 1);
    assert_eq!(saved["result"]["files"][0]["status"], "unchanged");
    assert_eq!(std::fs::read_to_string(&source).unwrap(), content);
    assert_eq!(
        owner_call(dir.path(), commit).await["error"]["code"],
        "plan_unavailable"
    );
    let list = owner_call(
        dir.path(),
        json!({"id":"list","method":"list_credentials","params":{"all_projects":true}}),
    )
    .await;
    let credential = list["result"]["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["project"] == "desktop-fixture")
        .expect("import destination");
    assert_eq!(credential["partition"], "desktop-fixture");
    assert!(!list.to_string().contains("desktop-import-canary-value"));
    assert!(!list.to_string().contains("wisp_token"));
    let logs = server.captured_logs();
    assert!(!logs.contains("desktop-import-canary-value"));
    assert!(!logs.contains("FIXTURE_API_KEY"));
}

#[tokio::test]
async fn generated_website_login_requires_destination_and_returns_only_metadata() {
    let dir = tempfile::tempdir().expect("vault dir");
    init_vault(dir.path());
    let mut server = start_owner_ipc(dir.path());
    let mut request = json!({ "id":"generate", "method":"generate_login", "params": {
        "name":"careers", "username":"synthetic@example.com", "url":"https://careers.example.com/login",
        "project":"career-ops", "partition":"job-applications"
    }});
    assert_eq!(owner_call(dir.path(), request.clone()).await["ok"], false);
    request["params"]["destination_confirmed"] = json!(true);
    let response = owner_call(dir.path(), request).await;
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(response["result"]["origin"], "https://careers.example.com");
    assert_eq!(response["result"]["lifecycle_state"], "pending");
    for forbidden in ["password", "wisp_token", "encrypted_value"] {
        assert!(!response.to_string().contains(forbidden));
    }
    // No owner IPC fill/reveal method accompanies the metadata-only generator.
    assert_eq!(
        owner_call(dir.path(), json!({"id":"reveal","method":"browser_fill"})).await["ok"],
        false
    );
    let logs = server.captured_logs();
    assert!(!logs.contains("encrypted_value"));
    server.report_phase_baseline();
}

#[tokio::test]
async fn repeated_owner_requests_do_not_block_on_test_logging() {
    let dir = tempfile::tempdir().expect("vault dir");
    init_vault(dir.path());
    let _server = start_owner_ipc(dir.path());
    // Exceed a pipe buffer with synthetic, non-secret log fields.
    let request_id = "logging-load-".repeat(512);
    for _ in 0..40 {
        let response = tokio::time::timeout(
            Duration::from_secs(6),
            owner_call(dir.path(), json!({"id": request_id, "method": "status"})),
        )
        .await
        .expect("owner request stalled while collecting server logs");
        assert_eq!(response["ok"], true);
    }
}

#[tokio::test]
async fn concurrent_owner_clients_complete_against_one_server() {
    let dir = tempfile::tempdir().expect("vault dir");
    init_vault(dir.path());
    let _server = start_owner_ipc(dir.path());
    let mut clients = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let path = dir.path().to_path_buf();
        clients.spawn(async move {
            for _ in 0..8 {
                let response =
                    owner_call(&path, json!({"id": "concurrency", "method": "status"})).await;
                assert_eq!(response["ok"], true);
            }
        });
    }
    tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(result) = clients.join_next().await {
            result.expect("client task");
        }
    })
    .await
    .expect("concurrent owner requests stalled");
}

#[tokio::test]
async fn owner_ipc_adds_one_credential_without_returning_secret() {
    let dir = tempfile::tempdir().expect("vault dir");
    init_vault(dir.path());
    let _server = start_owner_ipc(dir.path());
    let response = owner_call(
        dir.path(),
        json!({
            "id": "1",
            "method": "add_credential",
            "params": {
                "name": "openai-key",
                "type": "bearer_token",
                "value": "sk-live-never-log-this",
                "description": "OpenAI",
                "tags": "openai",
                "hosts": "api.openai.com",
                "destination_confirmed": true
            }
        }),
    )
    .await;
    assert_eq!(response["ok"], true);
    let encoded = response.to_string();
    assert!(!encoded.contains("sk-live-never-log-this"));
    assert!(!encoded.contains("wk_"));
    assert_eq!(response["result"]["credentials"][0]["name"], "openai-key");

    let listed = owner_call(
        dir.path(),
        json!({ "id": "2", "method": "list_credentials" }),
    )
    .await;
    assert_eq!(listed["result"]["credentials"][0]["name"], "openai-key");
    assert!(!listed.to_string().contains("sk-live-never-log-this"));
    assert!(
        listed["result"]["credentials"][0]
            .get("wisp_token")
            .is_none()
    );

    let invalid_login = owner_call(
        dir.path(),
        json!({"id":"invalid-login", "method":"add_credential", "params":{
            "name":"unstructured-login", "type":"website_login",
            "value":"synthetic-unstructured-login", "destination_confirmed":true
        }}),
    )
    .await;
    assert_eq!(invalid_login["ok"], false, "{invalid_login}");
    assert_eq!(invalid_login["error"]["code"], "invalid_input");
    let db = rusqlite::Connection::open(dir.path().join("vault.db")).unwrap();
    let stored: i64 = db
        .query_row(
            "SELECT count(*) FROM credentials WHERE name='unstructured-login'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored, 0);
}

#[tokio::test]
async fn owner_ipc_ovh_duplicate_rolls_back_all() {
    let dir = tempfile::tempdir().expect("vault dir");
    init_vault(dir.path());
    let secret_file = dir.path().join("existing.txt");
    write_private_test_file(&secret_file, "already-there");
    let secret_path = secret_file.to_string_lossy().to_string();
    let add = run_wispkey(
        dir.path(),
        &[
            "add",
            "ovh-prod-application-key",
            "--type",
            "api_key",
            "--value-file",
            &secret_path,
        ],
    );
    assert!(
        add.status.success(),
        "failed to seed duplicate credential: {}",
        String::from_utf8_lossy(&add.stderr)
    );
    let _server = start_owner_ipc(dir.path());
    let response = owner_call(
        dir.path(),
        json!({
            "id": "1",
            "method": "add_template",
            "params": {
                "template": "ovh_api",
                "name_prefix": "ovh-prod",
                "application_key": "ak-secret",
                "application_secret": "as-secret",
                "consumer_key": "ck-secret",
                "destination_confirmed": true
            }
        }),
    )
    .await;
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "duplicate");

    let listed = owner_call(
        dir.path(),
        json!({ "id": "2", "method": "list_credentials" }),
    )
    .await;
    let names = credential_names(&listed["result"]);
    assert_eq!(names, vec!["ovh-prod-application-key"]);
    assert!(!listed.to_string().contains("as-secret"));
}

#[tokio::test]
async fn owner_ipc_ovh_success_creates_three() {
    let dir = tempfile::tempdir().expect("vault dir");
    init_vault(dir.path());
    let mut server = start_owner_ipc(dir.path());
    let response = owner_call(
        dir.path(),
        json!({
            "id": "1",
            "method": "add_template",
            "params": {
                "template": "ovh_api",
                "name_prefix": "ovh-prod",
                "application_key": "ak-secret",
                "application_secret": "as-secret",
                "consumer_key": "ck-secret",
                "hosts": "api.ovh.com",
                "destination_confirmed": true
            }
        }),
    )
    .await;
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(
        response["result"]["credentials"].as_array().unwrap().len(),
        3
    );
    let listed = owner_call(
        dir.path(),
        json!({ "id": "2", "method": "list_credentials" }),
    )
    .await;
    let mut names = credential_names(&listed["result"]);
    names.sort();
    assert_eq!(
        names,
        vec![
            "ovh-prod-application-key",
            "ovh-prod-application-secret",
            "ovh-prod-consumer-key"
        ]
    );
    server.report_phase_baseline();
}

#[tokio::test]
async fn owner_ipc_locked_vault_fails_closed() {
    let dir = tempfile::tempdir().expect("vault dir");
    init_vault(dir.path());
    let lock = run_wispkey(dir.path(), &["lock"]);
    assert!(lock.status.success());
    let _server = start_owner_ipc(dir.path());
    let response = owner_call(
        dir.path(),
        json!({
            "id": "1",
            "method": "add_credential",
            "params": { "name": "x", "value": "y", "destination_confirmed": true }
        }),
    )
    .await;
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "locked");
}

#[tokio::test]
async fn owner_ipc_empty_value_fails_closed() {
    let dir = tempfile::tempdir().expect("vault dir");
    init_vault(dir.path());
    let _server = start_owner_ipc(dir.path());
    let response = owner_call(
        dir.path(),
        json!({
            "id": "1",
            "method": "add_credential",
            "params": { "name": "blank", "value": "   ", "destination_confirmed": true }
        }),
    )
    .await;
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "invalid_input");
}

#[tokio::test]
async fn owner_ipc_duplicate_name_fails_closed() {
    let dir = tempfile::tempdir().expect("vault dir");
    init_vault(dir.path());
    let _server = start_owner_ipc(dir.path());
    let first = owner_call(
        dir.path(),
        json!({
            "id": "1",
            "method": "add_credential",
            "params": { "name": "dup", "value": "one", "destination_confirmed": true }
        }),
    )
    .await;
    assert_eq!(first["ok"], true);
    let second = owner_call(
        dir.path(),
        json!({
            "id": "2",
            "method": "add_credential",
            "params": { "name": "dup", "value": "two", "destination_confirmed": true }
        }),
    )
    .await;
    assert_eq!(second["ok"], false);
    assert_eq!(second["error"]["code"], "duplicate");
}

#[tokio::test]
async fn owner_ipc_changes_master_password_and_fails_closed() {
    let dir = tempfile::tempdir().expect("vault dir");
    let mut server = start_owner_ipc(dir.path());
    let initialized = owner_call(
        dir.path(),
        json!({"id":"create","method":"initialize","params":{
            "password":"test-password", "password_confirmation":"test-password"
        }}),
    )
    .await;
    assert_eq!(
        initialized["result"]["session_active"], true,
        "{initialized}"
    );
    let change = |current: &str, new: &str, confirm: &str| {
        json!({"id":"change","method":"change_master_password","params":{
            "current_password": current, "new_password": new, "confirm_password": confirm
        }})
    };
    let source = dir.path().join(".env.rotation-fixture");
    std::fs::write(&source, "FIXTURE_API_KEY=synthetic-rotation-import\n").unwrap();
    let preview = owner_call(
        dir.path(),
        json!({"method":"import_preview","params":{"paths":[source]}}),
    )
    .await;
    assert_eq!(preview["ok"], true, "{preview}");
    let review = json!({"method":"import_review","params":{
        "plan_id":preview["result"]["plan_id"]
    }});
    let mismatch = owner_call(
        dir.path(),
        change(
            "test-password",
            "rotated-fixture-password",
            "other-fixture-password",
        ),
    )
    .await;
    assert_eq!(mismatch["error"]["code"], "invalid_input", "{mismatch}");
    let wrong = owner_call(
        dir.path(),
        change(
            "wrong-fixture-password",
            "rotated-fixture-password",
            "rotated-fixture-password",
        ),
    )
    .await;
    assert_eq!(wrong["error"]["code"], "unauthorized", "{wrong}");
    let pending = owner_call(dir.path(), review.clone()).await;
    assert_eq!(pending["ok"], true, "{pending}");
    let changed = owner_call(
        dir.path(),
        change(
            "test-password",
            "rotated-fixture-password",
            "rotated-fixture-password",
        ),
    )
    .await;
    assert_eq!(changed["result"]["session_active"], true, "{changed}");
    assert_eq!(changed["result"]["protector_cleared"], true, "{changed}");
    let discarded = owner_call(dir.path(), review).await;
    assert_eq!(
        discarded["error"]["code"], "plan_unavailable",
        "{discarded}"
    );
    let _ = owner_call(dir.path(), json!({"id":"lock","method":"lock"})).await;
    let old = owner_call(
        dir.path(),
        json!({"id":"old","method":"unlock","params":{"password":"test-password"}}),
    )
    .await;
    assert_eq!(old["error"]["code"], "unauthorized", "{old}");
    let new = owner_call(
        dir.path(),
        json!({"id":"new","method":"unlock","params":{"password":"rotated-fixture-password"}}),
    )
    .await;
    assert_eq!(new["result"]["session_active"], true, "{new}");
    let logs = server.captured_logs();
    for value in [
        "test-password",
        "rotated-fixture-password",
        "other-fixture-password",
        "wrong-fixture-password",
    ] {
        assert!(!logs.contains(value));
    }
}

#[tokio::test]
async fn owner_ipc_redacts_secrets_from_logs() {
    let dir = tempfile::tempdir().expect("vault dir");
    init_vault(dir.path());
    let mut server = start_owner_ipc(dir.path());
    let _response = owner_call(
        dir.path(),
        json!({
            "id": "1",
            "method": "add_credential",
            "params": {
                "name": "logged-key",
                "value": "super-secret-log-probe-value",
                "destination_confirmed": true
            }
        }),
    )
    .await;
    let _ = owner_call(dir.path(), json!({ "id": "2", "method": "shutdown" })).await;
    let stderr = server.captured_logs();
    assert!(
        stderr.contains("owner ipc request completed"),
        "server log capture was empty"
    );
    assert!(
        !stderr.contains("super-secret-log-probe-value"),
        "secret leaked in stderr: {stderr}"
    );
}

#[cfg(unix)]
#[test]
fn owner_socket_is_owner_only() {
    let dir = tempfile::tempdir().expect("vault dir");
    init_vault(dir.path());
    let _server = start_owner_ipc(dir.path());
    let mode = file_mode(&dir.path().join("owner.sock"));
    assert_eq!(mode, 0o600);
    let meta_mode = file_mode(&dir.path().join("owner.json"));
    assert_eq!(meta_mode, 0o600);
}

#[test]
fn unauthorized_peer_uid_fails_closed() {
    assert!(!owner_ipc::authorize_peer_uid(Some(1), 99));
}

#[tokio::test]
async fn owner_ipc_requires_explicit_destination_confirmation() {
    let dir = tempfile::tempdir().expect("vault dir");
    init_vault(dir.path());
    let _server = start_owner_ipc(dir.path());
    let response = owner_call(
        dir.path(),
        json!({
            "id": "1",
            "method": "add_credential",
            "params": { "name": "unconfirmed", "value": "secret" }
        }),
    )
    .await;
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "confirmation_required");
}

#[tokio::test]
async fn second_owner_server_is_rejected_without_replacing_discovery() {
    let dir = tempfile::tempdir().expect("vault dir");
    init_vault(dir.path());
    let _server = start_owner_ipc(dir.path());
    let original = std::fs::read(dir.path().join("owner.json")).expect("owner metadata");

    let second = wispkey_bin()
        .args(["tray", "--ipc-only"])
        .env("WISPKEY_VAULT_PATH", dir.path())
        .env("WISPKEY_PASSWORD", "test-password")
        .output()
        .expect("start second owner");

    assert!(!second.status.success());
    assert_eq!(
        std::fs::read(dir.path().join("owner.json")).expect("owner metadata"),
        original
    );
    assert!(
        owner_ipc::is_live_at(
            &dir.path().join("owner.sock"),
            &dir.path().join("owner.json")
        )
        .await
    );
}

#[tokio::test]
async fn owner_ipc_relay_setup_is_metadata_only_and_unsupported_paths_fail_typed() {
    let dir = tempfile::tempdir().expect("vault dir");
    init_vault(dir.path());
    let mut server = start_owner_ipc(dir.path());
    let probe = "relay-approval-passphrase-log-probe";
    let call = |request| owner_call(dir.path(), request);

    let status = call(json!({"id":"1","method":"status"})).await;
    assert!(
        status["result"]["capabilities"]
            .as_array()
            .unwrap()
            .contains(&json!("relay"))
    );
    assert_eq!(status["result"]["relay_pending"], false);
    let relay = call(json!({"id":"2","method":"relay_status"})).await;
    assert_eq!(relay["ok"], true, "{relay}");
    assert_eq!(relay["result"]["approval_passphrase_set"], false);
    assert_eq!(relay["result"]["owner_signed_in"], false);
    assert!(relay["result"]["transfer"].is_null());

    let mismatch = call(
        json!({"id":"3","method":"relay_set_approval_passphrase","params":{
            "approval_passphrase": probe, "confirm_approval_passphrase": "different-passphrase"
        }}),
    )
    .await;
    assert_eq!(mismatch["error"]["code"], "invalid_input");
    let set = call(
        json!({"id":"4","method":"relay_set_approval_passphrase","params":{
            "approval_passphrase": probe, "confirm_approval_passphrase": probe
        }}),
    )
    .await;
    assert_eq!(set["ok"], true, "{set}");
    let again = call(
        json!({"id":"5","method":"relay_set_approval_passphrase","params":{
            "approval_passphrase": probe, "confirm_approval_passphrase": probe
        }}),
    )
    .await;
    assert_eq!(again["error"]["code"], "unsupported");
    let relay = call(json!({"id":"6","method":"relay_status"})).await;
    assert_eq!(relay["result"]["approval_passphrase_set"], true);

    let listed = call(json!({"id":"7","method":"relay_list_approvals"})).await;
    assert_eq!(
        listed["result"],
        json!({"approvals": [], "unavailable": []})
    );
    let decided = call(json!({"id":"8","method":"relay_decide_approval","params":{
        "id": "00000000-0000-4000-8000-000000000000", "decision": "allow"
    }}))
    .await;
    assert_eq!(decided["error"]["code"], "not_found");
    for (id, method) in [
        ("9", "relay_prepare_transfer"),
        ("10", "relay_confirm_transfer"),
    ] {
        let response = call(json!({"id":id,"method":method,"params":{
            "id": "synthetic-missing-transfer", "approval_passphrase": probe
        }}))
        .await;
        assert_eq!(response["error"]["code"], "not_found", "{method}");
    }

    let lock = call(json!({"id":"11","method":"lock"})).await;
    assert_eq!(lock["ok"], true);
    for (id, method) in [("12", "relay_status"), ("13", "relay_list_approvals")] {
        let response = call(json!({"id":id,"method":method})).await;
        assert_eq!(response["error"]["code"], "locked", "{method}");
    }

    let _ = call(json!({"id":"14","method":"shutdown"})).await;
    let stderr = server.captured_logs();
    assert!(
        !stderr.contains(probe),
        "approval passphrase leaked: {stderr}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn tray_unlock_authorizes_multiple_local_decisions_for_one_day() {
    let dir = tempfile::tempdir().unwrap();
    init_vault(dir.path());
    run_wispkey_json(
        dir.path(),
        &[
            "--format",
            "json",
            "add",
            "--ring",
            "restricted",
            "local-exec",
            "--type",
            "api_key",
            "--value",
            "fixture-restricted-value",
        ],
    );
    let _server = start_owner_ipc(dir.path());
    let invoke = |method, params| {
        owner_call(
            dir.path(),
            json!({
                "id":"local-test", "method":method, "params":params,
            }),
        )
    };
    let unlock = invoke(
        "unlock",
        json!({"password":"test-password", "local_approvals":true}),
    )
    .await;
    let approval = unlock["result"]["exec_approval_capability"]
        .as_str()
        .expect("desktop unlock did not open an approval window");
    let status = run_wispkey_json(dir.path(), &["--format", "json", "status"]);
    assert_eq!(status["session_timeout_minutes"], 24 * 60);
    assert!(
        !invoke("status", json!({}))
            .await
            .to_string()
            .contains(approval)
    );
    let draft = invoke(
        "exec_approval_create",
        json!({
            "project":"default", "credential":"local-exec",
            "command":["/bin/sh","-c","exit 1"], "directory":"/",
        }),
    )
    .await;
    assert_eq!(draft["ok"], true);
    let bad = invoke(
        "exec_approval_decide",
        json!({
            "id":draft["result"]["id"], "decision":"allow",
        }),
    )
    .await;
    assert_eq!(bad["error"]["code"], "exec_approval_locked");
    let allowed = invoke(
        "exec_approval_decide",
        json!({
            "id":draft["result"]["id"], "decision":"allow", "approval":approval,
        }),
    )
    .await;
    assert_eq!(allowed["ok"], true);
    let denied = invoke(
        "exec_approval_take",
        json!({
            "id":draft["result"]["id"],"claimant":draft["result"]["claimant"],
        }),
    )
    .await;
    assert_eq!(denied["result"]["state"], "approved");

    let executable = std::fs::canonicalize("/bin/sh").unwrap();
    let argument = "IFS= read -r value && [ \"${#value}\" = 24 ] && printf approved";
    // The child only checks the fixture. It never includes the value in output.
    let mut command = tokio::process::Command::from(wispkey_bin());
    let child = command
        .args([
            "exec",
            "--approve",
            "--stdin",
            "--credential",
            "local-exec",
            "--",
        ])
        .arg(&executable)
        .args(["-c", argument])
        .env("WISPKEY_VAULT_PATH", dir.path())
        .env("WISPKEY_PROTECTOR", "file")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let requested = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let response = invoke("exec_approval_list", json!({"approval":approval})).await;
            if let Some(request) = response["result"]["approvals"].get(0) {
                assert_eq!(response["result"]["ready"], true);
                break request.clone();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("local command approval did not arrive");
    assert_eq!(requested["credential"], "local-exec");
    assert_eq!(requested["command"], json!([executable, "-c", argument]));
    assert!(requested.get("claimant").is_none());
    let id = requested["id"].clone();
    let stolen = invoke(
        "exec_approval_take",
        json!({
            "id":id,"claimant":"00000000-0000-0000-0000-000000000000",
        }),
    )
    .await;
    assert_eq!(stolen["ok"], false);
    let accepted = invoke(
        "exec_approval_decide",
        json!({
            "id":id, "decision":"allow","approval":approval,
        }),
    )
    .await;
    assert_eq!(accepted["ok"], true);
    let replay = invoke(
        "exec_approval_decide",
        json!({
            "id":id, "decision":"allow","approval":approval,
        }),
    )
    .await;
    assert_eq!(replay["ok"], false);
    let output = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"approved");
    assert!(!String::from_utf8_lossy(&output.stderr).contains("fixture-restricted-value"));

    let draft = invoke(
        "exec_approval_create",
        json!({
            "project":"default", "credential":"local-exec",
            "command":["/bin/sh","-c","exit 1"], "directory":"/",
        }),
    )
    .await;
    assert_eq!(draft["ok"], true);
    assert_eq!(
        invoke("status", json!({})).await["result"]["exec_approval_pending"],
        true
    );
    let renewed = invoke("unlock", json!({"password":"test-password"})).await;
    assert_eq!(renewed["ok"], true);
    assert!(renewed["result"].get("exec_approval_capability").is_none());
    let status = invoke("status", json!({})).await;
    assert_eq!(status["result"]["exec_approval_pending"], false);
    let list = invoke("exec_approval_list", json!({"approval":approval})).await;
    assert_eq!(list["result"], json!({"ready":false, "approvals":[]}));
    assert_eq!(invoke("lock", json!({})).await["ok"], true);
    assert_eq!(
        invoke("exec_approval_list", json!({"approval":approval})).await["error"]["code"],
        "locked"
    );
}
