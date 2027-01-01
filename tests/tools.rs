mod common;
#[path = "tools/env_paths.rs"]
mod env_paths;
use common::start_proxy;
#[path = "common/vault.rs"]
mod vault;

use std::io::Write;
#[cfg(unix)]
use std::process::Command;
use std::process::Stdio;

use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use serde_json::{Value, json};
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::parse_x509_certificate;

use vault::{PASSWORD, SECRET, VaultFixture};
#[cfg(unix)]
use vault::{default_signals, wait_for_exit, wait_for_pid};

#[path = "tools/certificates.rs"]
mod certificates;
#[path = "tools/history.rs"]
mod history;

const ORIGIN: &str = "https://account.example.test";
const IDENTITY: &str = "fixture-owner@example.test";

#[path = "tools/login_import.rs"]
mod login_import;

impl VaultFixture {
    fn tool_events(&self, path: &str) -> Vec<Value> {
        let events = self.cli(&["audit", "export", "--encoding", "json"], b"");
        let rows: Vec<Value> = serde_json::from_slice(&events.stdout).unwrap();
        rows.into_iter()
            .filter(|row| {
                row["source"] == "local-tools"
                    && row["target_path"]
                        .as_str()
                        .is_some_and(|target| target.starts_with(&format!("{path}/")))
            })
            .collect()
    }

    fn rpc(&self, relay: bool, method: &str, params: Value) -> Value {
        let request = json!({"jsonrpc":"2.0", "id":1, "method":method, "params":params});
        let args = if relay {
            &["mcp", "serve", "--relay"][..]
        } else {
            &["mcp", "serve"][..]
        };
        let response = self.cli(args, format!("{request}\n").as_bytes());
        let reply: Value = serde_json::from_slice(&response.stdout).expect("one JSON-RPC reply");
        assert_eq!(reply["id"], 1);
        assert!(reply["error"].is_null(), "{method}: {reply}");
        reply["result"].clone()
    }

    fn tool(&self, relay: bool, name: &str, arguments: Value, error: bool) -> String {
        let response = self.rpc(
            relay,
            "tools/call",
            json!({"name":name,"arguments":arguments}),
        );
        assert_eq!(
            response["isError"].as_bool().unwrap_or(false),
            error,
            "{name}: {response}"
        );
        let text = response["content"][0]["text"]
            .as_str()
            .expect("MCP result text");
        for synthetic_value in [PASSWORD, SECRET, IDENTITY] {
            assert!(
                !text.contains(synthetic_value),
                "{name} exposed a fixture value"
            );
        }
        text.to_owned()
    }
}

fn body(text: String) -> Value {
    serde_json::from_str(&text).expect("JSON tool result")
}

fn assert_tools(vault: &VaultFixture, relay: bool, names: &[&str]) {
    let tools = vault.rpc(relay, "tools/list", json!({}));
    let mut actual: Vec<&str> = tools["tools"]
        .as_array()
        .expect("tool inventory")
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name"))
        .collect();
    actual.sort_unstable();
    assert_eq!(actual, names, "exercise each advertised tool");
}

#[test]
fn agent_session_survives_cli_restart_without_reissuing_the_capability() {
    use std::io::{BufRead, BufReader, Read};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("https://{}", upstream.local_addr().unwrap());
    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    vault.cli(
        &[
            "add",
            "pilot-key",
            "--type",
            "api_key",
            "--ring",
            "routine",
            "--hosts",
            "127.0.0.1",
            "--value-file",
            "-",
        ],
        SECRET.as_bytes(),
    );
    let json_cli = |args: &[&str]| -> Value {
        let args = [&["--format", "json"][..], args].concat();
        serde_json::from_slice(&vault.cli(&args, b"").stdout).unwrap()
    };
    let until = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
    let registration = json_cli(&[
        "auth",
        "register",
        "pilot-key",
        "--project",
        "default",
        "--origin",
        &origin,
        "--provider",
        "fixture",
        "--account",
        "test",
        "--provider-expiry",
        "unknown",
        "--use-until",
        &until,
    ]);
    let auth = &registration["auth"];
    let bundle = json!({"name":"pilot","project":"default","partition":"personal","account":"test",
        "alternatives":[{"name":"api","members":[{"auth_id":auth["id"],"revision":auth["revision"],"role":"token"}]}]});
    std::fs::write(
        vault.directory.path().join("bundle.json"),
        bundle.to_string(),
    )
    .unwrap();
    vault.cli(&["auth", "bundle", "set", "--file", "bundle.json"], b"");
    let runner = json_cli(&[
        "instance",
        "enroll",
        "worker",
        "--session-only",
        "--credential",
        "pilot-key",
    ]);
    let start_args = [
        "instance",
        "session",
        "start",
        "worker",
        "--project",
        "default",
        "--partition",
        "personal",
        "--bundle",
        "pilot",
        "--alternative",
        "api",
        "--origin",
        &origin,
        "--method",
        "GET",
        "--ttl-seconds",
        "600",
    ];
    // A missing owner must never turn a review request into a direct grant.
    let mut review = start_args.to_vec();
    review.push("--request-approval");
    let unavailable = vault.command(&review, b"");
    assert!(!unavailable.status.success());
    assert!(unavailable.stdout.is_empty());
    assert!(String::from_utf8_lossy(&unavailable.stderr).contains("local owner unavailable"));
    let history = vault.cli(&["audit", "export", "--encoding", "json"], b"");
    assert!(!String::from_utf8_lossy(&history.stdout).contains("AgentRunStarted"));

    let start = json_cli(&start_args);
    let id = start["session"]["id"].as_str().unwrap();
    let capability = start["capability"].as_str().unwrap();
    assert!(capability.starts_with(&format!("{id}.")));
    assert_eq!(start["session"]["runner"], runner["id"]);
    let inspect = || json_cli(&["instance", "session", "inspect", id]);
    assert_eq!(inspect()["session"], start["session"]);
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let trust = vault.directory.path().join("fixture.pem");
    std::fs::write(&trust, cert.cert.pem()).unwrap();
    let tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    let mut command = vault.process();
    command
        .arg("serve")
        .arg("--require-identity")
        .env("SSL_CERT_FILE", trust);
    let (_proxy, port) = start_proxy(command);
    let token = json_cli(&["get", "pilot-key", "--show-token"]);
    let token = token["credential"]["wisp_token"].as_str().unwrap();
    let request = |method: &str, cap: &str| {
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(45)))
            .unwrap();
        let worker = runner["id"].as_str().unwrap();
        let secret = runner["secret"].as_str().unwrap();
        write!(client,"{method} / HTTP/1.1\r\nHost: localhost\r\nX-Target-Url: {origin}/health\r\nX-WispKey-Instance-Id: {worker}\r\nX-WispKey-Instance-Secret: {secret}\r\n{cap}Authorization: Bearer {token}\r\nConnection: close\r\n\r\n").unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(!response.contains(SECRET) && !response.contains(capability));
        response
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap()
    };
    let header = format!("X-WispKey-Run: {capability}\r\n");
    assert_eq!(request("GET", ""), 401);
    assert_eq!(request("POST", &header), 403);
    let service = std::thread::spawn(move || {
        let (stream, _) = upstream.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut peer =
            rustls::StreamOwned::new(rustls::ServerConnection::new(tls.into()).unwrap(), stream);
        let mut authorized = false;
        for line in BufReader::new(&mut peer).lines() {
            let line = line.unwrap();
            if line.is_empty() {
                break;
            }
            assert!(!line.to_ascii_lowercase().starts_with("x-wispkey-"));
            authorized |= line.eq_ignore_ascii_case(&format!("Authorization: Bearer {SECRET}"));
        }
        assert!(authorized);
        peer.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .unwrap();
        peer.flush().unwrap();
    });
    assert_eq!(request("GET", &header), 204);
    service.join().unwrap();
    json_cli(&["instance", "session", "revoke", id]);
    assert_eq!(request("GET", &header), 401);
    assert_eq!(inspect()["session"]["revoked"], true);
    let audit = vault.cli(&["audit", "export", "--encoding", "json"], b"");
    let history = String::from_utf8(audit.stdout).unwrap();
    assert!(history.contains("AgentRunRevoked") && history.contains(id));
    assert!(history.contains("AgentRunDenied") && history.contains("AgentRunAuthorized"));
    let inspected = inspect().to_string();
    for private in [SECRET, capability, runner["secret"].as_str().unwrap()] {
        assert!(!history.contains(private) && !inspected.contains(private));
    }
}

#[test]
fn risk_scan_is_redacted_stable_and_clears_after_remediation() {
    let fixture = VaultFixture::new();
    let file = fixture.directory.path().join("fixture.txt");
    let canary = format!("ghp_{}", "Z".repeat(36));
    let clean = format!("Bearer wk_{}\nordinary text", "x".repeat(44));
    std::fs::write(&file, format!("{clean}\n{canary}")).unwrap();
    let scan = || fixture.command(&["risk", "scan", "fixture.txt"], b"");
    let result = scan();
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(result.stdout, scan().stdout);
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["report"]["findings"].as_array().unwrap().len(), 1);
    assert_eq!(report["report"]["findings"][0]["line"], 3);
    assert!(!report.to_string().contains(&canary));
    assert!(result.stderr.is_empty());
    std::fs::write(&file, clean).unwrap();
    assert!(scan().status.success());
    std::fs::write(&file, vec![b'a'; 1024 * 1024 + 1]).unwrap();
    assert_eq!(scan().status.code(), Some(2));
    #[cfg(unix)]
    {
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink("../outside", &file).unwrap();
        assert_eq!(scan().status.code(), Some(2));
    }
}

#[test]
fn risk_vault_checks_only_eligible_records_and_never_prints_passwords() {
    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    let login = |mode: &str, name: &str, password: &str| {
        vault.cli(
            &[
                "login",
                mode,
                name,
                "--project",
                "default",
                "--partition",
                "personal",
                "--origin",
                ORIGIN,
                "--stdin",
            ],
            json!({"username":IDENTITY,"password":password})
                .to_string()
                .as_bytes(),
        );
    };
    login("add-existing", "first", "short-test");
    login("add-existing", "second", "short-test");
    let run = |code| {
        let result = vault.command(&["risk", "vault"], b"");
        assert_eq!(result.status.code(), Some(code));
        let report: Value = serde_json::from_slice(&result.stdout).unwrap();
        for private in ["short-test", IDENTITY, SECRET, "first", "second"] {
            assert!(!report.to_string().contains(private));
        }
        report
    };
    let report = run(1);
    assert_eq!(report, run(1));
    for kind in ["weak_password", "reused_password"] {
        assert_eq!(
            report["report"]["findings"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|f| f["kind"] == kind)
                .count(),
            2
        );
    }
    login("update-existing", "first", "first-distinct-synthetic-value");
    login(
        "update-existing",
        "second",
        "second-distinct-synthetic-value",
    );
    assert_eq!(run(0)["report"]["findings"], json!([]));
    vault.cli(
        &[
            "add",
            "expired-key",
            "--hosts",
            "account.example.test",
            "--value-file",
            "-",
        ],
        SECRET.as_bytes(),
    );
    let past = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
    vault.cli(
        &[
            "auth",
            "register",
            "expired-key",
            "--project",
            "default",
            "--provider",
            "fixture",
            "--account",
            "test",
            "--origin",
            ORIGIN,
            "--provider-expiry",
            "unknown",
            "--use-until",
            &past,
        ],
        b"",
    );
    assert_eq!(run(1)["report"]["findings"][0]["kind"], "expired");
    vault.cli(&["login", "archive", "first"], b"");
    let partial = run(2);
    assert_eq!(partial["report"]["not_evaluated"], 1);
    assert!(
        partial["report"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["kind"] == "not_evaluated")
    );
    vault.cli(&["lock"], b"");
    assert_eq!(run(2)["complete"], false);
}

#[test]
fn cli_scopes_credentials_and_injects_the_current_value() {
    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    let status = vault.cli(&["status"], b"");
    assert!(
        String::from_utf8(status.stdout)
            .unwrap()
            .contains("Relay login: signed out")
    );
    vault.cli(&["project", "create", "fixture-project"], b"");
    vault.cli(&["project", "use", "fixture-project"], b"");
    vault.cli(&["partition", "create", "fixture-partition"], b"");
    vault.cli(
        &[
            "add",
            "fixture-api",
            "--type",
            "api_key",
            "--value-file",
            "-",
            "--partition",
            "fixture-partition",
            "--hosts",
            "api.example.test",
        ],
        SECRET.as_bytes(),
    );
    assert!(
        !vault
            .command(&["get", "fixture-api", "--project", "default"], b"")
            .status
            .success()
    );

    let get_token = || {
        let result = vault.cli(
            &["--format", "json", "get", "fixture-api", "--show-token"],
            b"",
        );
        let data: Value = serde_json::from_slice(&result.stdout).expect("credential metadata");
        assert_eq!(data["credential"]["name"], "fixture-api");
        assert!(!data.to_string().contains(SECRET));
        data["credential"]["wisp_token"]
            .as_str()
            .expect("opaque token")
            .to_owned()
    };
    let before = get_token();
    vault.cli(
        &[
            "replace-value",
            "fixture-api",
            "--project",
            "fixture-project",
            "--partition",
            "fixture-partition",
            "--stdin",
        ],
        b"synthetic-rotated-api-value",
    );
    assert_eq!(get_token(), before);
    vault.cli(&["rotate", "fixture-api"], b"");
    assert_ne!(get_token(), before);

    #[cfg(unix)]
    let child = [
        "sh",
        "-c",
        "test \"$FIXTURE_API\" = synthetic-rotated-api-value",
    ];
    #[cfg(windows)]
    let child = [
        "cmd.exe",
        "/D",
        "/C",
        "if not \"%FIXTURE_API%\"==\"synthetic-rotated-api-value\" exit /b 1",
    ];
    for mut args in [
        vec![
            "exec",
            "--credential",
            "fixture-api",
            "--env",
            "FIXTURE_API",
            "--",
        ],
        vec!["run", "--credential", "FIXTURE_API=fixture-api", "--"],
    ] {
        args.extend(child);
        let result = vault.cli(&args, b"");
        assert!(result.stdout.is_empty());
    }
    for name in ["exec", "run"] {
        let rows = vault.tool_events(&format!("cli/{name}"));
        assert_eq!(
            rows.iter()
                .map(|row| row["event_type"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "ToolStarted",
                "ToolChildStarting",
                "ToolChildStarted",
                "ToolSucceeded"
            ]
        );
        assert_eq!(rows.last().unwrap()["response_status"], 0);
        assert!(
            !serde_json::to_string(&rows)
                .unwrap()
                .contains("FIXTURE_API")
        );
    }
    assert_eq!(
        vault.tool_events("cli/project.create").last().unwrap()["event_type"],
        "ToolSucceeded"
    );
    let output = vault.cli(
        &["inject", "-i", "-", "--stdout"],
        b"{{ cred:fixture-api }}",
    );
    assert_eq!(output.stdout, b"synthetic-rotated-api-value");

    let audit = vault.cli(
        &["--format", "json", "log", "--credential", "fixture-api"],
        b"",
    );
    let audit = String::from_utf8(audit.stdout).expect("audit output");
    assert!(audit.contains("fixture-api"));
    assert!(!audit.contains("synthetic-rotated-api-value"));
    vault.cli(&["remove", "fixture-api"], b"");
    assert!(!vault.command(&["get", "fixture-api"], b"").status.success());
    let last = vault.cli(&["--format", "json", "log", "--last", "1"], b"");
    let row = &serde_json::from_slice::<Value>(&last.stdout).unwrap()["entries"][0];
    assert!(row["target_path"].as_str().unwrap().starts_with("cli/get/"));
    let failures = vault.tool_events("cli/get");
    assert_eq!(failures.last().unwrap()["event_type"], "ToolFailed");
    assert_eq!(failures.last().unwrap()["response_status"], 1);
}

#[cfg(unix)]
#[test]
fn exec_records_one_outcome_when_the_session_stops() {
    use std::os::unix::process::{CommandExt, ExitStatusExt};

    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    vault.cli(
        &[
            "add",
            "fixture-api",
            "--type",
            "api_key",
            "--value-file",
            "-",
        ],
        SECRET.as_bytes(),
    );
    // Larger than a pipe buffer, so a child that never reads blocks the write.
    let large_secret = "x".repeat(512 * 1024);
    vault.cli(
        &[
            "add",
            "fixture-large",
            "--type",
            "api_key",
            "--value-file",
            "-",
        ],
        large_secret.as_bytes(),
    );
    let env = ["--credential", "fixture-api", "--env", "FIXTURE_API"];
    let stdin = ["--credential", "fixture-large", "--stdin"];
    let exec = |channel: &[&str], child: &str| -> Command {
        let mut command = vault.process();
        command
            .arg("exec")
            .args(channel)
            .args(["--", "sh", "-c", child])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        default_signals(&mut command);
        command
    };
    let child_pid = vault.directory.path().join("child.pid");
    let running = "echo $$ > child.pid; exec sleep 30";
    let ignores_terminate = "trap '' TERM; echo $$ > child.pid; exec sleep 30";

    // A client stopping the session signals the wrapper only; a script
    // interrupt signals the whole group. A child that ignores the forwarded
    // signal is killed after the grace period. A stop during a blocked stdin
    // write never reports the child status as delivery success. The wrapper
    // then ends by the signal it received, so a calling shell stops too.
    for (channel, child, signal, group) in [
        (&env[..], running, libc::SIGTERM, false),
        (&env[..], running, libc::SIGINT, true),
        (&env[..], running, libc::SIGINT, false),
        (&env[..], ignores_terminate, libc::SIGTERM, false),
        (&stdin[..], running, libc::SIGTERM, false),
    ] {
        let _ = std::fs::remove_file(&child_pid);
        let mut wrapper = exec(channel, child)
            .process_group(0)
            .spawn()
            .expect("start exec");
        let pid = wait_for_pid(&child_pid);
        let target = wrapper.id() as i32;
        assert_eq!(
            unsafe { libc::kill(if group { -target } else { target }, signal) },
            0
        );
        let status = wait_for_exit(&mut wrapper, pid);
        assert_eq!(status.signal(), Some(signal), "{channel:?} {child}");
        assert_ne!(unsafe { libc::kill(pid, 0) }, 0, "child cleaned up");
    }
    assert_eq!(exec(&env, "exit 7").status().unwrap().code(), Some(7));
    assert_eq!(exec(&env, "exit 0").status().unwrap().code(), Some(0));

    let events = vault.cli(&["audit", "export", "--encoding", "json"], b"");
    let rows: Vec<Value> = serde_json::from_slice(&events.stdout).unwrap();
    let outcomes = |event: &str| -> Vec<Value> {
        rows.iter()
            .filter(|row| row["event_type"] == event)
            .map(|row| row["response_status"].clone())
            .collect()
    };
    let expected = [143, 130, 130, 137, 1, 7, 0].map(|code| json!(code));
    assert_eq!(outcomes("CredentialExecAttempted").len(), expected.len());
    assert_eq!(outcomes("CredentialExec"), expected);
    let calls = vault.tool_events("cli/exec");
    let finished: Vec<_> = calls
        .iter()
        .filter(|row| {
            matches!(
                row["event_type"].as_str(),
                Some("ToolFailed" | "ToolSucceeded")
            )
        })
        .map(|row| row["response_status"].clone())
        .collect();
    assert_eq!(finished, expected);
    let audit = String::from_utf8(events.stdout).unwrap();
    for private in [
        SECRET,
        &large_secret[..64],
        "sleep",
        "FIXTURE_API",
        "child.pid",
    ] {
        assert!(!audit.contains(private), "audit metadata exposed {private}");
    }
}

#[cfg(unix)]
#[test]
fn exec_keeps_nohup_and_terminal_signal_semantics() {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::time::Duration;

    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    vault.cli(
        &[
            "add",
            "fixture-api",
            "--type",
            "api_key",
            "--value-file",
            "-",
        ],
        SECRET.as_bytes(),
    );
    let directory = vault.directory.path();
    let child_pid = directory.join("child.pid");
    let exec = |child: &str| -> Command {
        let mut command = vault.process();
        command
            .args([
                "exec",
                "--credential",
                "fixture-api",
                "--env",
                "FIXTURE_API",
            ])
            .args(["--", "sh", "-c", child])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        default_signals(&mut command);
        command
    };
    let running = "echo $$ > child.pid; exec sleep 30";
    // `nohup` ignores a hangup for the wrapper and the child.
    let _ = std::fs::remove_file(&child_pid);
    let mut nohup = exec("echo $$ > child.pid; sleep 2");
    unsafe {
        nohup.pre_exec(|| {
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            Ok(())
        });
    }
    let mut wrapper = nohup.process_group(0).spawn().expect("start exec");
    let pid = wait_for_pid(&child_pid);
    assert_eq!(
        unsafe { libc::kill(-(wrapper.id() as i32), libc::SIGHUP) },
        0
    );
    assert_eq!(wait_for_exit(&mut wrapper, pid).code(), Some(0));

    // In the terminal foreground, Ctrl-C reaches the child once from the
    // terminal, and an interrupt that a process in the session sends to the
    // wrapper, as `timeout --foreground` does, is forwarded once.
    let _ = std::fs::remove_file(&child_pid);
    let (master, mut wrapper) = foreground(exec(
        "n=0; trap 'n=$((n+1)); echo $n > count' INT; echo $$ > child.pid; \
         while :; do if [ -f poke ]; then rm poke; kill -INT $PPID; fi; sleep 0.05; done",
    ));
    let pid = wait_for_pid(&child_pid);
    let count = directory.join("count");
    let interrupts = || {
        std::fs::read_to_string(&count)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let interrupt_count = |expected: &str| {
        // As long as the other waits, for a loaded test host.
        for _ in 0..1000 {
            if interrupts() == expected {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // A duplicate would arrive within this window.
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(interrupts(), expected);
    };
    let control_c = [0x03u8];
    for expected in ["1", "2"] {
        assert_eq!(
            unsafe { libc::write(master.as_raw_fd(), control_c.as_ptr().cast(), 1) },
            1
        );
        interrupt_count(expected);
    }
    // The child asks a process in the session to interrupt the wrapper.
    std::fs::write(directory.join("poke"), b"").unwrap();
    interrupt_count("3");
    assert_eq!(unsafe { libc::kill(wrapper.id() as i32, libc::SIGTERM) }, 0);
    assert_eq!(
        wait_for_exit(&mut wrapper, pid).signal(),
        Some(libc::SIGTERM)
    );
    drop(master);

    // Closing the terminal can hang up the session leader alone. The child is
    // stopped and the outcome is recorded.
    let _ = std::fs::remove_file(&child_pid);
    let (master, mut wrapper) = foreground(exec(running));
    let pid = wait_for_pid(&child_pid);
    drop(master);
    assert_eq!(
        wait_for_exit(&mut wrapper, pid).signal(),
        Some(libc::SIGHUP)
    );
    assert_ne!(unsafe { libc::kill(pid, 0) }, 0, "child cleaned up");

    // A quit that ends the child ends the wrapper with the numeric status,
    // never by a quit that could dump its memory. Core files are disabled.
    let _ = std::fs::remove_file(&child_pid);
    let mut quit = exec(running);
    unsafe {
        quit.pre_exec(|| {
            let none = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &none) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut wrapper = quit.process_group(0).spawn().expect("start exec");
    let pid = wait_for_pid(&child_pid);
    assert_eq!(unsafe { libc::kill(wrapper.id() as i32, libc::SIGQUIT) }, 0);
    assert_eq!(wait_for_exit(&mut wrapper, pid).code(), Some(131));

    let events = vault.cli(&["audit", "export", "--encoding", "json"], b"");
    let rows: Vec<Value> = serde_json::from_slice(&events.stdout).unwrap();
    let outcomes: Vec<_> = rows
        .iter()
        .filter(|row| row["event_type"] == "CredentialExec")
        .map(|row| row["response_status"].clone())
        .collect();
    assert_eq!(outcomes, [0, 143, 129, 131].map(|code| json!(code)));
}

/// Starts `command` as the session leader of a new terminal, in its
/// foreground. Only the returned master keeps the terminal open.
#[cfg(unix)]
fn foreground(mut command: Command) -> (std::os::fd::OwnedFd, std::process::Child) {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;

    let (mut master, mut slave) = (0, 0);
    let (master, slave) = unsafe {
        assert_eq!(
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ),
            0
        );
        (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave))
    };
    unsafe {
        // The child must not inherit the master, or closing it here would not
        // hang up the terminal.
        for fd in [&master, &slave] {
            assert_eq!(
                libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC),
                0
            );
        }
        // Nothing reads the terminal output, and an exiting session leader
        // waits for it to drain, so the terminal does not echo.
        let mut settings: libc::termios = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(slave.as_raw_fd(), &mut settings), 0);
        settings.c_lflag &= !libc::ECHO;
        assert_eq!(
            libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &settings),
            0
        );
        command.stdin(Stdio::from(slave));
        command.pre_exec(|| {
            if libc::setsid() < 0
                || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0
                || libc::tcsetpgrp(0, libc::getpid()) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let wrapper = command.spawn().expect("start exec");
    // `command` keeps no terminal descriptor after spawn returns.
    drop(command);
    (master, wrapper)
}

#[cfg(unix)]
#[test]
fn exec_stage_events_separate_preflight_launch_and_child_failures() {
    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    vault.cli(
        &[
            "add",
            "fixture-api",
            "--type",
            "api_key",
            "--value-file",
            "-",
        ],
        SECRET.as_bytes(),
    );
    let missing_program = vault.directory.path().join("missing-program");
    let missing_program = missing_program.to_str().unwrap();
    let cases = [
        // Credential resolution denied before any release.
        (
            "missing-credential",
            "true",
            vec!["ToolStarted", "ToolFailed"],
            false,
            false,
        ),
        // Released for launch, but the program never started.
        (
            "fixture-api",
            missing_program,
            vec!["ToolStarted", "ToolChildStarting", "ToolFailed"],
            true,
            false,
        ),
        // The child ran and returned its own failure.
        (
            "fixture-api",
            "false",
            vec![
                "ToolStarted",
                "ToolChildStarting",
                "ToolChildStarted",
                "ToolFailed",
            ],
            true,
            true,
        ),
    ];
    for (credential, program, stages, attempted, completed) in cases {
        let audit_before = vault.cli(&["audit", "export", "--encoding", "json"], b"");
        let before: Vec<Value> = serde_json::from_slice(&audit_before.stdout).unwrap();
        let result = vault.command(
            &[
                "exec",
                "--credential",
                credential,
                "--env",
                "FIXTURE_API",
                "--",
                program,
            ],
            b"",
        );
        assert_eq!(result.status.code(), Some(1), "{program}");
        let calls = vault.tool_events("cli/exec");
        let last_call = calls.last().unwrap()["target_path"].clone();
        let sequence: Vec<_> = calls
            .iter()
            .filter(|row| row["target_path"] == last_call)
            .map(|row| row["event_type"].as_str().unwrap())
            .collect();
        assert_eq!(sequence, stages);
        let audit_after = vault.cli(&["audit", "export", "--encoding", "json"], b"");
        let after: Vec<Value> = serde_json::from_slice(&audit_after.stdout).unwrap();
        let added = |event: &str| {
            after
                .iter()
                .filter(|row| row["event_type"] == event)
                .count()
                - before
                    .iter()
                    .filter(|row| row["event_type"] == event)
                    .count()
        };
        assert_eq!(added("CredentialExecAttempted"), usize::from(attempted));
        assert_eq!(added("CredentialExec"), usize::from(completed));
        let audit = String::from_utf8(audit_after.stdout).unwrap();
        assert!(!audit.contains(SECRET));
    }
}

#[test]
fn backup_recovers_on_a_new_machine_with_only_the_archive_and_both_passwords() {
    const PASSPHRASE: &str = "synthetic-backup-passphrase";
    let run = |vault: &VaultFixture, args: &[&str], secret: (&str, &str)| {
        let output = vault
            .process()
            .args(args)
            .env(secret.0, secret.1)
            .stdin(Stdio::null())
            .output()
            .expect("WispKey result");
        for bytes in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(bytes);
            assert!(
                ![PASSWORD, SECRET, PASSPHRASE]
                    .iter()
                    .any(|v| text.contains(v))
            );
        }
        output.status.success()
    };
    let backup = |vault: &VaultFixture, args: &[&str], passphrase: &str| {
        let args = [&["backup"], args].concat();
        run(vault, &args, ("WISPKEY_BUNDLE_PASSPHRASE", passphrase))
    };

    let original = VaultFixture::new();
    original.cli(&["init"], b"");
    original.cli(
        &[
            "add",
            "fixture-api",
            "--type",
            "api_key",
            "--value-file",
            "-",
        ],
        SECRET.as_bytes(),
    );
    let create = ["create", "--output", "vault.wkbackup"];
    assert!(backup(&original, &create, PASSPHRASE));
    let archive = std::fs::read(original.directory.path().join("vault.wkbackup")).unwrap();
    drop(original);

    let machine = VaultFixture::new();
    let directory = machine.directory.path();
    let restored = directory.join("vault").join("vault.db");
    let mut altered = archive.clone();
    altered[archive.len() / 2] ^= 1;
    std::fs::write(directory.join("vault.wkbackup"), &archive).unwrap();
    std::fs::write(directory.join("altered.wkbackup"), altered).unwrap();
    for (action, file, passphrase) in [
        ("restore", "vault.wkbackup", PASSWORD),
        ("verify", "altered.wkbackup", PASSPHRASE),
        ("restore", "altered.wkbackup", PASSPHRASE),
    ] {
        assert!(
            !backup(&machine, &[action, file], passphrase),
            "{action} {file}"
        );
        assert!(!restored.exists(), "{action} {file}");
    }
    assert!(backup(&machine, &["verify", "vault.wkbackup"], PASSPHRASE));
    let preview = ["restore", "vault.wkbackup", "--dry-run"];
    assert!(backup(&machine, &preview, PASSPHRASE));
    assert!(!restored.exists());
    assert!(backup(&machine, &["restore", "vault.wkbackup"], PASSPHRASE));

    let inject = ["inject", "-i", "-", "--stdout"];
    let template = b"{{ cred:fixture-api }}";
    let wrong_password = ("WISPKEY_PASSWORD", PASSPHRASE);
    assert!(!run(&machine, &["unlock"], wrong_password));
    assert!(!machine.command(&inject, template).status.success());
    machine.cli(&["unlock"], b"");
    assert!(machine.cli(&inject, template).stdout == SECRET.as_bytes());
}

#[test]
fn critical_keys_do_not_offer_local_token_substitution() {
    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    let added = vault.cli(
        &[
            "add",
            "fixture-key",
            "--type",
            "api_key",
            "--ring",
            "critical",
            "--value-file",
            "-",
        ],
        SECRET.as_bytes(),
    );
    let output = String::from_utf8(added.stdout).unwrap();
    assert!(!output.contains("proxy will swap"));
    assert!(output.contains("critical") && output.contains("SSH"));
    let error = vault.tool(
        false,
        "wispkey_get_token",
        json!({"name":"fixture-key"}),
        true,
    );
    assert!(error.contains("queued no approval") && error.contains("named SSH operation"));
    assert!(!error.contains("wk_"));
}

#[test]
fn owner_tools_use_the_same_vault_as_the_cli() {
    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    assert_tools(
        &vault,
        false,
        &[
            "wispkey_browser_fill_status",
            "wispkey_delete",
            "wispkey_generate_login",
            "wispkey_get_token",
            "wispkey_issue_cert",
            "wispkey_list",
            "wispkey_project_list",
            "wispkey_proxy_status",
            "wispkey_request_browser_fill",
            "wispkey_set",
            "wispkey_signup_profile_list",
        ],
    );

    let status = body(vault.tool(false, "wispkey_proxy_status", json!({}), false));
    if wispkey::IS_DEV {
        assert!(status.get("proxy_address").is_none());
    }
    assert_eq!(status["vault"], "initialized");
    assert_eq!(status["session"], "active");

    vault.cli(&["project", "create", "fixture-project"], b"");
    let projects = body(vault.tool(false, "wispkey_project_list", json!({}), false));
    assert_eq!(projects["active_project"], "default");
    assert!(
        projects["projects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "fixture-project")
    );

    let credential = json!({"name":"fixture-api","value":SECRET,"type":"bearer_token","hosts":"api.example.test"});
    let created = body(vault.tool(false, "wispkey_set", credential.clone(), false));
    assert_eq!(created["action"], "created");
    let token = created["wisp_token"].as_str().expect("wisp token");
    assert!(token.starts_with("wk_"));
    assert!(
        vault
            .tool(false, "wispkey_set", credential, true)
            .contains("already exists")
    );
    assert!(
        vault
            .tool(
                false,
                "wispkey_get_token",
                json!({"name":"fixture-api"}),
                false
            )
            .contains(token)
    );
    let listed = body(vault.tool(false, "wispkey_list", json!({}), false));
    assert_eq!(listed["count"], 1);
    assert_eq!(listed["credentials"][0]["name"], "fixture-api");
    assert!(!listed.to_string().contains(token));
    let other_project = body(vault.tool(
        false,
        "wispkey_list",
        json!({"project":"fixture-project"}),
        false,
    ));
    assert_eq!(other_project["count"], 0);

    let deleted = body(vault.tool(
        false,
        "wispkey_delete",
        json!({"name":"fixture-api"}),
        false,
    ));
    assert_eq!(deleted["action"], "deleted");
    for name in ["wispkey_get_token", "wispkey_delete"] {
        assert!(
            vault
                .tool(false, name, json!({"name":"fixture-api"}), true)
                .contains("not found")
        );
    }
    let inventory = vault.cli(&["--format", "json", "list"], b"");
    assert!(
        serde_json::from_slice::<Value>(&inventory.stdout).unwrap()["credentials"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    vault.cli(&["lock"], b"");
    let locked = body(vault.tool(false, "wispkey_proxy_status", json!({}), false));
    assert_eq!(locked["session"], "locked");
    let locked_inventory = body(vault.tool(false, "wispkey_list", json!({}), false));
    assert_eq!(locked_inventory["vault_state"], "locked");
    assert!(
        vault
            .tool(false, "wispkey_project_list", json!({}), true)
            .contains("locked")
    );
    vault.cli(&["unlock"], b"");
    assert_eq!(
        body(vault.tool(false, "wispkey_proxy_status", json!({}), false))["session"],
        "active"
    );
}

/// Holds the session lock like a Touch ID scan in the tray does.
fn hold_session(vault: &VaultFixture) -> std::fs::File {
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(vault.directory.path().join("vault/session.lock"))
        .expect("session lock file");
    fs2::FileExt::lock_exclusive(&lock).expect("hold session lock");
    lock
}

#[test]
fn owner_tools_never_act_for_a_request_from_before_the_unlock() {
    use std::io::{BufRead, BufReader, Write};

    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    for name in ["fixture-api", "fixture-kept"] {
        vault.cli(
            &["add", name, "--type", "api_key", "--value-file", "-"],
            SECRET.as_bytes(),
        );
    }
    vault.cli(
        &[
            "login",
            "generate",
            "fixture-login",
            "--username",
            IDENTITY,
            "--url",
            ORIGIN,
        ],
        b"",
    );
    // A plaintext session lets this test complete the unlock while it holds the
    // lock, as a scan does.
    let session = vault.directory.path().join("vault/session");
    let unlocked = vault
        .process()
        .args(["unlock"])
        .env("WISPKEY_PASSWORD", PASSWORD)
        .env("WISPKEY_SESSION_PLAINTEXT", "1")
        .output()
        .unwrap();
    assert!(unlocked.status.success());
    let record = std::fs::read_to_string(&session).unwrap();
    let mut record: Vec<_> = record.lines().map(String::from).collect();
    assert_eq!(record.len(), 3, "plaintext session record");
    vault.cli(&["lock"], b"");

    let scan = hold_session(&vault);
    let mut server = vault
        .process()
        .args(["mcp", "serve"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start MCP server");
    let mut requests = server.stdin.take().unwrap();
    let mut replies = BufReader::new(server.stdout.take().unwrap()).lines();
    let mut reply = || -> Value {
        serde_json::from_str(&replies.next().expect("reply").expect("read reply")).unwrap()
    };
    let call = |id: usize, name: &str, arguments: &Value| {
        format!(
            "{}\n",
            json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
                "params":{"name":name,"arguments":arguments}})
        )
    };
    let calls = [
        ("wispkey_delete", json!({"name":"fixture-api"})),
        (
            "wispkey_set",
            json!({"name":"fixture-new","value":"synthetic-new-value"}),
        ),
        (
            "wispkey_generate_login",
            json!({"name":"fixture-second","username":IDENTITY,"url":ORIGIN}),
        ),
        (
            "wispkey_request_browser_fill",
            json!({"name":"fixture-login","origin":ORIGIN,"requester":"fixture","reason":"test"}),
        ),
        ("wispkey_get_token", json!({"name":"fixture-kept"})),
        (
            "wispkey_issue_cert",
            json!({"ca_credential":"fixture-kept","common_name":"leaf.example.test"}),
        ),
    ];
    // One write, so every request arrives while the first one waits.
    let mut batch = String::new();
    for (id, (name, arguments)) in calls.iter().enumerate() {
        batch += &call(id, name, arguments);
        batch += &format!(
            "{}\n",
            json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":id}})
        );
    }
    requests.write_all(batch.as_bytes()).unwrap();
    let started = std::time::Instant::now();
    while vault.tool_events("mcp/wispkey_delete").is_empty() {
        assert!(started.elapsed().as_secs() < 20, "first request start");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    record[1] = chrono::Utc::now().to_rfc3339();
    std::fs::write(&session, record.join("\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&session, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    drop(scan);

    for (id, (name, _)) in calls.iter().enumerate() {
        let reply = reply();
        assert_eq!(reply["id"], id);
        assert_eq!(reply["result"]["isError"], true, "{name}: {reply}");
        let text = reply["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains("Nothing was changed or issued"),
            "{name}: {text}"
        );
    }
    let listed = body(vault.tool(false, "wispkey_list", json!({}), false));
    let mut names: Vec<_> = listed["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|credential| credential["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["fixture-api", "fixture-kept", "fixture-login"]);

    // The same request, sent again after the unlock, takes effect.
    let (name, arguments) = &calls[0];
    requests
        .write_all(call(9, name, arguments).as_bytes())
        .unwrap();
    let retried = reply();
    assert_eq!(retried["id"], 9);
    assert!(retried["result"]["isError"].is_null(), "{retried}");
    drop(requests);
    assert!(server.wait().unwrap().success());
}

#[cfg(unix)]
#[test]
fn exec_stops_on_a_signal_while_another_process_holds_the_session() {
    use std::os::unix::process::ExitStatusExt;

    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    vault.cli(
        &[
            "add",
            "fixture-api",
            "--type",
            "api_key",
            "--value-file",
            "-",
        ],
        SECRET.as_bytes(),
    );
    let ran = vault.directory.path().join("ran");
    let exec = || {
        let mut command = vault.process();
        command
            .args(["exec", "--credential", "fixture-api", "--env", "FIXTURE"])
            .args(["--", "sh", "-c", "echo > ran; exit 7"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        default_signals(&mut command);
        command.spawn().expect("start exec")
    };

    let scan = hold_session(&vault);
    // A signal before `exec` handles signals ends it without a message, so give
    // a slow start more time.
    let stopped = [200, 1000, 5000].into_iter().any(|delay| {
        let mut wrapper = exec();
        std::thread::sleep(std::time::Duration::from_millis(delay));
        let pid = wrapper.id() as i32;
        assert_eq!(unsafe { libc::kill(pid, libc::SIGINT) }, 0);
        let status = wait_for_exit(&mut wrapper, pid);
        assert_eq!(status.signal(), Some(libc::SIGINT));
        let output = wrapper.wait_with_output().unwrap();
        String::from_utf8_lossy(&output.stderr).contains("no secret released")
    });
    assert!(stopped, "exec must handle the signal during the wait");
    assert!(!ran.exists(), "the child must not start");

    // Contention alone does not fail an unlocked vault.
    let wrapper = exec();
    drop(scan);
    let output = wrapper.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(7));
    assert!(ran.exists());
}

#[test]
fn owner_browser_tools_queue_the_login_and_return_metadata() {
    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    vault.cli(
        &[
            "signup-profile",
            "create",
            "fixture-profile",
            "--project",
            "default",
            "--partition",
            "personal",
            "--identity-file",
            "-",
        ],
        json!({"email":IDENTITY,"username":null})
            .to_string()
            .as_bytes(),
    );
    assert!(
        vault
            .tool(false, "wispkey_signup_profile_list", json!({}), true)
            .contains("explicit project")
    );
    let profiles = body(vault.tool(
        false,
        "wispkey_signup_profile_list",
        json!({"project":"default","partition":"personal"}),
        false,
    ));
    let profile = &profiles["profiles"][0];
    assert_eq!(profile["name"], "fixture-profile");

    let mut args = json!({"name":"fixture-login","url":ORIGIN,"project":"default","partition":"personal",
        "profile":profile["id"],"profile_revision":"invalid"});
    vault.tool(false, "wispkey_generate_login", args.clone(), true);
    args["profile_revision"] = profile["revision"].clone();
    let login = body(vault.tool(false, "wispkey_generate_login", args, false));
    assert_eq!(login["action"], "created");
    assert_eq!(login["origin"], ORIGIN);
    assert!(login.get("password").is_none());

    let mut request = json!({"name":"fixture-login","origin":"https://other.example.test",
        "requester":"fixture-agent","reason":"test that approval is required"});
    vault.tool(false, "wispkey_request_browser_fill", request.clone(), true);
    request["origin"] = json!(ORIGIN);
    let queued = body(vault.tool(false, "wispkey_request_browser_fill", request, false));
    let request_id = queued["request_id"].as_str().expect("request ID");
    let status = body(vault.tool(
        false,
        "wispkey_browser_fill_status",
        json!({"request_id":request_id}),
        false,
    ));
    assert_eq!(status["request_id"], request_id);
    assert_eq!(status["status"], "pending");
    vault.tool(
        false,
        "wispkey_browser_fill_status",
        json!({"request_id":"invalid"}),
        true,
    );
    assert!(
        vault
            .tool(
                false,
                "wispkey_get_token",
                json!({"name":"fixture-login"}),
                true
            )
            .contains("approved local fill")
    );
}

#[test]
fn owner_certificate_tool_signs_with_the_vault_ca() {
    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    let ca_key = KeyPair::generate().expect("fixture CA key");
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = params.self_signed(&ca_key).expect("fixture CA certificate");
    let ca_pem = ca_key.serialize_pem();
    let combined = format!("{}\n{}", ca.pem(), ca_pem);
    vault.cli(
        &[
            "add",
            "fixture-ca",
            "--type",
            "api_key",
            "--value-file",
            "-",
        ],
        combined.as_bytes(),
    );
    let result = vault.tool(false, "wispkey_issue_cert",
        json!({"ca_credential":"fixture-ca","common_name":"leaf.example.test","san":["leaf.example.test"]}), false);
    assert!(!result.contains(ca_pem.lines().nth(1).expect("key body")));
    let issued = body(result);
    assert_eq!(issued["action"], "issued");
    assert_eq!(issued["san"], json!(["leaf.example.test"]));
    let (_, pem) =
        parse_x509_pem(issued["certificate_pem"].as_str().unwrap().as_bytes()).expect("leaf PEM");
    let (_, leaf) = parse_x509_certificate(&pem.contents).expect("leaf certificate");
    let (_, issuer) = parse_x509_certificate(ca.der()).expect("CA certificate");
    leaf.verify_signature(Some(issuer.public_key()))
        .expect("leaf signed by stored CA");
    vault.tool(
        false,
        "wispkey_issue_cert",
        json!({"ca_credential":"missing","common_name":"leaf.example.test"}),
        true,
    );
}

#[test]
fn relay_tools_require_a_paired_requester_and_never_use_a_local_vault() {
    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    vault.cli(
        &[
            "add",
            "fixture-api",
            "--type",
            "api_key",
            "--value-file",
            "-",
        ],
        SECRET.as_bytes(),
    );
    assert_tools(
        &vault,
        true,
        &[
            "wispkey_relay_api_request",
            "wispkey_relay_http_request",
            "wispkey_relay_list",
            "wispkey_relay_operation_request",
            "wispkey_relay_status",
            "wispkey_relay_upload_request",
        ],
    );
    let missing = body(vault.tool(true, "wispkey_relay_list", json!({}), true));
    assert_eq!(missing["error"], "project_required");
    let unpaired = body(vault.tool(
        true,
        "wispkey_relay_list",
        json!({"project":"default"}),
        true,
    ));
    assert_eq!(unpaired["error"], "relay_not_signed_in");
    let no_pairing = body(vault.tool(true, "wispkey_relay_http_request",
        json!({"project":"default","credential":"fixture-api","url":"https://api.example.test/","method":"GET"}), true));
    assert_eq!(no_pairing["error"], "relay_not_signed_in");
    let invalid_method = body(vault.tool(true, "wispkey_relay_http_request",
        json!({"project":"default","credential":"fixture-api","url":"https://api.example.test/","method":"POST"}), true));
    assert_eq!(invalid_method["error"], "method_unsupported");

    for (action, name, error) in [
        ("exec", "read-fixture", "relay_proxy_unavailable"),
        ("upload", "read-fixture", "relay_proxy_unavailable"),
        ("download", "read-fixture", "relay_proxy_unavailable"),
        ("exec", "invalid operation", "operation_invalid"),
    ] {
        let result = vault.command(
            &[
                "--format",
                "json",
                "ssh",
                action,
                name,
                "--project",
                "default",
                "--credential",
                "fixture-api",
            ],
            b"",
        );
        assert!(!result.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&result.stdout).unwrap(),
            json!({"error": error})
        );
    }
    let ticket = "3bac091f-8d77-4285-912d-fbb3888ab662";
    for (state, reported) in [
        ("completed", true),
        ("denied", true),
        ("unconfirmed", true),
        ("failed", false),
    ] {
        let result = vault.command(&["cloud", "relay", "dot-finish", ticket, state], b"");
        let error = String::from_utf8_lossy(&result.stderr).into_owned();
        assert!(!result.status.success());
        // An accepted state reaches the enrollment check. Any other state stops at parsing.
        assert_eq!(
            !error.contains("invalid value"),
            reported,
            "{state}: {error}"
        );
    }
    for (client, parsed) in [
        (&["--client-id", "second-client"][..], true),
        (&[], true),
        (&["--client-id", ""], false),
        (&["--client-id"], false),
    ] {
        let mut arguments = vec!["cloud", "relay", "dot-offer", "check"];
        arguments.extend(client);
        let result = vault.command(&arguments, b"");
        let error = String::from_utf8_lossy(&result.stderr).into_owned();
        assert!(!result.status.success());
        // A parsed offer stops at the enrollment check. It never falls back to the default client.
        assert_eq!(
            !error.contains("value is required"),
            parsed,
            "{client:?}: {error}"
        );
        assert!(!error.contains("unexpected argument"), "{error}");
    }
    let no_proxy = body(vault.tool(
        true,
        "wispkey_relay_operation_request",
        json!({"project":"default","credential":"fixture-api","operation":"read-fixture"}),
        true,
    ));
    assert_eq!(no_proxy["error"], "relay_proxy_unavailable");
    let hint = no_proxy["hint"].as_str().unwrap();
    assert!(hint.contains("wispkey proxy status"));
    assert!(hint.contains("wispkey serve --relay"));
    let cli = vault.command(
        &[
            "ssh",
            "exec",
            "read-fixture",
            "--project",
            "default",
            "--credential",
            "fixture-api",
        ],
        b"",
    );
    assert!(!cli.status.success());
    assert_eq!(
        String::from_utf8_lossy(&cli.stdout).trim(),
        "relay_proxy_unavailable"
    );
    assert!(String::from_utf8_lossy(&cli.stderr).contains(hint));
    let invalid_operation = body(vault.tool(
        true,
        "wispkey_relay_operation_request",
        json!({"project":"default","credential":"fixture-api","operation":"unsupported operation"}),
        true,
    ));
    assert_eq!(invalid_operation["error"], "operation_invalid");
    let local = body(vault.tool(
        true,
        "wispkey_get_token",
        json!({"name":"fixture-api"}),
        true,
    ));
    assert_eq!(local["error"], "tool_unavailable_in_relay_mode");
}

#[test]
fn relay_api_tools_use_only_the_relay_proxy_and_keep_terminal_replies() {
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    vault.cli(
        &[
            "add",
            "fixture-api",
            "--type",
            "api_key",
            "--value-file",
            "-",
        ],
        SECRET.as_bytes(),
    );
    let api = json!({"project":"default","credential":"fixture-api","method":"POST",
        "url":"https://api.example.test/items","json":{"active":true},"select":"/id"});
    let upload = json!({"project":"default","credential":"fixture-api","method":"PUT",
        "url":"https://api.example.test/file","content_type":"application/zip","body_base64":"AP8="});
    let tools = [
        ("wispkey_relay_api_request", &api),
        ("wispkey_relay_upload_request", &upload),
    ];
    for (name, arguments) in tools {
        let result = body(vault.tool(true, name, arguments.clone(), true));
        assert_eq!(result["error"], "relay_proxy_unavailable");
    }
    // Only body numbers are forwarded. Unrelated metadata must not block a call.
    for (number, error) in [
        ("", "relay_proxy_unavailable"),
        ("18446744073709551615", "relay_proxy_unavailable"),
        ("18446744073709551617", "arguments_invalid"),
        ("0.10000000000000000001", "arguments_invalid"),
    ] {
        let mut arguments = api.clone();
        if number.is_empty() {
            arguments["method"] = json!("GET");
            arguments.as_object_mut().unwrap().remove("json");
        } else {
            arguments["json"] = json!({"nested":["NUMBER"]});
        }
        let line = json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"wispkey_relay_api_request","arguments":arguments,"_meta":{"id":"META"}}})
        .to_string()
        .replace("\"META\"", "18446744073709551617")
        .replace("\"NUMBER\"", number);
        let reply = vault.cli(&["mcp", "serve", "--relay"], format!("{line}\n").as_bytes());
        let reply: Value = serde_json::from_slice(&reply.stdout).unwrap();
        assert_eq!(reply["result"]["isError"], true);
        let text = reply["result"]["content"][0]["text"].as_str().unwrap();
        assert_eq!(body(text.to_owned())["error"], error, "{number}");
    }
    let offline = json!({"requester":"not_signed_in","project":null,"owner":"not_checked","relay_proxy":"not_running"});
    let status = body(vault.tool(true, "wispkey_relay_status", json!({}), false));
    assert_eq!(status, offline);

    let proxy = common::ChildGuard(
        vault
            .process()
            .args(["serve", "--relay", "--random-port"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let metadata = vault.directory.path().join("vault/proxy.json");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut info = loop {
        if let Ok(bytes) = std::fs::read(&metadata)
            && let Ok(info) = serde_json::from_slice::<Value>(&bytes)
        {
            break info;
        }
        assert!(Instant::now() < deadline, "relay proxy startup timed out");
        std::thread::sleep(Duration::from_millis(20));
    };
    let status = body(vault.tool(true, "wispkey_relay_status", json!({}), false));
    assert_eq!(status["relay_proxy"], "running");
    for (name, arguments) in tools {
        let result = body(vault.tool(true, name, arguments.clone(), true));
        assert_eq!(result["error"], "relay_not_signed_in");
    }
    drop(proxy);

    // Keep the private discovery file and point it at a synthetic relay proxy.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    info["port"] = json!(listener.local_addr().unwrap().port());
    std::fs::write(&metadata, info.to_string()).unwrap();
    let id = "5af05c13-1c0a-4394-a7a3-7f457ff74a40";
    let reply = |outcome: &str, status: Value, selected: Value| json!({"request_id":id,"outcome":outcome,"http_status":status,"selected":selected});
    let (released, denied, unread) = (
        reply("released", json!(201), json!(7)),
        reply("denied", Value::Null, Value::Null),
        reply("released", json!(200), Value::Null),
    );
    let mut flagged = unread.clone();
    flagged["error"] = json!("selection_unavailable");
    let raw = reply("released", json!(200), json!("synthetic-response-body"));
    let lost = json!({"error":"relay_unconfirmed","request_id":id});
    let paused = json!({"error":"relay_paused"});
    let invalid = json!({"error":"relay_proxy_response_invalid"});
    let cases = [
        (tools[0], 200, &released, &released, false),
        (tools[0], 200, &denied, &denied, true),
        (tools[0], 200, &unread, &flagged, true),
        (tools[0], 200, &raw, &invalid, true),
        (tools[0], 502, &lost, &lost, true),
        (tools[1], 200, &unread, &unread, false),
        (tools[1], 200, &denied, &denied, true),
        (tools[1], 502, &paused, &paused, true),
    ];
    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            let mut requests = Vec::new();
            for (_, status, reply, ..) in &cases {
                let (mut peer, _) = listener.accept().unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                let mut reader = BufReader::new(peer.try_clone().unwrap());
                let (mut head, mut length) = (String::new(), 0);
                loop {
                    let mut line = String::new();
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                    head.push_str(&line);
                }
                let mut sent = vec![0; length];
                reader.read_exact(&mut sent).unwrap();
                let text = reply.to_string();
                write!(peer, "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len()).unwrap();
                requests.push((head, sent));
            }
            requests
        });
        for ((name, arguments), _, _, expected, error) in &cases {
            let mut result = body(vault.tool(true, name, (*arguments).clone(), *error));
            result.as_object_mut().unwrap().remove("hint");
            assert_eq!(&result, *expected, "{name}");
        }
        let requests = server.join().unwrap();
        assert!(requests[0].0.starts_with("POST /api/relay/api "));
        assert_eq!(
            serde_json::from_slice::<Value>(&requests[0].1).unwrap(),
            json!({"project":"default","credential":"fixture-api","method":"POST",
                "target":{"url":"https://api.example.test/items","json":{"active":true},"select":"/id"}})
        );
        assert!(requests[5].0.starts_with("POST /api/relay/upload "));
        assert_eq!(requests[5].1, [0, 255]);
        for (head, sent) in &requests {
            assert!(!head.contains(SECRET) && !String::from_utf8_lossy(sent).contains(SECRET));
        }
    });
}

fn loopback_proxy_reply(upstream_reply: &[u8]) -> (String, Vec<Value>) {
    use std::io::{BufRead, BufReader, Read};
    use std::net::{TcpListener, TcpStream};
    use std::time::{Duration, Instant};

    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    vault.cli(
        &[
            "add",
            "loopback",
            "--ring",
            "routine",
            "--hosts",
            "127.0.0.1",
            "--value-file",
            "-",
        ],
        SECRET.as_bytes(),
    );
    let metadata: Value = serde_json::from_slice(
        &vault
            .cli(
                &["--format", "json", "get", "loopback", "--show-token"],
                b"",
            )
            .stdout,
    )
    .unwrap();
    let token = metadata["credential"]["wisp_token"].as_str().unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = upstream.local_addr().unwrap();
    let mut command = vault.process();
    command.arg("serve");
    let (_proxy, port) = start_proxy(command);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(client,"GET http://{address}/ HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n").unwrap();
    upstream.set_nonblocking(true).unwrap();
    let mut peer = loop {
        match upstream.accept() {
            Ok((stream, _)) => break stream,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(20))
            }
            Err(error) => panic!("no upstream request: {error}"),
        }
    };
    peer.set_nonblocking(false).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut saw_value = false;
    for line in BufReader::new(&peer).lines() {
        let line = line.unwrap();
        if line.is_empty() {
            break;
        }
        saw_value |= line.eq_ignore_ascii_case(&format!("Authorization: Bearer {SECRET}"));
        assert!(!line.contains(token));
    }
    assert!(saw_value);
    peer.write_all(upstream_reply).unwrap();
    drop(peer);
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    assert!(!response.contains(SECRET));
    let rows = vault.tool_events("proxy/forward");
    assert!(!serde_json::to_string(&rows).unwrap().contains(token));
    (response, rows)
}

#[test]
fn proxy_substitutes_only_at_the_loopback_destination() {
    let (response, rows) =
        loopback_proxy_reply(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
    assert!(response.starts_with("HTTP/1.1 204"));
    assert_eq!(
        rows.iter()
            .map(|row| row["event_type"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "ToolStarted",
            "ToolForwarding",
            "ToolUpstreamReplied",
            "ToolResponseReady"
        ]
    );
    assert_eq!(rows.last().unwrap()["response_status"], 204);
}

#[test]
fn proxy_rejects_an_incomplete_upstream_response() {
    // The upstream closes before the terminating zero-length chunk.
    let (response, rows) = loopback_proxy_reply(
        b"HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\nETag: \"partial\"\r\n\r\n2\r\nok\r\n",
    );
    assert!(response.starts_with("HTTP/1.1 502"));
    assert!(!response.contains("partial"));
    assert!(
        rows.iter()
            .any(|row| row["event_type"] == "ToolBodyReadFailed")
    );
    let last = rows.last().unwrap();
    assert_eq!(last["event_type"], "ToolResponseReady");
    assert_eq!(last["response_status"], 502);
}

#[test]
fn local_tool_audit_tracks_results_without_caller_text() {
    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    vault.tool(false, "wispkey_list", json!({}), false);
    vault.tool(
        true,
        "wispkey_relay_http_request",
        json!({"url": SECRET}),
        true,
    );
    vault.rpc(
        false,
        "tools/call",
        json!({"name": SECRET, "arguments": {"value": SECRET}}),
    );
    let events = vault.cli(&["audit", "export", "--encoding", "json"], b"");
    let rows: Vec<Value> = serde_json::from_slice(&events.stdout).unwrap();
    for (tool, outcome) in [
        ("mcp/wispkey_list", "ToolSucceeded"),
        ("relay/wispkey_relay_http_request", "ToolFailed"),
        ("mcp/unknown", "ToolFailed"),
    ] {
        let calls: Vec<_> = rows
            .iter()
            .filter(|row| {
                row["target_path"]
                    .as_str()
                    .is_some_and(|path| path.starts_with(&format!("{tool}/")))
            })
            .collect();
        assert_eq!(
            calls
                .iter()
                .map(|row| row["event_type"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["ToolStarted", outcome, "ToolReplyWritten"]
        );
        assert!(
            calls
                .iter()
                .all(|row| row["target_path"] == calls[0]["target_path"])
        );
    }
    assert!(!String::from_utf8(events.stdout).unwrap().contains(SECRET));
}

#[test]
fn local_usage_counts_only_opted_in_feature_groups() {
    use std::io::Read;
    use std::net::TcpListener;

    let fixture = VaultFixture::new();
    fixture.cli(&["init"], b"");
    let run = |args: &[&str], environment: &[(&str, &str)]| {
        let mut command = fixture.process();
        for key in [
            "DO_NOT_TRACK",
            "CI",
            "SSH_CONNECTION",
            "WISPKEY_LOCAL_USAGE_PORT",
        ] {
            command.env_remove(key);
        }
        command.envs(environment.iter().copied());
        command.args(args).stdin(Stdio::null()).output().unwrap()
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let (sender, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut request = Vec::new();
            // The codes are not line feeds, so the byte after the headers ends the request.
            while !request.windows(4).any(|end| end == b"\r\n\r\n") || request.ends_with(b"\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            sender.send(request).unwrap();
            // A slow test host can pass the client's time limit first.
            let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n");
        }
    });

    let opted_in = ("WISPKEY_LOCAL_USAGE_PORT", port.as_str());
    let features: [(&[&str], u8); 4] = [
        (&["doctor"], 1),
        (&["env", "list", "."], 2),
        (&["integrate", "cursor", "--print"], 3),
        (&["project", "list"], 4),
    ];
    for (args, code) in features {
        run(args, &[opted_in]);
        let mut expected = format!(
            "POST /api/v1/usage HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Content-Type: application/octet-stream\r\nContent-Length: 1\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        expected.push(code);
        let request = received.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(request, Ok(expected), "{args:?}");
    }

    run(&["list"], &[opted_in]);
    run(
        &[
            "env",
            "attach",
            "missing.env",
            "--project",
            "fixture",
            "--key",
            "TEST",
        ],
        &[opted_in],
    );
    run(&["project", "import", "missing.wkbundle"], &[opted_in]);
    run(
        &[
            "project",
            "export",
            "missing",
            "--output",
            "unused.wkbundle",
        ],
        &[opted_in],
    );
    run(&["project", "list"], &[]);
    for key in ["DO_NOT_TRACK", "CI", "SSH_CONNECTION"] {
        run(&["project", "list"], &[opted_in, (key, "1")]);
    }
    assert!(received.try_recv().is_err());

    let disabled = run(&["project", "list"], &[]);
    assert!(disabled.status.success());
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = closed.local_addr().unwrap().port().to_string();
    drop(closed);
    for value in ["", "0", "65536", "private-host.test", &closed_port] {
        let failed = run(&["project", "list"], &[("WISPKEY_LOCAL_USAGE_PORT", value)]);
        assert_eq!(failed.status, disabled.status, "{value}");
        assert_eq!(failed.stdout, disabled.stdout, "{value}");
        assert!(!String::from_utf8_lossy(&failed.stderr).contains("private-host"));
    }
}

#[test]
fn agent_previews_refuse_ambiguous_input_and_preserve_the_vault() {
    let vault = VaultFixture::new();
    let preview = vault.cli(
        &[
            "add",
            "fixture",
            "--value",
            SECRET,
            "--dry-run",
            "--format",
            "json",
        ],
        b"",
    );
    assert!(!String::from_utf8_lossy(&preview.stdout).contains(SECRET));
    assert_eq!(
        serde_json::from_slice::<Value>(&preview.stdout).unwrap()["executed"],
        false
    );
    assert!(!vault.directory.path().join("vault").exists());
    for args in [
        vec![
            "add",
            "fixture",
            "--value",
            SECRET,
            "--value-file",
            "-",
            "--dry-run",
        ],
        vec!["list", "--project", "a", "--all-projects"],
        vec!["list", "--limit", "0"],
        vec!["remove", "fixture", "--dry-ru"],
        vec!["add", "fixture", "--value", "--dry-run"],
        vec!["inject", "-i", "-", "-o", "output", "--stdout", "--dry-run"],
        vec![
            "instance",
            "join",
            SECRET,
            "--token-file",
            "-",
            "--name",
            "fixture",
            "--dry-run",
        ],
        vec![
            "instance",
            "scope",
            "add",
            "example",
            "--project",
            "a",
            "--tag",
            "b",
            "--dry-run",
        ],
        vec![
            "policy",
            "test",
            "--cases",
            "-",
            "--host",
            "example.test",
            "--dry-run",
        ],
        vec![
            "exec",
            "--credential",
            "example",
            "--stdin",
            "--dry-rum",
            "--",
            "echo",
        ],
        vec!["run", "--dry-rum", "--", "echo"],
        vec!["exec", "--credential", "example", "--dry-run", "--", "echo"],
    ] {
        let output = vault.command(&args, b"");
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(!error.contains(SECRET));
        assert_eq!(error.matches("Recovery:").count(), 1);
    }
    let output = vault.command(&["instance", "join", "--bad-option"], b"");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("Recovery: wispkey instance join --help")
    );
    vault.cli(&["add", "fixture", "--value=-example", "--dry-run"], b"");
    assert!(!vault.directory.path().join("vault").exists());
    vault.cli(&["init"], b"");
    let plan = body(vault.tool(
        false,
        "wispkey_set",
        json!({"name":"fixture","value":SECRET,"dry_run":true}),
        false,
    ));
    assert_eq!(plan["executed"], false);
    assert!(!plan.to_string().contains(SECRET));
    let invalid = vault.rpc(
        false,
        "tools/call",
        json!({"name":"wispkey_set","arguments":{
            "name":"fixture","value":SECRET,"description":null,"dry_run":true
        }}),
    );
    assert_eq!(invalid["isError"], true);
    assert!(
        invalid["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("description")
    );
    for bad in [json!({"dry_rum":true}), json!({"dry_run":"true"})] {
        let mut args = bad;
        args["name"] = json!("fixture");
        args["value"] = json!(SECRET);
        let result = vault.rpc(
            false,
            "tools/call",
            json!({"name":"wispkey_set","arguments":args}),
        );
        assert_eq!(result["isError"], true);
        assert_eq!(result["recovery"], "wispkey doctor");
    }
    vault.tool(
        false,
        "wispkey_generate_login",
        json!({"name":"example","url":"https://example.test","profile":"example","dry_run":true}),
        true,
    );
    let out = vault.cli(
        &["mcp", "serve"],
        br#"{"id":1,"method":"tools/call","params":{"name":"wispkey_set","arguments":{"name":"fixture","value":"synthetic","dry_run":true,"dry_run":false}}}
{"id":2,"method":"ping"}
"#);
    let replies: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(
        String::from_utf8_lossy(&out.stderr)
            .matches("Recovery:")
            .count(),
        1
    );
    assert_eq!(replies[0]["error"]["code"], -32700);
    assert_eq!(replies[1]["id"], 2);
    let oversized = json!({"id":"x".repeat(70000),"method":"tools/call","params":{
        "name":"wispkey_set","arguments":{"name":"fixture","value":"synthetic"}}});
    let response = vault.cli(&["mcp", "serve"], format!("{oversized}\n").as_bytes());
    assert!(response.stdout.len() < 1024);
    let error: Value = serde_json::from_slice(&response.stdout).unwrap();
    assert_eq!(error["error"]["code"], -32600);
    assert!(error["id"].is_null());
    assert_eq!(
        body(vault.tool(false, "wispkey_list", json!({}), false))["count"],
        0
    );
}

#[tokio::test]
async fn agent_inventory_pages_and_http_delete_preview() {
    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    for name in ["one", "two"] {
        vault.cli(
            &["add", name, "--value-file", "-", "--hosts", "example.test"],
            SECRET.as_bytes(),
        );
    }
    let output = vault.cli(&["list", "--format", "json", "--limit", "1"], b"");
    let page: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(page["next_offset"], 1);
    let second = body(vault.tool(false, "wispkey_list", json!({"limit":1,"offset":1}), false));
    assert_eq!(second["total"], 2);
    assert_ne!(
        page["credentials"][0]["name"],
        second["credentials"][0]["name"]
    );
    let mut cmd = vault.process();
    cmd.arg("serve");
    let (_proxy, port) = start_proxy(cmd);
    let meta: Value = serde_json::from_slice(
        &std::fs::read(vault.directory.path().join("vault/proxy.json")).unwrap(),
    )
    .unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let send = async |method, path: &str| {
        client
            .request(method, format!("http://127.0.0.1:{port}/api/{path}"))
            .header(
                "x-wispkey-management-token",
                meta["management_token"].as_str().unwrap(),
            )
            .send()
            .await
            .unwrap()
    };
    for (method, path) in [
        (reqwest::Method::DELETE, "credentials/one"),
        (reqwest::Method::POST, "shutdown"),
    ] {
        let response = client
            .request(method, format!("http://127.0.0.1:{port}/api/{path}"))
            .header(
                "x-wispkey-management-token",
                meta["management_token"].as_str().unwrap(),
            )
            .body(r#"{"dry_run":true}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 400);
    }
    for arg in [
        "dry_rum=true",
        "dry_run=true&dry_run=false",
        "dry_run=1",
        "project=%2A",
        "project=%20",
    ] {
        let response = send(reqwest::Method::DELETE, &format!("credentials/one?{arg}")).await;
        assert_eq!(response.status(), 400);
        assert!(response.headers().contains_key("x-wispkey-recovery"));
    }
    assert_eq!(
        send(reqwest::Method::DELETE, "credentials/one?dry_run=true")
            .await
            .json::<Value>()
            .await
            .unwrap()["executed"],
        false
    );
    let list = send(reqwest::Method::GET, "credentials?limit=1")
        .await
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(list["total"], 2);
    assert_eq!(list["next_offset"], 1);
}

#[cfg(unix)]
#[test]
fn agent_deadline_stops_an_injected_child() {
    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    vault.cli(
        &["add", "fixture-api", "--value-file", "-"],
        SECRET.as_bytes(),
    );
    let start = std::time::Instant::now();
    let out = vault.command(
        &[
            "--timeout-seconds",
            "1",
            "exec",
            "--credential",
            "fixture-api",
            "--env",
            "FIXTURE",
            "--",
            "/bin/sh",
            "-c",
            "sleep 15 & wait",
        ],
        b"",
    );
    assert_eq!(out.status.code(), Some(124));
    assert!(start.elapsed().as_secs() < 10);
    assert_eq!(
        String::from_utf8_lossy(&out.stderr)
            .matches("Recovery:")
            .count(),
        1
    );
}
