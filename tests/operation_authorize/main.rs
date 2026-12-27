//! Owner approval of a critical vault-held SSH key at a real terminal.
#![cfg(unix)]

#[path = "../../src/modules/operations/command_fixture.rs"]
mod command_fixture;
#[path = "../common/mod.rs"]
mod common;

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::time::{Duration, Instant};

use common::{ChildGuard, run_wispkey, run_wispkey_json, wispkey_bin, write_private_test_file};
use serde_json::{Value, json};

const PASSWORD: &str = "test-password";
const KEY: &str = "synthetic-critical-ssh-key-canary";
const PROMPT: &str = "Owner approval - enter vault password: ";
const DEADLINE: Duration = Duration::from_secs(60);

fn terminal() -> (File, OwnedFd) {
    let (mut owner, mut child) = (-1, -1);
    // SAFETY: openpty writes two descriptors, and this function owns both.
    unsafe {
        assert_eq!(
            libc::openpty(
                &mut owner,
                &mut child,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ),
            0
        );
        for descriptor in [owner, child] {
            assert_ne!(libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC), -1);
        }
        (File::from_raw_fd(owner), OwnedFd::from_raw_fd(child))
    }
}

/// The prompt appears just before the command turns echo off. A password typed
/// in between would be echoed by the terminal, not by the command.
fn echo_is_off(terminal: &File) -> bool {
    let mut settings = std::mem::MaybeUninit::<libc::termios>::uninit();
    // SAFETY: tcgetattr fills `settings` when it returns zero.
    unsafe {
        assert_eq!(
            libc::tcgetattr(terminal.as_raw_fd(), settings.as_mut_ptr()),
            0
        );
        settings.assume_init().c_lflag & libc::ECHO == 0
    }
}

/// Runs an owner confirmation on its own terminal and types one password.
/// `WISPKEY_PASSWORD` holds the correct password, so a refusal also proves
/// that the approval ignores it.
fn confirm(vault_dir: &Path, args: &[&str], typed: &str) -> (ExitStatus, String) {
    let (mut owner, child_side) = terminal();
    let mut command = wispkey_bin();
    command
        .args(args)
        .env("WISPKEY_VAULT_PATH", vault_dir)
        .env("WISPKEY_PASSWORD", PASSWORD)
        .env("WISPKEY_PROTECTOR", "file")
        .stdin(Stdio::from(child_side.try_clone().unwrap()))
        .stdout(Stdio::from(child_side.try_clone().unwrap()))
        .stderr(Stdio::from(child_side));
    // SAFETY: both calls are async-signal-safe and only affect the child.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = ChildGuard(command.spawn().expect("start owner approval"));
    // The command holds the child side, which would keep the terminal open.
    drop(command);

    let deadline = Instant::now() + DEADLINE;
    let mut output = Vec::new();
    let mut answered = false;
    loop {
        let mut ready = libc::pollfd {
            fd: owner.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `ready` is one valid descriptor entry for this call.
        unsafe { libc::poll(&mut ready, 1, 100) };
        if ready.revents != 0 {
            let mut chunk = [0; 4096];
            match owner.read(&mut chunk) {
                // Linux reports EIO when the child closes the terminal.
                Ok(0) => break,
                Err(error) if error.raw_os_error() == Some(libc::EIO) => break,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => panic!("read approval terminal: {error}"),
                Ok(read) => output.extend_from_slice(&chunk[..read]),
            }
        }
        if !answered && String::from_utf8_lossy(&output).contains(PROMPT) && echo_is_off(&owner) {
            owner.write_all(format!("{typed}\n").as_bytes()).unwrap();
            answered = true;
        }
        assert!(Instant::now() < deadline, "owner approval did not finish");
    }
    let output = String::from_utf8(output).unwrap();
    assert!(answered, "no password prompt");
    for private in [KEY, PASSWORD, typed] {
        assert!(
            !output.contains(private),
            "approval disclosed a private value"
        );
    }
    (child.0.wait().unwrap(), output)
}

fn credential_id(vault_dir: &Path, name: &str) -> String {
    let listed = run_wispkey_json(vault_dir, &["--format", "json", "get", name]);
    listed["credential"]["id"]
        .as_str()
        .expect("credential ID")
        .to_owned()
}

fn grant_events(vault_dir: &Path) -> Vec<Value> {
    run_wispkey_json(vault_dir, &["--format", "json", "operation", "audit"])
        .as_array()
        .expect("operation audit rows")
        .clone()
}

fn critical_key_fixture() -> tempfile::TempDir {
    vault_with_credentials(&[
        ("release-token", "synthetic-release-token", "routine"),
        ("deploy-ssh-key", KEY, "critical"),
    ])
}

fn vault_with_credentials(entries: &[(&str, &str, &str)]) -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    let vault_dir = directory.path().canonicalize().unwrap();
    common::init_vault(&vault_dir);
    assert!(run_wispkey(&vault_dir, &["unlock"]).status.success());
    for &(name, value, ring) in entries {
        let mut child = ChildGuard(
            wispkey_bin()
                .args([
                    "add",
                    name,
                    "--type",
                    "api_key",
                    "--value-file",
                    "-",
                    "--ring",
                    ring,
                ])
                .env("WISPKEY_VAULT_PATH", &vault_dir)
                .env("WISPKEY_PROTECTOR", "file")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
        child
            .0
            .stdin
            .take()
            .unwrap()
            .write_all(value.as_bytes())
            .unwrap();
        assert!(child.0.wait().unwrap().success(), "add {name}");
    }
    directory
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approved_ssh_command_runs_once_through_the_instance_proxy() {
    let host = command_fixture::Host::start().await;
    let directory = vault_with_credentials(&[("deploy-ssh-key", &host.key, "critical")]);
    let dir = directory.path().canonicalize().unwrap();
    let key_id = credential_id(&dir, "deploy-ssh-key");
    let worker = run_wispkey_json(
        &dir,
        &[
            "--format",
            "json",
            "instance",
            "enroll",
            "worker",
            "--credential",
            "deploy-ssh-key",
        ],
    );
    let worker_id = worker["id"].as_str().unwrap();
    let identity = dir.join("worker.json");
    write_private_test_file(
        &identity,
        &json!({
            "instance_id": worker_id, "instance_secret": worker["secret"]
        })
        .to_string(),
    );
    let catalog = host.catalog(&key_id, &format!("instance:{worker_id}"));
    let configure = |catalog: &Value| {
        write_private_test_file(
            &dir.join("operations.toml"),
            &toml::to_string(catalog).unwrap(),
        );
    };
    configure(&catalog);
    let mut serve = wispkey_bin();
    serve
        .args(["serve", "--require-identity"])
        .env("WISPKEY_VAULT_PATH", &dir)
        .env("WISPKEY_PROTECTOR", "file");
    let (_proxy, _) = common::start_proxy(serve);
    let authorize = ["operation", "authorize", "fixture-start", "--seconds", "60"];
    let approve = || {
        let (status, output) = confirm(&dir, &authorize, PASSWORD);
        assert!(status.success());
        for part in [
            "runner@127.0.0.1:",
            "SHA256:",
            "SSH key deploy-ssh-key (critical)",
            "/usr/bin/uname",
        ] {
            assert!(output.contains(part));
        }
        let approval: Value = serde_json::from_str(&output[output.find('{').unwrap()..]).unwrap();
        approval["grant_id"].as_str().unwrap().to_owned()
    };
    let execute = |grant: &str| {
        // Only the saved instance identity is used by the requester.
        let result = wispkey_bin()
            .env("WISPKEY_VAULT_PATH", &dir)
            .env_remove("WISPKEY_PASSWORD")
            .args(["operation", "execute", "--grant", grant, "--identity-file"])
            .arg(&identity)
            .output()
            .unwrap();
        for bytes in [&result.stdout, &result.stderr] {
            let text = String::from_utf8_lossy(bytes);
            for private in [
                "PRIVATE KEY",
                "canary",
                worker["secret"].as_str().unwrap(),
                "uname",
            ] {
                assert!(!text.contains(private));
            }
        }
        result
    };
    assert!(!confirm(&dir, &authorize, "wrong-password").0.success());
    assert!(grant_events(&dir).is_empty());
    let grant = approve();
    assert!(
        run_wispkey(&dir, &["ssh", "check", "fixture-start", "--grant", &grant])
            .status
            .success()
    );
    let mut changed = catalog.clone();
    changed["operation"][0]["command"]["args"] = json!(["-r"]);
    configure(&changed);
    assert!(!execute(&grant).status.success());
    host.check(0);
    configure(&catalog);
    let outcome = execute(&grant);
    assert!(outcome.status.success());
    let report: Value = serde_json::from_slice(&outcome.stdout).unwrap();
    assert_eq!(report["state"], "succeeded");
    assert_eq!(report["exit_code"], 0);
    assert!(!execute(&grant).status.success());
    host.check(1);
    let mut untrusted = catalog.clone();
    untrusted["operation"][0]["ssh"]["host_key_sha256"] =
        json!(format!("SHA256:{}", "A".repeat(43)));
    configure(&untrusted);
    let refusal = execute(&approve());
    assert!(!refusal.status.success());
    let report: Value = serde_json::from_slice(&refusal.stdout).unwrap();
    assert_eq!(report["state"], "failed_child");
    host.check(1);
    let ring = run_wispkey_json(&dir, &["--format", "json", "ring", "deploy-ssh-key"]);
    assert_eq!(ring["access_ring"], "critical");
    let db = rusqlite::Connection::open(dir.join("vault.db")).unwrap();
    let uses: i64 = db
        .query_row(
            "SELECT count(*) FROM audit_log WHERE event_type='OperationIdentityUsed'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        uses, 1,
        "the wrong host pin must not trigger a second key use"
    );
    for (arg, state, exit) in [
        ("-r", "failed_child", json!(17)),
        ("-m", "outcome_unknown", Value::Null),
    ] {
        changed["operation"][0]["command"]["args"] = json!([arg]);
        configure(&changed);
        let grant = approve();
        let result = execute(&grant);
        assert!(!result.status.success());
        let status: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(status["state"], state);
        assert_eq!(status["exit_code"], exit);
        assert!(!execute(&grant).status.success());
    }
    host.check(3);
}

#[test]
fn ring_changes_control_the_next_exec_and_survive_reopening() {
    let directory = critical_key_fixture();
    let dir = directory.path();
    let ring = || run_wispkey_json(dir, &["--format", "json", "ring", "deploy-ssh-key"]);
    let change = [
        "ring",
        "deploy-ssh-key",
        "--project",
        "default",
        "--set",
        "restricted",
    ];
    // This child proves receipt without copying the input into the test output.
    let execute = || {
        run_wispkey(
            dir,
            &[
                "exec",
                "--credential",
                "deploy-ssh-key",
                "--stdin",
                "--",
                "sh",
                "-c",
                "test -n \"$(cat)\" && printf received",
            ],
        )
    };
    let denied = || {
        let result = execute();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        let reason = String::from_utf8(result.stderr).unwrap();
        assert!(reason.contains("queued no approval") && reason.contains("named SSH operation"));
        assert!(!reason.contains(KEY));
    };
    denied();
    assert!(!run_wispkey(dir, &change).status.success());
    assert!(!confirm(dir, &change, "wrong-password").0.success());
    assert_eq!(ring()["access_ring"], "critical");
    denied();
    let (approved, message) = confirm(dir, &change, PASSWORD);
    assert!(approved.success());
    assert!(message.contains("default") && message.contains("restricted"));
    assert_eq!(ring()["access_ring"], "restricted");
    let result = execute();
    assert!(result.status.success());
    assert_eq!(result.stdout, b"received");
    assert!(
        run_wispkey(dir, &["ring", "deploy-ssh-key", "--set", "critical"])
            .status
            .success()
    );
    assert_eq!(ring()["access_ring"], "critical");
    denied();
}

#[test]
fn critical_ssh_key_needs_the_typed_owner_password() {
    let directory = critical_key_fixture();
    let vault_dir = directory.path().canonicalize().unwrap();
    let authorize = ["operation", "authorize", "maintenance", "--seconds", "60"];
    let worker = run_wispkey_json(
        &vault_dir,
        &[
            "--format",
            "json",
            "instance",
            "enroll",
            "worker",
            "--credential",
            "release-token",
        ],
    );
    let worker = worker["instance"]["id"].as_str().expect("instance ID");
    let catalog = json!({"version": 2, "operation": [{
        "id": "maintenance", "kind": "ssh-helper", "project_id": "default",
        "credential_id": credential_id(&vault_dir, "release-token"),
        "requester_principal": format!("instance:{worker}"),
        "environment_id": "test", "target_id": "test-host",
        "expires_at": "2099-01-01T00:00:00Z", "max_grant_seconds": 300,
        "max_runtime_seconds": 30, "connect_timeout_seconds": 5, "max_concurrency": 1,
        "ssh": {
            "address": "127.0.0.1", "port": 22, "account": "runner",
            "host_key_algorithm": "ssh-ed25519",
            "host_key_sha256": format!("SHA256:{}", "A".repeat(43)),
            "helper_path": "/usr/local/libexec/wispkey-helper",
            "identity_credential_id": credential_id(&vault_dir, "deploy-ssh-key")
        }
    }]});
    write_private_test_file(
        &vault_dir.join("operations.toml"),
        &toml::to_string(&catalog).unwrap(),
    );
    let before = grant_events(&vault_dir);

    let (refused, output) = confirm(&vault_dir, &authorize, "wrong-password");
    assert!(!refused.success());
    assert!(output.contains("SSH key deploy-ssh-key (critical)"));
    assert_eq!(grant_events(&vault_dir), before);

    let (approved, output) = confirm(&vault_dir, &authorize, PASSWORD);
    assert!(approved.success());
    assert!(output.contains("grant_id"));
    assert_eq!(grant_events(&vault_dir).len(), before.len() + 1);
    let db = rusqlite::Connection::open(vault_dir.join("vault.db")).unwrap();
    let grant: String = db
        .query_row("SELECT id FROM operation_grants", [], |row| row.get(0))
        .unwrap();
    let check = || {
        run_wispkey(
            &vault_dir,
            &["ssh", "check", "maintenance", "--grant", &grant],
        )
    };
    assert!(check().status.success());
    db.execute(
        "UPDATE operation_grants SET expires_at='2000-01-01T00:00:00Z' WHERE id=?1",
        [&grant],
    )
    .unwrap();
    let expired = check();
    assert!(!expired.status.success());
    assert!(String::from_utf8_lossy(&expired.stderr).contains("approval expired"));
    assert_eq!(grant_events(&vault_dir).len(), before.len() + 1);
    let ring = run_wispkey(&vault_dir, &["ring", "deploy-ssh-key"]);
    assert!(String::from_utf8_lossy(&ring.stdout).contains("critical"));
}
