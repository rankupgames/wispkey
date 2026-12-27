//! Owner approval of a critical vault-held SSH key at a real terminal.
#![cfg(unix)]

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

/// Runs `operation authorize` on its own terminal and types one password.
/// `WISPKEY_PASSWORD` holds the correct password, so a refusal also proves
/// that the approval ignores it.
fn authorize(vault_dir: &Path, typed: &str) -> (ExitStatus, String) {
    let (mut owner, child_side) = terminal();
    let mut command = wispkey_bin();
    command
        .args(["operation", "authorize", "maintenance", "--seconds", "60"])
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

#[test]
fn critical_ssh_key_needs_the_typed_owner_password() {
    let directory = tempfile::tempdir().unwrap();
    let vault_dir = directory.path().canonicalize().unwrap();
    common::init_vault(&vault_dir);
    assert!(run_wispkey(&vault_dir, &["unlock"]).status.success());
    for (name, value, ring) in [
        ("release-token", "synthetic-release-token", "routine"),
        ("deploy-ssh-key", KEY, "critical"),
    ] {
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

    let (refused, output) = authorize(&vault_dir, "wrong-password");
    assert!(!refused.success());
    assert!(output.contains("SSH key deploy-ssh-key (critical)"));
    assert_eq!(grant_events(&vault_dir), before);

    let (approved, output) = authorize(&vault_dir, PASSWORD);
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
