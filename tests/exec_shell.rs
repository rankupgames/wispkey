//! `exec` inside a Bash script. Bash looks up the user through the name service,
//! which can connect to a local socket, so this target stays outside the traced
//! offline proof of `tools` in `ci/checks/verify_personal_offline.py`.
#![cfg(unix)]

#[path = "common/vault.rs"]
mod vault;

use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use vault::{SECRET, VaultFixture, default_signals, wait_for_exit, wait_for_pid};

#[test]
fn exec_keeps_shell_interrupt_semantics() {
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
    let running = "echo $$ > child.pid; exec sleep 30";
    let sentinel_root = tempfile::tempdir().expect("sentinel");
    let sentinel = sentinel_root.path().join("vault");

    // A script interrupted with its group stops after the interrupted command.
    // A child that handles the interrupt and succeeds lets the script go on.
    for (child, continues) in [
        (running, false),
        (
            "trap 'exit 0' INT; echo $$ > child.pid; sleep 30 & wait",
            true,
        ),
    ] {
        let _ = std::fs::remove_file(&child_pid);
        let _ = std::fs::remove_file(directory.join("after"));
        let mut script = Command::new("bash");
        // An inherited vault path must not reach the script's WispKey.
        script.env("WISPKEY_VAULT_PATH", &sentinel);
        vault.isolate(&mut script);
        script
            .args(["-c", r#""$@"; echo > after"#, "script"])
            .arg(env!("CARGO_BIN_EXE_wispkey"))
            .args(["exec", "--credential", "fixture-api"])
            .args(["--env", "FIXTURE_API", "--", "sh", "-c", child])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        default_signals(&mut script);
        let mut script = script.spawn().expect("start script");
        let pid = wait_for_pid(&child_pid);
        assert_eq!(
            unsafe { libc::kill(-(script.id() as i32), libc::SIGINT) },
            0
        );
        let status = wait_for_exit(&mut script, pid);
        assert_eq!(directory.join("after").exists(), continues, "{child}");
        if !continues {
            assert_eq!(status.signal(), Some(libc::SIGINT));
        }
    }

    assert!(
        !sentinel.exists(),
        "the script used an inherited vault path"
    );

    let events = vault.cli(&["audit", "export", "--encoding", "json"], b"");
    let rows: Vec<Value> = serde_json::from_slice(&events.stdout).unwrap();
    let outcomes: Vec<_> = rows
        .iter()
        .filter(|row| row["event_type"] == "CredentialExec")
        .map(|row| row["response_status"].clone())
        .collect();
    assert_eq!(outcomes, [130, 0].map(|code| json!(code)));
}
