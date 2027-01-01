//! Never run a test against a real owner profile.
#![cfg(unix)]
use std::{fs, os::unix::fs::symlink, path::Path, process::Command};

fn cli(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wispkey"));
    cmd.env_clear()
        .env("HOME", home)
        .env("TMPDIR", home.join("scratch"))
        .env("WISPKEY_PROTECTOR", "file");
    cmd
}

#[cfg(target_os = "linux")]
#[test]
fn cli_starts_with_a_bounded_main_stack() {
    use std::os::unix::process::CommandExt;

    let home = tempfile::tempdir().unwrap();
    fs::create_dir(home.path().join("scratch")).unwrap();
    for args in [
        &["--version"][..],
        &["cloud", "relay", "upload", "--help"],
        &["init"],
    ] {
        let mut command = cli(home.path());
        command
            .args(args)
            .env("WISPKEY_PASSWORD", "synthetic-dev-test-only");
        // Leave 128 KiB of headroom below the Windows default main-thread stack.
        // SAFETY: Only setrlimit and errno access run between fork and exec.
        unsafe {
            command.pre_exec(|| {
                let limit = libc::rlimit {
                    rlim_cur: 896 * 1024,
                    rlim_max: 896 * 1024,
                };
                if libc::setrlimit(libc::RLIMIT_STACK, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{args:?} failed with {}",
            output.status
        );
    }
}

#[test]
#[ignore = "release workflow only, with distribution identity"]
fn distribution_identity() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    fs::create_dir(home.join("scratch")).unwrap();
    let version = cli(home).arg("--version").output().unwrap();
    assert!(version.status.success());
    assert_eq!(
        version.stdout,
        concat!("wispkey ", env!("CARGO_PKG_VERSION"), "\n").as_bytes()
    );
    let status = cli(home)
        .args(["--format", "json", "status"])
        .output()
        .unwrap();
    assert!(status.status.success());
    let json: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(json["vault_path"], home.join(".wispkey").to_str().unwrap());
    assert_eq!(json["initialized"], false);
}

#[test]
fn forget_attempts_every_unlock_method_after_a_local_removal_error() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let vault = home.join("scratch/vault");
    fs::create_dir(home.join("scratch")).unwrap();
    let command = || {
        let mut cmd = cli(home);
        cmd.env("WISPKEY_VAULT_PATH", &vault);
        cmd
    };
    assert!(
        command()
            .env("WISPKEY_PASSWORD", "synthetic-dev-test-only")
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );
    fs::create_dir(vault.join("approval-unlock")).unwrap();
    fs::write(vault.join("session-protector"), b"synthetic").unwrap();
    #[cfg(target_os = "macos")]
    fs::write(vault.join("touch-id"), b"synthetic").unwrap();
    let result = command().args(["lock", "--forget"]).output().unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(!vault.join("session").exists());
    assert!(vault.join("approval-unlock").is_dir());
    assert!(!vault.join("session-protector").exists());
    #[cfg(target_os = "macos")]
    assert!(!vault.join("touch-id").exists());
}

#[test]
fn local_status_cannot_open_or_migrate_the_owner_vault() {
    if !wispkey::IS_DEV {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let owner = home.join(".wispkey");
    let scratch = home.join("scratch");
    fs::create_dir(&scratch).unwrap();
    fs::create_dir(&owner).unwrap();
    let db = owner.join("vault.db");
    rusqlite::Connection::open(&db).unwrap().execute_batch(
        "CREATE TABLE vault_meta(key TEXT PRIMARY KEY, value TEXT); INSERT INTO vault_meta VALUES('version','18');"
    ).unwrap();
    let before = fs::read(&db).unwrap();
    let version = cli(home).arg("--version").output().unwrap();
    assert!(String::from_utf8_lossy(&version.stdout).contains("-dev"));
    let status = cli(home)
        .args(["--format", "json", "status"])
        .output()
        .unwrap();
    assert!(status.status.success());
    let json: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(
        json["vault_path"],
        home.join(".wispkey-dev").to_str().unwrap()
    );
    assert_eq!(json["initialized"], false);
    let alias = scratch.join("alias");
    symlink(&owner, &alias).unwrap();
    let linked_db = scratch.join("linked");
    fs::create_dir(&linked_db).unwrap();
    symlink(&db, linked_db.join("vault.db")).unwrap();
    for path in [&owner, &alias, &linked_db, &scratch.join("../.wispkey")] {
        let result = cli(home)
            .env("WISPKEY_VAULT_PATH", path)
            .arg("status")
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&result.stderr).contains("WispKey Dev"));
    }
    assert!(
        cli(home)
            .env("WISPKEY_PASSWORD", "synthetic-dev-test-only")
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(home.join(".wispkey-dev/vault.db").is_file());
    let input = home.join("fixture.env");
    fs::write(&input, "SERVICE_KEY=synthetic-test-value\n").unwrap();
    let result = cli(home).arg("import").arg(&input).output().unwrap();
    assert!(result.status.success());
    let generated = fs::read_to_string(home.join("fixture.env.wispkey")).unwrap();
    assert!(generated.contains("proxy status"));
    assert!(!generated.contains("7700"));
    assert!(
        !wispkey::proxy::lifecycle::ProxyStatus::stopped()
            .address_or_default()
            .contains("7700")
    );
    assert_eq!(fs::read(&db).unwrap(), before);
    assert_eq!(fs::read_dir(owner).unwrap().count(), 1);
}
