//! Two stores, one authenticated loopback service. A fresh CLI process handles
//! each operation. The opt-in build proof also uses separate client binaries.
use super::*;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const NAME: &str = "paired-check";
const HOST: &str = "service.example.test";
const B_SIDE: &str = "synthetic-second-client-change";
const REVOKED: &str = "synthetic-revoked-session";

fn assert_safe(bytes: &[u8]) {
    for value in [
        SECRET,
        B_SIDE,
        SESSION,
        SECOND_SESSION,
        REVOKED,
        "test-password",
        TEST_BUNDLE_PASSPHRASE,
    ] {
        assert!(
            !bytes
                .windows(value.len())
                .any(|part| part == value.as_bytes()),
            "fixture material appeared outside its channel"
        );
    }
}

struct Client {
    binary: PathBuf,
    home: tempfile::TempDir,
}

impl Client {
    fn new(binary: PathBuf, server: &Server) -> Self {
        let client = Self {
            binary,
            home: tempfile::tempdir().unwrap(),
        };
        let version = client.run(&["--version"], None, true);
        assert!(String::from_utf8_lossy(&version.stdout).contains("-dev"));
        client.run(&["init"], None, true);
        server.configure(client.home.path());
        client
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.binary);
        for (name, _) in std::env::vars_os() {
            if name
                .to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("WISPKEY_")
            {
                cmd.env_remove(name);
            }
        }
        cmd.current_dir(self.home.path())
            .env("WISPKEY_VAULT_PATH", self.home.path())
            .env("WISPKEY_PASSWORD", "test-password")
            .env("WISPKEY_PROTECTOR", "file")
            .env("WISPKEY_BUNDLE_PASSPHRASE", TEST_BUNDLE_PASSPHRASE);
        cmd
    }

    fn run(&self, args: &[&str], input: Option<&str>, ok: bool) -> Output {
        let mut child = self
            .command()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(text) = input {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(text.as_bytes())
                .unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert_safe(&output.stdout);
        assert_safe(&output.stderr);
        assert_eq!(
            output.status.success(),
            ok,
            "unexpected status for {args:?}"
        );
        output
    }

    fn json(&self, args: &[&str]) -> Value {
        let args = [&["--format", "json"][..], args].concat();
        serde_json::from_slice(&self.run(&args, None, true).stdout).unwrap()
    }

    fn add(&self, name: &str, value: &str) {
        self.run(
            &[
                "add",
                name,
                "--ring",
                "restricted",
                "--hosts",
                HOST,
                "--project",
                "default",
                "--partition",
                "personal",
                "--value-file",
                "-",
            ],
            Some(value),
            true,
        );
    }

    fn use_once(&self, name: &str, value: &str, allowed: bool) {
        let output = self
            .command()
            .args(["exec", "--credential", name, "--stdin", "--"])
            .arg(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "decrypted_cloud_secret_child"])
            .env("WK_EXPECTED_HASH", hash(format!("{value}\n").as_bytes()))
            .output()
            .unwrap();
        assert_safe(&output.stdout);
        assert_safe(&output.stderr);
        assert_eq!(
            output.status.success(),
            allowed,
            "wrong use decision for {name}"
        );
    }

    fn policy(&self) -> Value {
        let auth = self.json(&["auth", "list", "--project", "default"]);
        let row = auth["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == NAME)
            .unwrap();
        assert_eq!(row["partition"], "personal");
        assert_eq!(row["project"], "default");
        assert_eq!(
            self.json(&["get", NAME])["credential"]["hosts"],
            json!([HOST])
        );
        assert_eq!(self.json(&["ring", NAME])["access_ring"], "restricted");
        row["auth"].clone()
    }

    // The denial trials deliberately leave journals for other scopes.
    fn has_pending(&self, remote: &str) -> bool {
        let db = rusqlite::Connection::open(self.home.path().join("vault.db")).unwrap();
        db.query_row(
            "SELECT json_type(value,'$.pending') = 'object' FROM vault_meta
             WHERE key LIKE 'cloud_sync_v1:%' AND json_extract(value,'$.remote_id')=?1",
            [remote],
            |row| Ok(row.get::<_, Option<bool>>(0)?.unwrap_or(false)),
        )
        .unwrap()
    }

    fn assert_no_plaintext(&self) {
        for name in ["vault.db", "vault.db-wal", "vault.db-journal"] {
            let path = self.home.path().join(name);
            if path.try_exists().unwrap() {
                assert_safe(&std::fs::read(path).unwrap());
            }
        }
        self.run(&["--format", "json", "log"], None, true);
    }
}

fn scenario(peer: PathBuf) {
    let server = Server::new();
    let a = Client::new(env!("CARGO_BIN_EXE_wispkey").into(), &server);
    let b = Client::new(peer, &server);
    a.add(NAME, SECRET);
    let deadline = (chrono::Utc::now() + chrono::Duration::hours(3)).to_rfc3339();
    let expiry = (chrono::Utc::now() + chrono::Duration::hours(4)).to_rfc3339();
    let initial = a.json(&[
        "auth",
        "register",
        NAME,
        "--project",
        "default",
        "--provider",
        "synthetic",
        "--account",
        "synthetic-user",
        "--origin",
        "https://service.example.test",
        "--provider-expiry",
        &expiry,
        "--use-until",
        &deadline,
    ])["auth"]
        .clone();
    assert!(
        initial["id"].is_string()
            && initial["revision"].is_string()
            && initial["use_until"].is_string()
    );
    assert!(initial["revoked_at"].is_null());
    a.json(&["cloud", "push", "personal"]);

    // Remote authorization and ciphertext integrity must fail before apply.
    let pull = ["cloud", "pull", "personal"];
    let path = b.home.path();
    let before = server.state.lock().unwrap().requests.len();
    std::fs::remove_file(path.join("cloud.json")).unwrap();
    b.run(&pull, None, false);
    assert_eq!(server.state.lock().unwrap().requests.len(), before);
    // The server can reject an otherwise unexpired, locally bound session.
    server.configure_account(path, "fixture-account", REVOKED);
    b.run(&pull, None, false);
    server.configure_account(path, "second-account", SESSION);
    b.run(&pull, None, false);
    server.configure_account(path, "second-account", SECOND_SESSION);
    b.run(&pull, None, false);
    server.configure(path);
    b.run(&["project", "create", "other"], None, true);
    b.run(&["project", "use", "other"], None, true);
    b.run(&pull, None, false);
    b.run(&["project", "use", "default"], None, true);
    b.run(&["cloud", "pull", "absent"], None, false);
    server.state.lock().unwrap().expired = true;
    b.run(&pull, None, false);
    server.state.lock().unwrap().expired = false;
    server.state.lock().unwrap().corrupt = true;
    b.run(&pull, None, false);
    server.state.lock().unwrap().corrupt = false;
    assert!(credential_names(&b.json(&["list"])).is_empty());
    let pulled = b.json(&pull);
    let remote = pulled["partitions"][0]["partition_id"].as_str().unwrap();
    assert!(b.policy() == initial);
    b.use_once(NAME, SECRET, true);

    // B's update committed on the server, but the connection broke before
    // the acknowledgement. Only the same encrypted mutation may be retried.
    b.add("from-b", B_SIDE);
    server.state.lock().unwrap().upload_failure = Some(0);
    b.run(&["cloud", "sync"], None, false);
    assert!(b.has_pending(remote));
    b.json(&["cloud", "sync"]);
    assert!(!b.has_pending(remote));
    {
        let state = server.state.lock().unwrap();
        assert_eq!(state.uploads.len(), 3);
        assert!(state.uploads[1] == state.uploads[2]);
    }
    a.json(&["cloud", "sync"]);
    a.use_once("from-b", B_SIDE, true);
    assert!(a.policy() == initial);

    // Both owners edit offline. Preserve the losing local branch, then prove
    // recovery is local and cannot reverse a later revocation.
    a.add("a-only", SECRET);
    b.add("b-only", B_SIDE);
    let pushed = a.json(&["cloud", "sync"]);
    let revision = pushed["partitions"][0]["remote_revision"].as_str().unwrap();
    b.run(&["cloud", "sync"], None, false);
    b.use_once("b-only", B_SIDE, true);
    b.run(
        &[
            "cloud",
            "resolve",
            "personal",
            "--keep",
            "remote",
            "--remote-revision",
            "absent",
        ],
        None,
        false,
    );
    let resolved = b.json(&[
        "cloud",
        "resolve",
        "personal",
        "--keep",
        "remote",
        "--remote-revision",
        revision,
    ]);
    let recovery = resolved["partitions"][0]["recovery_path"].as_str().unwrap();
    assert_safe(&std::fs::read(recovery).unwrap());
    b.use_once("a-only", SECRET, true);
    let requests = server.state.lock().unwrap().requests.len();
    let local = b.json(&["cloud", "recover", recovery]);
    assert_eq!(local["remote_modified"], false);
    assert_eq!(requests, server.state.lock().unwrap().requests.len());
    b.use_once("b-only", B_SIDE, true);
    assert!(b.policy() == initial);
    b.json(&[
        "cloud",
        "resolve",
        "personal",
        "--keep",
        "remote",
        "--remote-revision",
        revision,
    ]);
    b.json(&["auth", "revoke", NAME, "--project", "default"]);
    let revoked = b.policy();
    assert!(revoked["id"] == initial["id"] && revoked["revoked_at"].is_string());
    b.json(&["cloud", "sync"]);
    a.json(&["cloud", "sync"]);
    assert!(a.policy() == revoked);
    a.use_once(NAME, SECRET, false);
    b.run(&["cloud", "recover", recovery], None, false);
    assert!(b.policy() == revoked);
    b.use_once(NAME, SECRET, false);
    for client in [&a, &b] {
        client.assert_no_plaintext();
    }
    let state = server.state.lock().unwrap();
    for record in state.records.values() {
        assert_safe(&record.bytes);
    }
    assert_safe(&serde_json::to_vec(&(&state.requests, &state.uploads)).unwrap());
}

#[test]
fn authenticated_restart_conflict_and_revocation() {
    scenario(env!("CARGO_BIN_EXE_wispkey").into());
}

#[test]
#[ignore = "ci/checks/verify_paired_sync.py builds and pins an independent development client"]
fn independent_builds() {
    let peer = PathBuf::from(std::env::var_os("WISPKEY_TEST_PEER_CLI").expect("peer required"));
    assert!(peer.is_absolute() && peer.is_file());
    let digest = hash(&std::fs::read(&peer).unwrap());
    assert_eq!(digest, std::env::var("WISPKEY_TEST_PEER_SHA256").unwrap());
    assert_ne!(
        digest,
        hash(&std::fs::read(env!("CARGO_BIN_EXE_wispkey")).unwrap())
    );
    scenario(peer);
}
