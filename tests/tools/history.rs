//! Source-built CLI only. Each test owns a separate synthetic vault.
use super::{PASSWORD, SECRET, VaultFixture};
use rusqlite::Connection;
use serde_json::Value;
use std::process::Output;

fn new_vault() -> VaultFixture {
    let v = VaultFixture::new();
    v.cli(&["init"], b"");
    v.cli(
        &[
            "add",
            "history-key",
            "--type",
            "api_key",
            "--ring",
            "restricted",
            "--value-file",
            "-",
        ],
        SECRET.as_bytes(),
    );
    v
}

fn db(v: &VaultFixture) -> Connection {
    Connection::open(v.directory.path().join("vault/vault.db")).unwrap()
}

fn clean(output: &Output) {
    for bytes in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(bytes);
        assert!(
            ![
                SECRET,
                "synthetic-edit",
                "wk_",
                "fixture-provider",
                "fixture-account",
                "encrypted_value",
                "sealed"
            ]
            .iter()
            .any(|v| text.contains(v))
        );
    }
}

fn edit(v: &VaultFixture, value: &str) -> Output {
    let output = v.command(
        &[
            "replace-value",
            "history-key",
            "--project",
            "default",
            "--partition",
            "personal",
            "--stdin",
        ],
        value.as_bytes(),
    );
    clean(&output);
    output
}

fn list(v: &VaultFixture, action: &str) -> Vec<Value> {
    let output = v.cli(
        &[
            "--format",
            "json",
            "history",
            action,
            "--project",
            "default",
        ],
        b"",
    );
    clean(&output);
    serde_json::from_slice::<Value>(&output.stdout).unwrap()["items"]
        .as_array()
        .unwrap()
        .clone()
}

fn apply(v: &VaultFixture, view: &Value, action: &str, flags: &[&str]) -> bool {
    let args = [
        &[
            "history",
            action,
            "--project",
            "default",
            "--item",
            view["item_id"].as_str().unwrap(),
            "--review",
            view["review"].as_str().unwrap(),
        ],
        flags,
    ]
    .concat();
    let output = v.command(&args, b"");
    clean(&output);
    output.status.success()
}

fn restore(v: &VaultFixture, view: &Value, index: usize) -> bool {
    apply(
        v,
        view,
        "restore",
        &[
            "--revision",
            view["revisions"][index]["id"].as_str().unwrap(),
        ],
    )
}

fn value_is(v: &VaultFixture, expected: &str) {
    assert!(
        v.cli(
            &["inject", "-i", "-", "--stdout"],
            b"{{ cred:history-key }}"
        )
        .stdout
            == expected.as_bytes()
    );
}

fn identity(v: &VaultFixture) -> (String, String, String) {
    db(v)
        .query_row(
            "SELECT id,wisp_token,access_ring FROM credentials WHERE name='history-key'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
}

#[test]
fn history_three_edits_restore_stale_review_and_purge() {
    let v = new_vault();
    assert!(list(&v, "list").is_empty());
    for i in 1..=3 {
        assert!(edit(&v, &format!("synthetic-edit-{i}")).status.success());
    }
    let first = &list(&v, "list")[0];
    assert_eq!(first["revisions"].as_array().unwrap().len(), 3);
    assert_eq!(first["revisions"][2]["position"], 1);
    assert!(restore(&v, first, 2));
    value_is(&v, SECRET);
    let restored = &list(&v, "list")[0];
    assert_eq!(restored["revisions"][0]["action"], "restore");
    assert_eq!(
        &restored["revisions"].as_array().unwrap()[1..],
        first["revisions"].as_array().unwrap()
    );
    assert!(!restore(&v, first, 0));
    assert!(!apply(&v, restored, "purge", &[]));
    v.cli(&["rotate", "history-key"], b"");
    let rotated = identity(&v);
    assert!(!restore(&v, restored, 0));
    assert!(restore(&v, &list(&v, "list")[0], 0));
    assert!(rotated == identity(&v));
    value_is(&v, "synthetic-edit-3");
    assert!(apply(&v, &list(&v, "list")[0], "purge", &["--confirm"]));
    assert!(list(&v, "list").is_empty());
    value_is(&v, "synthetic-edit-3");
}

#[test]
fn history_trash_survives_backup_and_recovers_only_to_a_fresh_identity() {
    let v = new_vault();
    let old = identity(&v);
    assert!(edit(&v, "synthetic-edit-latest").status.success());
    v.cli(&["remove", "history-key"], b"");
    assert!(
        !v.command(
            &["inject", "-i", "-", "--stdout"],
            b"{{ cred:history-key }}"
        )
        .status
        .success()
    );
    assert!(list(&v, "list").is_empty());
    let trash = &list(&v, "trash")[0];
    assert_eq!(trash["revisions"][0]["action"], "trash");
    assert!(!restore(&v, trash, 1));
    let backup = |vault: &VaultFixture, args: &[&str]| {
        let output = vault
            .process()
            .arg("backup")
            .args(args)
            .env("WISPKEY_BUNDLE_PASSPHRASE", "synthetic-history-archive")
            .output()
            .unwrap();
        clean(&output);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    let machine = VaultFixture::new();
    let bundle = v.directory.path().join("history.wkbackup");
    let path = bundle.to_str().unwrap();
    backup(&v, &["create", "--output", path]);
    backup(&machine, &["verify", path]);
    backup(&machine, &["restore", path]);
    machine.cli(&["unlock"], b"");
    let retained = &list(&machine, "trash")[0];
    assert_eq!(retained["revisions"], trash["revisions"]);
    assert!(!restore(&machine, trash, 0));
    assert!(restore(&machine, retained, 0));
    let new = identity(&machine);
    assert!(new.0 != old.0 && new.1 != old.1 && new.2 == old.2);
    assert!(list(&machine, "trash").is_empty());
    value_is(&machine, "synthetic-edit-latest");
    let history = &list(&machine, "list")[0];
    assert_eq!(history["revisions"][0]["action"], "recover");
    assert!(restore(&machine, history, 2));
    value_is(&machine, SECRET);
    v.cli(
        &["add", "history-key", "--value-file", "-"],
        b"synthetic-edit-other",
    );
    assert!(!restore(&v, trash, 0));
    assert!(!restore(&v, &list(&v, "trash")[0], 0));
    value_is(&v, "synthetic-edit-other");
}

#[test]
fn history_rolls_back_failed_writes_and_rejects_changed_scope_or_session() {
    let v = new_vault();
    let db = db(&v);
    db.execute_batch(
        "DROP TABLE item_revisions; UPDATE vault_meta SET value='19' WHERE key='version';",
    )
    .unwrap();
    assert!(edit(&v, "synthetic-edit-1").status.success());
    let selected = &list(&v, "list")[0];
    db.execute_batch("CREATE TRIGGER audit_denied BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT,'audit denied'); END;").unwrap();
    assert!(!edit(&v, "synthetic-edit-failed").status.success());
    assert!(!restore(&v, selected, 0));
    assert!(!apply(&v, selected, "purge", &["--confirm"]));
    assert!(!v.command(&["remove", "history-key"], b"").status.success());
    db.execute_batch("DROP TRIGGER audit_denied").unwrap();
    assert_eq!(&list(&v, "list")[0], selected);
    value_is(&v, "synthetic-edit-1");
    v.cli(&["lock"], b"");
    assert!(!restore(&v, selected, 0));
    v.cli(&["unlock"], b"");
    assert!(!restore(&v, selected, 0));
    let fresh = &list(&v, "list")[0];
    v.cli(&["partition", "create", "moved"], b"");
    db.execute(
        "UPDATE credentials SET partition_id=(SELECT id FROM partitions WHERE name='moved')",
        [],
    )
    .unwrap();
    assert!(!restore(&v, fresh, 0));
    assert!(!restore(&v, &list(&v, "list")[0], 0));
    db.execute(
        "UPDATE credentials SET partition_id=(SELECT id FROM partitions WHERE name='personal')",
        [],
    )
    .unwrap();
    let sealed: String = db
        .query_row("SELECT sealed FROM item_revisions", [], |r| r.get(0))
        .unwrap();
    assert!(!sealed.contains(SECRET));
    db.execute("UPDATE item_revisions SET sealed='invalid'", [])
        .unwrap();
    assert!(!restore(&v, &list(&v, "list")[0], 0));
    value_is(&v, "synthetic-edit-1");
    assert_eq!(
        list(&v, "list")[0]["revisions"].as_array().unwrap().len(),
        1
    );
}

#[test]
fn history_never_restores_revoked_authority() {
    let v = new_vault();
    v.cli(
        &[
            "auth",
            "register",
            "history-key",
            "--project",
            "default",
            "--provider",
            "fixture-provider",
            "--account",
            "fixture-account",
            "--origin",
            "https://fixture.example.test",
            "--provider-expiry",
            "non-expiring",
        ],
        b"",
    );
    assert!(edit(&v, "synthetic-edit-registered").status.success());
    let first = &list(&v, "list")[0];
    assert!(restore(&v, first, 0));
    v.cli(
        &["auth", "revoke", "history-key", "--project", "default"],
        b"",
    );
    assert!(!restore(&v, &list(&v, "list")[0], 0));
    v.cli(&["remove", "history-key"], b"");
    assert!(!restore(&v, &list(&v, "trash")[0], 0));
    assert!(list(&v, "list").is_empty());
    assert!(apply(&v, &list(&v, "trash")[0], "purge", &["--confirm"]));
    assert!(list(&v, "trash").is_empty());
}

#[test]
fn history_mcp_overwrite_is_atomic_and_never_returns_prior_values() {
    let v = new_vault();
    let input = serde_json::json!({"name":"history-key","type":"api_key","value":"synthetic-edit-mcp","overwrite":true});
    let db = db(&v);
    db.execute_batch("CREATE TRIGGER audit_denied BEFORE INSERT ON audit_log WHEN NEW.event_type='CredentialUpdated' BEGIN SELECT RAISE(ABORT,'audit denied'); END;").unwrap();
    let failure = v.tool(false, "wispkey_set", input.clone(), true);
    assert!(!failure.contains("synthetic-edit"));
    assert!(list(&v, "list").is_empty());
    value_is(&v, SECRET);
    db.execute_batch("DROP TRIGGER audit_denied").unwrap();
    let response = v.tool(false, "wispkey_set", input, false);
    assert!(!response.contains("synthetic-edit"));
    let first = &list(&v, "list")[0];
    assert_eq!(first["revisions"].as_array().unwrap().len(), 1);
    assert!(restore(&v, first, 0));
    value_is(&v, SECRET);
}

#[test]
fn history_expired_provider_stays_in_trash() {
    let v = new_vault();
    v.cli(
        &[
            "auth",
            "register",
            "history-key",
            "--project",
            "default",
            "--provider",
            "fixture-provider",
            "--account",
            "fixture-account",
            "--origin",
            "https://fixture.example.test",
            "--provider-expiry",
            "2000-01-01T00:00:00Z",
        ],
        b"",
    );
    v.cli(&["remove", "history-key"], b"");
    let trash = &list(&v, "trash")[0];
    assert!(!restore(&v, trash, 0));
    assert_eq!(&list(&v, "trash")[0], trash);
    assert!(list(&v, "list").is_empty());
}

#[test]
fn history_password_change_rewraps_existing_rows() {
    const CHILD: &str = "WISPKEY_TEST_HISTORY_ROTATE";
    if std::env::var_os(CHILD).is_some() {
        use wispkey::core::Vault;
        crate::common::isolate_rotation_keyring();
        let next = "synthetic-rotated-history-password";
        assert!(
            Vault::change_master_password(PASSWORD, next, next)
                .unwrap()
                .session_active
        );
        let vault = Vault::open_with_session().unwrap();
        let head = &vault.item_history("default", None, false).unwrap()[0];
        vault
            .restore_item(
                "default",
                &head.item_id,
                &head.review,
                &head.revisions[0].id,
            )
            .unwrap();
        assert!(vault.decrypt_credential_value("history-key").unwrap() == SECRET);
        return;
    }
    let v = new_vault();
    assert!(edit(&v, "synthetic-edit-rotate").status.success());
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    v.isolate(&mut child);
    assert!(
        child
            .env(CHILD, "1")
            .args([
                "--exact",
                "history::history_password_change_rewraps_existing_rows"
            ])
            .status()
            .unwrap()
            .success()
    );
    value_is(&v, SECRET);
}
