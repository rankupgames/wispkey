use super::{
    BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose, Value, VaultFixture, body,
    json,
};
use rusqlite::Connection;
use uuid::Uuid;

const NAME: &str = "fixture-issuer";
const SUBJECT: &str = "synthetic-leaf.example.test";

fn db(v: &VaultFixture) -> Connection {
    Connection::open(v.directory.path().join("vault/vault.db")).unwrap()
}

fn setup() -> VaultFixture {
    let v = VaultFixture::new();
    v.cli(&["init"], b"");
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = params.self_signed(&key).unwrap();
    let bundle = format!("{}\n{}", ca.pem(), key.serialize_pem());
    v.cli(
        &["add", NAME, "--type", "api_key", "--value-file", "-"],
        bundle.as_bytes(),
    );
    v
}

fn request() -> Value {
    json!({"ca_credential":NAME,"common_name":SUBJECT,"request_id":Uuid::new_v4().to_string()})
}

fn issue(v: &VaultFixture, input: Value) -> Value {
    body(v.tool(false, "wispkey_issue_cert", input, false))
}

fn public(text: &[u8]) {
    let text = String::from_utf8_lossy(text);
    assert!(
        ![
            SUBJECT,
            "BEGIN CERTIFICATE",
            "PRIVATE KEY",
            "wk_",
            "certificate_pem",
            "ca_pem",
            "provider_expiry"
        ]
        .iter()
        .any(|marker| text.contains(marker))
    );
}

fn inventory(v: &VaultFixture) -> Vec<Value> {
    let result = v.cli(
        &[
            "--format",
            "json",
            "certificate",
            "list",
            "--project",
            "default",
        ],
        b"",
    );
    public(&result.stdout);
    serde_json::from_slice::<Value>(&result.stdout).unwrap()["certificates"]
        .as_array()
        .unwrap()
        .clone()
}

fn check(v: &VaultFixture, leaf: &Value, partition: &str, owner: &str) -> bool {
    let result = v.command(
        &[
            "--format",
            "json",
            "certificate",
            "check",
            "--project",
            "default",
            "--partition",
            partition,
            "--ca-credential",
            NAME,
            "--owner-id",
            owner,
        ],
        leaf["certificate_pem"].as_str().unwrap().as_bytes(),
    );
    public(&result.stdout);
    public(&result.stderr);
    result.status.success()
}

fn owner(leaf: &Value) -> &str {
    leaf["owner_id"].as_str().unwrap()
}

fn audit_count(v: &VaultFixture, kind: &str) -> usize {
    db(v)
        .query_row(
            "SELECT count(*) FROM audit_log WHERE event_type=?1",
            [kind],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn leaf_inventory_binds_owner_context_and_der_across_processes() {
    let v = setup();
    db(&v).execute_batch("DROP TABLE issued_leaves; DROP TABLE certificate_owner; UPDATE vault_meta SET value='20' WHERE key='version';").unwrap();
    let input = request();
    let leaf = issue(&v, input.clone());
    let rows = inventory(&v);
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row["fingerprint"], leaf["fingerprint"]);
    assert_eq!(row["serial"], leaf["serial"]);
    assert_eq!(row["owner_id"], owner(&leaf));
    assert_eq!(row["request_id"], input["request_id"]);
    assert_eq!(row["project_id"], "default");
    assert_eq!(row["partition_id"], "personal");
    assert_eq!(row["state"], "issued");
    let issuer: String = db(&v)
        .query_row("SELECT id FROM credentials WHERE name=?1", [NAME], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(row["issuer_id"], issuer);
    let issued = row["issued_at"].as_i64().unwrap();
    assert!(
        (row["not_before"].as_i64().unwrap()..row["not_after"].as_i64().unwrap()).contains(&issued)
    );
    assert!(check(&v, &leaf, "personal", owner(&leaf)));
    assert!(!check(&v, &leaf, "incorrect", owner(&leaf)));
    assert!(!check(&v, &leaf, "personal", &Uuid::new_v4().to_string()));
    let mut doubled = leaf.clone();
    doubled["certificate_pem"] = json!(leaf["certificate_pem"].as_str().unwrap().repeat(2));
    assert!(!check(&v, &doubled, "personal", owner(&leaf)));
    let other = setup();
    assert!(!check(&other, &leaf, "personal", owner(&leaf)));
    public(v.tool(false, "wispkey_issue_cert", input, true).as_bytes());
    let mut spoofed = request();
    spoofed["owner_id"] = json!(owner(&leaf));
    public(
        v.tool(false, "wispkey_issue_cert", spoofed, true)
            .as_bytes(),
    );
    assert_eq!(inventory(&v).len(), 1);
    assert_eq!(audit_count(&v, "CertificateIssued"), 1);
    let audit = v.cli(&["audit", "export", "--encoding", "json"], b"");
    public(&audit.stdout);
    assert!(String::from_utf8_lossy(&audit.stdout).contains(row["fingerprint"].as_str().unwrap()));
    v.cli(&["remove", NAME], b"");
    assert!(!check(&v, &leaf, "personal", owner(&leaf)));
    assert_eq!(inventory(&v).len(), 1);
}

#[test]
fn leaf_inventory_rolls_back_missing_audit_and_rejects_broken_ownership() {
    let v = setup();
    let sql = db(&v);
    sql.execute_batch("CREATE TRIGGER deny_issuer BEFORE INSERT ON audit_log WHEN NEW.event_type='CertificateIssued' BEGIN SELECT RAISE(ABORT,'blocked'); END;").unwrap();
    let input = request();
    public(
        v.tool(false, "wispkey_issue_cert", input.clone(), true)
            .as_bytes(),
    );
    assert!(inventory(&v).is_empty());
    assert_eq!(audit_count(&v, "CertificateIssued"), 0);
    sql.execute_batch("DROP TRIGGER deny_issuer;").unwrap();
    let leaf = issue(&v, input);
    sql.execute("UPDATE issued_leaves SET serial='01'", [])
        .unwrap();
    assert!(!check(&v, &leaf, "personal", owner(&leaf)));
    assert!(
        !v.command(&["certificate", "list", "--project", "default"], b"")
            .status
            .success()
    );
    sql.execute("DELETE FROM certificate_owner", []).unwrap();
    assert!(!check(&v, &leaf, "personal", owner(&leaf)));
    public(
        v.tool(false, "wispkey_issue_cert", request(), true)
            .as_bytes(),
    );
    assert_eq!(audit_count(&v, "CertificateIssued"), 1);
}

#[test]
fn leaf_inventory_survives_owner_password_rotation() {
    const CHILD: &str = "WISPKEY_TEST_LEAF_PASSWORD";
    if std::env::var_os(CHILD).is_some() {
        let next = "synthetic-rewrapped-leaf-password";
        assert!(
            wispkey::core::Vault::change_master_password(super::PASSWORD, next, next)
                .unwrap()
                .session_active
        );
        return;
    }
    let v = setup();
    let leaf = issue(&v, request());
    let before = inventory(&v);
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    v.isolate(&mut child);
    assert!(
        child
            .env(CHILD, "1")
            .args([
                "--exact",
                "certificates::leaf_inventory_survives_owner_password_rotation"
            ])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(before, inventory(&v));
    assert!(check(&v, &leaf, "personal", owner(&leaf)));
    v.cli(&["rotate", NAME], b"");
    assert!(!check(&v, &leaf, "personal", owner(&leaf)));
}
