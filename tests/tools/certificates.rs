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
    assert_eq!(row["state"], "active");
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
        crate::common::isolate_rotation_keyring();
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
    let retired = issue(&v, request());
    revoke(&v, &retired, true);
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
    assert!(!check(&v, &retired, "personal", owner(&retired)));
    assert!(check(&v, &leaf, "personal", owner(&leaf)));
    v.cli(&["rotate", NAME], b"");
    assert!(!check(&v, &leaf, "personal", owner(&leaf)));
}

fn revoke(v: &VaultFixture, leaf: &Value, expected: bool) -> Value {
    let result = v.command(
        &[
            "--format",
            "json",
            "certificate",
            "revoke",
            "--project",
            "default",
            "--owner-id",
            owner(leaf),
            "--fingerprint",
            leaf["fingerprint"].as_str().unwrap(),
        ],
        b"",
    );
    public(&result.stdout);
    public(&result.stderr);
    assert_eq!(result.status.success(), expected);
    if expected {
        serde_json::from_slice(&result.stdout).unwrap()
    } else {
        Value::Null
    }
}

#[test]
fn leaf_revocation_is_immediate_across_processes_and_idempotent() {
    let v = setup();
    let leaf = issue(&v, request());
    assert!(check(&v, &leaf, "personal", owner(&leaf)));
    let mut wrong = leaf.clone();
    wrong["owner_id"] = json!(Uuid::new_v4().to_string());
    revoke(&v, &wrong, false);
    let sql = db(&v);
    sql.execute_batch("CREATE TRIGGER fail_revocation BEFORE INSERT ON audit_log WHEN NEW.event_type='CertificateRevoked' BEGIN SELECT RAISE(ABORT,'blocked'); END;").unwrap();
    revoke(&v, &leaf, false);
    assert!(check(&v, &leaf, "personal", owner(&leaf)));
    sql.execute_batch("DROP TRIGGER fail_revocation;").unwrap();
    let before = revoke(&v, &leaf, true);
    assert!(!check(&v, &leaf, "personal", owner(&leaf)));
    assert_eq!(inventory(&v)[0]["state"], "revoked");
    assert_eq!(before, revoke(&v, &leaf, true));
    assert_eq!(audit_count(&v, "CertificateRevoked"), 1);
    assert_eq!(audit_count(&v, "CertificateRevocationConfirmed"), 1);
    let reason:String=sql.query_row("SELECT deny_reason FROM audit_log WHERE event_type='CertificateDenied' ORDER BY id DESC LIMIT 1",[],|r|r.get(0)).unwrap();
    assert_eq!(reason, "leaf certificate revoked");
    // A stale pointer does not make a previously revoked leaf current.
    sql.execute("UPDATE leaf_status_heads SET revision=1", [])
        .unwrap();
    assert!(!check(&v, &leaf, "personal", owner(&leaf)));
    assert_eq!(inventory(&v)[0]["state"], "unavailable");
    revoke(&v, &leaf, false);
}

#[test]
fn leaf_status_missing_invalid_or_unreadable_never_becomes_active() {
    let v = setup();
    let sql = db(&v);
    let legacy = issue(&v, request());
    sql.execute_batch("DROP TABLE leaf_status_events; DROP TABLE leaf_status_heads; UPDATE vault_meta SET value='21' WHERE key='version';").unwrap();
    assert!(!check(&v, &legacy, "personal", owner(&legacy)));
    assert_eq!(inventory(&v)[0]["state"], "unavailable");
    let missing = issue(&v, request());
    sql.execute("DELETE FROM leaf_status_heads", []).unwrap();
    assert!(!check(&v, &missing, "personal", owner(&missing)));
    let broken = issue(&v, request());
    sql.execute("UPDATE leaf_status_events SET seal='unavailable'", [])
        .unwrap();
    assert!(!check(&v, &broken, "personal", owner(&broken)));
    let offline = issue(&v, request());
    assert!(check(&v, &offline, "personal", owner(&offline)));
    sql.execute_batch("DROP TABLE leaf_status_events").unwrap();
    assert!(!check(&v, &offline, "personal", owner(&offline)));
    public(
        v.tool(false, "wispkey_issue_cert", request(), true)
            .as_bytes(),
    );
    assert_eq!(audit_count(&v, "CertificateIssued"), 4);
}

#[test]
fn leaf_can_be_revoked_after_the_issuer_is_removed() {
    let v = setup();
    let leaf = issue(&v, request());
    v.cli(&["remove", NAME], b"");
    assert_eq!(revoke(&v, &leaf, true)["state"], "revoked");
    assert_eq!(inventory(&v)[0]["state"], "revoked");
}

fn signing_request(key: &KeyPair, subject: &str, san: &str) -> String {
    let mut params = CertificateParams::new(vec![san.into()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, subject);
    params.serialize_request(key).unwrap().pem().unwrap()
}

fn rotation_data(leaf: &Value, csr: String) -> Value {
    json!({"request_id":Uuid::new_v4().to_string(),"certificate_pem":leaf["certificate_pem"],"csr":csr,"validity_days":1})
}

fn rotate(v: &VaultFixture, owner: &str, data: &Value, expected: bool) -> Value {
    let result = v.command(
        &[
            "--format",
            "json",
            "certificate",
            "rotate",
            "--project",
            "default",
            "--partition",
            "personal",
            "--owner-id",
            owner,
            "--ca-credential",
            NAME,
        ],
        &serde_json::to_vec(data).unwrap(),
    );
    public(&result.stderr);
    assert_eq!(
        result.status.success(),
        expected,
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    if !expected {
        public(&result.stdout);
        return Value::Null;
    }
    assert!(!String::from_utf8_lossy(&result.stdout).contains("PRIVATE KEY"));
    serde_json::from_slice(&result.stdout).unwrap()
}

#[test]
fn owner_rotation_replaces_only_the_intended_leaf_and_tracks_both_fingerprints() {
    let v = setup();
    let leaf = issue(&v, request());
    let sibling = issue(&v, request());
    let fresh = KeyPair::generate().unwrap();
    let data = rotation_data(&leaf, signing_request(&fresh, SUBJECT, SUBJECT));
    let rotated = rotate(&v, owner(&leaf), &data, true);
    assert_eq!(rotated["replaced"], leaf["fingerprint"]);
    let replacement = &rotated["certificate"];
    assert_eq!(replacement["owner_id"], leaf["owner_id"]);
    assert_eq!(replacement["request_id"], data["request_id"]);
    assert_eq!(replacement["source"], "csr");
    assert_eq!(replacement["state"], "active");
    let (_, pem) =
        x509_parser::pem::parse_x509_pem(rotated["certificate_pem"].as_str().unwrap().as_bytes())
            .unwrap();
    let (_, cert) = x509_parser::parse_x509_certificate(&pem.contents).unwrap();
    assert_eq!(
        cert.public_key().subject_public_key.data.as_ref(),
        fresh.public_key_raw()
    );
    assert!(!check(&v, &leaf, "personal", owner(&leaf)));
    assert!(check(&v, &sibling, "personal", owner(&sibling)));
    assert!(check(&v, &rotated, "personal", owner(&leaf)));
    rotate(&v, owner(&leaf), &data, false);
    assert_eq!(inventory(&v).len(), 3);
    assert_eq!(audit_count(&v, "CertificateRotated"), 1);
    assert_eq!(audit_count(&v, "CertificateRevoked"), 1);
    let path: String = db(&v)
        .query_row(
            "SELECT target_path FROM audit_log WHERE event_type='CertificateRotated'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    public(path.as_bytes());
    assert_eq!(
        path,
        format!(
            "leaf/{}/replacement/{}",
            leaf["fingerprint"].as_str().unwrap(),
            replacement["fingerprint"].as_str().unwrap()
        )
    );
}

#[test]
fn rotation_rejects_substitution_reuse_and_revoked_predecessors() {
    let v = setup();
    let initial = KeyPair::generate().unwrap();
    let mut input = request();
    input["csr"] = json!(signing_request(&initial, SUBJECT, SUBJECT));
    let leaf = issue(&v, input);
    let fresh = KeyPair::generate().unwrap();
    for csr in [
        signing_request(&initial, SUBJECT, SUBJECT),
        signing_request(&fresh, "another.example.test", SUBJECT),
        signing_request(&fresh, SUBJECT, "another.example.test"),
        String::new(),
    ] {
        rotate(&v, owner(&leaf), &rotation_data(&leaf, csr), false);
    }
    let data = rotation_data(&leaf, signing_request(&fresh, SUBJECT, SUBJECT));
    rotate(&v, &Uuid::new_v4().to_string(), &data, false);
    let mut duplicate = data.clone();
    duplicate["request_id"] = leaf["request_id"].clone();
    rotate(&v, owner(&leaf), &duplicate, false);
    assert!(check(&v, &leaf, "personal", owner(&leaf)));
    revoke(&v, &leaf, true);
    rotate(&v, owner(&leaf), &data, false);
    assert_eq!(inventory(&v).len(), 1);
    assert_eq!(audit_count(&v, "CertificateRotated"), 0);
}

#[test]
fn rotation_and_revocation_roll_back_together_on_late_audit_failure() {
    let v = setup();
    let leaf = issue(&v, request());
    let data = rotation_data(
        &leaf,
        signing_request(&KeyPair::generate().unwrap(), SUBJECT, SUBJECT),
    );
    let sql = db(&v);
    sql.execute_batch("CREATE TRIGGER block_rotation BEFORE INSERT ON audit_log WHEN NEW.event_type='CertificateRotated' BEGIN SELECT RAISE(ABORT,'blocked'); END;").unwrap();
    rotate(&v, owner(&leaf), &data, false);
    assert_eq!(inventory(&v).len(), 1);
    assert!(check(&v, &leaf, "personal", owner(&leaf)));
    assert_eq!(audit_count(&v, "CertificateIssued"), 1);
    assert_eq!(audit_count(&v, "CertificateRevoked"), 0);
    sql.execute_batch("DROP TRIGGER block_rotation;").unwrap();
    rotate(&v, owner(&leaf), &data, true);
    assert_eq!(inventory(&v).len(), 2);
}
