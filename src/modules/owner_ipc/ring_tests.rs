use std::sync::Barrier;

use serde_json::{Value, json};

use super::process_line;
use crate::core::{AddCredentialRequest, CredentialType, Vault, access_ring::AccessRing};

const MASTER: &str = "synthetic-ring-owner-password";
const VALUE: &str = "synthetic-ring-credential-value";

fn call(method: &str, params: Value) -> Value {
    let request = json!({ "id": "ring-fixture", "method": method, "params": params });
    let response = process_line(&serde_json::to_vec(&request).unwrap()).response;
    assert!(!response.to_string().contains(MASTER));
    assert!(!response.to_string().contains(VALUE));
    response
}

fn isolated(name: &str) -> Option<Vault> {
    const FLAG: &str = "WISPKEY_RING_TEST_CHILD";
    if std::env::var_os(FLAG).is_some() {
        Vault::init(MASTER).unwrap();
        let mut vault = Vault::open().unwrap();
        vault.unlock(MASTER).unwrap();
        return Some(vault);
    }
    let directory = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("modules::owner_ipc::ring_tests::{name}"),
        ])
        .env(FLAG, "1")
        .env(
            "WISPKEY_VAULT_PATH",
            directory.path().canonicalize().unwrap(),
        )
        .env("WISPKEY_PROTECTOR", "file")
        .env("WISPKEY_SESSION_TIMEOUT", "30")
        .env_remove("WISPKEY_PASSWORD")
        .output()
        .unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    None
}

fn add(vault: &Vault, project: &str, classification: AccessRing) {
    vault
        .add_classified_credential(
            AddCredentialRequest::new("fixture-key", CredentialType::ApiKey, VALUE)
                .project(Some(project)),
            Some(classification),
        )
        .unwrap();
}

fn review(project: &str) -> Value {
    let response = call("list_credentials", json!({"project":project}));
    let row = &response["result"]["credentials"][0];
    assert!(row["id"].is_string());
    assert_eq!(row["project"], project);
    assert!(row.get("access_ring").is_some());
    json!({
        "id":row["id"], "name":row["name"], "project":row["project"],
        "project_id":row["project_id"], "updated_at":row["updated_at"], "access_ring":row["access_ring"]
    })
}

fn change(review: &Value, ring: &str, password: Option<&str>) -> Value {
    let mut params = json!({"review":review, "ring":ring});
    if let Some(password) = password {
        params["password"] = json!(password);
    }
    call("set_access_ring", params)
}

#[test]
fn reviewed_owner_ring_change_rejects_invalid_approval_and_scope() {
    let Some(mut vault) = isolated("reviewed_owner_ring_change_rejects_invalid_approval_and_scope")
    else {
        return;
    };
    vault.create_project("other", "").unwrap();
    add(&vault, "default", AccessRing::Critical);
    add(&vault, "other", AccessRing::Critical);
    let reviewed = review("default");
    for (password, code) in [
        (None, "password_required"),
        (Some(""), "password_required"),
        (Some("wrong-fixture-password"), "unauthorized"),
    ] {
        assert_eq!(
            change(&reviewed, "restricted", password)["error"]["code"],
            code
        );
        assert_eq!(review("default"), reviewed);
    }
    assert_eq!(
        change(&reviewed, "unexpected-ring", Some(MASTER))["error"]["code"],
        "invalid_input"
    );
    let mut claimed_narrowing = reviewed.clone();
    claimed_narrowing["access_ring"] = json!("routine");
    assert_eq!(
        change(&claimed_narrowing, "restricted", None)["error"]["code"],
        "stale_review"
    );
    let mut switched_project = reviewed.clone();
    switched_project["project"] = json!("other");
    assert_eq!(
        change(&switched_project, "restricted", Some(MASTER))["error"]["code"],
        "stale_review"
    );
    assert_eq!(
        change(&reviewed, "restricted", Some(MASTER))["result"]["access_ring"],
        "restricted"
    );
    let changed = review("default");
    assert_eq!(changed["id"], reviewed["id"]);
    assert_ne!(changed["updated_at"], reviewed["updated_at"]);
    assert_eq!(review("other")["access_ring"], "critical");
    assert_eq!(
        change(&reviewed, "restricted", Some(MASTER))["error"]["code"],
        "stale_review"
    );
    assert_eq!(
        change(&changed, "critical", None)["result"]["access_ring"],
        "critical"
    );
    let after_narrowing = review("default");
    assert_eq!(
        change(&after_narrowing, "critical", None)["result"]["access_ring"],
        "critical"
    );
    assert_eq!(review("default"), after_narrowing);
    let audit: Vec<String> = vault
        .db()
        .prepare(
            "SELECT target_path FROM audit_log WHERE event_type='AccessRingChanged'
             AND credential_name='fixture-key' AND project_name='default' ORDER BY id",
        )
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        audit,
        [
            "unclassified->critical",
            "critical->restricted",
            "restricted->critical"
        ]
    );

    vault.lock().unwrap();
    assert_eq!(
        change(&after_narrowing, "routine", Some(MASTER))["error"]["code"],
        "locked"
    );
}

#[test]
fn replaced_or_concurrently_updated_credential_requires_new_review() {
    let Some(vault) = isolated("replaced_or_concurrently_updated_credential_requires_new_review")
    else {
        return;
    };
    add(&vault, "default", AccessRing::Critical);
    let replaced = review("default");
    vault
        .remove_credential_in_project("default", "fixture-key")
        .unwrap();
    add(&vault, "default", AccessRing::Critical);
    let before_value_change = review("default");
    vault
        .prepare_value_update("default", "personal", "fixture-key")
        .unwrap()
        .commit("synthetic-updated-value")
        .unwrap();
    let reviewed = review("default");
    assert_eq!(before_value_change["id"], reviewed["id"]);
    assert_ne!(replaced["id"], reviewed["id"]);
    assert_eq!(
        change(&before_value_change, "routine", Some(MASTER))["error"]["code"],
        "stale_review"
    );
    assert_eq!(
        change(&replaced, "routine", Some(MASTER))["error"]["code"],
        "stale_review"
    );
    assert_eq!(review("default"), reviewed);

    let barrier = Barrier::new(2);
    let responses = std::thread::scope(|scope| {
        let attempt = |ring| {
            let barrier = &barrier;
            let reviewed = &reviewed;
            scope.spawn(move || {
                barrier.wait();
                change(reviewed, ring, Some(MASTER))
            })
        };
        let a = attempt("routine");
        let b = attempt("restricted");
        [a.join().unwrap(), b.join().unwrap()]
    });
    let applied = responses
        .iter()
        .find(|response| response["ok"] == true)
        .unwrap();
    let rejected = responses
        .iter()
        .find(|response| response["ok"] == false)
        .unwrap();
    assert_eq!(rejected["error"]["code"], "stale_review");
    assert_eq!(
        review("default")["access_ring"],
        applied["result"]["access_ring"]
    );
}
