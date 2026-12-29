use super::*;
use crate::core::auth::{
    AuthAlternative, AuthBundle, AuthReference, AuthRegistration, ProviderExpiry,
};
use crate::core::{
    AddCredentialRequest, CredentialType, InstanceScopeInput, access_ring::AccessRing,
};
use crate::owner_ipc::dispatch::handle_request;

const MASTER: &str = "synthetic-local-owner";
const PHRASE: &str = "synthetic-run-approval";
const ORIGIN: &str = "https://api.example.test";

fn setup() -> (Vault, String) {
    Vault::init(MASTER).unwrap();
    let mut vault = Vault::open().unwrap();
    vault.unlock(MASTER).unwrap();
    vault
        .add_classified_credential(
            AddCredentialRequest::new("service-key", CredentialType::ApiKey, "synthetic-key-value")
                .hosts(Some("api.example.test"))
                .project(Some("default")),
            Some(AccessRing::Routine),
        )
        .unwrap();
    let auth = vault
        .register_auth(
            "default",
            "service-key",
            AuthRegistration {
                provider: "example".into(),
                account: "work".into(),
                origins: vec![ORIGIN.into()],
                provider_expiry: ProviderExpiry::Unknown,
                use_until: Some(Utc::now() + chrono::Duration::hours(1)),
            },
        )
        .unwrap();
    vault
        .set_auth_bundle(&AuthBundle {
            name: "Docs".into(),
            project: "default".into(),
            partition: "personal".into(),
            account: "work".into(),
            alternatives: vec![AuthAlternative {
                name: "read".into(),
                members: vec![AuthReference {
                    auth_id: auth.id,
                    revision: auth.revision,
                    role: "api-token".into(),
                }],
            }],
        })
        .unwrap();
    let runner = vault
        .enroll_session_runner(
            "runner",
            "",
            &[InstanceScopeInput::new("project", "default")],
        )
        .unwrap();
    (vault, runner.secret)
}

fn selectors() -> Value {
    json!({"runner":"runner","project":"default","partition":"personal","bundle":"Docs",
        "alternative":"read","origin":ORIGIN,"method":"GET","ttl_seconds":300})
}

fn allow(request: &Value) -> Value {
    json!({"id":request["id"],"decision":"allow","approval_passphrase":PHRASE})
}

fn scan(_: &Vault, prompt: &str) -> core::Result<()> {
    assert!(prompt.contains(ORIGIN) && prompt.contains("Docs") && prompt.contains("GET"));
    Ok(())
}

#[tokio::test]
async fn desktop_reviews_are_local_single_use_and_fail_closed() {
    // Process isolation keeps these session files and the static queue private.
    const CHILD: &str = "WISPKEY_RUN_REVIEW_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let dir = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","modules::owner_ipc::agent_runs::tests::desktop_reviews_are_local_single_use_and_fail_closed"])
            .env(CHILD, "1").env("WISPKEY_VAULT_PATH", dir.path().canonicalize().unwrap())
            .env("WISPKEY_PROTECTOR", "file").output().unwrap();
        assert!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let (mut vault, runner_secret) = setup();
    let unconfigured = request(&selectors()).unwrap();
    let mut manual = json!({"id":unconfigured["id"],"decision":"allow","master_password":MASTER});
    let unexpected: TouchIdScan = |_, _| panic!("explicit input cannot start a scan");
    let session = Vault::session_metadata().unwrap();
    for wrong in [json!(null), json!(""), json!("wrong"), json!(true)] {
        manual["master_password"] = wrong;
        assert!(decide_with(&manual, Some(unexpected)).is_err());
    }
    manual["master_password"] = json!(MASTER);
    decide_with(&manual, Some(unexpected)).unwrap();
    assert_eq!(Vault::session_metadata().unwrap(), session);
    vault.relay_set_critical_passphrase(None, PHRASE).unwrap();
    assert!(
        collect(&unconfigured).is_err(),
        "enrollment changed before issue"
    );
    for (field, invalid) in [
        ("ttl_seconds", json!(0)),
        ("method", json!("TRACE")),
        ("project", json!("wrong")),
        ("origin", json!("https://other.example.test")),
        ("approved", json!(true)),
    ] {
        let mut args = selectors();
        args[field] = invalid;
        assert!(request(&args).is_err());
    }
    let first = request(&selectors()).unwrap();
    let second = request(&selectors()).unwrap();
    let id = &first["id"];
    let status = handle_request(json!({"method":"status"}));
    assert_eq!(status["result"]["agent_run_attention_id"], *id);
    let view = handle_request(json!({"method":"agent_run_list"}));
    let row = &view["result"]["runs"][0];
    assert_eq!(row["state"], "pending");
    assert_eq!(row["runner"], "runner");
    assert_eq!(row["origin"], ORIGIN);
    assert_eq!(row["alternative"], "read");
    assert_eq!(collect(&first).unwrap()["pending"], true);
    assert!(collect(&json!({"receipt":id})).is_err());
    assert!(collect(&json!({"receipt":"a".repeat(48)})).is_err());
    assert!(decide_with(&json!({"id":id, "decision":"allow","approved":true}), None).is_err());
    assert!(decide(&json!({"id":id,"decision":"allow","approval_passphrase":"wrong"})).is_err());
    assert!(decide(&json!({"id":id,"decision":"allow_24h"})).is_err());
    let accepted = handle_request(json!({"method":"agent_run_decide","params":allow(&first)}));
    assert_eq!(accepted["result"]["state"], "starting");
    assert!(decide(&allow(&first)).is_err());
    assert!(vault.inspect_run(id.as_str().unwrap()).is_err());
    assert_eq!(collect(&second).unwrap()["pending"], true);
    let issued = collect(&first).unwrap();
    let capability = issued["capability"].as_str().unwrap();
    assert!(collect(&first).is_err());
    let runner = row["runner_id"].as_str().unwrap();
    assert!(
        vault
            .authenticate_session_runner(runner, &runner_secret, capability)
            .unwrap()
            .is_some()
    );
    let active = list().unwrap();
    assert_eq!(active["runs"][1]["state"], "active");
    assert_eq!(active["runs"][1]["expires"], row["expires"]);
    let revoked = revoke(&json!({"id":id})).unwrap();
    assert_eq!(revoked["state"], "revoked");
    assert!(
        vault
            .authenticate_session_runner(runner, &runner_secret, capability)
            .is_err()
    );
    assert_eq!(list().unwrap()["runs"][1]["state"], "revoked");
    for response in [status, view, accepted, active, revoked] {
        let data = response.to_string();
        for private in [
            first["receipt"].as_str().unwrap(),
            capability,
            "receipt",
            "capability",
            "secret_hash",
            "auth_id",
            "synthetic-key-value",
            PHRASE,
        ] {
            assert!(!data.contains(private));
        }
    }
    decide(&json!({"id":second["id"], "decision":"deny"})).unwrap();
    assert!(collect(&second).is_err());
    assert!(decide(&allow(&second)).is_err());

    let timed = request(&selectors()).unwrap();
    pending(&vault).unwrap()[0].deadline = Instant::now();
    assert!(decide(&allow(&timed)).is_err());
    assert!(collect(&timed).is_err());

    let scanned = request(&selectors()).unwrap();
    let confirm = json!({"id":scanned["id"], "decision":"allow"});
    assert!(decide_with(&confirm, Some(|_, _| Err(VaultError::InvalidPassword))).is_err());
    assert_eq!(collect(&scanned).unwrap()["pending"], true);
    decide_with(&confirm, Some(scan)).unwrap();
    assert!(collect(&scanned).unwrap()["capability"].is_string());

    let manual = request(&selectors()).unwrap();
    let mut input = json!({"id":manual["id"],"decision":"allow","master_password":MASTER,"approval_passphrase":PHRASE});
    assert!(decide_with(&input, Some(unexpected)).is_err());
    input.as_object_mut().unwrap().remove("approval_passphrase");
    decide_with(&input, Some(unexpected)).unwrap();
    assert!(collect(&manual).unwrap()["capability"].is_string());
    assert!(collect(&manual).is_err());

    let locked = request(&selectors()).unwrap();
    decide(&allow(&locked)).unwrap();
    vault.lock().unwrap();
    assert!(list().is_err());
    vault.unlock(MASTER).unwrap();
    assert!(collect(&locked).is_err());

    #[cfg(unix)]
    round_trip().await;

    let rotated = request(&selectors()).unwrap();
    decide(&allow(&rotated)).unwrap();
    vault
        .relay_set_critical_passphrase(Some(PHRASE), "different-synthetic-phrase")
        .unwrap();
    assert!(collect(&rotated).is_err());

    let changed = request(&selectors()).unwrap();
    decide_with(&json!({"id":changed["id"], "decision":"allow"}), Some(scan)).unwrap();
    vault.revoke_auth("default", "service-key").unwrap();
    assert!(collect(&changed).is_err());
    assert!(vault.inspect_run(changed["id"].as_str().unwrap()).is_err());
}

// Exercise the real CLI client, framing and dispatch against a disposable
// socket. Only the owner decision is supplied by the fixture.
#[cfg(unix)]
async fn round_trip() {
    use crate::owner_ipc::{read_request_line, socket_path, write_line, write_metadata};
    let listener = tokio::net::UnixListener::bind(socket_path()).unwrap();
    let request = || request_approval(serde_json::from_value(selectors()).unwrap());
    // A socket alone is not a discovered owner. No request may reach it.
    tokio::select! {
        result = request() => assert!(matches!(result, Err(VaultError::AuthRejected(_)))),
        _ = listener.accept() => panic!("connected before owner discovery"),
    }
    write_metadata(&socket_path()).unwrap();
    let server = async {
        let mut id = Value::Null;
        for expected in [
            "status",
            "agent_run_request",
            "agent_run_collect",
            "agent_run_collect",
        ] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let line = read_request_line(&mut tokio::io::BufReader::new(&mut stream))
                .await
                .unwrap()
                .unwrap();
            let message: Value = serde_json::from_slice(&line).unwrap();
            assert_eq!(message["method"], expected);
            let reply = handle_request(message);
            assert_eq!(reply["ok"], true);
            if expected == "agent_run_request" {
                id = reply["result"]["id"].clone();
            } else if reply["result"]["pending"] == true {
                decide(&allow(&json!({"id":id}))).unwrap();
            }
            write_line(&mut stream, &reply).await.unwrap();
        }
        id
    };
    let (issued, id) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(request(), server)
    })
    .await
    .unwrap();
    let issued = issued.unwrap();
    assert_eq!(issued["session"]["id"], id);
    assert!(issued["capability"].is_string() && issued.get("receipt").is_none());
}
