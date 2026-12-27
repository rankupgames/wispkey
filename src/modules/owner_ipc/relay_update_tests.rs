use super::super::{JOBS, Stage, clear_relay, fence_releases, mpsc};
use super::*;
use ring::signature::{ED25519, UnparsedPublicKey};

const ACCOUNT: &str = "acct_synthetic";
const MASTER: &str = "synthetic-owner-master";
const APPROVAL: &str = "synthetic critical passphrase";
const FLAG: &str = "WISPKEY_OWNER_UPDATE_CHILD";

/// Runs the named test in a child process with an isolated vault and stage.
fn isolated(name: &str) -> bool {
    if std::env::var_os(FLAG).is_some() {
        return true;
    }
    let directory = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("modules::owner_ipc::relay::updates::tests::{name}"),
        ])
        .env(FLAG, "1")
        .env(
            "WISPKEY_VAULT_PATH",
            directory.path().canonicalize().unwrap(),
        )
        .env("WISPKEY_PROTECTOR", "file")
        .env("WISPKEY_SESSION_TIMEOUT", "30")
        .output()
        .unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

/// Returns the unlocked owner vault, one staged update and the job queue.
fn fixture() -> (Vault, RelayUpdate, mpsc::Receiver<Job>) {
    Vault::init(MASTER).unwrap();
    let mut vault = Vault::open().unwrap();
    vault.unlock(MASTER).unwrap();
    vault.relay_device_ensure().unwrap();
    vault.relay_set_critical_passphrase(None, APPROVAL).unwrap();
    let update = RelayUpdate {
        id: uuid::Uuid::new_v4().to_string(),
        generation: 1,
        machine_id: "machine-a".into(),
        from_version: "0.8.16".into(),
        version: "0.8.17".into(),
        platform: "x86_64-unknown-linux-gnu".into(),
        sha256: "ab".repeat(32),
        expires_at: now_ms() + 600_000,
    };
    let (sender, jobs) = mpsc::channel(4);
    *JOBS.lock().unwrap() = Some(sender);
    connect(&update);
    (vault, update, jobs)
}

fn connect(update: &RelayUpdate) {
    let epoch = {
        let mut stage = stage().unwrap();
        stage.owner = Some(OwnerBinding {
            origin: "https://relay.example.test".into(),
            account: ACCOUNT.into(),
            generation: 1,
        });
        stage.epoch
    };
    apply_requested(epoch, vec![requested(update)]);
}

fn requested(update: &RelayUpdate) -> RequestedUpdate {
    RequestedUpdate {
        update: update.clone(),
        machine_name: Some("build-linux".into()),
    }
}

fn params(update: &RelayUpdate, decision: &str) -> Value {
    json!({
        "id": update.id, "decision": decision, "machine_id": update.machine_id,
        "from_version": update.from_version, "version": update.version,
        "platform": update.platform, "sha256": update.sha256, "expires_at": update.expires_at,
    })
}

fn with_passphrase(update: &RelayUpdate, passphrase: &str) -> Value {
    let mut params = params(update, "allow");
    params["approval_passphrase"] = json!(passphrase);
    params
}

fn code(result: Result<Value, Value>) -> String {
    result.unwrap_err()["code"].as_str().unwrap().to_owned()
}

#[test]
fn an_exact_owner_decision_signs_one_update() {
    if !isolated("an_exact_owner_decision_signs_one_update") {
        return;
    }
    let (vault, update, mut jobs) = fixture();
    for (field, value) in [
        ("machine_id", json!("machine-b")),
        ("from_version", json!("0.8.15")),
        ("version", json!("0.8.18")),
        ("platform", json!("aarch64-apple-darwin")),
        ("sha256", json!("cd".repeat(32))),
        ("expires_at", json!(update.expires_at + 1)),
    ] {
        for decision in ["allow", "deny"] {
            let mut changed = with_passphrase(&update, APPROVAL);
            changed["decision"] = json!(decision);
            changed[field] = value.clone();
            assert_eq!(
                code(decide_update_with(&changed, None)),
                "conflict",
                "{field}"
            );
        }
        let mut missing = with_passphrase(&update, APPROVAL);
        missing.as_object_mut().unwrap().remove(field);
        assert_eq!(code(decide_update_with(&missing, None)), "invalid_input");
    }
    // The owner must confirm. An explicit passphrase never falls back to a scan.
    let unexpected: TouchIdScan = |_, _| panic!("no scan expected");
    assert_eq!(
        code(decide_update_with(&params(&update, "allow"), None)),
        "invalid_input"
    );
    for passphrase in ["", "wrong synthetic phrase"] {
        assert!(
            decide_update_with(&with_passphrase(&update, passphrase), Some(unexpected)).is_err()
        );
    }
    assert!(jobs.try_recv().is_err());

    decide_update_with(&with_passphrase(&update, APPROVAL), Some(unexpected)).unwrap();
    let Ok(Job::UpdateDecision {
        update: sent,
        authorization: Some(signature),
        ..
    }) = jobs.try_recv()
    else {
        panic!("expected one authorization");
    };
    assert_eq!(sent, update);
    let signer = super::super::VaultOwnerSigner::load().unwrap();
    UnparsedPublicKey::new(&ED25519, signer.signing_public_key)
        .verify(update.message(ACCOUNT).unwrap().as_bytes(), &signature)
        .unwrap();
    let recorded: i64 = vault
        .db()
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE event_type = 'RelayUpdateAuthorized'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(recorded, 1);

    // A second decision waits for the first, also after Cloud repeats the update.
    assert_eq!(list_updates().unwrap()["updates"][0]["sending"], true);
    let epoch = stage().unwrap().epoch;
    apply_requested(epoch, vec![requested(&update)]);
    assert_eq!(
        code(decide_update_with(&params(&update, "deny"), None)),
        "busy"
    );
    finish_decision(epoch, &update.id, Err(("network", false)));
    assert_eq!(list_updates().unwrap()["updates"][0]["sending"], false);
    decide_update_with(&params(&update, "deny"), Some(unexpected)).unwrap();
    assert!(matches!(
        jobs.try_recv(),
        Ok(Job::UpdateDecision {
            authorization: None,
            ..
        })
    ));
    finish_decision(epoch, &update.id, Ok(()));
    assert_eq!(list_updates().unwrap(), json!({"updates": []}));
}

#[test]
fn a_change_during_the_scan_stops_the_update() {
    if !isolated("a_change_during_the_scan_stops_the_update") {
        return;
    }
    let (mut vault, update, mut jobs) = fixture();
    let allow = params(&update, "allow");
    let cancelled: TouchIdScan = |_, _| Err(VaultError::AuthRejected("synthetic cancel"));
    let withdrawn: TouchIdScan = |_, _| {
        stage().unwrap().updates.clear();
        Ok(())
    };
    let other_owner: TouchIdScan = |_, _| {
        stage().unwrap().owner.as_mut().unwrap().account = "acct_other".into();
        Ok(())
    };
    let fenced: TouchIdScan = |_, _| {
        fence_releases(&mut stage().unwrap());
        Ok(())
    };
    let locked: TouchIdScan = |_, _| Vault::lock_session();
    for (name, change) in [
        ("cancelled", cancelled),
        ("withdrawn", withdrawn),
        ("other owner", other_owner),
        ("fenced", fenced),
        ("locked", locked),
    ] {
        *stage().unwrap() = Stage::default();
        connect(&update);
        assert!(decide_update_with(&allow, Some(change)).is_err(), "{name}");
        assert!(jobs.try_recv().is_err(), "{name}");
    }

    vault.unlock(MASTER).unwrap();
    *stage().unwrap() = Stage::default();
    connect(&update);
    let once: TouchIdScan = |_, reason| {
        assert_eq!(reason, "Update machine-a from 0.8.16 to 0.8.17");
        Ok(())
    };
    decide_update_with(&allow, Some(once)).unwrap();
    assert!(jobs.try_recv().is_ok());
}

#[test]
fn a_lock_expiry_or_transfer_leaves_no_update_to_decide() {
    if !isolated("a_lock_expiry_or_transfer_leaves_no_update_to_decide") {
        return;
    }
    let (_vault, mut update, mut jobs) = fixture();
    let stale = stage().unwrap().epoch;
    fence_releases(&mut stage().unwrap());
    assert_eq!(
        code(decide_update_with(&params(&update, "deny"), None)),
        "busy"
    );
    clear_relay();
    assert!(stage().unwrap().updates.is_empty());
    // A reply from before the lock cannot restore the list.
    apply_requested(stale, vec![requested(&update)]);
    assert!(stage().unwrap().updates.is_empty());

    *stage().unwrap() = Stage::default();
    update.expires_at = now_ms() - 1;
    connect(&update);
    assert_eq!(
        code(decide_update_with(
            &with_passphrase(&update, APPROVAL),
            None
        )),
        "not_found"
    );
    assert_eq!(list_updates().unwrap(), json!({"updates": []}));
    assert!(jobs.try_recv().is_err());
}
