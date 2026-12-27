use super::*;
use crate::cloud::relay::tests::{Server, TestKey, ok};
use serde_json::{Value, json};

const ID: &str = "7f1d3c2a-9b4e-4c8f-a1d2-3e4f5a6b7c8d";

fn checks() -> MachineChecks {
    MachineChecks {
        vault_permissions: CheckState::Ok,
        session: CheckState::Ok,
        proxy: CheckState::Failed,
        policy: CheckState::Ok,
        audit_log: CheckState::Ok,
        mcp_server: CheckState::Unknown,
    }
}

fn report() -> MachineReport {
    let event = MachineEvent {
        id: ID.into(),
        at: 1_800_000_000_000,
        event: "credential_used",
        result: "allowed",
    };
    MachineReport::new("0.8.16", "aarch64-apple-darwin", checks(), vec![event])
}

fn report_json() -> Value {
    json!({
        "version": "0.8.16", "platform": "aarch64-apple-darwin",
        "checks": {"vaultPermissions": "ok", "session": "ok", "proxy": "failed", "policy": "ok",
            "auditLog": "ok", "mcpServer": "unknown"},
        "events": [{"id": ID, "at": 1_800_000_000_000_u64, "event": "credential_used", "result": "allowed"}],
    })
}

fn update_wire() -> Value {
    json!({
        "id": ID, "generation": 1, "machineId": "machine-a", "fromVersion": "0.8.16",
        "version": "0.8.17", "platform": "aarch64-apple-darwin", "sha256": "ab".repeat(32),
        "expiresAt": now_ms() + 600_000,
    })
}

fn update() -> RelayUpdate {
    serde_json::from_value(update_wire()).unwrap()
}

fn enroll(server: &mut Server, id: &str) {
    let owner = serde_json::from_value(json!({
        "generation": 1, "signing_key": vec![1u8; 32], "encryption_key": vec![2u8; 32],
    }))
    .unwrap();
    server.client.auth = RelayAuthSource::Enrollment {
        id: id.into(),
        owner,
    };
}

#[tokio::test]
async fn owner_reports_sign_the_generation_with_increasing_proofs() {
    let owner = TestKey::new();
    let public = owner.public_key();
    let server = Server::new(move |seen| {
        assert_eq!(
            (seen.method.as_str(), seen.path.as_str()),
            ("POST", "/api/v1/relay/report")
        );
        seen.verify(OWNER_PROOF, "report", OWNER_HEADER, "Signature", &public);
        ok(200, json!({"projects": [], "update": null}))
    });
    for _ in 0..3 {
        assert_eq!(
            server
                .client
                .report_owner(1, report(), &owner)
                .await
                .unwrap(),
            MachineReply {
                projects: Vec::new(),
                update: None
            }
        );
    }
    let mut expected = report_json();
    expected["generation"] = json!(1);
    let seen = server.seen();
    assert!(seen.iter().all(|request| request.json() == expected));
    let proofs: Vec<u64> = seen
        .iter()
        .map(|request| {
            request
                .header("X-WispKey-Owner-Timestamp")
                .unwrap()
                .parse()
                .unwrap()
        })
        .collect();
    assert!(proofs.windows(2).all(|pair| pair[1] > pair[0]));
}

#[tokio::test]
async fn enrolled_reports_pass_the_production_signer_and_send_no_generation() {
    use crate::cloud::requester::RequesterSigner;
    use crate::core::relay::RequesterKeys;
    let requester = RequesterSigner::from_keys(RequesterKeys::generate().unwrap()).unwrap();
    let public = requester.public_key();
    let id = uuid::Uuid::new_v4().to_string();
    let expected = id.clone();
    let mut delivered = update_wire();
    delivered["authorization"] = json!("synthetic");
    let mut server = Server::new(move |seen| {
        assert!(seen.header("Authorization").is_none());
        assert_eq!(seen.header("X-WispKey-Enrollment"), Some(expected.as_str()));
        seen.verify(
            REQUESTER_PROOF,
            &format!("report:{expected}"),
            REQUESTER_HEADER,
            "Signature",
            &public,
        );
        let projects = json!([{"id": ID, "name": "client-alpha"},
            {"id": "project_b-2", "name": "Client Beta"}]);
        ok(200, json!({"projects": projects, "update": delivered}))
    });
    assert_eq!(
        server.client.report_enrolled(&report(), &requester).await,
        Err(RelayError::InvalidInput("enrollment_required"))
    );
    assert!(server.seen().is_empty());
    enroll(&mut server, &id);
    let reply = server
        .client
        .report_enrolled(&report(), &requester)
        .await
        .unwrap();
    assert_eq!(reply.projects.len(), 2);
    assert_eq!(reply.projects[1].id, "project_b-2");
    assert_eq!(reply.projects[1].name, "Client Beta");
    let delivered = reply.update.unwrap();
    assert_eq!(delivered.authorization, "synthetic");
    assert_eq!(delivered.update.version, "0.8.17");
    assert_eq!(server.seen()[0].json(), report_json());
}

#[tokio::test]
async fn malformed_update_replies_fail_closed() {
    let mut extra = update_wire();
    extra["authorization"] = json!("synthetic");
    extra["url"] = json!("https://example.invalid/archive");
    let mut typed = update_wire();
    typed["authorization"] = json!(1);
    for data in [
        json!({"projects": []}),
        json!({"update": null}),
        json!({"projects": [], "update": update_wire()}),
        json!({"projects": [], "update": extra}),
        json!({"projects": [], "update": typed}),
        json!({"projects": [{"id": ID}], "update": null}),
        json!({"projects": [{"id": "../a", "name": "a"}], "update": null}),
        json!({"projects": [{"id": ID, "name": "a\nb"}], "update": null}),
        json!({"projects": [{"id": ID, "name": "a", "path": "/"}], "update": null}),
        json!({"projects": vec![json!({"id": ID, "name": "a"}); 33], "update": null}),
    ] {
        let shown = data.to_string();
        let server = Server::new(move |_| ok(200, data.clone()));
        let result = server
            .client
            .report_owner(1, report(), &TestKey::new())
            .await;
        assert!(
            matches!(result, Err(RelayError::InvalidResponse(_))),
            "{shown}"
        );
    }
}

#[tokio::test]
async fn requested_updates_are_strict_and_bound_to_the_generation() {
    let list = |change: fn(&mut Value)| {
        let mut wire = update_wire();
        wire["machineName"] = json!("build-linux");
        change(&mut wire);
        json!({"updates": [wire]})
    };
    let owner = TestKey::new();
    let public = owner.public_key();
    let data = list(|_| {});
    let server = Server::new(move |seen| {
        assert_eq!(seen.path, "/api/v1/relay/updates");
        assert_eq!(seen.json(), json!({"generation": 1}));
        seen.verify(OWNER_PROOF, "updates", OWNER_HEADER, "Signature", &public);
        ok(200, data.clone())
    });
    let updates = server.client.requested_updates(1, &owner).await.unwrap();
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].machine_name.as_deref(), Some("build-linux"));

    let expired = list(|u| u["expiresAt"] = json!(1));
    let server = Server::new(move |_| ok(200, expired.clone()));
    assert!(
        server
            .client
            .requested_updates(1, &owner)
            .await
            .unwrap()
            .is_empty()
    );
    let changes: [fn(&mut Value); 4] = [
        |u| u["generation"] = json!(2),
        |u| u["version"] = json!("0.8.17-dev"),
        |u| u["command"] = json!("synthetic"),
        |u| drop(u.as_object_mut().unwrap().remove("machineName")),
    ];
    for change in changes {
        let data = list(change);
        let server = Server::new(move |_| ok(200, data.clone()));
        assert!(server.client.requested_updates(1, &owner).await.is_err());
    }
}

#[tokio::test]
async fn decisions_send_the_exact_tuple_and_confirm_the_reply() {
    let owner = TestKey::new();
    let public = owner.public_key();
    let server = Server::new(move |seen| {
        assert_eq!(seen.path, format!("/api/v1/relay/updates/{ID}/decision"));
        seen.verify(
            OWNER_PROOF,
            "update-decision",
            OWNER_HEADER,
            "Signature",
            &public,
        );
        ok(200, json!({"id": ID, "state": seen.json()["decision"]}))
    });
    let update = update();
    server
        .client
        .decide_update(&update, Some(&[7; 64]), &owner)
        .await
        .unwrap();
    server
        .client
        .decide_update(&update, None, &owner)
        .await
        .unwrap();
    let mut expected = update_wire();
    expected["expiresAt"] = json!(update.expires_at);
    expected.as_object_mut().unwrap().remove("id");
    let seen = server.seen();
    expected["decision"] = json!("denied");
    assert_eq!(seen[1].json(), expected);
    expected["decision"] = json!("authorized");
    expected["authorization"] = json!(URL_SAFE_NO_PAD.encode([7; 64]));
    assert_eq!(seen[0].json(), expected);

    // A different state is not proof of this decision.
    let server = Server::new(|_| ok(200, json!({"id": ID, "state": "denied"})));
    assert_eq!(
        server
            .client
            .decide_update(&update, Some(&[7; 64]), &owner)
            .await,
        Err(RelayError::Unconfirmed)
    );
}
