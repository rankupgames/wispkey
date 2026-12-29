use super::*;
use crate::cli::devices::{DeviceCommand, Outcome, finish, reason, run};
use crate::core::relay::trusted::{Rights, tests as fixtures};
use crate::core::{AddCredentialRequest, CredentialType, access_ring::AccessRing};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Mutex;

const PHRASE: &str = "synthetic-owner-presence-phrase";
const ACCOUNT: &str = "user_synthetic";
const TARGET: &str = "https://api.example.test/v1/status";

// Close the server end during the actual prompt without waiting for a timer.
static OWNER_CONNECTION: Mutex<Option<TcpStream>> = Mutex::new(None);

fn confirm_after_idle_close(_: &Value) -> CloudResult<Zeroizing<String>> {
    let socket = OWNER_CONNECTION.lock().unwrap().take().unwrap();
    socket.shutdown(Shutdown::Both).unwrap();
    Ok(Zeroizing::new(PHRASE.into()))
}

fn signed_in(origin: &str) -> CloudConfig {
    let token = "oat_synthetic";
    let at = chrono::Utc::now().timestamp();
    let mut session = OAuthSession {
        issuer: "https://issuer.example.test".into(),
        client_id: "synthetic-client".into(),
        api_origin: origin.into(),
        resource: format!("{origin}/api/v1"),
        account_id: ACCOUNT.into(),
        issued_at: at,
        expires_at: at + 3600,
        token_format: "opaque".into(),
        binding_sha256: String::new(),
    };
    session.binding_sha256 = oauth::binding_digest_for(&oauth::SYNC, &session, token);
    CloudConfig {
        api_url: origin.into(),
        clerk_session_token: Some(token.into()),
        user_id: Some(ACCOUNT.into()),
        tier: CloudTier::Cloud,
        oauth_session: Some(session),
        ..CloudConfig::default()
    }
}

/// Keep connections open like the Worker and return the operations received.
fn serve(listener: TcpListener, owner: Value, row: Value) -> Vec<String> {
    let mut seen = Vec::new();
    loop {
        let mut stream = BufReader::new(listener.accept().unwrap().0);
        loop {
            let mut request = String::new();
            if stream.read_line(&mut request).unwrap() == 0 {
                break;
            }
            let mut size = 0;
            let mut stamp = String::new();
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(": ") {
                    match name.to_ascii_lowercase().as_str() {
                        "content-length" => size = value.trim().parse().unwrap(),
                        "x-wispkey-device-timestamp" => stamp = value.trim().into(),
                        _ => {}
                    }
                }
            }
            let mut body = vec![0; size];
            stream.read_exact(&mut body).unwrap();
            let (op, reply) = if request.starts_with("GET /api/v1/devices/owner ") {
                *OWNER_CONNECTION.lock().unwrap() = Some(stream.get_ref().try_clone().unwrap());
                ("owner".to_owned(), owner.clone())
            } else {
                assert!(request.starts_with("POST /api/v1/devices "));
                assert!(!stamp.is_empty());
                let fields: Value = serde_json::from_slice(&body).unwrap();
                let op = fields["op"].as_str().unwrap().to_owned();
                let reply = if op == "read" {
                    json!({"v":1,"device":row})
                } else {
                    json!({"v":1,"ok":true})
                };
                (op, reply)
            };
            let reply = reply.to_string();
            write!(
                stream.get_mut(),
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nx-wispkey-device-timestamp: {stamp}\r\n\r\n{reply}",
                reply.len()
            )
            .unwrap();
            seen.push(op);
            if seen.last().unwrap() == "approve" {
                return seen;
            }
        }
    }
}

fn enroll(owner: &Owner, endpoint: &str) -> Peer {
    let vault = fixtures::vault();
    let tx = vault.db().unchecked_transaction().unwrap();
    let scope = Scope {
        label: "Synthetic device".into(),
        project: "default".into(),
        partition: "personal".into(),
        permissions: Rights::parse("discover,use").unwrap(),
    };
    let peer = Peer::prepare(&vault, owner, endpoint, scope).unwrap();
    tx.commit().unwrap();
    peer
}

#[tokio::test]
async fn owner_confirmation_survives_an_idle_connection_close() {
    if !fixtures::isolated_test(
        module_path!(),
        "owner_confirmation_survives_an_idle_connection_close",
    ) {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let vault = Vault::init("synthetic-owner-password").unwrap();
    let keys = vault.relay_device_ensure().unwrap();
    vault.relay_set_critical_passphrase(None, PHRASE).unwrap();
    vault
        .add_classified_credential(
            AddCredentialRequest::new("selected", CredentialType::BearerToken, "synthetic-value")
                .project(Some("default"))
                .hosts(Some("api.example.test")),
            Some(AccessRing::Routine),
        )
        .unwrap();
    drop(vault);
    let owner = json!({"v":1,"account":ACCOUNT,"generation":1,
        "signing":keys.signing_public_key,"encryption":keys.encryption_public_key});
    let peer = enroll(&serde_json::from_value(owner.clone()).unwrap(), &endpoint);
    save_config(&signed_in(&endpoint)).unwrap();
    let b = &peer.binding;
    let row = json!({"id":b.id,"device":b.device,"recipient":b.recipient,"deadline":b.deadline,
        "intent":peer.intent,"state":"pending","revision":0,"sequence":0});
    let server = std::thread::spawn(move || serve(listener, owner, row));

    let Ok(Outcome::Review(approval)) = run(DeviceCommand::Approve {
        id: b.id.clone(),
        compare: peer.code().unwrap(),
        grant: ["selected", TARGET, "discover,use"]
            .map(String::from)
            .into(),
        seconds: 300,
    })
    .await
    else {
        panic!("the owner did not get a review")
    };
    let result = finish(approval, Confirm::Terminal(confirm_after_idle_close)).await;
    assert_eq!(
        result.map_err(|error| reason(&error)),
        Ok(json!({"ok":true,"action":"approve"}))
    );
    // Each signed request arrives once.
    assert_eq!(
        server.join().unwrap(),
        ["owner", "read", "owner", "read", "approve"]
    );
}
