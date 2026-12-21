use super::*;
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub(crate) const ACCOUNT: &str = "user_fixture";
pub(crate) const BEARER: &str = "oat_synthetic_relay_canary";
const REQUEST_ID: &str = "7f1d3c2a-9b4e-4c8f-a1d2-3e4f5a6b7c8d";
const CLIENT_REQUEST_ID: &str = "client-request-0001";
const TEST_DEADLINE: u64 = 2;

pub(crate) struct TestKey(Ed25519KeyPair);
impl TestKey {
    pub(crate) fn new() -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Self(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap())
    }
}
impl RelaySigner for TestKey {
    fn public_key(&self) -> [u8; 32] {
        self.0.public_key().as_ref().try_into().unwrap()
    }
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], RelayError> {
        Ok(self.0.sign(message).as_ref().try_into().unwrap())
    }
}

struct FailingSigner;
impl RelaySigner for FailingSigner {
    fn public_key(&self) -> [u8; 32] {
        [7; 32]
    }
    fn sign(&self, _: &[u8]) -> Result<[u8; 64], RelayError> {
        Err(RelayError::Signer)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Seen {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) headers: HashMap<String, String>,
    pub(crate) body: Vec<u8>,
}
impl Seen {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
    pub(crate) fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
    /// Verify one proof the same way the Cloud does: over the exact raw body bytes.
    pub(crate) fn verify(
        &self,
        version: &str,
        action: &str,
        prefix: &str,
        header: &str,
        key: &[u8; 32],
    ) {
        let timestamp = self.header(&format!("{prefix}-Timestamp")).unwrap();
        let signature = URL_SAFE_NO_PAD
            .decode(self.header(&format!("{prefix}-{header}")).unwrap())
            .unwrap();
        let message = proof_message(
            version,
            action,
            &self.method,
            &self.path,
            ACCOUNT,
            timestamp,
            &self.body,
        );
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&message, &signature)
            .unwrap_or_else(|_| panic!("{action} proof does not verify"));
        let skew = (now_ms() as i64 - timestamp.parse::<i64>().unwrap()).abs();
        assert!(skew < 60_000, "{action} timestamp outside the Cloud window");
    }
}

/// What the synthetic server sends back. `Drop` closes the connection without a response.
pub(crate) enum Reply {
    Json(u16, Value),
    Raw(u16, &'static str),
    Bytes(Vec<u8>),
    Drop,
}

/// A server reply with the expected mutation and read errors.
type ErrorCase = (fn() -> Reply, RelayError, RelayError);

type Handler = Arc<dyn Fn(&Seen) -> Reply + Send + Sync>;

pub(crate) struct Server {
    pub(crate) client: RelayClient,
    pub(crate) port: u16,
    pub(crate) cert_der: Vec<u8>,
    seen: Arc<Mutex<Vec<Seen>>>,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
impl Server {
    pub(crate) fn new(handler: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> Self {
        use rustls::pki_types::PrivatePkcs8KeyDer;
        use std::io::{Read, Write};
        let handler: Handler = Arc::new(handler);
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["api.example".into()]).unwrap();
        let tls = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.cert.der().clone()],
                    PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
                )
                .unwrap(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let cert_der = cert.cert.der().to_vec();
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (done, log) = (stop.clone(), seen.clone());
        let worker = std::thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                let (stream, _) = match listener.accept() {
                    Ok(s) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut stream = rustls::StreamOwned::new(
                    rustls::ServerConnection::new(tls.clone()).unwrap(),
                    stream,
                );
                let mut bytes = Vec::new();
                let mut header_end = None;
                let mut length = 0;
                loop {
                    let mut chunk = [0; 4096];
                    let n = match stream.read(&mut chunk) {
                        Ok(n) if n > 0 => n,
                        _ => break,
                    };
                    bytes.extend_from_slice(&chunk[..n]);
                    if header_end.is_none()
                        && let Some(i) = bytes.windows(4).position(|b| b == b"\r\n\r\n")
                    {
                        header_end = Some(i + 4);
                        length = String::from_utf8_lossy(&bytes[..i])
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length: ")
                                    .and_then(|s| s.parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                    }
                    if header_end.is_some_and(|i| bytes.len() >= i + length) {
                        break;
                    }
                }
                let Some(end) = header_end else { continue };
                let head = String::from_utf8_lossy(&bytes[..end]).to_string();
                let mut lines = head.lines();
                let mut start = lines.next().unwrap_or("").split_whitespace();
                let mut headers = HashMap::new();
                for (name, value) in lines.filter_map(|line| line.split_once(": ")) {
                    let previous = headers.insert(name.to_ascii_lowercase(), value.to_owned());
                    if name.eq_ignore_ascii_case("x-wispkey-owner-timestamp") {
                        assert!(
                            previous.is_none(),
                            "the Worker expects one owner timestamp header"
                        );
                    }
                }
                let seen = Seen {
                    method: start.next().unwrap_or("").into(),
                    path: start.next().unwrap_or("").into(),
                    headers,
                    body: bytes[end..].to_vec(),
                };
                log.lock().unwrap().push(seen.clone());
                let mut content_type = "application/json";
                let (status, body) = match handler(&seen) {
                    Reply::Json(status, body) => (status, body.to_string().into_bytes()),
                    Reply::Raw(status, body) => (status, body.as_bytes().to_vec()),
                    Reply::Bytes(body) => {
                        content_type = "application/octet-stream";
                        (200, body)
                    }
                    Reply::Drop => continue,
                };
                let response = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(&body);
                stream.conn.send_close_notify();
                let _ = stream.flush();
            }
        });
        Self {
            client: connect(port, &cert_der),
            port,
            cert_der,
            seen,
            stop,
            worker: Some(worker),
        }
    }
    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

/// A fixture client that trusts only the synthetic server certificate on 127.0.0.1.
pub(crate) fn connect(port: u16, cert_der: &[u8]) -> RelayClient {
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .add_root_certificate(reqwest::Certificate::from_der(cert_der).unwrap())
        .resolve("api.example", ([127, 0, 0, 1], port).into())
        .build()
        .unwrap();
    RelayClient::with_client(
        http,
        format!("https://api.example:{port}"),
        ACCOUNT.into(),
        Zeroizing::new(BEARER.into()),
    )
}

pub(crate) fn ok(status: u16, data: Value) -> Reply {
    Reply::Json(status, json!({"success": true, "data": data}))
}

fn owner_wire(generation: u64, signing: &[u8; 32]) -> Value {
    json!({
        "generation": generation,
        "deviceId": "owner-device",
        "signingPublicKey": URL_SAFE_NO_PAD.encode(signing),
        "encryptionPublicKey": URL_SAFE_NO_PAD.encode([9u8; 32]),
        "presence": "unlocked",
        "claimedAt": 1,
        "lastSeenAt": null,
    })
}

fn request_wire(state: &str, sealed_result: Option<&[u8]>) -> Value {
    json!({
        "id": REQUEST_ID,
        "clientRequestId": CLIENT_REQUEST_ID,
        "ownerGeneration": 1,
        "state": state,
        "revision": 2,
        "createdAt": 1,
        "expiresAt": TEST_DEADLINE,
        "deliveredAt": null,
        "sealedResult": sealed_result.map(|b| URL_SAFE_NO_PAD.encode(b)),
    })
}

fn request_id() -> uuid::Uuid {
    uuid::Uuid::parse_str(REQUEST_ID).unwrap()
}

#[tokio::test]
async fn vault_owner_signer_requires_current_unlocked_device() {
    const ISOLATED: &str = "WISPKEY_OWNER_SIGNER_TEST_CHILD";
    if std::env::var_os(ISOLATED).is_none() {
        let directory = tempfile::tempdir().unwrap();
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "modules::cloud::relay::tests::vault_owner_signer_requires_current_unlocked_device",
                "--nocapture",
            ])
            .env(ISOLATED, "1")
            .env("WISPKEY_VAULT_PATH", directory.path())
            .env("WISPKEY_SESSION_TIMEOUT", "0")
            .output()
            .unwrap();
        assert!(
            result.status.success()
                && String::from_utf8_lossy(&result.stdout).contains("1 passed;"),
            "{} {}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }
    let vault = Vault::init("synthetic-owner-signing-password").unwrap();
    let public = vault.relay_device_ensure().unwrap();
    drop(vault);
    let owner = VaultOwnerSigner::load().unwrap();
    let key = owner.signing_public_key;
    let server = Server::new(move |request| {
        request.verify(OWNER_PROOF, "claim", OWNER_HEADER, "Signature", &key);
        let mut response = owner_wire(1, &key);
        response["deviceId"] = json!(public.device_id);
        response["encryptionPublicKey"] = json!(public.encryption_public_key);
        ok(201, response)
    });
    assert!(matches!(
        server
            .client
            .claim(&owner.device_id, &owner, &owner.encryption_public_key)
            .await
            .unwrap(),
        Write::Created(_)
    ));
    Vault::lock_session().unwrap();
    assert_eq!(
        server
            .client
            .claim(&owner.device_id, &owner, &owner.encryption_public_key)
            .await
            .unwrap_err(),
        RelayError::Signer
    );
    assert_eq!(server.seen().len(), 1);
}

#[tokio::test]
async fn owner_lookup_sends_only_the_bearer_and_pins_the_account() {
    let owner_key = TestKey::new();
    let public = owner_key.public_key();
    let server = Server::new(move |_| {
        ok(
            200,
            json!({"account": ACCOUNT, "oauth": {}, "owner": owner_wire(3, &public)}),
        )
    });
    let lookup = server.client.owner().await.unwrap();
    assert_eq!(lookup.account, ACCOUNT);
    let owner = lookup.owner.unwrap();
    assert_eq!(owner.signing_public_key, public);
    assert_eq!(owner.presence, OwnerPresence::Unlocked);
    let seen = &server.seen()[0];
    assert_eq!(
        (seen.method.as_str(), seen.path.as_str()),
        ("GET", "/api/v1/owner")
    );
    assert_eq!(
        seen.header("authorization"),
        Some(format!("Bearer {BEARER}").as_str())
    );
    assert!(seen.header("x-wispkey-owner-signature").is_none());

    let server = Server::new(|_| ok(200, json!({"account": "user_other", "owner": null})));
    assert_eq!(
        server.client.owner().await.unwrap_err(),
        RelayError::InvalidResponse("account_mismatch")
    );
}

#[tokio::test]
async fn owner_lookup_reads_expiry_without_changing_the_wire_presence() {
    let key = TestKey::new().public_key();
    for (presence, expiry, expected) in [
        (
            "unavailable",
            json!(1234),
            Ok(OwnerPresence::SessionExpired),
        ),
        ("unavailable", Value::Null, Ok(OwnerPresence::Unavailable)),
        (
            "unlocked",
            json!(1234),
            Err(RelayError::InvalidResponse("owner_session_expired_at")),
        ),
    ] {
        let mut wire = owner_wire(1, &key);
        wire["presence"] = json!(presence);
        wire["sessionExpiredAt"] = expiry;
        let server = Server::new(move |_| ok(200, json!({"account": ACCOUNT, "owner": wire})));
        assert_eq!(
            server
                .client
                .owner()
                .await
                .map(|lookup| lookup.owner.unwrap().presence),
            expected
        );
    }
}

#[tokio::test]
async fn claim_signs_the_exact_body_and_reports_created_or_replayed() {
    let key = TestKey::new();
    let public = key.public_key();
    let server = Server::new(move |seen| {
        let body = seen.json();
        let signing: [u8; 32] = URL_SAFE_NO_PAD
            .decode(body["signingPublicKey"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        seen.verify(OWNER_PROOF, "claim", OWNER_HEADER, "Signature", &signing);
        assert_eq!(body["mode"], "claim");
        let hostname = owner_hostname().filter(|name| valid_device_name(name));
        assert!(body["deviceName"].as_str() == hostname.as_deref());
        assert!(body.get("generation").is_none());
        let replay = seen.header("x-test-replay").is_some();
        ok(if replay { 200 } else { 201 }, owner_wire(1, &signing))
    });
    let first = server.client.claim("owner-device", &key, &[9; 32]).await;
    assert!(matches!(first, Ok(Write::Created(ref o)) if o.signing_public_key == public));

    // Status 200 with the same body is the Cloud's idempotent replay.
    let replay = Server::new(move |_| ok(200, owner_wire(1, &public)));
    assert!(matches!(
        replay.client.claim("owner-device", &key, &[9; 32]).await,
        Ok(Write::Replayed(_))
    ));
}

#[tokio::test]
async fn invite_signs_only_a_valid_device_name() {
    let key = TestKey::new();
    let public = key.public_key();
    let id = uuid::Uuid::new_v4();
    for name in [
        Some("build-linux"),
        Some("../private"),
        Some(r"private\name"),
        Some(" trailing "),
        Some("bad\nname"),
        Some(""),
        None,
    ] {
        let server = Server::new(move |seen| {
            seen.verify(OWNER_PROOF, "invite", OWNER_HEADER, "Signature", &public);
            let mut expected = json!({"id": id.to_string(), "generation": 1, "project": "default"});
            if name == Some("build-linux") {
                expected["deviceName"] = json!("build-linux");
            }
            assert_eq!(seen.json(), expected);
            expected["expiresAt"] = json!(now_ms() + 600_000);
            ok(201, expected)
        });
        server
            .client
            .invite_requester(id, 1, "default", name, &key)
            .await
            .unwrap();
    }
    assert!(valid_device_name(&"é".repeat(32)));
    assert!(!valid_device_name(&"é".repeat(33)));
}

#[tokio::test]
async fn transfer_sends_two_proofs_over_one_timestamp_and_body() {
    let current = TestKey::new();
    let replacement = TestKey::new();
    let (current_key, replacement_key) = (current.public_key(), replacement.public_key());
    let server = Server::new(move |seen| {
        seen.verify(
            OWNER_PROOF,
            "transfer",
            OWNER_HEADER,
            "Signature",
            &current_key,
        );
        seen.verify(
            OWNER_PROOF,
            "transfer-replacement",
            OWNER_HEADER,
            "Replacement-Signature",
            &replacement_key,
        );
        let body = seen.json();
        assert_eq!(body["mode"], "transfer");
        assert!(body.get("deviceName").is_none());
        assert_eq!(body["generation"], 4);
        assert_eq!(
            body["signingPublicKey"],
            URL_SAFE_NO_PAD.encode(replacement_key)
        );
        let mut owner = owner_wire(5, &replacement_key);
        owner["deviceId"] = json!("new-device");
        ok(200, owner)
    });
    let offer = server
        .client
        .prepare_transfer(4, &current, "new-device", &replacement_key, &[9; 32])
        .unwrap();
    let mut received: OwnerTransferOffer =
        serde_json::from_slice(&serde_json::to_vec(&offer).unwrap()).unwrap();
    received.body.push(b'\n');
    assert_eq!(
        server
            .client
            .accept_transfer(
                &received,
                &current_key,
                &replacement,
                "new-device",
                &[9; 32]
            )
            .await
            .unwrap_err(),
        RelayError::InvalidInput("transfer_signature")
    );
    assert_eq!(
        server
            .client
            .accept_transfer(&offer, &current_key, &replacement, "new-device", &[8; 32])
            .await
            .unwrap_err(),
        RelayError::InvalidInput("transfer_replacement")
    );
    assert!(server.seen().is_empty());
    let owner = server
        .client
        .accept_transfer(&offer, &current_key, &replacement, "new-device", &[9; 32])
        .await
        .unwrap();
    assert_eq!(owner.generation, 5);
    assert_eq!(server.seen().len(), 1);

    assert!(matches!(
        server
            .client
            .prepare_transfer(4, &current, "new-device", &current_key, &[9; 32]),
        Err(RelayError::InvalidInput("replacement_key_reused"))
    ));
    assert_eq!(server.seen().len(), 1, "a rejected input sent a request");
}

#[tokio::test]
async fn inbox_proof_timestamps_increase_strictly_per_generation() {
    let key = TestKey::new();
    let public = key.public_key();
    let requester = [5u8; 32];
    let server = Server::new(move |seen| {
        seen.verify(OWNER_PROOF, "inbox", OWNER_HEADER, "Signature", &public);
        let mut delivered = request_wire("delivered", None);
        delivered["requesterPublicKey"] = json!(URL_SAFE_NO_PAD.encode(requester));
        delivered["sealedRequest"] = json!(URL_SAFE_NO_PAD.encode(b"sealed"));
        let generation = seen.json()["generation"].clone();
        ok(
            200,
            json!({"generation": generation, "requests": [delivered]}),
        )
    });
    for generation in [1, 1, 1, 2, 1] {
        let delivered = if generation == 1 {
            let inbox = server
                .client
                .inbox(generation, Presence::Unlocked, &key)
                .await;
            inbox.unwrap().requests
        } else {
            // Generation 2 receives a generation 1 request and must reject it.
            assert_eq!(
                server
                    .client
                    .inbox(generation, Presence::Unlocked, &key)
                    .await
                    .unwrap_err(),
                RelayError::Unconfirmed
            );
            continue;
        };
        assert_eq!(delivered[0].sealed_request, b"sealed");
        assert_eq!(delivered[0].requester_public_key, requester);
    }
    let stamps: Vec<u64> = server
        .seen()
        .iter()
        .filter(|s| s.json()["generation"] == 1)
        .map(|s| {
            s.header("x-wispkey-owner-timestamp")
                .unwrap()
                .parse()
                .unwrap()
        })
        .collect();
    assert_eq!(stamps.len(), 4);
    assert!(stamps.windows(2).all(|w| w[1] > w[0]), "{stamps:?}");
}

#[tokio::test]
async fn enrolled_requester_signs_the_invite_id_without_an_oauth_bearer() {
    let requester = TestKey::new();
    let public = requester.public_key();
    let id = uuid::Uuid::new_v4().to_string();
    let expected = id.clone();
    let mut server = Server::new(move |seen| {
        assert!(seen.header("Authorization").is_none());
        assert_eq!(seen.header("X-WispKey-Enrollment"), Some(expected.as_str()));
        seen.verify(
            REQUESTER_PROOF,
            &format!("create:{expected}"),
            REQUESTER_HEADER,
            "Signature",
            &public,
        );
        ok(201, request_wire("pending", None))
    });
    let owner = serde_json::from_value(json!({
        "generation": 1,
        "signing_key": vec![1u8; 32],
        "encryption_key": vec![2u8; 32],
    }))
    .unwrap();
    server.client.auth = RelayAuthSource::Enrollment { id, owner };
    let result = server
        .client
        .create(CLIENT_REQUEST_ID, 1, TEST_DEADLINE, b"sealed", &requester)
        .await
        .unwrap();
    assert!(matches!(result, Write::Created(_)));
}

#[tokio::test]
async fn enrolled_dot_requests_pass_the_production_requester_signer() {
    use crate::cloud::requester::RequesterSigner;
    use crate::core::relay::RequesterKeys;
    let requester = RequesterSigner::from_keys(RequesterKeys::generate().unwrap()).unwrap();
    let public = requester.public_key();
    let id = uuid::Uuid::new_v4().to_string();
    let expected = id.clone();
    let mut server = Server::new(move |seen| {
        assert_eq!(
            (seen.method.as_str(), seen.path.as_str()),
            ("POST", "/api/v1/relay/dot")
        );
        assert!(seen.header("Authorization").is_none());
        assert_eq!(seen.header("X-WispKey-Enrollment"), Some(expected.as_str()));
        seen.verify(
            REQUESTER_PROOF,
            &format!("dot:{expected}"),
            REQUESTER_HEADER,
            "Signature",
            &public,
        );
        ok(200, json!({"id": seen.json()["id"], "state": "available"}))
    });
    let offer = json!({"op": "offer", "id": REQUEST_ID, "action": "check-build"});
    assert_eq!(
        server.client.dot(&requester, offer.clone()).await,
        Err(RelayError::InvalidInput("enrollment_required"))
    );
    assert!(server.seen().is_empty());
    let owner = serde_json::from_value(json!({
        "generation": 1,
        "signing_key": vec![1u8; 32],
        "encryption_key": vec![2u8; 32],
    }))
    .unwrap();
    server.client.auth = RelayAuthSource::Enrollment { id, owner };
    let reply = server.client.dot(&requester, offer.clone()).await.unwrap();
    assert_eq!(reply, json!({"id": REQUEST_ID, "state": "available"}));
    let seen = server.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].json(), offer);
}

#[tokio::test]
async fn dot_offer_signs_its_client_and_requires_the_same_client_back() {
    let requester = TestKey::new();
    let public = requester.public_key();
    let id = uuid::Uuid::new_v4().to_string();
    let action = format!("dot:{id}");
    let echoed = Arc::new(Mutex::new(Value::Null));
    let reply = echoed.clone();
    let mut server = Server::new(move |seen| {
        seen.verify(
            REQUESTER_PROOF,
            &action,
            REQUESTER_HEADER,
            "Signature",
            &public,
        );
        ok(200, reply.lock().unwrap().clone())
    });
    let owner = serde_json::from_value(json!({
        "generation": 1,
        "signing_key": vec![1u8; 32],
        "encryption_key": vec![2u8; 32],
    }))
    .unwrap();
    server.client.auth = RelayAuthSource::Enrollment { id, owner };
    let unnamed = json!({"op":"offer","id":"ticket","action":"check"});
    let mut named = unnamed.clone();
    named["client_id"] = "second-client".into();
    let plain = json!({"id":"ticket","state":"available"});
    let mut bound = plain.clone();
    bound["client_id"] = "second-client".into();
    let mut other = plain.clone();
    other["client_id"] = "other-client".into();
    for (offer, answer, accepted) in [
        (&unnamed, &plain, true),
        (&named, &bound, true),
        (&named, &plain, false),
        (&named, &other, false),
        (&unnamed, &other, false),
    ] {
        *echoed.lock().unwrap() = answer.clone();
        let result = server.client.dot(&requester, offer.clone()).await;
        if accepted {
            assert_eq!(&result.unwrap(), answer);
        } else {
            assert_eq!(
                result.unwrap_err(),
                RelayError::InvalidResponse("client_id")
            );
        }
        assert_eq!(&server.seen().last().unwrap().json(), offer);
    }
}

#[tokio::test]
async fn upload_routes_sign_the_exact_bytes_and_bind_the_request() {
    let (requester, owner) = (TestKey::new(), TestKey::new());
    let (requester_key, owner_key) = (requester.public_key(), owner.public_key());
    let id = uuid::Uuid::new_v4();
    let chunks = [vec![0, 255, 13, 10], vec![7; 3]];
    let expected = chunks.clone();
    let server = Server::new(move |seen| {
        let requester = |action| {
            seen.verify(
                REQUESTER_PROOF,
                action,
                REQUESTER_HEADER,
                "Signature",
                &requester_key,
            )
        };
        let base = format!("/api/v1/relay/uploads/{id}/chunks/");
        if seen.path == UPLOAD_CREATE_PATH {
            requester("upload");
            assert_eq!(seen.json()["chunkCount"], 2);
            assert_eq!(seen.json()["totalBytes"], 7);
            ok(201, json!({"id": id.to_string()}))
        } else if let Some(index) = seen.path.strip_prefix(&base) {
            requester("upload-chunk");
            assert_eq!(seen.method, "PUT");
            assert_eq!(
                seen.header("content-type"),
                Some("application/octet-stream")
            );
            let index: usize = index.parse().unwrap();
            assert_eq!(seen.body, expected[index]);
            ok(200, json!({"index": index}))
        } else if seen.path == REQUEST_CREATE_PATH {
            requester("create");
            assert_eq!(seen.json()["uploadId"], id.to_string());
            ok(201, request_wire("pending", None))
        } else {
            seen.verify(
                OWNER_PROOF,
                "upload-read",
                OWNER_HEADER,
                "Signature",
                &owner_key,
            );
            if seen.path == format!("/api/v1/relay/requests/{REQUEST_ID}/upload/1") {
                Reply::Bytes(expected[1].clone())
            } else {
                Reply::Json(404, json!({"success": false, "error": "not_found"}))
            }
        }
    });
    let client = &server.client;
    client.upload(id, &chunks, &requester).await.unwrap();
    client
        .create_with_upload(
            CLIENT_REQUEST_ID,
            1,
            TEST_DEADLINE,
            b"sealed",
            Some(id),
            &requester,
        )
        .await
        .unwrap();
    assert_eq!(
        client.upload_chunk(request_id(), 1, &owner).await.unwrap(),
        chunks[1]
    );
    assert!(client.upload_chunk(request_id(), 0, &owner).await.is_err());
}

#[tokio::test]
async fn requester_routes_use_requester_proofs_and_bound_envelopes() {
    let requester = TestKey::new();
    let public = requester.public_key();
    let server = Server::new(move |seen| {
        let (action, data) = match (seen.method.as_str(), seen.path.as_str()) {
            ("POST", "/api/v1/relay/requests") => {
                let body = seen.json();
                assert_eq!(body["requesterPublicKey"], URL_SAFE_NO_PAD.encode(public));
                assert_eq!(body["sealedRequest"], URL_SAFE_NO_PAD.encode(b"sealed"));
                assert_eq!(body["expiresAt"], TEST_DEADLINE);
                ("create", request_wire("pending", None))
            }
            ("GET", _) => {
                assert!(seen.body.is_empty());
                ("read", request_wire("released", Some(b"result")))
            }
            ("DELETE", _) => ("cancel", request_wire("cancelled", None)),
            other => panic!("unexpected {other:?}"),
        };
        seen.verify(
            REQUESTER_PROOF,
            action,
            REQUESTER_HEADER,
            "Signature",
            &public,
        );
        assert!(seen.header("x-wispkey-owner-signature").is_none());
        ok(if action == "create" { 201 } else { 200 }, data)
    });
    let created = server
        .client
        .create(CLIENT_REQUEST_ID, 1, TEST_DEADLINE, b"sealed", &requester)
        .await
        .unwrap();
    assert!(matches!(created, Write::Created(ref r) if r.state == RequestState::Pending));
    let read = server
        .client
        .status(request_id(), &requester)
        .await
        .unwrap();
    assert_eq!(read.sealed_result.as_deref(), Some(&b"result"[..]));
    let cancelled = server
        .client
        .cancel(request_id(), &requester)
        .await
        .unwrap();
    assert_eq!(cancelled.state, RequestState::Cancelled);
    let paths: Vec<_> = server.seen().iter().map(|s| s.path.clone()).collect();
    assert_eq!(paths[1], format!("/api/v1/relay/requests/{REQUEST_ID}"));
}

#[tokio::test]
async fn owner_outcome_signs_and_checks_the_request_id() {
    let key = TestKey::new();
    let public = key.public_key();
    let server = Server::new(move |seen| {
        seen.verify(OWNER_PROOF, "outcome", OWNER_HEADER, "Signature", &public);
        let body = seen.json();
        assert_eq!(body["expectedRevision"], 2);
        assert!(body["state"] == "released" || body["state"] == "denied");
        let mut request = request_wire("released", Some(b"result"));
        request["revision"] = json!(3);
        ok(200, request)
    });
    let request = server
        .client
        .complete(
            request_id(),
            1,
            2,
            Outcome::Released,
            CompletionPayload {
                sealed: Some(b"result"),
                enrollment_project: None,
            },
            &key,
        )
        .await
        .unwrap();
    assert_eq!(request.state, RequestState::Released);
    let other = uuid::Uuid::new_v4();
    for (outcome, payload) in [
        (Outcome::Released, None),
        (Outcome::Denied, None),
        (Outcome::Failed, Some(&b"unexpected"[..])),
    ] {
        let error = server
            .client
            .complete(
                other,
                1,
                2,
                outcome,
                CompletionPayload {
                    sealed: payload,
                    enrollment_project: None,
                },
                &key,
            )
            .await
            .unwrap_err();
        assert_eq!(error, RelayError::InvalidInput("outcome_result_mismatch"));
    }
    assert_eq!(
        server
            .client
            .complete(
                other,
                1,
                2,
                Outcome::Denied,
                CompletionPayload {
                    sealed: Some(b"denied"),
                    enrollment_project: None
                },
                &key
            )
            .await
            .unwrap_err(),
        RelayError::Unconfirmed
    );
    let paths: Vec<_> = server.seen().iter().map(|s| s.path.clone()).collect();
    assert_eq!(
        paths,
        [REQUEST_ID, &other.to_string()].map(|id| format!("/api/v1/relay/requests/{id}/outcome"))
    );
}

#[tokio::test]
async fn errors_separate_rejections_from_unconfirmed_mutations_without_retry() {
    let key = TestKey::new();
    let cases: [ErrorCase; 8] = [
        (
            || {
                Reply::Json(
                    409,
                    json!({"success": false, "error": "owner_generation_mismatch"}),
                )
            },
            RelayError::Rejected {
                status: 409,
                code: "owner_generation_mismatch".into(),
            },
            RelayError::Rejected {
                status: 409,
                code: "owner_generation_mismatch".into(),
            },
        ),
        (
            || Reply::Raw(502, "<html>bad gateway</html>"),
            RelayError::Unconfirmed,
            RelayError::InvalidResponse("envelope"),
        ),
        (
            || Reply::Json(503, json!({"success": false, "error": "owner_unavailable"})),
            RelayError::Rejected {
                status: 503,
                code: "owner_unavailable".into(),
            },
            RelayError::Rejected {
                status: 503,
                code: "owner_unavailable".into(),
            },
        ),
        (
            || {
                Reply::Json(
                    409,
                    json!({"success": false, "error": "owner_session_expired"}),
                )
            },
            RelayError::Rejected {
                status: 409,
                code: "owner_session_expired".into(),
            },
            RelayError::Rejected {
                status: 409,
                code: "owner_session_expired".into(),
            },
        ),
        (
            || Reply::Json(500, json!({"success": false, "error": "Bad Code!"})),
            RelayError::Unconfirmed,
            RelayError::InvalidResponse("error_envelope"),
        ),
        (
            || Reply::Json(500, json!({"success": false, "error": "internal_error"})),
            RelayError::Unconfirmed,
            RelayError::Rejected {
                status: 500,
                code: "internal_error".into(),
            },
        ),
        (
            || ok(200, json!({})),
            RelayError::Unconfirmed,
            RelayError::InvalidResponse("data"),
        ),
        (
            || Reply::Drop,
            RelayError::Unconfirmed,
            RelayError::Network("request_failed"),
        ),
    ];
    for (reply, mutation_error, read_error) in cases {
        let server = Server::new(move |_| reply());
        assert_eq!(
            server
                .client
                .create(CLIENT_REQUEST_ID, 1, TEST_DEADLINE, b"sealed", &key)
                .await
                .unwrap_err(),
            mutation_error
        );
        assert_eq!(server.seen().len(), 1, "a mutation was retried");
        assert_eq!(
            server.client.status(request_id(), &key).await.unwrap_err(),
            read_error
        );
        assert!(
            !format!("{mutation_error}{read_error}").contains(BEARER),
            "an error leaked the bearer"
        );
    }

    // An unreachable Cloud never received the write, so it is a network error.
    let unreachable = RelayClient::with_client(
        reqwest::Client::builder().no_proxy().build().unwrap(),
        "https://127.0.0.1:1".into(),
        ACCOUNT.into(),
        Zeroizing::new(BEARER.into()),
    );
    assert!(matches!(
        unreachable
            .create(CLIENT_REQUEST_ID, 1, TEST_DEADLINE, b"sealed", &key)
            .await,
        Err(RelayError::Network(_))
    ));
}

#[tokio::test]
async fn malformed_success_data_fails_closed() {
    let key = TestKey::new();
    for sealed in ["AA==", "c2VhbGVk!", ""] {
        let server = Server::new(move |_| {
            let mut wire = request_wire("released", None);
            wire["sealedResult"] = json!(sealed);
            ok(200, wire)
        });
        assert_eq!(
            server.client.status(request_id(), &key).await.unwrap_err(),
            RelayError::InvalidResponse("envelope"),
            "{sealed:?}"
        );
    }
    let oversize = URL_SAFE_NO_PAD.encode(vec![1u8; SEALED_RESULT_MAX_BYTES + 1]);
    let server = Server::new(move |_| {
        let mut wire = request_wire("released", None);
        wire["sealedResult"] = json!(oversize);
        ok(200, wire)
    });
    assert_eq!(
        server.client.status(request_id(), &key).await.unwrap_err(),
        RelayError::InvalidResponse("envelope")
    );
    let server = Server::new(|_| {
        let mut wire = request_wire("pending", None);
        wire["id"] = json!(REQUEST_ID.to_uppercase());
        ok(200, wire)
    });
    assert_eq!(
        server.client.status(request_id(), &key).await.unwrap_err(),
        RelayError::InvalidResponse("request_id")
    );
}

#[tokio::test]
async fn invalid_inputs_fail_before_any_request() {
    let server = Server::new(|_| panic!("no request expected"));
    let client = &server.client;
    let key = TestKey::new();
    let other = TestKey::new();
    let too_long = "a".repeat(129);
    for device in ["", "a b", too_long.as_str()] {
        assert_eq!(
            client.claim(device, &key, &[9; 32]).await.unwrap_err(),
            RelayError::InvalidInput("device_id")
        );
    }
    for generation in [0, 1 << 53] {
        assert_eq!(
            client
                .inbox(generation, Presence::Unlocked, &key)
                .await
                .unwrap_err(),
            RelayError::InvalidInput("generation")
        );
        assert!(matches!(
            client.prepare_transfer(generation, &key, "device", &other.public_key(), &[9; 32]),
            Err(RelayError::InvalidInput("generation"))
        ));
    }
    for id in ["short-id-15char", "client request id 1", too_long.as_str()] {
        assert_eq!(
            client
                .create(id, 1, TEST_DEADLINE, b"sealed", &key)
                .await
                .unwrap_err(),
            RelayError::InvalidInput("client_request_id")
        );
    }
    for sealed in [vec![], vec![1; SEALED_REQUEST_MAX_BYTES + 1]] {
        assert_eq!(
            client
                .create(CLIENT_REQUEST_ID, 1, TEST_DEADLINE, &sealed, &key)
                .await
                .unwrap_err(),
            RelayError::InvalidInput("envelope_size")
        );
    }
    assert_eq!(
        client
            .complete(
                request_id(),
                1,
                2,
                Outcome::Released,
                CompletionPayload {
                    sealed: Some(&vec![1; SEALED_RESULT_MAX_BYTES + 1]),
                    enrollment_project: None
                },
                &key,
            )
            .await
            .unwrap_err(),
        RelayError::InvalidInput("envelope_size")
    );
    assert_eq!(
        client
            .create(
                CLIENT_REQUEST_ID,
                1,
                TEST_DEADLINE,
                b"sealed",
                &FailingSigner
            )
            .await
            .unwrap_err(),
        RelayError::Signer
    );
    assert!(server.seen().is_empty());
}

#[tokio::test]
async fn a_changed_relay_deadline_is_an_unconfirmed_write() {
    let key = TestKey::new();
    let server = Server::new(|_| {
        let mut request = request_wire("pending", None);
        request["expiresAt"] = json!(TEST_DEADLINE + 1);
        ok(201, request)
    });
    let result = server
        .client
        .create(CLIENT_REQUEST_ID, 1, TEST_DEADLINE, b"sealed", &key)
        .await;
    assert_eq!(result.unwrap_err(), RelayError::Unconfirmed);
    assert_eq!(server.seen().len(), 1);
}
