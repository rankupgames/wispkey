//! A local HTTPS broker for synthetic owner clients. Only the private
//! callback has the authority to issue a permit. No credentials are logged.
use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as URL;
use serde_json::Value;
use std::collections::BTreeMap;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    sync::{Arc, Mutex},
    thread,
};

const TOKEN: &str = "oat_synthetic_sync_fixture";
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Endpoint {
    address: SocketAddr,
    certificate: Vec<u8>,
    issued: i64,
    pub pin: Scope,
}

impl Endpoint {
    fn config(&self) -> CloudConfig {
        let api_url = self
            .pin
            .resource
            .strip_suffix("/api/v1")
            .unwrap()
            .to_owned();
        let mut oauth = OAuthSession {
            issuer: self.pin.issuer.clone(),
            client_id: self.pin.client.clone(),
            api_origin: api_url.clone(),
            resource: self.pin.resource.clone(),
            account_id: self.pin.account.clone(),
            issued_at: self.issued,
            expires_at: self.issued + 3600,
            token_format: "opaque".into(),
            binding_sha256: String::new(),
        };
        oauth.binding_sha256 = oauth::binding_digest_for(&oauth::SYNC, &oauth, TOKEN);
        CloudConfig {
            api_url,
            clerk_session_token: Some(TOKEN.into()),
            user_id: Some(self.pin.account.clone()),
            tier: CloudTier::Cloud,
            oauth_session: Some(oauth),
            ..Default::default()
        }
    }

    pub fn client(&self) -> CloudClient {
        let _ = rustls::crypto::ring::default_provider().install_default();
        assert!(self.address.ip().is_loopback());
        let config = self.config();
        if !config_path().exists() {
            save_config(&config).unwrap();
        }
        let http_client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(6))
            .resolve("sync.example", self.address)
            .add_root_certificate(reqwest::Certificate::from_der(&self.certificate).unwrap())
            .build()
            .unwrap();
        CloudClient {
            config,
            http_client,
        }
    }
}

#[derive(Default)]
pub(super) struct State {
    pub tickets: BTreeMap<String, SyncTicket>,
    pub automatic_only: bool,
    pub lost: bool,
    pub unavailable: bool,
    pub corrupt: bool,
    pub denied: bool,
    pub suppress_write: bool,
    pub uploads: Vec<String>,
    pub requests: usize,
    pub current: String,
    pub on_commit: Option<Box<dyn FnOnce() + Send>>,
    pub transcript: Option<Value>,
    bytes: Vec<u8>,
    metadata: Value,
}
pub(super) struct Broker {
    pub endpoint: Endpoint,
    pub state: Arc<Mutex<State>>,
    stop: std::sync::mpsc::Sender<()>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Broker {
    pub fn new(mut pin: Scope) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["sync.example".into()]).unwrap();
        let tls = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.cert.der().clone()],
                    rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                        .into(),
                )
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        pin.resource = format!("https://sync.example:{}/api/v1", address.port());
        let endpoint = Endpoint {
            address,
            certificate: cert.cert.der().to_vec(),
            issued: now(),
            pin,
        };
        let (stop, rx) = std::sync::mpsc::channel();
        let state = Arc::new(Mutex::new(State::default()));
        let record = state.clone();
        let api = endpoint.clone();
        let worker = thread::spawn(move || {
            for stream in listener.incoming() {
                if rx.try_recv().is_ok() {
                    break;
                }
                let stream = stream.unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(6)))
                    .unwrap();
                let mut socket = rustls::StreamOwned::new(
                    rustls::ServerConnection::new(tls.clone()).unwrap(),
                    stream,
                );
                let mut input = std::io::BufReader::new(&mut socket);
                let mut header = String::new();
                use std::io::BufRead;
                loop {
                    let n = input.read_line(&mut header).unwrap();
                    if n == 0 || header.ends_with("\r\n\r\n") {
                        break;
                    }
                    assert!(header.len() <= 16384);
                }
                if header.is_empty() {
                    continue;
                }
                let fields: BTreeMap<_, _> = header
                    .lines()
                    .skip(1)
                    .filter_map(|l| l.split_once(": "))
                    .map(|(k, v)| (k.to_ascii_lowercase(), v))
                    .collect();
                let size = fields
                    .get("content-length")
                    .map_or(0, |n| n.parse().unwrap());
                assert!(size <= 1 << 20);
                let mut body = vec![0; size];
                input.read_exact(&mut body).unwrap();
                let request = header.lines().next().unwrap();
                let mut state = record.lock().unwrap();
                let (status, headers, body) = state.handle(&api, request, &fields, &body);
                if status == 0 {
                    continue;
                }
                write!(socket,"HTTP/1.1 {status} Status\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n",body.len()).unwrap();
                socket.write_all(&body).unwrap();
                socket.flush().unwrap();
            }
        });
        Broker {
            endpoint,
            state,
            stop,
            worker: Some(worker),
        }
    }
    pub fn register(&self, t: &SyncTicket) {
        self.state
            .lock()
            .unwrap()
            .tickets
            .insert(t.device().unwrap(), t.clone());
    }
}
impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        let _ = std::net::TcpStream::connect(self.endpoint.address);
        self.worker.take().unwrap().join().unwrap();
    }
}

type Answer = (u16, String, Vec<u8>);
fn fail(code: u16) -> Answer {
    (code, String::new(), b"synthetic server detail".to_vec())
}
fn frame(v: Value) -> Vec<u8> {
    serde_json::to_vec(&v).unwrap()
}
impl State {
    fn handle(
        &mut self,
        api: &Endpoint,
        first: &str,
        h: &BTreeMap<String, &str>,
        body: &[u8],
    ) -> Answer {
        self.requests += 1;
        assert!(h["authorization"] == format!("Bearer {TOKEN}"));
        safe(body);
        if self.unavailable {
            return fail(503);
        }
        let mut words = first.split_whitespace();
        let verb = words.next().unwrap();
        let path = words.next().unwrap();
        let pin = &api.pin;
        if path == "/api/v1/billing/status" {
            return (
                200,
                String::new(),
                frame(json!({"success":true,"data":{
                "clerkUserId":pin.account,"sessionClaims":{"sub":pin.account,"plan":"cloud"},
                "oauth":{"issuer":pin.issuer,"clientId":pin.client,"resource":pin.resource,
                    "issuedAt":api.issued,"expiresAt":api.issued+3600,"tokenFormat":"opaque"}}})),
            );
        }
        let mut headers = String::new();
        let (action, id, expected) = if let Some(device) = path
            .strip_prefix("/api/v1/trusted-devices/")
            .and_then(|p| p.strip_suffix("/synchronize"))
        {
            assert_eq!(verb, "POST");
            if self.denied {
                return fail(403);
            }
            let ticket = self.tickets.get(device).unwrap();
            assert!(URL.encode(ticket.consent.as_bytes()) == h["x-wispkey-consent"]);
            let query = Signed::from_bytes(&URL.decode(h["x-wispkey-query"]).unwrap()).unwrap();
            let q: Value = serde_json::from_slice(&query.as_bytes()[64..]).unwrap();
            let c: Value = serde_json::from_slice(&ticket.consent.as_bytes()[64..]).unwrap();
            let action = q["action"].as_str().unwrap();
            if !body.is_empty() {
                assert!(
                    q["content"] == URL.encode(ring::digest::digest(&ring::digest::SHA256, body))
                );
            }
            let (_tx, session) = live(pin);
            let Ok(owner) = Vault::open_with_session() else {
                return fail(403);
            };
            let Ok(permit) = session.confirm_sync(&owner, ticket, &query) else {
                return fail(403);
            };
            headers = format!("X-WispKey-Permit: {}\r\n", URL.encode(permit.as_bytes()));
            if let Some(transcript) = self.transcript.as_mut()
                && action == "upload"
            {
                transcript["consent"] = json!(h["x-wispkey-consent"]);
                transcript["query"] = json!(h["x-wispkey-query"]);
                transcript["permit"] = json!(URL.encode(permit.as_bytes()));
                transcript["upload"] = json!(URL.encode(body));
                if let Some(path) = std::env::var_os("WK_TEST_PUBLIC_SYNC_TRANSCRIPT") {
                    let bytes = serde_json::to_vec_pretty(&transcript).unwrap();
                    safe(&bytes);
                    let mut file = std::fs::File::create_new(path).unwrap();
                    file.write_all(&bytes).unwrap();
                    file.write_all(b"\n").unwrap();
                }
                self.transcript = None;
            }
            if action == "commit"
                && let Some(event) = self.on_commit.take()
            {
                event();
            }
            if matches!(action, "open" | "commit") {
                return (200, headers, vec![]);
            }
            (
                action.to_owned(),
                c["object"].as_str().unwrap().to_owned(),
                q["revision"].as_str().map(String::from),
            )
        } else {
            assert!(!self.automatic_only, "manual fallback");
            let part = path.strip_prefix("/api/v1/partitions/").unwrap();
            let id = part.trim_end_matches("/payload");
            let action = if verb == "PUT" {
                "upload"
            } else if part != id {
                "payload"
            } else {
                "metadata"
            };
            (
                action.into(),
                id.into(),
                h.get("if-match").map(|s| s.trim_matches('"').to_owned()),
            )
        };
        if action == "upload" {
            if expected.as_deref() != self.metadata["revision"].as_str() {
                return fail(409);
            }
            let data: Value = serde_json::from_slice(body).unwrap();
            let mutation = data["mutationId"].as_str().unwrap();
            self.uploads.push(mutation.to_owned());
            if std::mem::take(&mut self.suppress_write) {
                return fail(0);
            }
            self.bytes = BASE64
                .decode(data["encryptedPayloadBase64"].as_str().unwrap())
                .unwrap();
            safe(&self.bytes);
            assert!(self.bytes.starts_with(MAGIC) && data["contentHash"] == digest(&self.bytes));
            self.current = uuid::Uuid::new_v4().to_string();
            self.metadata = json!({"id":id,"revision":self.current,"content_hash":digest(&self.bytes),
                "size_bytes":self.bytes.len(),"last_mutation_id":mutation});
            if std::mem::take(&mut self.lost) {
                return fail(0);
            }
        } else if self.metadata.is_null() {
            return fail(404);
        }
        assert!(self.metadata["id"] == id);
        if action == "payload" {
            assert_eq!(expected.as_ref(), Some(&self.current));
            headers.push_str(&format!("ETag: \"{}\"\r\n", self.current));
            let mut bytes = self.bytes.clone();
            if self.corrupt {
                *bytes.last_mut().unwrap() ^= 1;
            }
            return (200, headers, bytes);
        }
        (200, headers, frame(json!({"data":self.metadata})))
    }
}
