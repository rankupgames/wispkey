//! Two synthetic owners, each with its own vault, proxy and two session-only
//! runners, against one loopback TLS upstream.
mod common;
#[allow(dead_code)]
#[path = "common/vault.rs"]
mod vault;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Stdio;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use vault::VaultFixture;

const NO_CONTENT: &[u8] = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";

struct Upstream {
    listener: TcpListener,
    origin: String,
    certificate: String,
    tls: Arc<rustls::ServerConfig>,
}

impl Upstream {
    fn new() -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        Self {
            origin: format!("https://{}", listener.local_addr().unwrap()),
            certificate: cert.cert.pem(),
            tls: Arc::new(
                rustls::ServerConfig::builder()
                    .with_no_client_auth()
                    .with_single_cert(vec![cert.cert.der().clone()], key.into())
                    .unwrap(),
            ),
            listener,
        }
    }

    /// Accepts the TCP connection only. The peer still waits for the TLS handshake.
    fn accept(&self) -> TcpStream {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(30)))
                        .unwrap();
                    return stream;
                }
                Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock),
            }
            assert!(Instant::now() < deadline, "upstream was never contacted");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Finishes the handshake and returns every request byte that arrived.
    fn serve(&self, stream: TcpStream, reply: &[u8]) -> String {
        let connection = rustls::ServerConnection::new(self.tls.clone()).unwrap();
        let mut peer = rustls::StreamOwned::new(connection, stream);
        let mut request = Vec::new();
        let mut buffer = [0; 4096];
        while !request.windows(4).any(|end| end == b"\r\n\r\n") {
            match peer.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => request.extend_from_slice(&buffer[..count]),
                Err(error) => {
                    // A denied request closes the connection. A stall is a failure.
                    assert!(
                        !matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ),
                        "upstream read timed out"
                    );
                    break;
                }
            }
        }
        if !request.is_empty() && !reply.is_empty() {
            peer.write_all(reply).unwrap();
            peer.flush().unwrap();
        }
        String::from_utf8(request).unwrap()
    }

    #[track_caller]
    fn assert_not_contacted(&self) {
        let error = self.listener.accept().expect_err("upstream was contacted");
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    }
}

#[derive(Clone)]
struct Runner {
    id: String,
    secret: String,
}

struct Owner {
    vault: VaultFixture,
    origin: String,
    credential: String,
    token: String,
    port: u16,
    _proxy: common::ChildGuard,
}

impl Owner {
    fn new(name: &str, upstream: &Upstream) -> Self {
        let vault = VaultFixture::new();
        let credential = format!("synthetic-{name}-credential");
        vault.cli(&["init"], b"");
        vault.cli(
            &[
                "add",
                "key",
                "--type",
                "api_key",
                "--ring",
                "routine",
                "--hosts",
                "127.0.0.1",
                "--value-file",
                "-",
            ],
            credential.as_bytes(),
        );
        let trust = vault.directory.path().join("fixture.pem");
        std::fs::write(&trust, &upstream.certificate).unwrap();
        let proxy = common::ChildGuard(
            vault
                .process()
                .args(["serve", "--require-identity", "--random-port"])
                .env("SSL_CERT_FILE", trust)
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        let port = loop {
            if let Ok(bytes) = std::fs::read(vault.directory.path().join("vault/proxy.json"))
                && let Ok(info) = serde_json::from_slice::<Value>(&bytes)
                && let Some(port) = info["port"].as_u64()
            {
                break u16::try_from(port).unwrap();
            }
            assert!(Instant::now() < deadline, "proxy startup timed out");
            std::thread::sleep(Duration::from_millis(20));
        };
        let mut owner = Self {
            vault,
            origin: upstream.origin.clone(),
            credential,
            token: String::new(),
            port,
            _proxy: proxy,
        };
        let shown = owner.json(&["get", "key", "--show-token"]);
        owner.token = shown["credential"]["wisp_token"].as_str().unwrap().into();
        let member = owner.register("key", "token");
        owner.bundle("api", json!([member]));
        owner
    }

    fn json(&self, args: &[&str]) -> Value {
        let args = [&["--format", "json"][..], args].concat();
        serde_json::from_slice(&self.vault.cli(&args, b"").stdout).unwrap()
    }

    fn register(&self, credential: &str, role: &str) -> Value {
        let until = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
        let registered = self.json(&[
            "auth",
            "register",
            credential,
            "--project",
            "default",
            "--origin",
            &self.origin,
            "--provider",
            "fixture",
            "--account",
            "test",
            "--provider-expiry",
            "unknown",
            "--use-until",
            &until,
        ]);
        let auth = &registered["auth"];
        json!({"auth_id":auth["id"],"revision":auth["revision"],"role":role})
    }

    /// Stores a bundle with one alternative. Both use `name`.
    fn bundle(&self, name: &str, members: Value) {
        let bundle = json!({"name":name,"project":"default","partition":"personal",
            "account":"test","alternatives":[{"name":name,"members":members}]});
        let file = self.vault.directory.path().join("bundle.json");
        std::fs::write(file, bundle.to_string()).unwrap();
        self.vault
            .cli(&["auth", "bundle", "set", "--file", "bundle.json"], b"");
    }

    fn enroll(&self, name: &str, mode: &[&str]) -> Runner {
        let args = [
            &["instance", "enroll", name, "--project", "default"][..],
            mode,
        ]
        .concat();
        let enrolled = self.json(&args);
        Runner {
            id: enrolled["id"].as_str().unwrap().into(),
            secret: enrolled["secret"].as_str().unwrap().into(),
        }
    }

    fn start(&self, runner: &Runner, bundle: &str) -> std::process::Output {
        self.vault.command(
            &[
                "--format",
                "json",
                "instance",
                "session",
                "start",
                &runner.id,
                "--project",
                "default",
                "--partition",
                "personal",
                "--bundle",
                bundle,
                "--alternative",
                bundle,
                "--origin",
                &self.origin,
                "--method",
                "GET",
                "--ttl-seconds",
                "600",
            ],
            b"",
        )
    }

    fn grant(&self, runner: &Runner) -> String {
        let output = self.start(runner, "api");
        assert!(output.status.success());
        let started: Value = serde_json::from_slice(&output.stdout).unwrap();
        started["capability"].as_str().unwrap().into()
    }

    fn revoke(&self, capability: &str) {
        let (id, _) = capability.split_once('.').unwrap();
        self.json(&["instance", "session", "revoke", id]);
    }

    fn expire(&self, capability: &str) {
        let (id, _) = capability.split_once('.').unwrap();
        let path = self.vault.directory.path().join("vault/vault.db");
        let database = rusqlite::Connection::open(path).unwrap();
        let changed = database
            .execute("UPDATE agent_sessions SET expires=0 WHERE id=?1", [id])
            .unwrap();
        assert_eq!(changed, 1);
    }

    /// Sends one runner request on its own thread and returns the raw response.
    fn send(&self, method: &str, runner: &Runner, capability: Option<&str>) -> JoinHandle<String> {
        let run = capability.map_or(String::new(), |c| format!("X-WispKey-Run: {c}\r\n"));
        let request = format!(
            "{method} / HTTP/1.1\r\nHost: localhost\r\nX-Target-Url: {}/health?probe=1\r\n\
             X-WispKey-Instance-Id: {}\r\nX-WispKey-Instance-Secret: {}\r\n{run}\
             Authorization: Bearer {}\r\nConnection: close\r\n\r\n",
            self.origin, runner.id, runner.secret, self.token
        );
        let port = self.port;
        let private = [
            self.credential.clone(),
            runner.secret.clone(),
            capability.unwrap_or("no capability").into(),
        ];
        std::thread::spawn(move || {
            let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(60)))
                .unwrap();
            client.write_all(request.as_bytes()).unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            assert!(private.iter().all(|value| !response.contains(value)));
            response
        })
    }

    #[track_caller]
    fn assert_forwards(&self, upstream: &Upstream, runner: &Runner, capability: Option<&str>) {
        let pending = self.send("GET", runner, capability);
        let request = upstream.serve(upstream.accept(), NO_CONTENT);
        assert_eq!(status(pending), 204);
        assert!(request.starts_with("GET /health?probe=1 HTTP/1.1\r\n"));
        let request = request.to_ascii_lowercase();
        let host = self.origin.strip_prefix("https://").unwrap();
        assert_eq!(request.matches("\r\nhost: ").count(), 1);
        assert!(request.contains(&format!("\r\nhost: {host}\r\n")));
        assert!(request.contains(&format!("authorization: bearer {}\r\n", self.credential)));
        assert!(!request.contains("x-wispkey-") && !request.contains("x-target-url"));
    }

    #[track_caller]
    fn assert_denied(
        &self,
        upstream: &Upstream,
        method: &str,
        runner: &Runner,
        capability: Option<&str>,
        expected: u16,
    ) {
        assert_eq!(status(self.send(method, runner, capability)), expected);
        upstream.assert_not_contacted();
    }

    fn audit(&self) -> String {
        let events = self
            .vault
            .cli(&["audit", "export", "--encoding", "json"], b"");
        String::from_utf8(events.stdout).unwrap()
    }
}

#[track_caller]
fn status(pending: JoinHandle<String>) -> u16 {
    let response = pending.join().unwrap();
    response
        .split_whitespace()
        .nth(1)
        .expect("HTTP status")
        .parse()
        .unwrap()
}

#[test]
fn grants_stay_with_their_owner_and_runner() {
    let upstream = Upstream::new();
    let (first, second) = std::thread::scope(|scope| {
        let first = scope.spawn(|| Owner::new("first", &upstream));
        let second = scope.spawn(|| Owner::new("second", &upstream));
        (first.join().unwrap(), second.join().unwrap())
    });
    let runners = [&first, &second].map(|owner| {
        ["alpha", "beta"].map(|name| {
            let runner = owner.enroll(name, &["--session-only"]);
            let grant = owner.grant(&runner);
            (runner, grant)
        })
    });
    for (owner, runners) in [&first, &second].into_iter().zip(&runners) {
        for (runner, grant) in runners {
            owner.assert_forwards(&upstream, runner, Some(grant));
        }
    }
    let [
        [(alpha, alpha_grant), (beta, beta_grant)],
        [(foreign, foreign_grant), _],
    ] = &runners;
    let wrong_key = Runner {
        id: alpha.id.clone(),
        secret: beta.secret.clone(),
    };
    for (runner, grant) in [
        (alpha, None),
        (alpha, Some("malformed")),
        (alpha, Some(beta_grant.as_str())),
        (alpha, Some(foreign_grant.as_str())),
        (&wrong_key, Some(alpha_grant.as_str())),
        (foreign, Some(foreign_grant.as_str())),
        (foreign, Some(alpha_grant.as_str())),
    ] {
        first.assert_denied(&upstream, "GET", runner, grant, 401);
    }
    first.assert_denied(&upstream, "POST", alpha, Some(alpha_grant), 403);

    // Retiring one runner changes no other runner or owner.
    first.json(&["instance", "revoke", "alpha"]);
    first.assert_denied(&upstream, "GET", alpha, Some(alpha_grant), 401);
    first.assert_forwards(&upstream, beta, Some(beta_grant));
    second.assert_forwards(&upstream, foreign, Some(foreign_grant));

    // A lost acknowledgement is reported once and never resent.
    let pending = first.send("GET", beta, Some(beta_grant));
    let request = upstream.serve(upstream.accept(), b"");
    assert!(request.contains(&first.credential));
    assert_eq!(status(pending), 502);
    upstream.assert_not_contacted();

    let audit = first.audit();
    assert!(audit.contains("AgentRunAuthorized") && audit.contains("AgentRunDenied"));
    for private in [
        &first.credential,
        &alpha.secret,
        &beta.secret,
        alpha_grant,
        beta_grant,
        foreign_grant,
    ] {
        assert!(!audit.contains(private.as_str()));
    }
}

#[test]
fn rejected_authentication_keeps_rotation_grace() {
    let upstream = Upstream::new();
    let owner = Owner::new("owner", &upstream);
    let rotate = |runner: &Runner| {
        let args = ["instance", "rotate-secret", &runner.id, "--grace", "15m"];
        Runner {
            id: runner.id.clone(),
            secret: owner.json(&args)["secret"].as_str().unwrap().into(),
        }
    };

    let old = owner.enroll("runner", &["--session-only"]);
    let (grant, expired) = (owner.grant(&old), owner.grant(&old));
    owner.expire(&expired);
    let new = rotate(&old);
    owner.assert_denied(&upstream, "GET", &new, None, 401);
    owner.assert_denied(&upstream, "GET", &new, Some(&expired), 401);
    owner.assert_forwards(&upstream, &old, Some(&grant));
    owner.assert_forwards(&upstream, &new, Some(&grant));
    owner.assert_denied(&upstream, "GET", &old, Some(&grant), 401);

    // An ordinary instance must not present a run capability.
    let old = owner.enroll("ordinary", &[]);
    let new = rotate(&old);
    owner.assert_denied(&upstream, "GET", &new, Some(&grant), 401);
    owner.assert_forwards(&upstream, &old, None);
    owner.assert_forwards(&upstream, &new, None);
    owner.assert_denied(&upstream, "GET", &old, None, 401);
}

#[test]
fn a_grant_needs_a_proxy_eligible_member() {
    let upstream = Upstream::new();
    let owner = Owner::new("owner", &upstream);
    owner.vault.cli(
        &[
            "login",
            "add-existing",
            "site",
            "--project",
            "default",
            "--partition",
            "personal",
            "--origin",
            &owner.origin,
            "--stdin",
        ],
        br#"{"username":"fixture@example.test","password":"synthetic-login-password"}"#,
    );
    let login = owner.register("site", "login");
    let key = owner.json(&[
        "auth",
        "bundle",
        "list",
        "--project",
        "default",
        "--partition",
        "personal",
    ]);
    let key = key["bundles"][0]["alternatives"][0]["members"][0].clone();
    assert_eq!(key["role"], "token");
    owner.bundle("login", json!([login]));
    owner.bundle("mixed", json!([login, key]));
    let runner = owner.enroll("runner", &["--session-only"]);

    let denied = owner.start(&runner, "login");
    assert!(!denied.status.success());
    assert!(!String::from_utf8_lossy(&denied.stdout).contains("capability"));
    assert!(!owner.audit().contains("AgentRunStarted"));

    let mixed = owner.start(&runner, "mixed");
    assert!(mixed.status.success());
    let mixed: Value = serde_json::from_slice(&mixed.stdout).unwrap();
    owner.assert_forwards(&upstream, &runner, mixed["capability"].as_str());
}

/// The proxy has admitted each request and is waiting for the upstream TLS
/// handshake when authority ends. No request byte may reach the upstream.
#[test]
fn authority_that_ends_during_connect_is_not_forwarded() {
    let upstream = Upstream::new();
    let owner = Owner::new("owner", &upstream);
    let retired = owner.enroll("retired", &["--session-only"]);
    let active = owner.enroll("active", &["--session-only"]);
    type End = fn(&Owner, &str);
    let endings: [(&str, &Runner, End); 5] = [
        ("grant revoked", &retired, |owner, grant| {
            owner.revoke(grant);
        }),
        ("grant expired", &retired, |owner, grant| {
            owner.expire(grant);
        }),
        ("vault locked", &retired, |owner, _| {
            owner.vault.cli(&["lock"], b"");
        }),
        ("runner revoked", &retired, |owner, _| {
            owner.json(&["instance", "revoke", "retired"]);
        }),
        ("credential made critical", &active, |owner, _| {
            owner.vault.cli(&["ring", "key", "--set", "critical"], b"");
        }),
    ];
    for (name, runner, end) in endings {
        let grant = owner.grant(runner);
        let pending = owner.send("GET", runner, Some(&grant));
        let stream = upstream.accept();
        end(&owner, &grant);
        assert_eq!(upstream.serve(stream, NO_CONTENT), "", "{name}");
        assert_eq!(status(pending), 403, "{name}");
        upstream.assert_not_contacted();
        if name == "vault locked" {
            owner.vault.cli(&["unlock"], b"");
        }
    }
    assert!(!owner.audit().contains("AgentRunAuthorized"));
}
