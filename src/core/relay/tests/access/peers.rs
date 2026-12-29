//! Each command starts a new recipient process and reopens its own session.
//! Only signed public protocol messages and ciphertext cross the process boundary.
use super::*;
use crate::core::relay::access::Packet;
use crate::core::{
    LIFECYCLE_ACTIVE,
    auth::{AuthRegistration, ProviderExpiry},
};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
};
use tempfile::TempDir;

const MARKER: &str = "synthetic-device-api-material";
const LOGIN: &str = "synthetic-device-login-material";
const HELPER: &str = "core::relay::tests::access::peers::recipient";

#[derive(Serialize, Deserialize)]
enum Action {
    Start,
    Answer(Signed, Signed),
    Replicate(Signed, String),
    Read(Signed),
    Receive {
        req: Signed,
        query: Signed,
        permit: Signed,
        header: Signed,
        bytes: Vec<u8>,
    },
}

#[test]
#[ignore = "isolated recipient process for the enrollment round trip"]
fn recipient() {
    assert_eq!(std::env::var("WK_TEST_DEVICE_PEER").unwrap(), "1");
    let mut input = Vec::new();
    std::io::stdin()
        .take(1 << 20)
        .read_to_end(&mut input)
        .unwrap();
    let (pin, op): (Scope, Action) = serde_json::from_slice(&input).unwrap();
    let (_tx, s) = live(pin);
    let vault = if matches!(op, Action::Start) {
        Vault::init(OLD).unwrap();
        let mut v = Vault::open().unwrap();
        v.unlock(OLD).unwrap();
        v
    } else {
        Vault::open_with_session().unwrap()
    };
    let reply = match op {
        Action::Start => s.propose(
            &vault,
            "Offline test client",
            &[Right::Discover, Right::Replicate],
        ),
        Action::Answer(r, c) => s.answer(&vault, &r, &c),
        Action::Replicate(r, g) => s.prove(&vault, &r, &g, Right::Replicate, None),
        Action::Read(r) => s.read_request(&vault, &r),
        Action::Receive {
            req,
            query,
            permit,
            header,
            bytes,
        } => {
            let res = s.receive(
                &vault,
                &req,
                &query,
                &permit,
                &Packet {
                    header: header.clone(),
                    bytes,
                },
            );
            if res.is_ok() {
                super::super::super::access::verify_test_replica(&vault, &req, MARKER, LOGIN);
                for name in ["api", "login", "critical-key"] {
                    assert!(vault.get_credential_in_project("default", name).is_err());
                }
            }
            res.map(|_| header)
        }
    };
    // Captured by the parent. Never print keys, decrypted data or diagnostics.
    println!(
        "device-reply={}",
        serde_json::to_string(&reply.ok()).unwrap()
    );
}

struct Peer(TempDir);
impl Peer {
    fn run(&self, pin: &Scope, op: Action) -> Option<Signed> {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", HELPER, "--nocapture"])
            .env("WISPKEY_VAULT_PATH", self.0.path())
            .env("WK_TEST_DEVICE_PEER", "1")
            .env("WISPKEY_PROTECTOR", "file")
            .env("WISPKEY_SESSION_TIMEOUT", "30")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&(pin, op)).unwrap())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        for channel in [&output.stdout, &output.stderr] {
            for marker in [MARKER, LOGIN, CRITICAL, OLD] {
                assert!(
                    !channel
                        .windows(marker.len())
                        .any(|b| b == marker.as_bytes())
                );
            }
        }
        assert!(output.status.success(), "isolated peer failed");
        let stdout = String::from_utf8(output.stdout).unwrap();
        serde_json::from_str(
            stdout
                .lines()
                .find_map(|line| line.strip_prefix("device-reply="))
                .unwrap(),
        )
        .unwrap()
    }
    fn receive(
        &self,
        pin: &Scope,
        req: &Signed,
        query: &Signed,
        permit: &Signed,
        packet: &Packet,
    ) -> bool {
        self.run(
            pin,
            Action::Receive {
                req: req.clone(),
                query: query.clone(),
                permit: permit.clone(),
                header: packet.header.clone(),
                bytes: packet.bytes.clone(),
            },
        )
        .is_some()
    }
}

fn items(owner: &Vault) {
    owner
        .add_classified_credential(
            AddCredentialRequest::new("api", CredentialType::BearerToken, MARKER)
                .hosts(Some("api.example"))
                .project(Some("default")),
            Some(AccessRing::Routine),
        )
        .unwrap();
    owner
        .register_auth(
            "default",
            "api",
            AuthRegistration {
                provider: "synthetic-provider".into(),
                account: "synthetic".into(),
                origins: vec!["https://api.example".into()],
                provider_expiry: ProviderExpiry::NonExpiring,
                use_until: Some(now() + Duration::hours(1)),
            },
        )
        .unwrap();
    let value = serde_json::json!({"username":"synthetic-name","password":LOGIN}).to_string();
    let mut req = AddCredentialRequest::new("login", CredentialType::WebsiteLogin, &value)
        .hosts(Some("api.example"))
        .project(Some("default"));
    req.origin = Some("https://api.example");
    req.lifecycle_state = Some(LIFECYCLE_ACTIVE);
    owner
        .add_classified_credential(req, Some(AccessRing::Routine))
        .unwrap();
}

#[test]
fn two_vaults() {
    if !isolated("access::peers::two_vaults") {
        return;
    }
    let (owner, public, _, _) = session_paired();
    owner.relay_set_critical_passphrase(None, CRITICAL).unwrap();
    items(&owner);
    let a = Peer(tempfile::tempdir().unwrap());
    let b = Peer(tempfile::tempdir().unwrap());
    let pin = scope(&public);
    let r = a.run(&pin, Action::Start).unwrap();
    let other = b.run(&pin, Action::Start).unwrap();
    let (_tx, s) = live(pin.clone());
    let challenge = s.challenge(&owner, &r).unwrap();
    assert!(
        b.run(&pin, Action::Answer(r.clone(), challenge.clone()))
            .is_none()
    );
    let answer = a
        .run(&pin, Action::Answer(r.clone(), challenge.clone()))
        .unwrap();
    let approval = s
        .approve(&owner, &r, &challenge, &answer, &r.fingerprint(), CRITICAL)
        .unwrap();
    assert!(s.retry_approval(&owner, &r).unwrap().as_bytes() == approval.as_bytes());
    let grant = |name| {
        s.grant_device(
            &owner,
            &r,
            selection(name, "https://api.example/use", &[Right::Replicate]),
            CRITICAL,
        )
        .unwrap()
    };
    let api = grant("api");
    let login = grant("login");
    let proof = |g: &str| a.run(&pin, Action::Replicate(r.clone(), g.into())).unwrap();
    let packet = s
        .package(
            &owner,
            &r,
            &[(&api, &proof(&api)), (&login, &proof(&login))],
            None,
        )
        .unwrap();
    let read = || a.run(&pin, Action::Read(r.clone())).unwrap();
    let query = read();
    let permit = s.permit_read(&owner, &r, &query, &packet.header).unwrap();
    assert!(s.permit_read(&owner, &r, &query, &packet.header).is_err());
    let mut broken = packet.clone();
    *broken.bytes.last_mut().unwrap() ^= 1;
    assert!(!a.receive(&pin, &r, &query, &permit, &broken));
    assert!(!b.receive(&pin, &other, &query, &permit, &packet));
    assert!(a.receive(&pin, &r, &query, &permit, &packet));
    assert!(!a.receive(&pin, &r, &query, &permit, &packet));
    let transcript=serde_json::json!({
        "scope":pin, "request":encode_b64url(r.as_bytes()),"challenge":encode_b64url(challenge.as_bytes()),
        "answer":encode_b64url(answer.as_bytes()),"approval":encode_b64url(approval.as_bytes()),
        "header":encode_b64url(packet.header.as_bytes()),"bytes":encode_b64url(&packet.bytes),
        "query":encode_b64url(query.as_bytes()),"permit":encode_b64url(permit.as_bytes()),
    }).to_string();
    for marker in [MARKER, LOGIN, OLD, CRITICAL] {
        for bytes in [
            &packet.bytes[..],
            transcript.as_bytes(),
            &std::fs::read(a.0.path().join("vault.db")).unwrap()[..],
        ] {
            assert!(!bytes.windows(marker.len()).any(|b| b == marker.as_bytes()));
        }
    }
    if let Some(path) = std::env::var_os("WK_TEST_PUBLIC_DEVICE_TRANSCRIPT") {
        let mut file = std::fs::File::create_new(path).unwrap();
        serde_json::to_writer_pretty(
            &mut file,
            &serde_json::from_str::<serde_json::Value>(&transcript).unwrap(),
        )
        .unwrap();
        file.write_all(b"\n").unwrap();
    }
    let (_tx, s) = live(pin.clone());
    let retry = s.retry_packet(&owner, &r).unwrap();
    assert!(retry.header.as_bytes() == packet.header.as_bytes() && retry.bytes == packet.bytes);
    let next = s
        .package(
            &owner,
            &r,
            &[(&api, &proof(&api)), (&login, &proof(&login))],
            Some(&packet.header),
        )
        .unwrap();
    assert!(s.permit_read(&owner, &r, &read(), &packet.header).is_err());
    let query = read();
    let permit = s.permit_read(&owner, &r, &query, &next.header).unwrap();
    assert!(a.receive(&pin, &r, &query, &permit, &next));
    owner.revoke_auth("default", "api").unwrap();
    assert!(s.retry_packet(&owner, &r).is_err());
    assert!(s.permit_read(&owner, &r, &read(), &next.header).is_err());
    s.revoke(&owner, &r).unwrap();
    assert!(s.retry_approval(&owner, &r).is_err());
    assert!(
        s.package(
            &owner,
            &r,
            &[(&login, &proof(&login))],
            Some(&packet.header)
        )
        .is_err()
    );
}
