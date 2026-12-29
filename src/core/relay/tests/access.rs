mod peers;
use super::*;
use crate::core::relay::access::{Right, Scope, Session, Signed};
use tokio::sync::watch;
use uuid::Uuid;

pub(super) fn scope(owner: &RelayDevicePublic) -> Scope {
    let id = || Uuid::new_v4().to_string();
    Scope {
        issuer: "https://login.example".into(),
        resource: "https://sync.example/api/v1".into(),
        account: ACCOUNT.into(),
        client: "cli-synthetic".into(),
        vault: id(),
        project: id(),
        partition: id(),
        root: owner.signing_public_key.clone(),
        epoch: 1,
        policy_revision: 3,
    }
}

pub(super) fn live(pin: Scope) -> (watch::Sender<Option<Scope>>, Session) {
    let (tx, rx) = watch::channel(Some(pin.clone()));
    (tx, Session::bind(pin, rx).unwrap())
}

#[test]
fn enrollment() {
    if !isolated("access::enrollment") {
        return;
    }
    let (vault, owner, _, _) = session_paired();
    vault.relay_set_critical_passphrase(None, CRITICAL).unwrap();
    let pin = scope(&owner);
    let (tx, s) = live(pin.clone());
    assert!(
        s.propose(&vault, "other", &[Right::Use, Right::Use])
            .is_err()
    );
    let req = s
        .propose(&vault, "Device A", &[Right::Discover, Right::Replicate])
        .unwrap();
    let other = s
        .propose(&vault, "Device B", &[Right::Request, Right::Use])
        .unwrap();
    assert_eq!(s.inspect(&req).unwrap().description, "Device A");
    let challenge = s.challenge(&vault, &req).unwrap();
    assert!(s.answer(&vault, &other, &challenge).is_err());
    let answer = s.answer(&vault, &req, &challenge).unwrap();
    let mut altered = answer.as_bytes().to_vec();
    altered[0] ^= 1;
    assert!(
        s.approve(
            &vault,
            &req,
            &challenge,
            &Signed::from_bytes(&altered).unwrap(),
            &req.fingerprint(),
            CRITICAL
        )
        .is_err()
    );
    assert!(
        s.approve(
            &vault,
            &req,
            &challenge,
            &answer,
            &other.fingerprint(),
            CRITICAL
        )
        .is_err()
    );
    assert!(
        s.approve(
            &vault,
            &req,
            &challenge,
            &answer,
            &req.fingerprint(),
            "wrong"
        )
        .is_err()
    );
    s.approve(
        &vault,
        &req,
        &challenge,
        &answer,
        &req.fingerprint(),
        CRITICAL,
    )
    .unwrap();
    assert!(
        s.approve(
            &vault,
            &req,
            &challenge,
            &answer,
            &req.fingerprint(),
            CRITICAL
        )
        .is_err()
    );
    s.revoke(&vault, &req).unwrap();
    assert!(
        s.approve(
            &vault,
            &req,
            &challenge,
            &answer,
            &req.fingerprint(),
            CRITICAL
        )
        .is_err()
    );
    s.cancel(&vault, &other).unwrap();
    assert!(s.cancel(&vault, &other).is_err());
    let mut account = pin.clone();
    account.account = "new-account".into();
    let (_new, new) = live(account.clone());
    assert!(new.inspect(&req).is_err());
    tx.send(Some(account)).unwrap();
    tx.send(Some(pin)).unwrap();
    assert!(s.inventory(&vault).is_err());
}

#[test]
fn passphrase_change_invalidates_pending_device_confirmation() {
    if !isolated("access::passphrase_change_invalidates_pending_device_confirmation") {
        return;
    }
    let (vault, owner, _, _) = session_paired();
    vault.relay_set_critical_passphrase(None, CRITICAL).unwrap();
    let (_tx, session) = live(scope(&owner));
    let request = session.propose(&vault, "Peer", &[Right::Discover]).unwrap();
    let challenge = session.challenge(&vault, &request).unwrap();
    let answer = session.answer(&vault, &request, &challenge).unwrap();
    let fingerprint = request.fingerprint();
    let verified = vault
        .relay_verify_confirmation_for(&fingerprint, &answer.fingerprint(), CRITICAL.into())
        .unwrap();
    vault
        .relay_set_critical_passphrase(Some(CRITICAL), NEXT_CRITICAL)
        .unwrap();
    let key = decode_key32(&owner.signing_public_key).unwrap();
    assert_eq!(
        rejected_reason(vault.relay_sign_pinned(&key, answer.as_bytes(), Some(&verified))),
        "owner confirmation changed"
    );
    let approve =
        |phrase| session.approve(&vault, &request, &challenge, &answer, &fingerprint, phrase);
    assert!(approve(CRITICAL).is_err());
    assert!(session.retry_approval(&vault, &request).is_err());
    approve(NEXT_CRITICAL).unwrap();
}

pub(super) fn enroll(s: &Session, owner: &Vault, peer: &Vault, rights: &[Right]) -> Signed {
    let r = s.propose(peer, "Peer", rights).unwrap();
    let c = s.challenge(owner, &r).unwrap();
    let a = s.answer(peer, &r, &c).unwrap();
    s.approve(owner, &r, &c, &a, &r.fingerprint(), CRITICAL)
        .unwrap();
    r
}

pub(super) fn selection(
    name: &str,
    target: &str,
    rights: &[Right],
) -> crate::core::relay::access::Selection {
    crate::core::relay::access::Selection {
        project: "default".into(),
        partition: "personal".into(),
        credential: name.into(),
        target: target.into(),
        rights: rights.to_vec(),
    }
}

fn plugin_proof(key: &RequesterKeys, grant: &str, right: &str) -> Signed {
    let now = Utc::now().timestamp();
    let nonce = Uuid::new_v4();
    let wire = format!(
        r#"{{"version":1,"purpose":"wispkey-device-operation-v1","grant":"{grant}","right":"{right}","job":null,"nonce":"{nonce}","issuedAt":{now},"expiresAt":{}}}"#,
        now + 15
    );
    let sig = key.signing_pair().unwrap().sign(wire.as_bytes());
    Signed::from_bytes(&[sig.as_ref(), wire.as_bytes()].concat()).unwrap()
}

#[test]
fn separate_permissions() {
    if !isolated("access::separate_permissions") {
        return;
    }
    use crate::core::relay::access::Plugin;
    let (vault, owner, _, _) = session_paired();
    vault.relay_set_critical_passphrase(None, CRITICAL).unwrap();
    vault
        .add_classified_credential(
            AddCredentialRequest::new(
                "status",
                CredentialType::BearerToken,
                "synthetic-status-marker",
            )
            .hosts(Some("api.example"))
            .project(Some("default")),
            None,
        )
        .unwrap();
    let pin = scope(&owner);
    let (_tx, s) = live(pin.clone());
    let request = enroll(
        &s,
        &vault,
        &vault,
        &[
            Right::Discover,
            Right::Request,
            Right::Use,
            Right::Replicate,
        ],
    );
    let target = "https://api.example/health";
    let rule = |rights: &[Right]| selection("status", target, rights);
    for selection in [
        selection("status", "https://wrong.example/health", &[Right::Discover]),
        rule(&[Right::Replicate]),
        crate::core::relay::access::Selection {
            project: "other".into(),
            ..rule(&[Right::Request])
        },
    ] {
        assert!(
            s.grant_device(&vault, &request, selection, CRITICAL)
                .is_err()
        );
    }
    let grant = s
        .grant_device(
            &vault,
            &request,
            rule(&[Right::Discover, Right::Use]),
            CRITICAL,
        )
        .unwrap();
    let discover = s
        .prove(&vault, &request, &grant, Right::Discover, None)
        .unwrap();
    let status = s.capabilities(&vault, &grant, &discover).unwrap();
    assert!(status.visible && status.use_allowed && status.needs_confirmation);
    assert!(!status.replication_allowed && !status.requestable);
    assert_eq!(status.ring, AccessRing::Restricted);
    assert!(s.capabilities(&vault, &grant, &discover).is_err());
    let request_proof = s
        .prove(&vault, &request, &grant, Right::Request, None)
        .unwrap();
    assert!(s.check_request(&vault, &grant, &request_proof).is_err());
    let keys = RequesterKeys::generate().unwrap();
    let public = keys.signing_public_key().unwrap();
    let plugin = || Plugin {
        client: "metadata-client",
        resource: &pin.resource,
        signing_key: &public,
        expires_at: now().timestamp() + 60,
    };
    for right in [Right::Use, Right::Replicate] {
        assert!(
            s.grant_plugin(&vault, plugin(), rule(&[right]), CRITICAL)
                .is_err()
        );
    }
    let pg = s
        .grant_plugin(
            &vault,
            plugin(),
            rule(&[Right::Discover, Right::Request]),
            CRITICAL,
        )
        .unwrap();
    let device = s
        .prove(&vault, &request, &pg, Right::Discover, None)
        .unwrap();
    assert!(s.capabilities(&vault, &pg, &device).is_err());
    assert!(
        s.capabilities(
            &vault,
            &pg,
            &plugin_proof(&RequesterKeys::generate().unwrap(), &pg, "discover")
        )
        .is_err()
    );
    let visible = s
        .capabilities(&vault, &pg, &plugin_proof(&keys, &pg, "discover"))
        .unwrap();
    assert!(
        visible.visible
            && visible.requestable
            && !visible.use_allowed
            && !visible.replication_allowed
    );
    let proof = plugin_proof(&keys, &pg, "request");
    s.check_request(&vault, &pg, &proof).unwrap();
    assert!(s.check_request(&vault, &pg, &proof).is_err());
    s.withdraw(&vault, &pg).unwrap();
    assert!(
        s.check_request(&vault, &pg, &plugin_proof(&keys, &pg, "request"))
            .is_err()
    );
    let stale = s
        .prove(&vault, &request, &grant, Right::Discover, None)
        .unwrap();
    vault
        .set_access_ring("default", "status", AccessRing::Critical, None)
        .unwrap();
    assert!(s.capabilities(&vault, &grant, &stale).is_err());
    assert!(
        s.grant_device(&vault, &request, rule(&[Right::Use]), CRITICAL)
            .is_err()
    );
    let audit: String = vault
        .db
        .query_row(
            "SELECT group_concat(target_path) FROM audit_log WHERE event_type LIKE 'Device%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(audit.contains("plugin=") && audit.contains("device=") && audit.contains("policy=3"));
    for canary in ["synthetic-status-marker", CRITICAL, &public, &grant, "wk_"] {
        assert!(
            !audit.contains(canary) && !serde_json::to_string(&status).unwrap().contains(canary)
        );
    }
}
