use chrono::{DateTime, Duration, Utc};

use super::device::{proof_message, requester_proof_message};
use super::*;
use crate::core::access_ring::AccessRing;
use crate::core::tests::test_vault;
use crate::core::{AddCredentialRequest, CredentialType, UpdateCredentialRequest, Vault};

const ACCOUNT: &str = "acct_synthetic";
const REQUEST_ID: &str = "req-synthetic-000001";

fn now() -> DateTime<Utc> {
    Utc::now()
}

fn now_ms(at: DateTime<Utc>) -> u64 {
    at.timestamp_millis() as u64
}

fn context(keys: &RequesterKeys, request_id: &str, at: DateTime<Utc>) -> RelayContext {
    RelayContext {
        account: ACCOUNT.into(),
        owner_generation: 1,
        requester_signing_key: keys.signing_public_key().unwrap(),
        client_request_id: request_id.into(),
        expires_at_ms: now_ms(at) + 5 * 60 * 1000,
    }
}

fn relay_request(credential: &str) -> RelayRequest {
    RelayRequest {
        project: "default".into(),
        credential: credential.into(),
        action: "http.request".into(),
        target: "https://api.example.test/v1".into(),
    }
}

fn add(vault: &Vault, name: &str, ring: AccessRing) {
    vault
        .add_classified_credential(
            AddCredentialRequest::new(name, CredentialType::ApiKey, "synthetic-relay-secret")
                .project(Some("default")),
            Some(ring),
        )
        .unwrap();
}

fn fixture() -> (Vault, RelayDevicePublic, RequesterKeys) {
    let vault = test_vault("synthetic-master");
    let device = vault.relay_device_ensure().unwrap();
    add(&vault, "routine-key", AccessRing::Routine);
    add(&vault, "restricted-key", AccessRing::Restricted);
    add(&vault, "critical-key", AccessRing::Critical);
    (vault, device, RequesterKeys::generate().unwrap())
}

fn open(
    vault: &Vault,
    device: &RelayDevicePublic,
    keys: &RequesterKeys,
    request_id: &str,
    credential: &str,
    at: DateTime<Utc>,
) -> OpenedRelayRequest {
    open_request(
        vault,
        device,
        keys,
        request_id,
        &relay_request(credential),
        at,
    )
}

fn open_request(
    vault: &Vault,
    device: &RelayDevicePublic,
    keys: &RequesterKeys,
    request_id: &str,
    request: &RelayRequest,
    at: DateTime<Utc>,
) -> OpenedRelayRequest {
    let context = context(keys, request_id, at);
    let sealed = keys
        .seal_request(&device.encryption_public_key, &context, request)
        .unwrap();
    vault
        .relay_open_request(&context, &sealed, now_ms(at))
        .unwrap()
}

fn rejected_reason(result: Result<impl std::fmt::Debug>) -> &'static str {
    match result.unwrap_err() {
        VaultError::AuthRejected(reason) => reason,
        other => panic!("unexpected error {other:?}"),
    }
}

#[test]
fn device_keys_are_separate_and_stable() {
    let (vault, device, _) = fixture();
    assert_ne!(device.signing_public_key, device.encryption_public_key);
    assert_eq!(decode_key32(&device.signing_public_key).unwrap().len(), 32);
    assert_eq!(vault.relay_device_ensure().unwrap(), device);
    let rotated = vault.relay_device_rotate().unwrap();
    assert_ne!(rotated, device);
    assert_eq!(vault.relay_device_public().unwrap(), Some(rotated));
    let stored: String = vault
        .db
        .query_row(
            "SELECT encrypted_value FROM relay_device_keys WHERE state='active'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!stored.contains(&device.signing_public_key));
}

#[test]
fn owner_proof_matches_cloud_message_and_verifies() {
    let (vault, device, _) = fixture();
    let body = br#"{"x":1}"#;
    let message = proof_message(
        "wispkey-owner-v1",
        "inbox",
        "POST",
        "/v1/relay/inbox",
        ACCOUNT,
        1_700_000_000_000,
        body,
    )
    .unwrap();
    let lines: Vec<&str> = message.split('\n').collect();
    assert_eq!(
        lines[..5],
        [
            "wispkey-owner-v1",
            "inbox",
            "POST /v1/relay/inbox",
            ACCOUNT,
            "1700000000000"
        ]
    );
    assert_eq!(lines[5].len(), 64);
    let signature = vault
        .relay_sign_owner_proof(
            OwnerProofAction::Inbox,
            "POST",
            "/v1/relay/inbox",
            ACCOUNT,
            1_700_000_000_000,
            body,
        )
        .unwrap();
    let public = ring::signature::UnparsedPublicKey::new(
        &ring::signature::ED25519,
        decode_key32(&device.signing_public_key).unwrap(),
    );
    let signature = decode_b64url(&signature, 64).unwrap();
    public.verify(message.as_bytes(), &signature).unwrap();
    public.verify(b"tampered", &signature).unwrap_err();
    for (method, path, account) in [
        ("post", "/v1", ACCOUNT),
        ("POST", "v1", ACCOUNT),
        ("POST", "/v1", "bad account"),
    ] {
        assert!(proof_message("v", "a", method, path, account, 1, b"").is_err());
    }
    let enrollment = uuid::Uuid::new_v4();
    let proof = |action: &str| requester_proof_message(action, "POST", "/v1", ACCOUNT, 1, b"");
    assert!(proof(&format!("dot:{enrollment}")).is_ok());
    for action in [
        "approve".to_owned(),
        format!("approve:{enrollment}"),
        "dot".to_owned(),
        "dot:".to_owned(),
        "dot:not-a-uuid".to_owned(),
        format!("dot:{}", enrollment.simple()),
        format!("dots:{enrollment}"),
    ] {
        assert!(proof(&action).is_err(), "{action}");
    }
}

#[test]
fn requester_keys_round_trip_without_debug_leak() {
    let keys = RequesterKeys::generate().unwrap();
    let restored = RequesterKeys::from_secret_bytes(&keys.to_secret_bytes()).unwrap();
    assert_eq!(
        restored.signing_public_key().unwrap(),
        keys.signing_public_key().unwrap()
    );
    assert_ne!(
        keys.signing_public_key().unwrap(),
        keys.reply_public_key().unwrap()
    );
    assert_eq!(format!("{keys:?}"), "RequesterKeys([redacted])");
    assert!(RequesterKeys::from_secret_bytes(&[0u8; 65]).is_err());
    assert!(RequesterKeys::from_secret_bytes(&[1u8; 10]).is_err());
}

#[test]
fn sealed_request_round_trips_and_binds_every_context_field() {
    let (vault, device, keys) = fixture();
    let at = now();
    let context = context(&keys, REQUEST_ID, at);
    let sealed = keys
        .seal_request(
            &device.encryption_public_key,
            &context,
            &relay_request("routine-key"),
        )
        .unwrap();
    assert!(sealed.len() <= MAX_SEALED_REQUEST_BYTES);
    assert!(!sealed.contains("routine-key"));
    let opened = vault
        .relay_open_request(&context, &sealed, now_ms(at))
        .unwrap();
    assert_eq!(opened.request(), &relay_request("routine-key"));
    assert_eq!(opened.reply_key(), keys.reply_public_key().unwrap());

    let other = RequesterKeys::generate().unwrap();
    let mut variants = Vec::new();
    let mut changed = context.clone();
    changed.account = "acct_other".into();
    variants.push(changed);
    let mut changed = context.clone();
    changed.owner_generation = 2;
    variants.push(changed);
    let mut changed = context.clone();
    changed.requester_signing_key = other.signing_public_key().unwrap();
    variants.push(changed);
    let mut changed = context.clone();
    changed.client_request_id = "req-synthetic-000002".into();
    variants.push(changed);
    let mut changed = context.clone();
    changed.expires_at_ms -= 1;
    variants.push(changed);
    for changed in variants {
        assert!(
            vault
                .relay_open_request(&changed, &sealed, now_ms(at))
                .is_err()
        );
    }
}

#[test]
fn sealed_request_rejects_expiry_size_encoding_and_wrong_device() {
    let (vault, device, keys) = fixture();
    let at = now();
    let context = context(&keys, REQUEST_ID, at);
    let sealed = keys
        .seal_request(
            &device.encryption_public_key,
            &context,
            &relay_request("routine-key"),
        )
        .unwrap();
    assert_eq!(
        rejected_reason(vault.relay_open_request(&context, &sealed, context.expires_at_ms)),
        "relay request expired"
    );
    let mut long = context.clone();
    long.expires_at_ms = now_ms(at) + MAX_REQUEST_LIFETIME_MS + 1;
    assert!(
        vault
            .relay_open_request(&long, &sealed, now_ms(at))
            .is_err()
    );
    let oversized = "A".repeat(MAX_SEALED_REQUEST_BYTES * 2);
    assert!(
        vault
            .relay_open_request(&context, &oversized, now_ms(at))
            .is_err()
    );
    let padded = format!("{sealed}=");
    assert!(
        vault
            .relay_open_request(&context, &padded, now_ms(at))
            .is_err()
    );
    let mut bytes = decode_b64url(&sealed, MAX_SEALED_REQUEST_BYTES).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    assert!(
        vault
            .relay_open_request(&context, &encode_b64url(&bytes), now_ms(at))
            .is_err()
    );
    vault.relay_device_rotate().unwrap();
    assert!(
        vault
            .relay_open_request(&context, &sealed, now_ms(at))
            .is_err()
    );
    assert!(decode_key32("AAAA").is_err());
}

#[test]
fn request_from_other_signer_is_rejected() {
    let (vault, device, keys) = fixture();
    let impostor = RequesterKeys::generate().unwrap();
    let at = now();
    let mut claimed = context(&keys, REQUEST_ID, at);
    claimed.requester_signing_key = impostor.signing_public_key().unwrap();
    let sealed = impostor
        .seal_request(
            &device.encryption_public_key,
            &claimed,
            &relay_request("routine-key"),
        )
        .unwrap();
    let honest = context(&keys, REQUEST_ID, at);
    assert!(
        vault
            .relay_open_request(&honest, &sealed, now_ms(at))
            .is_err()
    );
    let mismatch = context(&keys, REQUEST_ID, at);
    assert!(
        impostor
            .seal_request(
                &device.encryption_public_key,
                &mismatch,
                &relay_request("routine-key")
            )
            .is_err()
    );
}

const FLAG: &str = "WISPKEY_RELAY_CHILD";
const OLD: &str = "synthetic-old-master";
const NEW: &str = "synthetic-new-master";
const CRITICAL: &str = "synthetic critical passphrase";
const NEXT_CRITICAL: &str = "synthetic next critical passphrase";

/// Runs the named test in a child process with an isolated vault directory
/// and session file. Decision writes pin the current session.
fn isolated_with(name: &str, session_timeout_minutes: &str) -> bool {
    if std::env::var_os(FLAG).is_some() {
        return true;
    }
    let directory = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("core::relay::tests::{name}"),
            "--nocapture",
        ])
        .env(FLAG, "1")
        .env("WISPKEY_VAULT_PATH", directory.path())
        .env("WISPKEY_PROTECTOR", "file")
        .env("WISPKEY_SESSION_TIMEOUT", session_timeout_minutes)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

fn isolated(name: &str) -> bool {
    isolated_with(name, "30")
}

/// An unlocked session vault with one routine, restricted and critical
/// credential, and one active pairing in the `default` project.
fn session_paired() -> (Vault, RelayDevicePublic, RequesterKeys, RelayPairing) {
    Vault::init(OLD).unwrap();
    let mut vault = Vault::open().unwrap();
    vault.unlock(OLD).unwrap();
    let device = vault.relay_device_ensure().unwrap();
    add(&vault, "routine-key", AccessRing::Routine);
    add(&vault, "restricted-key", AccessRing::Restricted);
    add(&vault, "critical-key", AccessRing::Critical);
    let keys = RequesterKeys::generate().unwrap();
    let first = open(
        &vault,
        &device,
        &keys,
        "pair-request-000001",
        "routine-key",
        now(),
    );
    let pairing = vault
        .relay_pair(&first, "default", "synthetic agent")
        .unwrap();
    (vault, device, keys, pairing)
}

fn authorize(
    vault: &Vault,
    device: &RelayDevicePublic,
    keys: &RequesterKeys,
    request_id: &str,
    credential: &str,
) -> (OpenedRelayRequest, RelayDecision) {
    let at = now();
    let opened = open(vault, device, keys, request_id, credential, at);
    let decision = vault.relay_authorize(&opened, at).unwrap();
    (opened, decision)
}

fn status(vault: &Vault, opened: &OpenedRelayRequest) -> RelayRequestStatus {
    vault.relay_inspect(opened, now()).unwrap().status
}

fn decision_rows(vault: &Vault) -> Vec<(String, String, String)> {
    vault
        .db
        .prepare(
            "SELECT client_request_id, outcome, decided_at FROM relay_decisions
             ORDER BY client_request_id",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<std::result::Result<_, _>>()
        .unwrap()
}

fn update_critical(vault: &Vault, value: &str) {
    vault
        .update_credential(UpdateCredentialRequest {
            name: "critical-key",
            credential_type: CredentialType::ApiKey,
            value,
            description: None,
            hosts: None,
            tags: None,
            project: Some("default"),
        })
        .unwrap();
}

#[test]
fn result_is_sealed_to_reply_key_and_signed_by_device() {
    if !isolated("result_is_sealed_to_reply_key_and_signed_by_device") {
        return;
    }
    let (vault, device, keys, _) = session_paired();
    let at = now();
    let (opened, decision) = authorize(&vault, &device, &keys, REQUEST_ID, "routine-key");
    assert_eq!(decision.outcome, RelayOutcome::Allowed);
    assert!(
        vault
            .relay_seal_result(&opened, RelayOutcome::Denied, None, now_ms(at))
            .is_err()
    );
    assert!(
        vault
            .relay_seal_result(&opened, RelayOutcome::Denied, Some(b"x"), now_ms(at))
            .is_err()
    );
    let sealed = vault
        .relay_seal_result(&opened, RelayOutcome::Allowed, Some(b"ok"), now_ms(at))
        .unwrap();
    assert!(sealed.len() <= MAX_SEALED_RESULT_BYTES);
    let result = keys
        .open_result(&device.signing_public_key, opened.context(), &sealed)
        .unwrap();
    assert_eq!(result.outcome(), RelayOutcome::Allowed);
    assert_eq!(result.body(), Some(&b"ok"[..]));

    let other = RequesterKeys::generate().unwrap();
    let mut other_context = opened.context().clone();
    other_context.requester_signing_key = other.signing_public_key().unwrap();
    assert!(
        other
            .open_result(&device.signing_public_key, &other_context, &sealed)
            .is_err()
    );
    let mut wrong_request = opened.context().clone();
    wrong_request.client_request_id = "req-synthetic-000009".into();
    assert!(
        keys.open_result(&device.signing_public_key, &wrong_request, &sealed)
            .is_err()
    );
    let forged = RequesterKeys::generate().unwrap();
    assert!(
        keys.open_result(
            &forged.signing_public_key().unwrap(),
            opened.context(),
            &sealed
        )
        .is_err()
    );
}

#[test]
fn routine_is_allowed_only_after_pairing() {
    if !isolated("routine_is_allowed_only_after_pairing") {
        return;
    }
    let (vault, device, keys, _) = session_paired();
    let stranger = RequesterKeys::generate().unwrap();
    let (opened, decision) = authorize(&vault, &device, &stranger, REQUEST_ID, "routine-key");
    assert_eq!(
        decision,
        RelayDecision {
            outcome: RelayOutcome::Denied,
            reason: "requester not paired"
        }
    );
    assert_eq!(
        rejected_reason(vault.relay_inspect(&opened, now())),
        "relay requester not paired"
    );
    let again = open(&vault, &device, &keys, REQUEST_ID, "routine-key", now());
    assert_eq!(
        rejected_reason(vault.relay_pair(&again, "default", "again")),
        "relay requester already paired"
    );
    let (_, decision) = authorize(&vault, &device, &keys, REQUEST_ID, "routine-key");
    assert_eq!(decision.reason, "noncritical");
    let (missing, decision) = authorize(
        &vault,
        &device,
        &keys,
        "req-synthetic-000002",
        "missing-key",
    );
    assert_eq!(decision.reason, "credential unavailable");
    assert_eq!(
        rejected_reason(vault.relay_inspect(&missing, now())),
        "credential unavailable"
    );
}

#[test]
fn replayed_and_expired_requests_are_rejected() {
    if !isolated("replayed_and_expired_requests_are_rejected") {
        return;
    }
    let (vault, device, keys, _) = session_paired();
    let at = now();
    let (opened, _) = authorize(&vault, &device, &keys, REQUEST_ID, "routine-key");
    assert_eq!(
        rejected_reason(vault.relay_authorize(&opened, at)),
        "relay request replayed"
    );
    let other_fields = open(&vault, &device, &keys, REQUEST_ID, "restricted-key", at);
    assert_eq!(
        rejected_reason(vault.relay_authorize(&other_fields, at)),
        "relay request replayed"
    );
    assert_eq!(
        rejected_reason(vault.relay_inspect(&other_fields, at)),
        "relay request replayed"
    );

    let (pending, decision) = authorize(
        &vault,
        &device,
        &keys,
        "req-synthetic-000002",
        "critical-key",
    );
    assert_eq!(decision.outcome, RelayOutcome::NeedsApproval);
    let late = at + Duration::minutes(6);
    assert_eq!(
        vault.relay_authorize(&pending, late).unwrap().reason,
        "request expired"
    );
    assert_eq!(
        vault.relay_inspect(&pending, late).unwrap().status,
        RelayRequestStatus::Expired
    );
    assert_eq!(
        rejected_reason(vault.relay_resolve(
            &pending,
            RelayResolution::AllowCritical {
                passphrase: CRITICAL
            },
            late
        )),
        "relay request expired"
    );
    assert_eq!(status(&vault, &pending), RelayRequestStatus::Pending);
}

#[test]
fn locked_and_revoked_requests_are_denied() {
    if !isolated("locked_and_revoked_requests_are_denied") {
        return;
    }
    let (mut vault, device, keys, pairing) = session_paired();
    vault.relay_set_critical_passphrase(None, CRITICAL).unwrap();
    let at = now();
    let (pending, _) = authorize(&vault, &device, &keys, REQUEST_ID, "critical-key");
    vault.relay_revoke_pairing(&pairing.id).unwrap();
    assert!(!vault.relay_pairings().unwrap()[0].active);
    let opened = open(
        &vault,
        &device,
        &keys,
        "req-synthetic-000002",
        "routine-key",
        at,
    );
    assert_eq!(
        vault.relay_authorize(&opened, at).unwrap().reason,
        "requester not paired"
    );
    assert_eq!(
        rejected_reason(vault.relay_resolve(
            &pending,
            RelayResolution::AllowCritical {
                passphrase: CRITICAL
            },
            at
        )),
        "relay requester not paired"
    );
    vault.master_key = None;
    assert!(vault.relay_authorize(&opened, at).is_err());
    assert!(vault.relay_inspect(&opened, at).is_err());
    assert!(
        vault
            .relay_resolve(&pending, RelayResolution::Deny, at)
            .is_err()
    );
    assert!(vault.relay_device_public().is_err());
}

#[test]
fn critical_allow_once_binds_only_the_opened_request() {
    if !isolated("critical_allow_once_binds_only_the_opened_request") {
        return;
    }
    let (vault, device, keys, pairing) = session_paired();
    vault.relay_set_critical_passphrase(None, CRITICAL).unwrap();
    let (first, decision) = authorize(&vault, &device, &keys, REQUEST_ID, "critical-key");
    assert_eq!(
        decision,
        RelayDecision {
            outcome: RelayOutcome::NeedsApproval,
            reason: "critical needs passphrase"
        }
    );
    // A pending request can be authorized again while it waits.
    assert_eq!(
        vault.relay_authorize(&first, now()).unwrap().outcome,
        RelayOutcome::NeedsApproval
    );
    let (second, _) = authorize(
        &vault,
        &device,
        &keys,
        "req-synthetic-000002",
        "critical-key",
    );

    let before = decision_rows(&vault);
    let view = vault.relay_inspect(&first, now()).unwrap();
    assert_eq!(decision_rows(&vault), before);
    assert_eq!(view.status, RelayRequestStatus::Pending);
    assert_eq!(view.ring, AccessRing::Critical);
    assert_eq!(view.pairing_id, pairing.id);
    assert_eq!(view.pairing_label, "synthetic agent");
    assert_eq!(view.project, "default");
    assert_eq!(view.credential, "critical-key");
    assert_eq!(view.client_request_id, REQUEST_ID);
    assert_eq!(view.requester_signing_key, pairing.requester_signing_key);

    let unopened = open(
        &vault,
        &device,
        &keys,
        "req-synthetic-000003",
        "critical-key",
        now(),
    );
    assert_eq!(status(&vault, &unopened), RelayRequestStatus::Undecided);
    assert_eq!(
        rejected_reason(vault.relay_resolve(
            &unopened,
            RelayResolution::AllowCritical {
                passphrase: CRITICAL
            },
            now()
        )),
        "relay request not pending"
    );

    let allowed = vault
        .relay_resolve(
            &first,
            RelayResolution::AllowCritical {
                passphrase: CRITICAL,
            },
            now(),
        )
        .unwrap();
    assert_eq!(allowed.reason, "critical passphrase verified");
    vault
        .relay_seal_result(&first, RelayOutcome::Allowed, Some(b"ok"), now_ms(now()))
        .unwrap();
    assert_eq!(status(&vault, &first), RelayRequestStatus::Allowed);
    // The same scope under another request id is not approved.
    assert_eq!(status(&vault, &second), RelayRequestStatus::Pending);
    assert_eq!(
        vault.relay_authorize(&second, now()).unwrap().outcome,
        RelayOutcome::NeedsApproval
    );
    for resolution in [
        RelayResolution::AllowCritical {
            passphrase: CRITICAL,
        },
        RelayResolution::Deny,
    ] {
        assert_eq!(
            rejected_reason(vault.relay_resolve(&first, resolution, now())),
            "relay request replayed"
        );
    }
    assert_eq!(
        rejected_reason(vault.relay_authorize(&first, now())),
        "relay request replayed"
    );

    let denied = vault
        .relay_resolve(&second, RelayResolution::Deny, now())
        .unwrap();
    assert_eq!(denied.reason, "owner denied");
    assert_eq!(status(&vault, &second), RelayRequestStatus::Denied);
    vault
        .relay_seal_result(&second, RelayOutcome::Denied, None, now_ms(now()))
        .unwrap();
    assert_eq!(
        rejected_reason(vault.relay_resolve(
            &second,
            RelayResolution::AllowCritical {
                passphrase: CRITICAL
            },
            now()
        )),
        "relay request replayed"
    );
}

#[test]
fn restricted_requests_finalize_without_manual_or_daily_approval() {
    if !isolated("restricted_requests_finalize_without_manual_or_daily_approval") {
        return;
    }
    let (vault, device, keys, _) = session_paired();
    for request_id in [REQUEST_ID, "req-synthetic-000002"] {
        let (request, decision) = authorize(&vault, &device, &keys, request_id, "restricted-key");
        assert_eq!(decision.outcome, RelayOutcome::Allowed);
        assert_eq!(decision.reason, "noncritical");
        assert_eq!(status(&vault, &request), RelayRequestStatus::Allowed);
    }
}

#[test]
fn prune_removes_stale_decision_metadata_only() {
    if !isolated("prune_removes_stale_decision_metadata_only") {
        return;
    }
    let (vault, device, keys, _) = session_paired();
    let issued = now() - Duration::hours(2);
    let stale = open(&vault, &device, &keys, REQUEST_ID, "restricted-key", issued);
    vault.relay_authorize(&stale, issued).unwrap();
    let (live, _) = authorize(
        &vault,
        &device,
        &keys,
        "req-synthetic-000002",
        "restricted-key",
    );
    let credentials_before = vault.list_credentials().unwrap().len();
    assert_eq!(vault.relay_prune_stale(now()).unwrap(), 1);
    assert_eq!(decision_rows(&vault).len(), 1);
    assert_eq!(status(&vault, &live), RelayRequestStatus::Allowed);
    assert_eq!(vault.list_credentials().unwrap().len(), credentials_before);
    assert!(vault.relay_pairings().unwrap()[0].active);
    assert_eq!(vault.relay_device_public().unwrap(), Some(device));
}

#[test]
fn daily_relay_approval_covers_paired_requests_and_expires() {
    if !isolated_with(
        "daily_relay_approval_covers_paired_requests_and_expires",
        "0",
    ) {
        return;
    }
    let (vault, device, keys, _) = session_paired();
    vault.relay_set_critical_passphrase(None, CRITICAL).unwrap();
    let mut critical_http = relay_request("critical-http");
    critical_http.action = "http.get".into();
    vault
        .add_classified_credential(
            AddCredentialRequest::new(
                &critical_http.credential,
                CredentialType::BearerToken,
                "synthetic-critical-http-secret",
            )
            .hosts(Some("api.example.test"))
            .project(Some("default")),
            Some(AccessRing::Critical),
        )
        .unwrap();
    let critical = open_request(&vault, &device, &keys, REQUEST_ID, &critical_http, now());
    vault.relay_authorize(&critical, now()).unwrap();
    let (next_critical, _) = authorize(
        &vault,
        &device,
        &keys,
        "req-daily-critical-next",
        "critical-key",
    );
    let (changed, _) = authorize(&vault, &device, &keys, "req-daily-changed", "critical-key");
    let (changed_without_day, _) = authorize(
        &vault,
        &device,
        &keys,
        "req-daily-changed-inactive",
        "critical-key",
    );
    let at = now();
    let ledger = RelayDeliveryLedger::new(at);
    assert!(matches!(
        vault.relay_resolve_for_day(&critical, "wrong passphrase", at),
        Err(VaultError::AuthRejected(
            "relay critical passphrase rejected"
        ))
    ));
    let day = vault
        .relay_resolve_for_day(&critical, CRITICAL, at)
        .unwrap();
    let daily_start_events: u32 = vault
        .db
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE event_type='RelayDailyApprovalStarted'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(daily_start_events, 1);
    assert_eq!(
        rejected_reason(vault.relay_prepare_http(&critical, &ledger, |_| Ok(()), at)),
        "daily relay approval ended"
    );
    assert!(
        vault
            .relay_prepare_http_with_day(&critical, &ledger, |_| Ok(()), at, Some(&day), None)
            .is_ok()
    );
    assert_eq!(
        vault
            .relay_authorize_with_day(&next_critical, at, Some(&day))
            .unwrap()
            .outcome,
        RelayOutcome::Allowed
    );
    update_critical(&vault, "changed synthetic credential");
    assert_eq!(
        vault
            .relay_authorize(&changed_without_day, at)
            .unwrap()
            .reason,
        "relay credential changed"
    );
    assert!(
        vault
            .relay_resolve(
                &changed_without_day,
                RelayResolution::AllowCritical {
                    passphrase: CRITICAL
                },
                at
            )
            .is_err()
    );
    assert_eq!(
        vault
            .relay_authorize_with_day(&changed, at, Some(&day))
            .unwrap()
            .reason,
        "relay credential changed"
    );

    let other = RequesterKeys::generate().unwrap();
    let unpaired = open(
        &vault,
        &device,
        &other,
        "req-daily-unpaired",
        "critical-key",
        at,
    );
    assert_eq!(
        vault
            .relay_authorize_with_day(&unpaired, at, Some(&day))
            .unwrap()
            .reason,
        "requester not paired"
    );
    let pairing = open(
        &vault,
        &device,
        &other,
        "pair-daily-second",
        "routine-key",
        at,
    );
    let second_pairing = vault
        .relay_pair(&pairing, "default", "second synthetic agent")
        .unwrap();
    let another = open(
        &vault,
        &device,
        &other,
        "req-daily-another",
        "critical-key",
        at,
    );
    assert_eq!(
        vault
            .relay_authorize_with_day(&another, at, Some(&day))
            .unwrap()
            .reason,
        "daily relay approval"
    );
    assert_eq!(
        rejected_reason(vault.relay_authorize_with_day(&another, at, Some(&day))),
        "relay request replayed"
    );
    vault.relay_revoke_pairing(&second_pairing.id).unwrap();
    let revoked = open(
        &vault,
        &device,
        &other,
        "req-daily-revoked",
        "critical-key",
        at,
    );
    assert_eq!(
        vault
            .relay_authorize_with_day(&revoked, at, Some(&day))
            .unwrap()
            .reason,
        "requester not paired"
    );
    let expires_at = at + Duration::hours(24);
    assert_eq!(day.effective_deadline(None), expires_at);
    let queued_at = expires_at - Duration::seconds(1);
    let queued = open_request(
        &vault,
        &device,
        &keys,
        "req-daily-queued",
        &critical_http,
        queued_at,
    );
    assert_eq!(
        vault
            .relay_authorize_with_day(&queued, queued_at, Some(&day))
            .unwrap()
            .outcome,
        RelayOutcome::Allowed
    );
    assert_eq!(
        rejected_reason(vault.relay_prepare_http_with_day(
            &queued,
            &ledger,
            |_| Ok(()),
            expires_at,
            Some(&day),
            None
        )),
        "daily relay approval ended"
    );
    let expired = open(
        &vault,
        &device,
        &keys,
        "req-daily-expired",
        "critical-key",
        expires_at,
    );
    assert_eq!(
        vault
            .relay_authorize_with_day(&expired, expires_at, Some(&day))
            .unwrap()
            .outcome,
        RelayOutcome::NeedsApproval
    );
    vault
        .relay_set_critical_passphrase(Some(CRITICAL), NEXT_CRITICAL)
        .unwrap();
    let rotated = open(
        &vault,
        &device,
        &keys,
        "req-daily-rotated",
        "critical-key",
        at,
    );
    assert_eq!(
        vault
            .relay_authorize_with_day(&rotated, at, Some(&day))
            .unwrap()
            .outcome,
        RelayOutcome::NeedsApproval
    );
    let fresh_day = vault
        .relay_resolve_for_day(&rotated, NEXT_CRITICAL, now())
        .unwrap();
    assert_eq!(
        rejected_reason(vault.relay_prepare_http_with_day(
            &queued,
            &ledger,
            |_| Ok(()),
            queued_at,
            Some(&day),
            None
        )),
        "daily relay approval ended"
    );
    assert_eq!(
        rejected_reason(vault.relay_prepare_http_with_day(
            &queued,
            &ledger,
            |_| Ok(()),
            queued_at,
            Some(&fresh_day),
            None
        )),
        "relay credential changed"
    );
    Vault::lock_session().unwrap();
    let mut reopened_vault = Vault::open().unwrap();
    reopened_vault.unlock(OLD).unwrap();
    let at = now();
    let reopened = open(
        &reopened_vault,
        &device,
        &keys,
        "req-daily-reopened",
        "critical-key",
        at,
    );
    assert_eq!(
        reopened_vault
            .relay_authorize_with_day(&reopened, at, Some(&fresh_day))
            .unwrap()
            .outcome,
        RelayOutcome::NeedsApproval
    );
}

#[test]
fn critical_passphrase_is_checked_each_time_and_survives_rotation() {
    if !isolated("critical_passphrase_is_checked_each_time_and_survives_rotation") {
        return;
    }
    let (vault, device, keys, _) = session_paired();
    let (first, decision) = authorize(&vault, &device, &keys, REQUEST_ID, "critical-key");
    assert_eq!(
        decision,
        RelayDecision {
            outcome: RelayOutcome::NeedsApproval,
            reason: "critical needs passphrase"
        }
    );
    let correct = RelayResolution::AllowCritical {
        passphrase: CRITICAL,
    };
    assert_eq!(
        rejected_reason(vault.relay_resolve(&first, correct, now())),
        "relay critical passphrase not enrolled"
    );
    assert_eq!(
        rejected_reason(vault.relay_set_critical_passphrase(None, "short")),
        "relay critical passphrase invalid"
    );
    assert_eq!(
        rejected_reason(vault.relay_set_critical_passphrase(None, OLD)),
        "relay critical passphrase matches master password"
    );
    assert_eq!(
        rejected_reason(vault.relay_set_critical_passphrase(Some(CRITICAL), CRITICAL)),
        "relay critical passphrase not enrolled"
    );
    vault.relay_set_critical_passphrase(None, CRITICAL).unwrap();
    assert_eq!(
        rejected_reason(vault.relay_set_critical_passphrase(None, NEXT_CRITICAL)),
        "relay critical passphrase change needs current phrase"
    );
    assert_eq!(
        rejected_reason(
            vault.relay_set_critical_passphrase(Some("synthetic wrong phrase"), NEXT_CRITICAL)
        ),
        "relay critical passphrase rejected"
    );

    let wrong = RelayResolution::AllowCritical {
        passphrase: "synthetic wrong phrase",
    };
    assert_eq!(
        rejected_reason(vault.relay_resolve(&first, wrong, now())),
        "relay critical passphrase rejected"
    );
    assert_eq!(status(&vault, &first), RelayRequestStatus::Pending);
    assert_eq!(
        vault.relay_resolve(&first, correct, now()).unwrap().reason,
        "critical passphrase verified"
    );
    let (second, decision) = authorize(
        &vault,
        &device,
        &keys,
        "req-synthetic-000002",
        "critical-key",
    );
    assert_eq!(decision.outcome, RelayOutcome::NeedsApproval);
    assert_eq!(
        vault
            .relay_resolve(&second, correct, now())
            .unwrap()
            .outcome,
        RelayOutcome::Allowed
    );
    drop(vault);

    Vault::change_master_password(OLD, NEW, NEW).unwrap();
    let vault = Vault::open_with_session().unwrap();
    assert_eq!(vault.relay_device_public().unwrap(), Some(device.clone()));
    let (after, _) = authorize(
        &vault,
        &device,
        &keys,
        "req-synthetic-000003",
        "critical-key",
    );
    assert_eq!(
        vault.relay_resolve(&after, correct, now()).unwrap().outcome,
        RelayOutcome::Allowed
    );
    vault
        .relay_set_critical_passphrase(Some(CRITICAL), NEXT_CRITICAL)
        .unwrap();
    let (next, _) = authorize(
        &vault,
        &device,
        &keys,
        "req-synthetic-000004",
        "critical-key",
    );
    assert_eq!(
        rejected_reason(vault.relay_resolve(&next, correct, now())),
        "relay critical passphrase rejected"
    );
}

#[test]
fn critical_enrollment_works_in_no_expiry_session() {
    if !isolated_with("critical_enrollment_works_in_no_expiry_session", "0") {
        return;
    }
    let (vault, device, keys, _) = session_paired();
    assert_eq!(
        rejected_reason(vault.relay_set_critical_passphrase(None, OLD)),
        "relay critical passphrase matches master password"
    );
    vault.relay_set_critical_passphrase(None, CRITICAL).unwrap();
    let (pending, _) = authorize(&vault, &device, &keys, REQUEST_ID, "critical-key");
    let resolution = RelayResolution::AllowCritical {
        passphrase: CRITICAL,
    };
    assert_eq!(
        vault
            .relay_resolve(&pending, resolution, now())
            .unwrap()
            .outcome,
        RelayOutcome::Allowed
    );
}

mod http {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::core::auth::{AuthRegistration, ProviderExpiry};
    use crate::policy::{Policy, PolicyConfig, PolicyEngine};
    use crate::proxy::relay::{
        RelayHttpReport, check_relay_destination, prepare_relay_http, relay_http_client_builder,
        send_relay_http,
    };

    const HOST: &str = "api.example";
    const SECRET: &str = "synthetic-bearer-secret";
    const SEND_LIMIT: std::time::Duration = std::time::Duration::from_secs(60);

    /// Local HTTPS upstream that records each request head.
    struct Upstream {
        port: u16,
        client: reqwest::Client,
        seen: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
    }

    impl Upstream {
        fn start() -> Self {
            use rustls::pki_types::PrivatePkcs8KeyDer;
            let _ = rustls::crypto::ring::default_provider().install_default();
            let cert = rcgen::generate_simple_self_signed(vec![HOST.into()]).unwrap();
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
            let address = listener.local_addr().unwrap();
            let client = relay_http_client_builder()
                .add_root_certificate(reqwest::Certificate::from_der(cert.cert.der()).unwrap())
                .resolve(HOST, address)
                .build()
                .unwrap();
            let seen: Arc<Mutex<Vec<String>>> = Arc::default();
            let stop = Arc::new(AtomicBool::new(false));
            let (log, done) = (Arc::clone(&seen), Arc::clone(&stop));
            std::thread::spawn(move || {
                while !done.load(Ordering::Relaxed) {
                    let Ok((stream, _)) = listener.accept() else {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        continue;
                    };
                    stream.set_nonblocking(false).unwrap();
                    let mut stream = rustls::StreamOwned::new(
                        rustls::ServerConnection::new(tls.clone()).unwrap(),
                        stream,
                    );
                    let mut head = Vec::new();
                    let mut chunk = [0; 4096];
                    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                        match stream.read(&mut chunk) {
                            Ok(read) if read > 0 => head.extend_from_slice(&chunk[..read]),
                            _ => break,
                        }
                    }
                    if head.starts_with(b"PUT ") {
                        // Reads the whole body declared by content-length.
                        let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
                        let start = text.find("\r\n\r\n").unwrap() + 4;
                        let length: usize = text
                            .split("\r\n")
                            .find_map(|line| line.strip_prefix("content-length: "))
                            .and_then(|value| value.trim().parse().ok())
                            .unwrap_or(0);
                        while head.len() < start + length {
                            match stream.read(&mut chunk) {
                                Ok(read) if read > 0 => head.extend_from_slice(&chunk[..read]),
                                _ => break,
                            }
                        }
                    }
                    if head.starts_with(b"POST ") {
                        while !head.ends_with(br#"{"enabled":true}"#) {
                            match stream.read(&mut chunk) {
                                Ok(read) if read > 0 => head.extend_from_slice(&chunk[..read]),
                                _ => break,
                            }
                        }
                    }
                    log.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&head).to_ascii_lowercase());
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 X\r\ncontent-length: 30\r\nconnection: close\r\n\r\n{\"a/b~c.d\":true,\"private\":123}",
                    );
                    stream.conn.send_close_notify();
                    let _ = stream.flush();
                }
            });
            Self {
                port: address.port(),
                client,
                seen,
                stop,
            }
        }
    }

    impl Drop for Upstream {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
        }
    }

    fn add_bearer(vault: &Vault, name: &str, hosts: Option<&str>) {
        vault
            .add_classified_credential(
                AddCredentialRequest::new(name, CredentialType::BearerToken, SECRET)
                    .hosts(hosts)
                    .project(Some("default")),
                Some(AccessRing::Routine),
            )
            .unwrap();
    }

    fn open_http(
        vault: &Vault,
        device: &RelayDevicePublic,
        keys: &RequesterKeys,
        request_id: &str,
        request: RelayRequest,
    ) -> OpenedRelayRequest {
        open_request(vault, device, keys, request_id, &request, now())
    }

    fn http_request(credential: &str, action: &str, target: &str) -> RelayRequest {
        RelayRequest {
            project: "default".into(),
            credential: credential.into(),
            action: action.into(),
            target: target.into(),
        }
    }

    fn allowed(vault: &Vault, opened: &OpenedRelayRequest) {
        assert_eq!(
            vault.relay_authorize(opened, now()).unwrap().outcome,
            RelayOutcome::Allowed
        );
    }

    fn refusal(
        vault: &Vault,
        ledger: &RelayDeliveryLedger,
        policy: &PolicyEngine,
        opened: &OpenedRelayRequest,
    ) -> &'static str {
        match prepare_relay_http(vault, ledger, policy, opened, now(), None, None) {
            Err(RelayHttpReport::Refused { reason }) => reason,
            other => panic!("expected refusal, got {other:?}"),
        }
    }

    fn ledger() -> RelayDeliveryLedger {
        RelayDeliveryLedger::new(now() - Duration::seconds(1))
    }

    fn no_policy() -> PolicyEngine {
        PolicyEngine::from_config(PolicyConfig { policy: Vec::new() })
    }

    fn policy(agent: Option<&str>, allowed_hosts: &[&str], deny: bool) -> PolicyEngine {
        PolicyEngine::from_config(PolicyConfig {
            policy: vec![Policy {
                name: "synthetic".into(),
                agent: agent.map(Into::into),
                credential: Some("api-bearer".into()),
                allowed_hosts: allowed_hosts.iter().map(|host| (*host).into()).collect(),
                denied_hosts: Vec::new(),
                allowed_methods: Vec::new(),
                denied_paths: Vec::new(),
                allowed_paths: Vec::new(),
                rate_limit: None,
                time_window: None,
                deny,
            }],
        })
    }

    #[test]
    fn relay_upload_sends_the_reviewed_body_once() {
        if !isolated("http::relay_upload_sends_the_reviewed_body_once") {
            return;
        }
        let upstream = Upstream::start();
        let (vault, device, keys, _) = session_paired();
        add_bearer(&vault, "api-bearer", Some(HOST));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // 7000 bytes fit inline only because the body is raw, not base64, in the envelope.
        for (round, size) in [(1usize, 7000usize), (2, (1 << 20) + 5)] {
            let ledger = ledger();
            let plain: Vec<u8> = (0..size).map(|i| b'a' + (i % 26) as u8).collect();
            let meta = UploadMeta::for_body("application/zip", &plain);
            let target = serde_json::to_string(&ApiTarget {
                url: format!("https://{HOST}:{}/artifacts", upstream.port),
                json: None,
                upload: Some(meta.clone()),
                select: None,
            })
            .unwrap();
            let request = http_request("api-bearer", "api.put", &target);
            request.validate_delivery_input().unwrap();
            let id = format!("req-synthetic-upload-{round}");
            let context = context(&keys, &id, now());
            let (source, chunks) = if round == 1 {
                (UploadSource::inline(&plain), Vec::new())
            } else {
                seal_chunks(&plain).unwrap()
            };
            let mut wrong = request.clone();
            wrong.target = target.replace(&meta.sha256, &"0".repeat(64));
            assert!(
                keys.seal_upload_request(
                    &device.encryption_public_key,
                    &context,
                    &wrong,
                    UploadSource::inline(&plain)
                )
                .is_err()
            );
            assert!(
                keys.seal_request(&device.encryption_public_key, &context, &request)
                    .is_err()
            );
            let sealed = keys
                .seal_upload_request(&device.encryption_public_key, &context, &request, source)
                .unwrap();
            let opened = vault
                .relay_open_request(&context, &sealed, now_ms(now()))
                .unwrap();
            assert_eq!(opened.upload().unwrap().chunks().is_none(), round == 1);
            assert_eq!(
                vault.relay_authorize(&opened, now()).unwrap().outcome,
                RelayOutcome::NeedsApproval
            );
            vault
                .relay_resolve(&opened, RelayResolution::AllowOperation, now())
                .unwrap();
            let body = opened.upload().unwrap().body(&meta, &chunks).unwrap();
            let prepare = |body| {
                prepare_relay_http(&vault, &ledger, &no_policy(), &opened, now(), None, body)
            };
            let mut altered = body.clone();
            altered[0] ^= 1;
            assert!(prepare(None).is_err());
            assert!(prepare(Some(altered)).is_err());
            let prepared = prepare(Some(body)).unwrap();
            assert!(prepare(Some(zeroize::Zeroizing::new(plain.clone()))).is_err());
            assert_eq!(
                runtime.block_on(send_relay_http(prepared, &upstream.client, SEND_LIMIT)),
                RelayHttpReport::Delivered { status: 200 }
            );
            let seen = upstream.seen.lock().unwrap();
            let last = seen.last().unwrap();
            assert_eq!(seen.len(), round);
            assert!(last.starts_with("put /artifacts http/1.1"));
            assert!(last.contains("content-type: application/zip\r\n"));
            assert!(last.contains(&format!("content-length: {size}\r\n")));
            assert!(last.contains(&format!("authorization: bearer {SECRET}")));
            assert!(last.ends_with(std::str::from_utf8(&plain).unwrap()));
        }
    }

    #[test]
    fn relay_api_requires_one_exact_owner_decision() {
        if !isolated("http::relay_api_requires_one_exact_owner_decision") {
            return;
        }
        let upstream = Upstream::start();
        let (vault, device, keys, _) = session_paired();
        add_bearer(&vault, "api-bearer", Some(HOST));
        let ledger = ledger();
        let target = format!(
            r#"{{"url":"https://{HOST}:{}/items","json":{{"enabled":true}},"select":"/a~1b~0c.d"}}"#,
            upstream.port
        );
        let request = http_request("api-bearer", "api.post", &target);
        request.validate_delivery_input().unwrap();
        let opened = open_http(&vault, &device, &keys, REQUEST_ID, request.clone());
        assert_eq!(
            vault.relay_authorize(&opened, now()).unwrap().outcome,
            RelayOutcome::NeedsApproval
        );
        assert_eq!(
            refusal(&vault, &ledger, &no_policy(), &opened),
            "relay decision unavailable"
        );
        vault
            .relay_resolve(&opened, RelayResolution::AllowOperation, now())
            .unwrap();
        for changed in [
            target.replace("true", "false"),
            target.replace("/a~1b~0c.d", "/private"),
        ] {
            let mut request = request.clone();
            request.target = changed;
            let sealed = keys
                .seal_request(&device.encryption_public_key, opened.context(), &request)
                .unwrap();
            let altered = vault
                .relay_open_request(opened.context(), &sealed, now_ms(now()))
                .unwrap();
            assert!(
                prepare_relay_http(&vault, &ledger, &no_policy(), &altered, now(), None, None)
                    .is_err()
            );
        }
        let prepared =
            prepare_relay_http(&vault, &ledger, &no_policy(), &opened, now(), None, None).unwrap();
        assert!(
            prepare_relay_http(&vault, &ledger, &no_policy(), &opened, now(), None, None).is_err()
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let body = runtime
            .block_on(send_relay_http(prepared, &upstream.client, SEND_LIMIT))
            .to_body();
        assert_eq!(
            RelayHttpReport::delivered(&body, true),
            Some((200, Some(serde_json::json!(true))))
        );
        assert!(RelayHttpReport::delivered(&body, false).is_none());
        assert!(!String::from_utf8_lossy(&body).contains("private"));
        let seen = upstream.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].starts_with("post /items http/1.1"));
        assert!(seen[0].ends_with(r#"{"enabled":true}"#));
        assert!(seen[0].contains(&format!("authorization: bearer {SECRET}")));
    }

    #[test]
    fn relay_http_delivers_once_to_the_approved_destination() {
        if !isolated("http::relay_http_delivers_once_to_the_approved_destination") {
            return;
        }
        let upstream = Upstream::start();
        let (vault, device, keys, _) = session_paired();
        add_bearer(&vault, "api-bearer", Some(HOST));
        vault
            .set_access_ring("default", "api-bearer", AccessRing::Critical, None)
            .unwrap();
        let passphrase = "synthetic critical approval";
        vault
            .relay_set_critical_passphrase(None, passphrase)
            .unwrap();
        let ledger = ledger();
        let target = format!("https://{HOST}:{}/v1/items?page=2", upstream.port);
        vault
            .register_auth(
                "default",
                "api-bearer",
                AuthRegistration {
                    provider: "synthetic".into(),
                    account: "synthetic-owner".into(),
                    origins: vec![format!("https://{HOST}:{}", upstream.port)],
                    provider_expiry: ProviderExpiry::NonExpiring,
                    use_until: Some(now() + Duration::minutes(10)),
                },
            )
            .unwrap();
        let request = http_request("api-bearer", "http.get", &target);
        let opened = open_http(&vault, &device, &keys, REQUEST_ID, request);
        assert_eq!(
            vault.relay_authorize(&opened, now()).unwrap().outcome,
            RelayOutcome::NeedsApproval
        );
        assert_eq!(
            refusal(&vault, &ledger, &no_policy(), &opened),
            "relay decision unavailable"
        );
        vault
            .relay_resolve(
                &opened,
                RelayResolution::AllowCritical { passphrase },
                now(),
            )
            .unwrap();

        let prepared =
            prepare_relay_http(&vault, &ledger, &no_policy(), &opened, now(), None, None).unwrap();
        assert!(!format!("{prepared:?}").contains(SECRET));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let report = runtime.block_on(send_relay_http(prepared, &upstream.client, SEND_LIMIT));
        assert_eq!(report, RelayHttpReport::Delivered { status: 200 });
        let seen = upstream.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].starts_with("get /v1/items?page=2 http/1.1"));
        assert!(seen[0].contains(&format!("authorization: bearer {SECRET}")));

        let body = report.to_body();
        assert_eq!(body, br#"{"outcome":"delivered","status":200}"#);
        let sealed = vault
            .relay_seal_result(&opened, RelayOutcome::Allowed, Some(&body), now_ms(now()))
            .unwrap();
        let result = keys
            .open_result(&device.signing_public_key, opened.context(), &sealed)
            .unwrap();
        assert_eq!(result.body(), Some(&body[..]));

        assert_eq!(
            refusal(&vault, &ledger, &no_policy(), &opened),
            "relay request already delivered"
        );
        let restarted = RelayDeliveryLedger::new(now() + Duration::milliseconds(1));
        assert_eq!(
            refusal(&vault, &restarted, &no_policy(), &opened),
            "relay request already delivered"
        );
        assert_eq!(upstream.seen.lock().unwrap().len(), 1);
        let outside_origin = open_http(
            &vault,
            &device,
            &keys,
            "req-synthetic-origin-mismatch",
            http_request(
                "api-bearer",
                "http.get",
                &format!("https://{HOST}/v1/items"),
            ),
        );
        vault.relay_authorize(&outside_origin, now()).unwrap();
        vault
            .relay_resolve(
                &outside_origin,
                RelayResolution::AllowCritical { passphrase },
                now(),
            )
            .unwrap();
        assert_eq!(
            refusal(&vault, &ledger, &no_policy(), &outside_origin),
            "auth origin denied"
        );
        let released: i64 = vault
            .db
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE event_type='RelayCredentialReleased'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(released, 1);
    }

    #[test]
    fn relay_http_refuses_changed_scope_and_state() {
        if !isolated("http::relay_http_refuses_changed_scope_and_state") {
            return;
        }
        let (mut vault, device, keys, pairing) = session_paired();
        add_bearer(&vault, "api-bearer", Some(HOST));
        add_bearer(&vault, "open-bearer", None);
        let ledger = ledger();
        let policy = no_policy();
        let target = format!("https://{HOST}/v1");
        let mut sequence = 0;
        let mut next = |vault: &Vault, credential: &str, action: &str, target: &str| {
            sequence += 1;
            let id = format!("req-synthetic-http-{sequence:02}");
            let request = http_request(credential, action, target);
            open_http(vault, &device, &keys, &id, request)
        };

        for (action, target, reason) in [
            ("http.post", target.as_str(), "relay action unsupported"),
            ("http.request", target.as_str(), "relay action unsupported"),
            ("http.get", "http://api.example/v1", "relay target invalid"),
            ("http.get", "https://API.example/v1", "relay target invalid"),
            ("http.get", "https://127.0.0.1/v1", "relay target invalid"),
            (
                "http.get",
                "https://user@api.example/v1",
                "relay target invalid",
            ),
            (
                "http.get",
                "https://api.example/v1#x",
                "relay target invalid",
            ),
        ] {
            let opened = next(&vault, "api-bearer", action, target);
            assert_eq!(
                refusal(&vault, &ledger, &policy, &opened),
                reason,
                "{target}"
            );
        }

        let undecided = next(&vault, "api-bearer", "http.get", &target);
        assert_eq!(
            refusal(&vault, &ledger, &policy, &undecided),
            "relay decision unavailable"
        );
        let unsupported = next(&vault, "routine-key", "http.get", &target);
        allowed(&vault, &unsupported);
        assert_eq!(
            refusal(&vault, &ledger, &policy, &unsupported),
            "relay credential type unsupported"
        );
        let critical = next(&vault, "critical-key", "http.get", &target);
        vault.relay_authorize(&critical, now()).unwrap();
        assert_eq!(
            refusal(&vault, &ledger, &policy, &critical),
            "relay decision unavailable"
        );
        let unrestricted = next(&vault, "open-bearer", "http.get", &target);
        allowed(&vault, &unrestricted);
        assert_eq!(
            refusal(&vault, &ledger, &policy, &unrestricted),
            "relay credential host restriction missing"
        );
        let elsewhere = next(&vault, "api-bearer", "http.get", "https://other.example/v1");
        allowed(&vault, &elsewhere);
        assert_eq!(
            refusal(&vault, &ledger, &policy, &elsewhere),
            "relay target host not allowed"
        );
        let before_start = next(&vault, "api-bearer", "http.get", &target);
        allowed(&vault, &before_start);
        let late_ledger = RelayDeliveryLedger::new(now() + Duration::milliseconds(1));
        assert_eq!(
            refusal(&vault, &late_ledger, &policy, &before_start),
            "relay request already delivered"
        );

        let expiring = next(&vault, "api-bearer", "http.get", &target);
        allowed(&vault, &expiring);
        let late =
            DateTime::from_timestamp_millis(expiring.context().expires_at_ms as i64).unwrap();
        assert!(matches!(
            prepare_relay_http(&vault, &ledger, &policy, &expiring, late, None, None),
            Err(RelayHttpReport::Refused {
                reason: "relay request expired"
            })
        ));

        let changed = next(&vault, "api-bearer", "http.get", &target);
        allowed(&vault, &changed);
        vault
            .update_credential(UpdateCredentialRequest {
                name: "api-bearer",
                credential_type: CredentialType::BearerToken,
                value: "synthetic-rotated-secret",
                description: None,
                hosts: None,
                tags: None,
                project: Some("default"),
            })
            .unwrap();
        assert_eq!(
            refusal(&vault, &ledger, &policy, &changed),
            "relay credential changed"
        );

        let locked = next(&vault, "api-bearer", "http.get", &target);
        allowed(&vault, &locked);
        let revoked = next(&vault, "api-bearer", "http.get", &target);
        allowed(&vault, &revoked);
        vault.relay_revoke_pairing(&pairing.id).unwrap();
        assert_eq!(
            refusal(&vault, &ledger, &policy, &revoked),
            "requester not paired"
        );
        vault.master_key = None;
        assert_eq!(refusal(&vault, &ledger, &policy, &locked), "vault locked");
        let released: i64 = vault
            .db
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE event_type='RelayCredentialReleased'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(released, 0);
    }

    #[test]
    fn relay_http_applies_host_and_agent_policies() {
        if !isolated("http::relay_http_applies_host_and_agent_policies") {
            return;
        }
        let (vault, device, keys, _) = session_paired();
        add_bearer(&vault, "api-bearer", Some("*.example"));
        let ledger = ledger();
        let request = http_request("api-bearer", "http.head", "https://api.example/v1");
        let opened = open_http(&vault, &device, &keys, REQUEST_ID, request);
        allowed(&vault, &opened);
        for engine in [
            policy(None, &["billing.example"], false),
            policy(Some("trusted-agent"), &[], true),
        ] {
            assert_eq!(
                refusal(&vault, &ledger, &engine, &opened),
                "relay policy denied"
            );
        }
        let hosts = ["*.example".to_owned()];
        let destination = RelayDestination {
            credential_name: "api-bearer",
            credential_hosts: &hosts,
            host: HOST,
            path: "/v1",
            method: RelayHttpMethod::Head,
        };
        assert_eq!(check_relay_destination(&no_policy(), &destination), Ok(()));
        assert!(
            prepare_relay_http(&vault, &ledger, &no_policy(), &opened, now(), None, None).is_ok()
        );
    }
}

const ORIGIN: &str = "https://relay.example.test";
const CODE_ALPHABET_TEST: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn pair_intent(
    device: &RelayDevicePublic,
    keys: &RequesterKeys,
    request_id: &str,
) -> (RelayContext, RequesterPairIntent) {
    let context = context(keys, request_id, now());
    let intent = keys
        .seal_pair_intent(device, ORIGIN, &context, "default", "synthetic laptop")
        .unwrap();
    (context, intent)
}

#[test]
fn pair_intent_shows_one_code_and_binds_context_origin_and_kind() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let (vault, device, keys) = fixture();
    let at = now_ms(now());
    let (context, intent) = pair_intent(&device, &keys, REQUEST_ID);
    let opened = vault
        .relay_open_pair_intent(ORIGIN, &context, intent.sealed(), at)
        .unwrap();
    let code = intent.comparison_code();
    assert_eq!(code.len(), 16);
    assert!(code.bytes().all(|byte| CODE_ALPHABET_TEST.contains(&byte)));
    assert_eq!(opened.comparison_code(), code);
    assert_eq!(
        (opened.project(), opened.label()),
        ("default", "synthetic laptop")
    );
    let other = keys
        .seal_pair_intent(&device, ORIGIN, &context, "other", "synthetic laptop")
        .unwrap();
    assert_ne!(other.comparison_code(), code);

    let mut cross_account = context.clone();
    cross_account.account = "acct_other".into();
    let mut cross_generation = context.clone();
    cross_generation.owner_generation = 2;
    for wrong in [&cross_account, &cross_generation] {
        assert!(
            vault
                .relay_open_pair_intent(ORIGIN, wrong, intent.sealed(), at)
                .is_err()
        );
    }
    assert!(
        vault
            .relay_open_pair_intent("https://other.example.test", &context, intent.sealed(), at)
            .is_err()
    );
    assert!(
        vault
            .relay_open_pair_intent(ORIGIN, &context, intent.sealed(), context.expires_at_ms)
            .is_err()
    );
    let mut tampered = URL_SAFE_NO_PAD.decode(intent.sealed()).unwrap();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(
        vault
            .relay_open_pair_intent(ORIGIN, &context, &URL_SAFE_NO_PAD.encode(&tampered), at)
            .is_err()
    );
    // An ordinary request never opens as a pair intent, and the reverse.
    let request = keys
        .seal_request(
            &device.encryption_public_key,
            &context,
            &relay_request("routine-key"),
        )
        .unwrap();
    assert!(
        vault
            .relay_open_pair_intent(ORIGIN, &context, &request, at)
            .is_err()
    );
    assert!(
        vault
            .relay_open_request(&context, intent.sealed(), at)
            .is_err()
    );
    // A rotated device does not accept intents sealed for the old keys.
    vault.relay_device_rotate().unwrap();
    assert!(
        vault
            .relay_open_pair_intent(ORIGIN, &context, intent.sealed(), at)
            .is_err()
    );
}

#[test]
fn denied_pair_result_verifies_for_same_requester_only() {
    let (vault, device, keys) = fixture();
    let at = now_ms(now());
    let (context, intent) = pair_intent(&device, &keys, REQUEST_ID);
    let opened = vault
        .relay_open_pair_intent(ORIGIN, &context, intent.sealed(), at)
        .unwrap();
    assert!(
        vault
            .relay_seal_pair_result(&opened, RelayPairOutcome::Paired, at)
            .is_err()
    );
    let sealed = vault
        .relay_seal_pair_result(&opened, RelayPairOutcome::Denied, at)
        .unwrap();
    assert_eq!(
        keys.open_pair_result(&intent, &sealed).unwrap(),
        RelayPairOutcome::Denied
    );
    let (_, other_intent) = pair_intent(&device, &keys, "req-synthetic-000002");
    assert!(keys.open_pair_result(&other_intent, &sealed).is_err());
    let stranger = RequesterKeys::generate().unwrap();
    assert!(stranger.open_pair_result(&intent, &sealed).is_err());

    // The result carries metadata and the transcript only; no body or secret.
    let plaintext = envelope::open(
        &keys.reply_private_key().unwrap(),
        envelope::KIND_PAIR_RESULT,
        &context.aad(envelope::KIND_PAIR_RESULT),
        &sealed,
        MAX_SEALED_RESULT_BYTES,
    )
    .unwrap();
    let (_, json) = envelope::split_signed(&plaintext).unwrap();
    let value: serde_json::Value = serde_json::from_slice(json).unwrap();
    let mut fields: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(
        fields,
        [
            "account",
            "client_request_id",
            "outcome",
            "owner_generation",
            "requester_signing_key",
            "transcript",
            "v"
        ]
    );
    assert!(!String::from_utf8_lossy(json).contains("synthetic-relay-secret"));
}

#[test]
fn approved_pairing_binds_one_project_and_rejects_replay() {
    if !isolated("approved_pairing_binds_one_project_and_rejects_replay") {
        return;
    }
    Vault::init(OLD).unwrap();
    let mut vault = Vault::open().unwrap();
    vault.unlock(OLD).unwrap();
    let device = vault.relay_device_ensure().unwrap();
    add(&vault, "routine-key", AccessRing::Routine);
    let keys = RequesterKeys::generate().unwrap();
    let at = now_ms(now());
    let (context, intent) = pair_intent(&device, &keys, REQUEST_ID);
    let opened = vault
        .relay_open_pair_intent(ORIGIN, &context, intent.sealed(), at)
        .unwrap();
    assert_eq!(
        rejected_reason(vault.relay_approve_pairing(&opened, "other", at)),
        "relay pair project mismatch"
    );
    assert!(vault.relay_pairings().unwrap().is_empty());
    let pairing = vault.relay_approve_pairing(&opened, "default", at).unwrap();
    assert!(
        vault
            .relay_seal_pair_result(&opened, RelayPairOutcome::Denied, at)
            .is_err()
    );
    let sealed = vault
        .relay_seal_pair_result(&opened, RelayPairOutcome::Paired, at)
        .unwrap();
    assert_eq!(
        keys.open_pair_result(&intent, &sealed).unwrap(),
        RelayPairOutcome::Paired
    );
    // The paired requester reaches routine credentials in its one project.
    let request = open(
        &vault,
        &device,
        &keys,
        "req-synthetic-000002",
        "routine-key",
        now(),
    );
    assert_eq!(
        vault.relay_authorize(&request, now()).unwrap().outcome,
        RelayOutcome::Allowed
    );

    // Replay with the same requester key fails closed, also after revocation.
    assert_eq!(
        rejected_reason(vault.relay_approve_pairing(&opened, "default", at)),
        "relay requester already paired"
    );
    assert!(
        vault
            .relay_decide_enrollment(&opened, "other", RelayPairOutcome::Paired, at)
            .is_err()
    );
    vault.relay_revoke_pairing(&pairing.id).unwrap();
    assert!(
        vault
            .relay_decide_enrollment(&opened, "default", RelayPairOutcome::Paired, at)
            .is_err()
    );
    assert!(
        vault
            .relay_seal_pair_result(&opened, RelayPairOutcome::Paired, at)
            .is_err()
    );
    let (context, intent) = pair_intent(&device, &keys, "req-synthetic-000003");
    let reopened = vault
        .relay_open_pair_intent(ORIGIN, &context, intent.sealed(), at)
        .unwrap();
    assert_eq!(
        rejected_reason(vault.relay_approve_pairing(&reopened, "default", at)),
        "relay requester already paired"
    );
    assert_eq!(vault.relay_pairings().unwrap().len(), 1);

    // A signed return transfer advances the generation. The owner must
    // approve the requester again and the old decisions cannot carry over.
    let mut next_context = context;
    next_context.owner_generation = 3;
    let next_intent = keys
        .seal_pair_intent(
            &device,
            ORIGIN,
            &next_context,
            "default",
            "synthetic laptop",
        )
        .unwrap();
    let next = vault
        .relay_open_pair_intent(ORIGIN, &next_context, next_intent.sealed(), at)
        .unwrap();
    let next_pairing = vault.relay_approve_pairing(&next, "default", at).unwrap();
    assert_ne!(next_pairing.id, pairing.id);
    assert_eq!(vault.relay_pairings().unwrap()[0].owner_generation, 3);
    assert_eq!(vault.relay_pairings().unwrap().len(), 1);
    assert_eq!(
        rejected_reason(vault.relay_approve_pairing(&reopened, "default", at)),
        "relay requester already paired"
    );
    assert_eq!(
        vault.relay_authorize(&request, now()).unwrap().outcome,
        RelayOutcome::Denied
    );
    let old_decisions: i64 = vault
        .db
        .query_row(
            "SELECT count(*) FROM relay_decisions WHERE pairing_id = ?1",
            [&pairing.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(old_decisions, 0);

    // A locked vault cannot approve or answer a fresh requester.
    let fresh = RequesterKeys::generate().unwrap();
    let (context, intent) = pair_intent(&device, &fresh, "req-synthetic-000004");
    let opened = vault
        .relay_open_pair_intent(ORIGIN, &context, intent.sealed(), at)
        .unwrap();
    vault.master_key = None;
    assert!(vault.relay_approve_pairing(&opened, "default", at).is_err());
    assert!(
        vault
            .relay_seal_pair_result(&opened, RelayPairOutcome::Denied, at)
            .is_err()
    );
}

const TRANSFER_PASSPHRASE: &str = "synthetic transfer approval passphrase";

/// The Cloud `ClaimBody` JSON for `mode: "transfer"` naming `device`.
fn transfer_offer(device: &RelayDevicePublic, generation: u64) -> RelayTransferOffer {
    RelayTransferOffer {
        origin: ORIGIN.into(),
        account: ACCOUNT.into(),
        timestamp_ms: now_ms(now()),
        body: serde_json::to_vec(&serde_json::json!({
            "mode": "transfer",
            "generation": generation,
            "deviceId": device.device_id,
            "signingPublicKey": device.signing_public_key,
            "encryptionPublicKey": device.encryption_public_key,
        }))
        .unwrap(),
        signature: "synthetic-owner-signature".into(),
    }
}

#[test]
fn transfer_intent_shows_one_code_and_binds_origin_context_and_devices() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let owner_vault = test_vault("synthetic-owner-master");
    let replacement_vault = test_vault("synthetic-replacement-master");
    let owner = owner_vault.relay_device_ensure().unwrap();
    let replacement = replacement_vault.relay_device_ensure().unwrap();
    let keys = RequesterKeys::generate().unwrap();
    let at = now_ms(now());
    let context = context(&keys, REQUEST_ID, now());
    let intent = replacement_vault
        .relay_stage_transfer_intent(&keys, &owner, ORIGIN, &context, at)
        .unwrap();
    let sealed = intent.sealed_unreleased().to_string();
    let opened = owner_vault
        .relay_open_transfer_intent(ORIGIN, &context, &sealed, at)
        .unwrap();
    let code = intent.comparison_code();
    assert_eq!(code.len(), 16);
    assert!(code.bytes().all(|byte| CODE_ALPHABET_TEST.contains(&byte)));
    assert_eq!(opened.comparison_code(), code);
    assert_eq!(opened.owner(), &owner);
    assert_eq!(opened.replacement(), &replacement);

    let mut cross_account = context.clone();
    cross_account.account = "acct_other".into();
    let mut cross_generation = context.clone();
    cross_generation.owner_generation = 2;
    for wrong in [&cross_account, &cross_generation] {
        assert!(
            owner_vault
                .relay_open_transfer_intent(ORIGIN, wrong, &sealed, at)
                .is_err()
        );
    }
    assert!(
        owner_vault
            .relay_open_transfer_intent("https://other.example.test", &context, &sealed, at)
            .is_err()
    );
    assert!(
        owner_vault
            .relay_open_transfer_intent(ORIGIN, &context, &sealed, context.expires_at_ms)
            .is_err()
    );
    let mut tampered = URL_SAFE_NO_PAD.decode(&sealed).unwrap();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(
        owner_vault
            .relay_open_transfer_intent(ORIGIN, &context, &URL_SAFE_NO_PAD.encode(&tampered), at)
            .is_err()
    );
    // A transfer intent never opens as a pair intent or a relay request.
    assert!(
        owner_vault
            .relay_open_pair_intent(ORIGIN, &context, &sealed, at)
            .is_err()
    );
    assert!(
        owner_vault
            .relay_open_request(&context, &sealed, at)
            .is_err()
    );
    // The owner cannot name itself as the replacement.
    assert!(
        owner_vault
            .relay_stage_transfer_intent(&keys, &owner, ORIGIN, &context, at)
            .is_err()
    );
    // A rotated owner device does not accept intents for its old keys.
    owner_vault.relay_device_rotate().unwrap();
    assert!(
        owner_vault
            .relay_open_transfer_intent(ORIGIN, &context, &sealed, at)
            .is_err()
    );
}

#[test]
fn transfer_release_requires_the_local_passphrase_and_current_device() {
    if !isolated("transfer_release_requires_the_local_passphrase_and_current_device") {
        return;
    }
    Vault::init(OLD).unwrap();
    let mut replacement_vault = Vault::open().unwrap();
    replacement_vault.unlock(OLD).unwrap();
    replacement_vault.relay_device_ensure().unwrap();
    let owner_vault = test_vault("synthetic-owner-master");
    let owner = owner_vault.relay_device_ensure().unwrap();
    let keys = RequesterKeys::generate().unwrap();
    let at = now_ms(now());
    let context = context(&keys, REQUEST_ID, now());
    let intent = replacement_vault
        .relay_stage_transfer_intent(&keys, &owner, ORIGIN, &context, at)
        .unwrap();
    assert!(
        replacement_vault
            .relay_release_transfer_intent(&intent, TRANSFER_PASSPHRASE, at)
            .is_err()
    );
    replacement_vault
        .relay_set_critical_passphrase(None, TRANSFER_PASSPHRASE)
        .unwrap();
    assert!(
        replacement_vault
            .relay_release_transfer_intent(&intent, NEXT_CRITICAL, at)
            .is_err()
    );
    assert!(
        replacement_vault
            .relay_release_transfer_intent(&intent, TRANSFER_PASSPHRASE, context.expires_at_ms)
            .is_err()
    );
    let sealed = replacement_vault
        .relay_release_transfer_intent(&intent, TRANSFER_PASSPHRASE, at)
        .unwrap();
    let opened = owner_vault
        .relay_open_transfer_intent(ORIGIN, &context, &sealed, at)
        .unwrap();
    assert_eq!(opened.comparison_code(), intent.comparison_code());
    // Rotating the replacement device invalidates the staged keys.
    replacement_vault.relay_device_rotate().unwrap();
    assert!(
        replacement_vault
            .relay_release_transfer_intent(&intent, TRANSFER_PASSPHRASE, at)
            .is_err()
    );
}

#[test]
fn transfer_result_binds_offer_to_intent_requester_and_owner() {
    if !isolated("transfer_result_binds_offer_to_intent_requester_and_owner") {
        return;
    }
    Vault::init(OLD).unwrap();
    let mut owner_vault = Vault::open().unwrap();
    owner_vault.unlock(OLD).unwrap();
    let owner = owner_vault.relay_device_ensure().unwrap();
    let replacement_vault = test_vault("synthetic-replacement-master");
    let replacement = replacement_vault.relay_device_ensure().unwrap();
    let keys = RequesterKeys::generate().unwrap();
    let at = now_ms(now());
    let context = context(&keys, REQUEST_ID, now());
    let intent = replacement_vault
        .relay_stage_transfer_intent(&keys, &owner, ORIGIN, &context, at)
        .unwrap();
    let opened = owner_vault
        .relay_open_transfer_intent(ORIGIN, &context, intent.sealed_unreleased(), at)
        .unwrap();

    owner_vault
        .add_classified_credential(
            AddCredentialRequest::new(
                "synthetic-bearer",
                CredentialType::BearerToken,
                "synthetic-value",
            )
            .hosts(Some("api.example.test")),
            Some(AccessRing::Routine),
        )
        .unwrap();
    let send_context = super::tests::context(&keys, "req-synthetic-paused-release", now());
    let send = keys
        .seal_request(
            &owner.encryption_public_key,
            &send_context,
            &RelayRequest {
                project: "default".into(),
                credential: "synthetic-bearer".into(),
                action: "http.get".into(),
                target: "https://api.example.test/status".into(),
            },
        )
        .unwrap();
    let approved = owner_vault
        .relay_open_request(&send_context, &send, at)
        .unwrap();
    owner_vault
        .relay_pair(&approved, "default", "synthetic requester")
        .unwrap();
    assert_eq!(
        owner_vault
            .relay_authorize(&approved, now())
            .unwrap()
            .outcome,
        RelayOutcome::Allowed
    );

    // The owner refuses an offer for other keys, generation, origin or account.
    let mut wrong_origin = transfer_offer(&replacement, 1);
    wrong_origin.origin = "https://other.example.test".into();
    let mut wrong_account = transfer_offer(&replacement, 1);
    wrong_account.account = "acct_other".into();
    for wrong in [
        transfer_offer(&replacement, 2),
        transfer_offer(&owner, 1),
        wrong_origin,
        wrong_account,
    ] {
        assert!(
            owner_vault
                .relay_seal_transfer_result(&opened, &wrong, at)
                .is_err()
        );
    }
    let offer = transfer_offer(&replacement, 1);
    assert!(
        owner_vault
            .relay_seal_transfer_result(&opened, &offer, context.expires_at_ms)
            .is_err()
    );
    assert!(
        !owner_vault
            .relay_release_paused_for_transfer(ACCOUNT, 1)
            .unwrap()
    );
    let sealed = owner_vault
        .relay_seal_transfer_result(&opened, &offer, at)
        .unwrap();
    drop(owner_vault);
    let owner_vault = Vault::open_with_session().unwrap();
    assert!(
        owner_vault
            .relay_release_paused_for_transfer(ACCOUNT, 1)
            .unwrap()
    );
    assert!(
        !owner_vault
            .relay_release_paused_for_transfer(ACCOUNT, 2)
            .unwrap()
    );
    assert!(
        !owner_vault
            .relay_release_paused_for_transfer("acct_other", 1)
            .unwrap()
    );
    let ledger = RelayDeliveryLedger::new(now() - Duration::seconds(60));
    assert!(matches!(
        owner_vault.relay_prepare_http(&approved, &ledger, |_| Ok(()), now()),
        Err(crate::core::VaultError::AuthRejected(
            "relay releases paused for owner transfer"
        ))
    ));
    assert_eq!(
        keys.open_transfer_result(&intent, &sealed, at).unwrap(),
        offer
    );
    assert!(
        keys.open_transfer_result(&intent, &sealed, context.expires_at_ms)
            .is_err()
    );
    let stranger = RequesterKeys::generate().unwrap();
    assert!(stranger.open_transfer_result(&intent, &sealed, at).is_err());
    let other_context = super::tests::context(&keys, "req-synthetic-000002", now());
    let other = replacement_vault
        .relay_stage_transfer_intent(&keys, &owner, ORIGIN, &other_context, at)
        .unwrap();
    assert!(keys.open_transfer_result(&other, &sealed, at).is_err());

    // The offer converts to the Cloud client shape and back without change.
    let cloud: crate::cloud::relay::OwnerTransferOffer =
        serde_json::from_value(serde_json::to_value(&offer).unwrap()).unwrap();
    let back: RelayTransferOffer =
        serde_json::from_value(serde_json::to_value(&cloud).unwrap()).unwrap();
    assert_eq!(back, offer);

    // A rotated owner device does not sign a result for the old keys.
    owner_vault.relay_device_rotate().unwrap();
    assert!(
        owner_vault
            .relay_seal_transfer_result(&opened, &offer, at)
            .is_err()
    );
}
