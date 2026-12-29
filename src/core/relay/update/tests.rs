use super::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{Ed25519KeyPair, KeyPair};

const NOW: u64 = 1_800_000_000_000;
const ACCOUNT: &str = "user_fixture";

fn update() -> RelayUpdate {
    RelayUpdate {
        id: "7f1d3c2a-9b4e-4c8f-a1d2-3e4f5a6b7c8d".into(),
        generation: 3,
        machine_id: "machine-a".into(),
        from_version: "0.8.16".into(),
        version: "0.8.17".into(),
        platform: "x86_64-unknown-linux-gnu".into(),
        sha256: "ab".repeat(32),
        expires_at: NOW + 900_000,
    }
}

fn owner(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn sign(key: &Ed25519KeyPair, update: &RelayUpdate) -> String {
    URL_SAFE_NO_PAD.encode(key.sign(update.message(ACCOUNT).unwrap().as_bytes()))
}

fn authorize(
    update: &RelayUpdate,
    authorization: &str,
    change: impl FnOnce(&mut UpdateMachine<'_>),
) -> Result<()> {
    let key: [u8; 32] = owner(1).public_key().as_ref().try_into().unwrap();
    let mut machine = UpdateMachine {
        account: ACCOUNT,
        generation: 3,
        owner_key: &key,
        machine_id: "machine-a",
        version: "0.8.16",
        platform: "x86_64-unknown-linux-gnu",
    };
    change(&mut machine);
    update.authorize(authorization, &machine, NOW)
}

fn reason(result: Result<()>) -> String {
    result.unwrap_err().to_string()
}

#[test]
fn the_owner_signs_the_exact_cloud_message() {
    assert_eq!(
        update().message(ACCOUNT).unwrap(),
        format!(
            "wispkey-update-v1\nuser_fixture\n7f1d3c2a-9b4e-4c8f-a1d2-3e4f5a6b7c8d\n3\nmachine-a\n\
             0.8.16\n0.8.17\nx86_64-unknown-linux-gnu\n{}\n1800000900000",
            "ab".repeat(32)
        )
    );
    assert!(update().message("user\nother").is_err());
}

#[test]
fn a_machine_accepts_only_its_own_update_from_its_pinned_owner() {
    static OTHER_KEY: [u8; 32] = [9; 32];
    let update = update();
    let signature = sign(&owner(1), &update);
    authorize(&update, &signature, |_| {}).unwrap();

    for (expected, result) in [
        (
            "another machine",
            authorize(&update, &signature, |m| m.machine_id = "machine-b"),
        ),
        (
            "another owner generation",
            authorize(&update, &signature, |m| m.generation = 4),
        ),
        (
            "another installed version",
            authorize(&update, &signature, |m| m.version = "0.8.15"),
        ),
        (
            "another platform",
            authorize(&update, &signature, |m| m.platform = "aarch64-apple-darwin"),
        ),
        (
            "authorization is invalid",
            authorize(&update, &signature, |m| m.account = "user_other"),
        ),
        (
            "authorization is invalid",
            authorize(&update, &signature, |m| m.owner_key = &OTHER_KEY),
        ),
        // A key that Cloud selects is not the pinned key.
        (
            "authorization is invalid",
            authorize(&update, &sign(&owner(2), &update), |_| {}),
        ),
    ] {
        assert!(reason(result).contains(expected), "{expected}");
    }
    assert!(authorize(&update, &format!("{signature}="), |_| {}).is_err());
    assert!(authorize(&update, "", |_| {}).is_err());
}

#[test]
fn every_signed_field_is_tamper_evident() {
    let original = update();
    let signature = sign(&owner(1), &original);
    let changes: [fn(&mut RelayUpdate); 4] = [
        |u| u.id = "7f1d3c2a-9b4e-4c8f-a1d2-3e4f5a6b7c8e".into(),
        |u| u.version = "0.8.18".into(),
        |u| u.sha256 = "cd".repeat(32),
        |u| u.expires_at += 1,
    ];
    for change in changes {
        let mut tampered = original.clone();
        change(&mut tampered);
        assert!(reason(authorize(&tampered, &signature, |_| {})).contains("authorization"));
    }
}

#[test]
fn expired_long_lived_and_malformed_updates_are_rejected() {
    let changes: [fn(&mut RelayUpdate); 12] = [
        |u| u.expires_at = NOW,
        |u| u.expires_at = NOW + MAX_UPDATE_LIFETIME_MS + 1,
        |u| u.version = "0.8.16".into(),
        |u| u.version = "0.8.9".into(),
        |u| u.version = "0.8.17-dev".into(),
        |u| u.version = "0.08.17".into(),
        |u| u.platform = "wasm32-unknown-unknown".into(),
        |u| u.sha256 = "AB".repeat(32),
        |u| u.id = "../../vault".into(),
        |u| u.id = u.id.to_uppercase(),
        |u| u.machine_id = "machine a".into(),
        |u| u.generation = 0,
    ];
    for (index, change) in changes.into_iter().enumerate() {
        let mut invalid = update();
        change(&mut invalid);
        // A valid owner signature does not make an invalid update acceptable.
        let signature = sign(&owner(1), &invalid);
        assert!(
            authorize(&invalid, &signature, |m| m.generation = invalid.generation).is_err(),
            "case {index}"
        );
    }
}
