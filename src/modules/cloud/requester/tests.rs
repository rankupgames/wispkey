use super::*;

const CHILD: &str = "WISPKEY_REQUESTER_TEST_CHILD";
const ORIGIN: &str = "https://api.example.test";
const ACCOUNT: &str = "user_requester";

/// Runs one test in a child process with an isolated vault directory.
fn run_isolated(test: &str) -> Option<(tempfile::TempDir, String)> {
    if std::env::var_os(CHILD).is_some() {
        return None;
    }
    let directory = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("modules::cloud::requester::tests::{test}"),
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env("WISPKEY_VAULT_PATH", directory.path())
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
        "{text}"
    );
    Some((directory, text))
}

fn replace_store(api_origin: &str, account_id: &str, bytes: &[u8]) {
    let path = store_path(api_origin, account_id);
    let _ = fs::remove_file(&path);
    secure_files::ensure_private_directory(&store_directory()).unwrap();
    assert!(secure_files::publish_private(&path, bytes).unwrap());
}

fn stored_json(api_origin: &str, account_id: &str) -> serde_json::Value {
    let raw = secure_files::read_private_string(&store_path(api_origin, account_id), 4096).unwrap();
    serde_json::from_str(&raw).unwrap()
}

fn proof(version: &str, action: &str, timestamp: &str, body_hash: &str) -> Vec<u8> {
    format!("{version}\n{action}\nPOST /api/v1/relay/requests\n{ACCOUNT}\n{timestamp}\n{body_hash}")
        .into_bytes()
}

fn sha256_hex(bytes: &[u8]) -> String {
    digest(&SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn ensure_is_idempotent_and_scoped_per_origin_and_account() {
    if run_isolated("ensure_is_idempotent_and_scoped_per_origin_and_account").is_some() {
        return;
    }
    let first = ensure(ORIGIN, ACCOUNT).unwrap();
    assert_eq!(ensure(ORIGIN, ACCOUNT).unwrap(), first);
    let (keys, loaded) = load(ORIGIN, ACCOUNT).unwrap().unwrap();
    assert_eq!(loaded, first);
    assert_eq!(keys.signing_public_key().unwrap(), first.signing_public_key);

    let other_account = ensure(ORIGIN, "user_other").unwrap();
    let other_origin = ensure("https://api.other.test", ACCOUNT).unwrap();
    for other in [&other_account, &other_origin] {
        assert_ne!(other.signing_public_key, first.signing_public_key);
        assert_ne!(other.reply_public_key, first.reply_public_key);
    }
    assert_eq!(fs::read_dir(store_directory()).unwrap().count(), 3);
    let public = serde_json::to_string(&first).unwrap();
    let secret = stored_json(ORIGIN, ACCOUNT)["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!public.contains(&secret) && !format!("{first:?}").contains(&secret));
}

#[test]
fn unsafe_or_corrupt_store_fails_closed() {
    if run_isolated("unsafe_or_corrupt_store_fails_closed").is_some() {
        return;
    }
    let identity = ensure(ORIGIN, ACCOUNT).unwrap();
    let good = stored_json(ORIGIN, ACCOUNT);
    let mut unknown = good.clone();
    unknown["extra"] = serde_json::json!(1);
    let mut wrong_key = good.clone();
    wrong_key["signing_public_key"] = serde_json::json!(identity.reply_public_key);
    let mut wrong_version = good.clone();
    wrong_version["v"] = serde_json::json!(2);
    let mut short_secret = good.clone();
    short_secret["secret"] = serde_json::json!("AAAA");
    let cases: Vec<Vec<u8>> = vec![
        vec![b' '; 3000],
        b"not json".to_vec(),
        serde_json::to_vec(&unknown).unwrap(),
        serde_json::to_vec(&wrong_key).unwrap(),
        serde_json::to_vec(&wrong_version).unwrap(),
        serde_json::to_vec(&short_secret).unwrap(),
    ];
    for bytes in cases {
        replace_store(ORIGIN, ACCOUNT, &bytes);
        assert!(load(ORIGIN, ACCOUNT).is_err());
        // Corrupt state is never replaced by new keys.
        assert!(ensure(ORIGIN, ACCOUNT).is_err());
    }
    // A valid file copied to another account's path is rejected.
    replace_store(ORIGIN, "user_other", &serde_json::to_vec(&good).unwrap());
    assert!(load(ORIGIN, "user_other").is_err());

    #[cfg(unix)]
    {
        let target = store_path(ORIGIN, "user_other");
        let link = store_path(ORIGIN, "user_link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(load(ORIGIN, "user_link").is_err());
        assert!(ensure(ORIGIN, "user_link").is_err());
    }
    // A store directory that is a file fails closed.
    fs::remove_dir_all(store_directory()).unwrap();
    fs::write(store_directory(), b"x").unwrap();
    assert!(load(ORIGIN, ACCOUNT).is_err());
    assert!(ensure(ORIGIN, ACCOUNT).is_err());
}

#[test]
fn status_reads_without_creating_and_cli_prints_only_public_keys() {
    if let Some((directory, output)) =
        run_isolated("status_reads_without_creating_and_cli_prints_only_public_keys")
    {
        let raw = fs::read_dir(directory.path().join("cloud-relay-requesters"))
            .unwrap()
            .map(|entry| fs::read_to_string(entry.unwrap().path()).unwrap())
            .next()
            .unwrap();
        let stored: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert!(output.contains(stored["signing_public_key"].as_str().unwrap()));
        assert!(output.contains(stored["reply_public_key"].as_str().unwrap()));
        assert!(!output.contains(stored["secret"].as_str().unwrap()));
        return;
    }
    assert_eq!(relay_requester_identity().unwrap(), None);
    // An expired relay session still names its scope but never creates keys.
    super::super::write_private_json(
        &super::super::relay_auth_path(),
        &serde_json::json!({
            "access_token": null,
            "session": {
                "issuer": "https://auth.example.test",
                "client_id": "client",
                "api_origin": ORIGIN,
                "resource": format!("{ORIGIN}/api/v1"),
                "account_id": ACCOUNT,
                "issued_at": 1,
                "expires_at": 2,
                "token_format": "opaque",
                "binding_sha256": "",
            },
            "auth_generation": null,
        }),
    )
    .unwrap();
    assert_eq!(relay_requester_identity().unwrap(), None);
    assert!(!store_directory().exists());
    assert!(ensure_relay_requester().is_err());
    assert!(RequesterFlow::load().is_err());
    assert!(!store_directory().exists());

    let identity = ensure(ORIGIN, ACCOUNT).unwrap();
    assert_eq!(relay_requester_identity().unwrap(), Some(identity));
    crate::cli::handle_cloud_relay_status();
}

#[test]
fn signer_signs_only_canonical_requester_proofs() {
    let keys = RequesterKeys::generate().unwrap();
    let public_key = keys.signing_public_key_bytes().unwrap();
    let signer = RequesterSigner { keys, public_key };
    assert_eq!(format!("{signer:?}"), "RequesterSigner([redacted])");
    assert_eq!(signer.public_key(), public_key);

    let body_hash = sha256_hex(br#"{"x":1}"#);
    let enrollment = "abcdef12-3456-4789-abcd-ef1234567890";
    let enrolled_actions =
        ["create", "read", "cancel"].map(|action| format!("{action}:{enrollment}"));
    for action in ["create", "read", "cancel"]
        .into_iter()
        .chain(enrolled_actions.iter().map(String::as_str))
    {
        let message = proof("wispkey-requester-v1", action, "1700000000000", &body_hash);
        let signature = signer.sign(&message).unwrap();
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_key)
            .verify(&message, &signature)
            .unwrap();
    }

    let upper = body_hash.to_uppercase();
    let rejected = [
        proof("wispkey-owner-v1", "create", "1700000000000", &body_hash),
        proof(
            "wispkey-requester-v1",
            "approve",
            "1700000000000",
            &body_hash,
        ),
        proof(
            "wispkey-requester-v1",
            "create",
            "01700000000000",
            &body_hash,
        ),
        proof("wispkey-requester-v1", "create", "-1", &body_hash),
        proof("wispkey-requester-v1", "create", "1700000000000", &upper),
        proof(
            "wispkey-requester-v1",
            "create",
            "1700000000000",
            &body_hash[..63],
        ),
        [
            proof("wispkey-requester-v1", "create", "1", &body_hash),
            b"\nextra".to_vec(),
        ]
        .concat(),
        format!("wispkey-requester-v1\ncreate\nPOST\n{ACCOUNT}\n1\n{body_hash}").into_bytes(),
        vec![0xff; 8],
        Vec::new(),
    ];
    for message in rejected {
        assert!(matches!(signer.sign(&message), Err(RelayError::Signer)));
    }
    for action in [
        format!("approve:{enrollment}"),
        format!("create:{enrollment}:other"),
        format!("create:{}", enrollment.to_uppercase()),
        "create:abcdef12-3456-5789-abcd-ef1234567890".to_owned(),
        "create:abcdef12-3456-4789-7bcd-ef1234567890".to_owned(),
    ] {
        let message = proof("wispkey-requester-v1", &action, "1700000000000", &body_hash);
        assert!(matches!(signer.sign(&message), Err(RelayError::Signer)));
    }
}
