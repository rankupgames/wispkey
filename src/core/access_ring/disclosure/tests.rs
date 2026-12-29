use super::*;
use crate::core::{
    AddCredentialRequest, GenerateWebsiteLoginRequest,
    auth::{AuthRegistration, ProviderExpiry},
    operation_session::disclosure_session_current,
};
use serde_json::{Value, json};

const MASTER: &str = "synthetic-disclosure-owner";
const CANARY: &str = "synthetic-disclosure-marker";
const PHRASE: &str = "synthetic-separate-approval";

fn request(v: &Vault, name: &str, action: Action) -> TraySecretRequest {
    TraySecretRequest {
        review: v.review_access_ring("default", name).unwrap(),
        action,
    }
}

#[test]
fn native_request_accepts_no_password_value_or_verification_flag() {
    let input = json!({"review":{
        "name":"test","project":"default","id":"one","project_id":"default-id",
        "access_ring":"critical","updated_at":"2026-01-01T00:00:00Z"
    },"action":"copy"});
    assert!(serde_json::from_value::<TraySecretRequest>(input.clone()).is_ok());
    let mut invalid = input.clone();
    invalid["action"] = json!("export");
    assert!(serde_json::from_value::<TraySecretRequest>(invalid).is_err());
    for name in [
        "password",
        "master_password",
        "verified",
        "touch_id",
        "touch_id_verified",
        "approval_passphrase",
        "owner_confirmed",
        "value",
        "destination",
    ] {
        for nested in [false, true] {
            let mut invalid = input.clone();
            let target = if nested {
                &mut invalid["review"]
            } else {
                &mut invalid
            };
            target[name] = Value::Bool(true);
            assert!(serde_json::from_value::<TraySecretRequest>(invalid).is_err());
        }
    }
}

#[test]
fn critical_tray_confirmation_binds_action_revision_and_session() {
    const CHILD: &str = "WISPKEY_TRAY_DISCLOSURE_UNIT";
    if std::env::var_os(CHILD).is_none() {
        let dir = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","core::access_ring::disclosure::tests::critical_tray_confirmation_binds_action_revision_and_session","--nocapture"])
            .env(CHILD,"1").env("WISPKEY_VAULT_PATH",dir.path())
            .env("WISPKEY_PROJECT","default").env("WISPKEY_PROTECTOR","file")
            .env("WISPKEY_SESSION_TIMEOUT","30")
            .output().unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "owner fixture failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    drop(Vault::init(MASTER).unwrap());
    let mut v = Vault::open_with_session().unwrap();
    for (name, ring) in [
        ("vault-key", AccessRing::Critical),
        ("another", AccessRing::Routine),
    ] {
        v.add_classified_credential(
            AddCredentialRequest::new(name, CredentialType::BearerToken, CANARY)
                .project(Some("default"))
                .hosts(Some("api.example.test")),
            Some(ring),
        )
        .unwrap();
    }
    assert!(v.decrypt_credential_value("vault-key").is_err());
    assert!(
        v.decrypt_credential_for_delegated_use("default", "vault-key")
            .is_err()
    );
    assert!(
        v.decrypt_credential_for_owner_egress("default", "vault-key")
            .is_err()
    );
    assert!(request(&v, "another", Action::Reveal).bind(&v).is_err());
    let mut wrong = request(&v, "vault-key", Action::Copy);
    wrong.review.project_id = "other".into();
    assert!(wrong.bind(&v).is_err());
    let bind = |v: &Vault, action| request(v, "vault-key", action).bind(v).unwrap();
    check_owner_methods(&v, || bind(&v, Action::Reveal));
    #[cfg(target_os = "macos")]
    let envelope = Vault::vault_dir().join("touch-id");
    #[cfg(target_os = "macos")]
    {
        // Touch ID is optional. The native prompt must still verify the owner.
        let first = request(&v, "vault-key", Action::Reveal).bind(&v).unwrap();
        assert!(disclosure_session_current(
            first.session.revision.as_bytes()
        ));
        crate::core::secure_files::write_private(&envelope, b"first synthetic enrollment").unwrap();
    }
    let never = |_: &Vault, _: &str, _: &ApprovalEnrollment| -> Result<bool> {
        panic!("stale review requested Touch ID")
    };
    let cancel = |_: &Vault, _: &str, _: &ApprovalEnrollment| Err(rejected("Touch ID cancelled"));
    let mut scans = Vec::new();
    for action in [Action::Copy, Action::Reveal] {
        assert!(bind(&v, action).authorize(&v, cancel).is_err());
        let ready = bind(&v, action);
        assert!(disclosure_session_current(
            ready.session.revision.as_bytes()
        ));
        let session = ready.session.clone();
        let value = ready
            .authorize(&v, |_, reason, _| {
                scans.push(reason.to_owned());
                Ok(true)
            })
            .unwrap()
            .unwrap();
        assert!(value.as_str() == CANARY);
        assert_eq!(v.operation_session_binding().unwrap(), session);
        // Neither the unlock nor the last successful scan approves a retry.
        assert!(bind(&v, action).authorize(&v, cancel).is_err());
    }
    assert_eq!(
        scans,
        [
            r#"Copy the secret for "vault-key" in project "default""#,
            r#"Reveal the secret for "vault-key" in project "default""#,
        ]
    );
    #[cfg(target_os = "macos")]
    {
        let changing = bind(&v, Action::Copy);
        assert!(
            changing
                .authorize(&v, |vault, _, _| {
                    crate::core::touch_id::disable(vault)?;
                    crate::core::secure_files::write_private(&envelope, b"replacement enrollment")?;
                    Ok(true)
                })
                .is_err()
        );
    }
    let mut expired = bind(&v, Action::Copy);
    expired.started -= Duration::from_secs(91);
    assert!(expired.authorize(&v, never).is_err());
    let stale = bind(&v, Action::Reveal);
    v.db()
        .execute(
            "UPDATE credentials SET updated_at='2030-01-01T00:00:00Z' WHERE name='vault-key'",
            [],
        )
        .unwrap();
    assert!(stale.authorize(&v, never).is_err());
    let reason: String = v
        .db()
        .query_row(
            "SELECT deny_reason FROM audit_log WHERE event_type='CredentialReveal'
             AND denied=1 ORDER BY rowid DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(reason, "credential disclosure denied");
    let previous = bind(&v, Action::Copy);
    v.unlock_with_timeout(MASTER, Some(30)).unwrap();
    assert!(!disclosure_session_current(
        previous.session.revision.as_bytes()
    ));
    assert!(previous.authorize(&v, never).is_err());
    let v = Vault::open_with_session().unwrap();
    v.register_auth(
        "default",
        "vault-key",
        AuthRegistration {
            provider: "fixture".into(),
            account: "synthetic".into(),
            origins: vec!["https://api.example.test".into()],
            provider_expiry: ProviderExpiry::NonExpiring,
            use_until: None,
        },
    )
    .unwrap();
    let revoked = bind(&v, Action::Reveal);
    assert!(
        revoked
            .authorize(&v, |vault, _, _| {
                vault.revoke_auth("default", "vault-key")?;
                Ok(true)
            })
            .is_err()
    );
    assert!(request(&v, "vault-key", Action::Copy).bind(&v).is_err());

    v.generate_website_login(GenerateWebsiteLoginRequest {
        name: "site",
        username: "synthetic@example.test",
        url: "https://login.example.test",
        project: Some("default"),
        partition: None,
        review_at: None,
        length: None,
        symbols: true,
    })
    .unwrap();
    v.set_access_ring("default", "site", AccessRing::Critical, None)
        .unwrap();
    assert!(request(&v, "site", Action::Copy).bind(&v).is_err());
    v.set_credential_lifecycle("site", LIFECYCLE_ACTIVE, Some("default"))
        .unwrap();
    let password = request(&v, "site", Action::Copy)
        .bind(&v)
        .unwrap()
        .authorize(&v, |_, reason, _| {
            assert_eq!(
                reason,
                r#"Copy the password for "site" in project "default""#
            );
            Ok(true)
        })
        .unwrap()
        .unwrap();
    assert!(!password.is_empty() && !password.contains("synthetic@example.test"));
    let count:i64 =v.db().query_row("SELECT count(*) FROM audit_log WHERE event_type IN ('CredentialReveal','CredentialCopy') AND denied=0",[],|r|r.get(0)).unwrap();
    assert_eq!(count, 6);
    let audit:String =v.db().query_row("SELECT group_concat(credential_name || ifnull(deny_reason,'') || ifnull(target_path,'') || ifnull(wisp_token,'')) FROM audit_log WHERE event_type IN ('CredentialReveal','CredentialCopy')",[],|r|r.get(0)).unwrap();
    assert!(
        !audit.contains(CANARY)
            && !audit.contains(MASTER)
            && !audit.contains(PHRASE)
            && !audit.contains(password.as_str())
    );
    let old = request(&v, "site", Action::Reveal).bind(&v).unwrap();
    let revision = old.session.revision.clone();
    assert!(
        old.authorize(&v, |_, _, _| {
            Vault::lock_session()?;
            Ok(true)
        })
        .is_err()
    );
    assert!(!disclosure_session_current(revision.as_bytes()));
}

fn check_owner_methods(v: &Vault, bind: impl Fn() -> Reviewed) {
    use Method::*;
    let before = v.operation_session_binding().unwrap();
    let submit = |input: &str| Answer::Confirm(Zeroizing::new(input.to_owned()));
    let attempt = |touch: bool, steps: Vec<(Method, Answer)>| {
        let mut steps = steps.into_iter();
        let result = bind().authorize(v, |_, _, enrollment| {
            confirm_owner(
                enrollment,
                touch,
                |method| {
                    let (expected, answer) = steps.next().expect("unexpected prompt");
                    assert_eq!(method, expected);
                    Ok(answer)
                },
                || {
                    assert!(touch);
                    Ok(false)
                },
            )
        });
        assert!(steps.next().is_none());
        result
    };
    let check = |result: Result<Option<Zeroizing<String>>>| {
        assert!(result.unwrap().unwrap().as_str() == CANARY);
    };
    check(attempt(false, vec![(MasterPassword, submit(MASTER))]));
    assert!(attempt(false, vec![(MasterPassword, submit(PHRASE))]).is_err());
    assert!(
        attempt(
            true,
            vec![(TouchId, submit("")), (MasterPassword, Answer::Cancel)]
        )
        .unwrap()
        .is_none()
    );
    let pending = bind();
    v.relay_set_critical_passphrase(None, PHRASE).unwrap();
    assert!(
        pending
            .authorize(v, |_, _, _| panic!("enrollment changed"))
            .is_err()
    );
    check(attempt(
        true,
        vec![(TouchId, submit("")), (Passphrase, submit(PHRASE))],
    ));
    check(attempt(
        false,
        vec![
            (Passphrase, Answer::UseMasterPassword),
            (MasterPassword, submit(MASTER)),
        ],
    ));
    assert!(attempt(false, vec![(Passphrase, submit(MASTER))]).is_err());
    assert!(
        attempt(true, vec![(TouchId, Answer::Cancel)])
            .unwrap()
            .is_none()
    );
    assert!(
        bind()
            .authorize(v, |_, _, enrollment| {
                confirm_owner(
                    enrollment,
                    true,
                    |_| Ok(submit("")),
                    || Err(rejected("session changed")),
                )
            })
            .is_err()
    );
    assert_eq!(v.operation_session_binding().unwrap(), before);
}
