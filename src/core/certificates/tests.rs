use super::*;
use crate::pki::{IssueCertRequest, issue_certificate};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};

fn fixture() -> (Vault, IssuedLeaf, String) {
    let vault = Vault::init("synthetic-certificate-clock").unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = params.self_signed(&key).unwrap();
    let bundle = format!("{}\n{}", ca.pem(), key.serialize_pem());
    vault
        .add_credential(AddCredentialRequest::new(
            "issuer",
            CredentialType::ApiKey,
            &bundle,
        ))
        .unwrap();
    let signer = vault.prepare_leaf_issuer("default", "issuer").unwrap();
    let signed = issue_certificate(IssueCertRequest {
        ca_pem: &signer.ca_pem,
        ca_cert_pem: None,
        common_name: Some("window.example.test"),
        san: &[],
        validity_days: Some(1),
        key_type: None,
        csr_pem: None,
    })
    .unwrap();
    let leaf = vault
        .record_issued_leaf(SCOPE, &signer.authority, Uuid::new_v4(), &signed)
        .unwrap();
    (vault, leaf, signed.certificate_pem)
}

const SCOPE: LeafScope<'static> = LeafScope {
    project: "default",
    partition: "personal",
    ca_credential: "issuer",
};

#[test]
fn signed_window_is_rechecked_on_every_use() {
    const CHILD: &str = "WISPKEY_TEST_LEAF_WINDOW";
    if std::env::var_os(CHILD).is_none() {
        let dir = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "core::certificates::tests::signed_window_is_rechecked_on_every_use",
            ])
            .env("WISPKEY_VAULT_PATH", dir.path())
            .env("WISPKEY_PROJECT", "default")
            .env("WISPKEY_PROTECTOR", "file")
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let (vault, leaf, pem) = fixture();
    let id = &leaf.identity;
    let owner = &leaf.authority.owner_id;
    let start = id.not_before;
    let end = id.not_after;
    for (at, expected) in [
        (start - 60, Some(FUTURE)),
        (start - 1, Some(FUTURE)),
        (start, None),
        (start + 1, None),
        (end - 1, None),
        (end, Some(EXPIRED)),
        (end + 1, Some(EXPIRED)),
        (end + 60, Some(EXPIRED)),
    ] {
        let result = vault.check_leaf_with_clock(SCOPE, owner, &pem, || at);
        assert_eq!(result.err().map(|e| e.to_string()).as_deref(), expected);
    }
    let mut ticks = [end - 1, end].into_iter();
    let result = vault.check_leaf_with_clock(SCOPE, owner, &pem, || ticks.next().unwrap());
    assert!(matches!(result, Err(VaultError::AuthRejected(EXPIRED))));
    drop(vault);
    let reopened = Vault::open_with_session().unwrap();
    assert!(reopened.certificate_inventory("default").is_ok());
    assert!(matches!(
        reopened.check_leaf_with_clock(SCOPE, owner, &pem, || end),
        Err(VaultError::AuthRejected(EXPIRED))
    ));
    let checked: i64 = reopened
        .db
        .query_row(
            "SELECT count(*) FROM audit_log WHERE event_type='CertificateChecked'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(checked, 3);
    let reasons: String = reopened
        .db
        .query_row(
            "SELECT group_concat(deny_reason) FROM audit_log
         WHERE event_type='CertificateDenied' AND denied=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(reasons.contains(EXPIRED) && reasons.contains(FUTURE));
    assert!(!reasons.contains("window.example.test") && !reasons.contains("KEY"));
}
