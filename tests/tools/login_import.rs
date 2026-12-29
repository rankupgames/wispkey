use super::{PASSWORD, VaultFixture};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Cursor, Write},
    path::Path,
    process::Command,
};
use wispkey::core::{CredentialType, LIFECYCLE_PENDING, Vault};
use wispkey::local_import::{
    CommitRequest, ConflictAction, ImportError, ImportPreview, ImportSelection, ImportSession,
    ImportSource, PreviewRequest,
};

const CSV: &str = "Title,URL,Username,Password,Tags,OTPAuth,Notes,Archived\r\n\
    Café,https://login.example.test:8443/path,私用,\"test,\"\"ç\",été;東京,otp-canary,note-canary,false\r\n\
    Second,https://second.example.test,u2,p2,,,,false\r\n\
    Archived,https://archived.example.test,u3,p3,,,,true\r\n\
    Bad,http://plain.example.test,u4,p4,,,,false\r\n";

fn archive(data: &[u8], file: &str, size: usize) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    zip.start_file("export.attributes", options).unwrap();
    zip.write_all(br#"{"version":3}"#).unwrap();
    zip.start_file("export.data", options).unwrap();
    zip.write_all(data).unwrap();
    zip.start_file(file, options).unwrap();
    zip.write_all(&vec![1; size]).unwrap();
    zip.finish().unwrap().into_inner()
}

fn preview(
    session: &mut ImportSession,
    vault: &Vault,
    path: &Path,
) -> Result<ImportPreview, ImportError> {
    session.preview(
        vault,
        PreviewRequest {
            source: ImportSource::Files {
                paths: vec![path.into()],
            },
            project: "default".into(),
            environment: Some("personal".into()),
        },
    )
}

fn selection(plan: &ImportPreview) -> CommitRequest {
    CommitRequest {
        plan_id: plan.plan_id.clone(),
        project: plan.project.clone(),
        items: plan
            .items
            .iter()
            .map(|item| ImportSelection {
                id: item.id.clone(),
                environment: item.environment.clone(),
                selected: true,
                hosts: Vec::new(),
                conflict_action: ConflictAction::Keep,
            })
            .collect(),
        destination_confirmed: true,
        replace_http_values: false,
    }
}

#[test]
fn reviewed_login_exports() {
    // CLI and library share a disposable authenticated session in this sub-process.
    const CHILD: &str = "WISPKEY_LOGIN_IMPORT_FIXTURE";
    if std::env::var_os(CHILD).is_none() {
        let fixture = VaultFixture::new();
        fixture.cli(&["init"], b"");
        let mut child = Command::new(std::env::current_exe().unwrap());
        fixture.isolate(&mut child);
        let result = child
            .env(CHILD, "1")
            .args(["--exact", "login_import::reviewed_login_exports"])
            .output()
            .unwrap();
        assert!(
            result.status.success()
                && String::from_utf8_lossy(&result.stdout).contains("1 passed;"),
            "{}{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }
    let mut vault = Vault::open_with_session().unwrap();
    let mut session = ImportSession::new();
    let path = Path::new("logins.csv");
    fs::write(path, CSV).unwrap();
    let plan = preview(&mut session, &vault, path).unwrap();
    let metadata = serde_json::to_string(&plan).unwrap();
    for private in [
        "私用",
        "test,",
        "otp-canary",
        "note-canary",
        "/path",
        "東京",
    ] {
        assert!(!metadata.contains(private));
    }
    assert_eq!(plan.items.len(), 2);
    let report = plan.logins.as_ref().unwrap();
    assert_eq!(
        (
            report.records,
            report.skipped,
            report.otp,
            report.other_fields
        ),
        (4, 2, 1, 1)
    );
    let mut request = selection(&plan);
    request.destination_confirmed = false;
    assert!(matches!(
        session.commit(&vault, request),
        Err(ImportError::ConfirmationRequired)
    ));
    let mut request = selection(&plan);
    request.items.clear();
    assert!(session.commit(&vault, request).is_err());
    for change in ["file", "session", "scope", "rewrite", "audit"] {
        let plan = preview(&mut session, &vault, path).unwrap();
        let mut request = selection(&plan);
        match change {
            "file" => fs::write(path,CSV.replace("u2","changed")).unwrap(),
            "session" => { vault.lock().unwrap();vault.unlock(PASSWORD).unwrap(); },
            "scope" => request.items[1].environment = "elsewhere".into(),
            "rewrite" => request.replace_http_values = true,
            _ => vault.db().execute_batch("CREATE TEMP TRIGGER refuse_second BEFORE INSERT ON audit_log WHEN (SELECT COUNT(*) FROM credentials)=2 BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap()
        }
        assert!(session.commit(&vault, request).is_err(), "{change}");
        assert!(vault.list_credentials().unwrap().is_empty(), "{change}");
        fs::write(path, CSV).unwrap();
        if change == "audit" {
            vault
                .db()
                .execute_batch("DROP TRIGGER refuse_second")
                .unwrap();
        }
    }
    let plan = preview(&mut session, &vault, path).unwrap();
    let mut request = selection(&plan);
    request.items[1].selected = false;
    let outcome = session.commit(&vault, request).unwrap();
    assert_eq!((outcome.stored, outcome.skipped), (1, 3));
    assert!(session.commit(&vault, selection(&plan)).is_err());
    let saved = vault.get_credential_in_project("default", "Café").unwrap();
    assert_eq!(saved.credential_type, CredentialType::WebsiteLogin);
    assert_eq!(saved.origin, "https://login.example.test:8443");
    assert_eq!(saved.lifecycle_state, LIFECYCLE_PENDING);
    assert_eq!(saved.tags, ["été", "東京"]);
    let value: Value = serde_json::from_str(
        &vault
            .decrypt_credential_value_in_project("default", "Café")
            .unwrap(),
    )
    .unwrap();
    assert!(value == json!({"username":"私用","password":"test,\"ç"}));
    let retry = preview(&mut session, &vault, path).unwrap();
    assert_eq!(retry.items[0].conflict, "same");
    let mut request = selection(&retry);
    request.items[1].selected = false;
    let outcome = session.commit(&vault, request).unwrap();
    assert_eq!((outcome.stored, outcome.reused), (0, 1));
    assert!(fs::read_to_string(path).unwrap() == CSV);

    fs::write(path, CSV.replace("私用", "updated")).unwrap();
    let replace = preview(&mut session, &vault, path).unwrap();
    assert_eq!(replace.items[0].conflict, "different");
    let mut request = selection(&replace);
    request.items[0].conflict_action = ConflictAction::Replace;
    request.items[1].selected = false;
    session.commit(&vault, request).unwrap();
    assert!(
        vault
            .decrypt_credential_value_in_project("default", "Café")
            .unwrap()
            .contains("updated")
    );

    fs::write(
        path,
        CSV.replace("login.example.test", "another.example.test"),
    )
    .unwrap();
    let changed = preview(&mut session, &vault, path).unwrap();
    assert_eq!(changed.items[0].conflict, "scope_conflict");
    let mut request = selection(&changed);
    request.items[0].conflict_action = ConflictAction::Replace;
    assert!(session.commit(&vault, request).is_err());

    fs::write(path, CSV.replace("Second", "Café")).unwrap();
    let duplicate = preview(&mut session, &vault, path).unwrap();
    assert!(session.commit(&vault, selection(&duplicate)).is_err());
    fs::write(
        path,
        b"Title,URL,Username,Password\nA,https://a.test,x,\xff",
    )
    .unwrap();
    assert!(preview(&mut session, &vault, path).is_err());
    fs::write(
        path,
        "Title,URL,Username,Password\nA,https://a.test,x,\"truncated",
    )
    .unwrap();
    assert!(preview(&mut session, &vault, path).is_err());

    let exported = json!({"accounts":[{"vaults":[{"items":[
        {"state":"active","categoryUuid":"001","overview":{"title":"工作","url":"https://work.example.test","urls":[{"url":"https://other.example.test"}],"tags":["équipe"]},
         "details":{"loginFields":[{"designation":"username","value":"user-canary"},{"designation":"password","value":"password-canary"}],
            "passkeys":["passkey-canary"],"sections":[{"fields":[{"value":{"totp":"otp-canary"}},{"value":{"concealed":"custom-canary"}}]}]}},
        {"state":"active","categoryUuid":"002"}
    ]}]}]});
    let raw = serde_json::to_vec(&exported).unwrap();
    let path = Path::new("logins.1pux");
    for bytes in [
        archive(&raw, "../outside", 1),
        archive(&raw, "files/../outside", 1),
        archive(&raw, "files/oversized", 8 * 1024 * 1024),
        archive(
            exported
                .to_string()
                .replace(r#""title":"#, r#""title":"Duplicate","title":"#)
                .as_bytes(),
            "files/entry",
            1,
        ),
        archive(&[0xff], "files/entry", 1),
    ] {
        fs::write(path, bytes).unwrap();
        assert!(preview(&mut session, &vault, path).is_err());
        assert_eq!(vault.list_credentials().unwrap().len(), 1);
    }
    let bytes = archive(&raw, "files/document", 12);
    fs::write(path, &bytes).unwrap();
    let plan = preview(&mut session, &vault, path).unwrap();
    assert!(!serde_json::to_string(&plan).unwrap().contains("canary"));
    let report = plan.logins.as_ref().unwrap();
    assert_eq!(
        (
            report.records,
            report.skipped,
            report.attachments,
            report.extra_origins,
            report.otp,
            report.passkeys,
            report.other_fields
        ),
        (2, 1, 1, 1, 1, 1, 1)
    );
    assert_eq!(session.commit(&vault, selection(&plan)).unwrap().stored, 1);
    assert!(fs::read(path).unwrap() == bytes);
    let login = vault.get_credential_in_project("default", "工作").unwrap();
    assert_eq!(login.tags, ["équipe"]);
    assert_eq!(login.origin, "https://work.example.test");
    let value: Value = serde_json::from_str(
        &vault
            .decrypt_credential_value_in_project("default", "工作")
            .unwrap(),
    )
    .unwrap();
    assert!(value == json!({"username":"user-canary","password":"password-canary"}));

    let flat = Path::new(".env");
    fs::write(flat, "CI_TOKEN=fixture-key\n").unwrap();
    let plan = preview(&mut session, &vault, flat).unwrap();
    assert!(plan.logins.is_none());
    let mut request = selection(&plan);
    request.items[0].hosts = vec!["ci.example.test".into()];
    request.replace_http_values = true;
    let outcome = session.commit(&vault, request).unwrap();
    assert_eq!(outcome.stored, 1);
    assert_eq!(outcome.sources[0].updated, 1);
    assert!(
        fs::read_to_string(flat)
            .unwrap()
            .starts_with("CI_TOKEN=wk_")
    );
}
