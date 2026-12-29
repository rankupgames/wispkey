use super::*;
use crate::core::relay::RelayUpdate;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{Ed25519KeyPair, KeyPair};

const CHILD: &str = "WISPKEY_MACHINE_CHILD";
const MASTER: &str = "synthetic-machine-master";
const ACCOUNT: &str = "acct_synthetic";
const TARGET: &str = "x86_64-unknown-linux-gnu";

/// Runs one test in a child process with an isolated vault and session.
fn isolated(test: &str) -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let directory = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("modules::cloud::machine::tests::{test}"),
        ])
        .env(CHILD, "1")
        .env(
            "WISPKEY_VAULT_PATH",
            directory.path().canonicalize().unwrap(),
        )
        .env("WISPKEY_PROTECTOR", "file")
        .env("WISPKEY_SESSION_TIMEOUT", "30")
        .env_remove("WISPKEY_PROJECT")
        .output()
        .unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

fn unlocked() -> Vault {
    Vault::init(MASTER).unwrap();
    let mut vault = Vault::open().unwrap();
    vault.unlock(MASTER).unwrap();
    vault
}

fn scope(create_projects: bool) -> ReportScope {
    ReportScope {
        platform: TARGET,
        since_ms: 0,
        create_projects,
    }
}

fn project(id: &str, name: &str) -> CloudProject {
    CloudProject {
        id: id.into(),
        name: name.into(),
    }
}

fn names(vault: &Vault) -> Vec<String> {
    let projects = vault.list_projects().unwrap();
    projects.into_iter().map(|project| project.name).collect()
}

#[test]
fn reports_are_off_by_default_and_a_dev_build_cannot_enable_them() {
    if !isolated("reports_are_off_by_default_and_a_dev_build_cannot_enable_them") {
        return;
    }
    let off = MachineReportSetting {
        machine_reports: false,
        create_projects: false,
    };
    assert_eq!(machine_report_setting().unwrap(), off);
    assert!(ReportScope::opted_in(ACCOUNT).is_none());
    assert!(set_machine_reports(true, false).is_err());
    assert!(!opt_in_path().exists());

    // A copied setting still sends nothing from a development build, and it
    // never covers another account.
    write_opt_in(&OptIn {
        account: ACCOUNT.into(),
        since_ms: 5,
        create_projects: true,
    })
    .unwrap();
    assert!(ReportScope::load(ACCOUNT).is_none());
    assert!(ReportScope::opted_in("acct_other").is_none());
    assert_eq!(ReportScope::opted_in(ACCOUNT).is_some(), PLATFORM.is_some());
    assert_eq!(machine_report_setting().unwrap(), off);

    std::fs::write(opt_in_path(), b"{}").unwrap();
    assert!(ReportScope::opted_in(ACCOUNT).is_none());
    assert!(machine_report_setting().is_err());
    set_machine_reports(false, false).unwrap();
    set_machine_reports(false, false).unwrap();
    assert!(!opt_in_path().exists());
}

#[tokio::test]
async fn an_owner_report_has_only_fixed_metadata() {
    if !isolated("an_owner_report_has_only_fixed_metadata") {
        return;
    }
    let vault = unlocked();
    let log = |event: &str, denied| {
        crate::audit::try_log_event(
            vault.db(),
            event,
            Some("private-credential"),
            Some("wk_private_token"),
            Some("private.example.test"),
            Some("/private/path"),
            Some("GET"),
            Some(200),
            denied,
            Some("private reason"),
            Some("private-project"),
        )
        .unwrap();
    };
    for _ in 0..EVENT_LIMIT + 5 {
        log("CredentialUsed", false);
    }
    log("PolicyDenied", true);
    log("CredentialRemoved", false);
    let rows = || -> i64 {
        vault
            .db()
            .query_row("SELECT COUNT(*) FROM audit_log", [], |row| row.get(0))
            .unwrap()
    };
    let before = rows();
    let mut reporter = Reporter {
        mcp: Some((Instant::now(), CheckState::Ok)),
        ..Reporter::default()
    };
    let report = reporter
        .owner_report(&scope(false), "machine-a", ACCOUNT)
        .await
        .unwrap();
    assert_eq!(rows(), before, "the audit check leaves no row");
    assert_eq!(report.checks.audit_log, CheckState::Ok);
    assert_eq!(report.events.len(), EVENT_LIMIT);
    assert_eq!(
        (report.events[0].event, report.events[0].result),
        ("policy_check", "denied")
    );
    let shown = serde_json::to_string(&report).unwrap();
    assert!(!shown.contains("private") && !shown.contains("CredentialRemoved"));
    assert!(!shown.contains(&*Vault::vault_dir().to_string_lossy()));

    // The IDs are stable for one machine and differ on another.
    let ids = |machine| -> Vec<String> {
        let events = vault_events(&vault, machine, 0).unwrap();
        events.into_iter().map(|event| event.id).collect()
    };
    assert_eq!(ids("machine-a"), ids("machine-a"));
    assert_ne!(ids("machine-a"), ids("machine-b"));
    assert!(
        ids("machine-a").iter().all(|id| {
            uuid::Uuid::parse_str(id).is_ok_and(|parsed| parsed.get_version_num() == 4)
        })
    );
    // Activity from before the opt-in stays private.
    assert!(
        vault_events(&vault, "machine-a", now_ms() + 60_000)
            .unwrap()
            .is_empty()
    );

    Vault::lock_session().unwrap();
    assert!(
        reporter
            .owner_report(&scope(false), "machine-a", ACCOUNT)
            .await
            .is_none()
    );
}

#[test]
fn only_projects_created_here_are_confirmed_in_the_next_report() {
    if !isolated("only_projects_created_here_are_confirmed_in_the_next_report") {
        return;
    }
    let vault = unlocked();
    vault.create_project("unrelated", "local").unwrap();
    let active = crate::core::resolve_active_project();
    let mut reporter = Reporter::default();
    let confirmed = |reporter: &Reporter| {
        reporter
            .confirmed_projects(&vault, &scope(true), ACCOUNT)
            .unwrap()
    };
    let offered = [
        project("p_1", "client-alpha"),
        project("p_2", "unrelated"),
        project("p_3", "default"),
    ];

    // Reports alone do not permit project creation.
    reporter.bind(ACCOUNT, 1, "machine-a");
    reporter.owner_projects(&scope(false), ACCOUNT, &offered);
    assert_eq!(names(&vault), ["default", "unrelated"]);
    assert!(confirmed(&reporter).is_empty());

    reporter.owner_projects(&scope(true), ACCOUNT, &offered);
    assert_eq!(names(&vault), ["client-alpha", "default", "unrelated"]);
    assert_eq!(confirmed(&reporter), ["p_1"]);
    assert_eq!(crate::core::resolve_active_project(), active);

    // A repeated offer confirms the same project and creates nothing.
    reporter.owner_projects(&scope(true), ACCOUNT, &offered);
    assert_eq!(confirmed(&reporter), ["p_1"]);
    // A new name for that ID, or a second ID for that name, is not confirmed.
    reporter.owner_projects(
        &scope(true),
        ACCOUNT,
        &[project("p_1", "renamed"), project("p_4", "client-alpha")],
    );
    assert!(confirmed(&reporter).is_empty());
    // The record of one account does not confirm the project for another.
    reporter.owner_projects(&scope(true), "acct_other", &offered[..1]);
    assert!(confirmed(&reporter).is_empty());
    assert_eq!(names(&vault).len(), 3);

    // Another account, generation or machine never sends these results.
    for (account, generation, machine) in [
        ("acct_other", 1, "machine-a"),
        (ACCOUNT, 2, "machine-a"),
        (ACCOUNT, 1, "machine-b"),
    ] {
        reporter.bind(ACCOUNT, 1, "machine-a");
        reporter.owner_projects(&scope(true), ACCOUNT, &offered);
        reporter.failed_update = Some("synthetic".into());
        reporter.bind(ACCOUNT, 1, "machine-a");
        assert_eq!(confirmed(&reporter), ["p_1"]);
        reporter.bind(account, generation, machine);
        assert!(confirmed(&reporter).is_empty() && reporter.failed_update.is_none());
    }

    reporter.bind(ACCOUNT, 1, "machine-a");
    reporter.owner_projects(&scope(true), ACCOUNT, &offered);
    assert_eq!(confirmed(&reporter), ["p_1"]);
    assert!(
        reporter
            .requester_report(&scope(true))
            .synced_projects
            .is_empty()
    );
    assert!(
        reporter
            .confirmed_projects(&vault, &scope(false), ACCOUNT)
            .unwrap()
            .is_empty()
    );
    vault.delete_project("client-alpha").unwrap();
    assert!(confirmed(&reporter).is_empty());
    vault
        .create_project("client-alpha", "unrelated replacement")
        .unwrap();
    assert!(confirmed(&reporter).is_empty());
    reporter.owner_projects(&scope(true), ACCOUNT, &offered);
    assert!(confirmed(&reporter).is_empty());

    Vault::lock_session().unwrap();
    reporter.owner_projects(&scope(true), ACCOUNT, &[project("p_5", "locked")]);
    assert!(confirmed(&reporter).is_empty());
}

#[test]
fn a_failed_record_leaves_no_project_and_the_account_limit_holds() {
    if !isolated("a_failed_record_leaves_no_project_and_the_account_limit_holds") {
        return;
    }
    let vault = unlocked();
    vault
        .db()
        .execute_batch(
            "CREATE TEMP TRIGGER refuse BEFORE INSERT ON vault_meta
             BEGIN SELECT RAISE(ABORT, 'synthetic'); END",
        )
        .unwrap();
    let offered = project("p_1", "client-alpha");
    assert!(create_cloud_project(&vault, ACCOUNT, &offered).is_err());
    assert_eq!(names(&vault), ["default"]);
    vault.db().execute_batch("DROP TRIGGER refuse").unwrap();

    for index in 0..CREATED_PROJECT_LIMIT {
        vault
            .db()
            .execute(
                "INSERT INTO vault_meta (key, value) VALUES (?1, 'synthetic')",
                [format!("cloud_project_v1:{ACCOUNT}:old_{index}")],
            )
            .unwrap();
    }
    assert!(!create_cloud_project(&vault, ACCOUNT, &offered).unwrap());
    assert_eq!(names(&vault), ["default"]);
    assert!(create_cloud_project(&vault, "acct_other", &offered).unwrap());
}

#[tokio::test]
async fn an_authorization_is_used_once_and_a_rejected_update_is_reported() {
    if !isolated("an_authorization_is_used_once_and_a_rejected_update_is_reported") {
        return;
    }
    let owner = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
    let owner_key: [u8; 32] = owner.public_key().as_ref().try_into().unwrap();
    let update = RelayUpdate {
        id: uuid::Uuid::new_v4().to_string(),
        generation: 1,
        machine_id: "machine-a".into(),
        from_version: "0.8.16".into(),
        version: "0.8.17".into(),
        platform: TARGET.into(),
        sha256: "ab".repeat(32),
        expires_at: now_ms() + 600_000,
    };
    let signed = |key: &Ed25519KeyPair| DeliveredUpdate {
        update: update.clone(),
        authorization: URL_SAFE_NO_PAD
            .encode(key.sign(update.message(ACCOUNT).unwrap().as_bytes())),
    };
    let machine = UpdateMachine {
        account: ACCOUNT,
        generation: 1,
        owner_key: &owner_key,
        machine_id: "machine-a",
        version: "0.8.16",
        platform: TARGET,
    };
    let marker = Vault::vault_dir()
        .join("cloud-machine-updates")
        .join(&update.id);

    let mut reporter = Reporter::default();
    let other = Ed25519KeyPair::from_seed_unchecked(&[2; 32]).unwrap();
    reporter.delivered(Some(signed(&other)), &machine).await;
    let report = reporter.requester_report(&scope(false));
    assert_eq!(report.failed_update.as_ref(), Some(&update.id));
    assert!(!marker.exists(), "a rejected update uses nothing");
    reporter.delivered(None, &machine).await;
    assert!(reporter.failed_update.is_none());

    assert!(accept_update(&signed(&owner), &machine, now_ms()).unwrap());
    assert!(!accept_update(&signed(&owner), &machine, now_ms()).unwrap());
    assert!(marker.exists());
    // A replay is ignored. It is not verified again and is not a failure.
    reporter.delivered(Some(signed(&owner)), &machine).await;
    assert!(reporter.failed_update.is_none());
    assert!(accept_update(&signed(&owner), &machine, update.expires_at).is_err());
}
