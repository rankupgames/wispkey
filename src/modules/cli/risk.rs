mod git;
mod rules;
mod sarif;
mod scan;

use crate::core::{self, CredentialType, Vault, WebsiteLoginPayload, auth::ProviderExpiry};
use chrono::Utc;
use serde::Serialize;
use std::{borrow::Cow, collections::HashMap, path::PathBuf};
use zeroize::{Zeroize, Zeroizing};

#[derive(clap::Subcommand)]
pub enum RiskCommand {
    /// Check named files, staged changes, or commit history for supported secret patterns
    Scan(ScanArgs),
    /// Evaluate eligible website logins and registered deadlines in one unlocked project.
    Vault {
        #[arg(long)]
        project: Option<String>,
    },
}

#[derive(clap::Args)]
pub struct ScanArgs {
    /// Regular UTF-8 files below this directory
    #[arg(required_unless_present_any = ["staged", "history"], conflicts_with_all = ["staged", "history"])]
    files: Vec<PathBuf>,
    /// Scan the staged version of each changed file in this Git repository
    #[arg(long, conflicts_with = "history")]
    staged: bool,
    /// Scan each file version reachable from a ref or worktree HEAD
    #[arg(long)]
    history: bool,
    /// Newest commits to scan; older history makes the result incomplete
    #[arg(long, conflicts_with_all = ["files", "staged"], default_value_t = 10_000,
          value_parser = clap::value_parser!(u32).range(1..=1_000_000))]
    max_commits: u32,
    /// Largest file or Git blob to evaluate, in MiB
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u64).range(1..=64))]
    max_file_mib: u64,
    /// TOML file below this directory with custom detectors and suppressions
    #[arg(long)]
    rules: Option<PathBuf>,
    /// Print SARIF 2.1.0 instead of the JSON report
    #[arg(long)]
    sarif: bool,
}

#[derive(Default, Serialize)]
struct Finding {
    id: String,
    kind: Cow<'static, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential_id: Option<String>,
}

#[derive(Default, Serialize)]
struct Report {
    evaluated: usize,
    not_evaluated: usize,
    suppressed: usize,
    findings: Vec<Finding>,
}

impl Report {
    fn record(&mut self, id: &str, kind: &'static str) {
        self.findings.push(Finding {
            id: format!("{kind}:{id}"),
            kind: kind.into(),
            credential_id: Some(id.to_owned()),
            ..Finding::default()
        });
    }
}

pub fn handle_risk(command: RiskCommand) {
    let (report, as_sarif) = match command {
        RiskCommand::Scan(args) => (scan::run(&args), args.sarif),
        RiskCommand::Vault { project } => (
            vault_health(&project.unwrap_or_else(core::resolve_active_project)),
            false,
        ),
    };
    let code = if report.not_evaluated > 0 {
        2
    } else {
        i32::from(!report.findings.is_empty())
    };
    super::shared::print_json(if as_sarif {
        sarif::render(&report)
    } else {
        serde_json::json!({"complete":code!=2,"breach_feed":"not_checked","report":report})
    });
    if code != 0 {
        super::exit(code)
    }
}

fn vault_health(project: &str) -> Report {
    evaluate_project(project).unwrap_or_else(|_| Report {
        not_evaluated: 1,
        ..Report::default()
    })
}

fn evaluate_project(project: &str) -> core::Result<Report> {
    let vault = Vault::open_with_session()?;
    let tx =
        rusqlite::Transaction::new_unchecked(vault.db(), rusqlite::TransactionBehavior::Immediate)?;
    let pin = vault.pin_current_session()?;
    let mut report = Report::default();
    // Equality tags live only for this evaluation. Drop each password immediately.
    let key = ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &ring::rand::SystemRandom::new())
        .map_err(|_| core::VaultError::AuthRejected("risk evaluation unavailable"))?;
    let mut groups: HashMap<Vec<u8>, Vec<String>> = HashMap::new();
    let now = Utc::now();
    for credential in vault.list_credentials_in_project(project)? {
        let id = &credential.id;
        // Never use an untrusted database label or arbitrary string as a report identifier.
        uuid::Uuid::parse_str(id)
            .map_err(|_| core::VaultError::AuthRejected("invalid credential id"))?;
        let auth = vault.auth_metadata_for_id(id)?;
        if let Some(auth) = auth {
            if auth.use_until.is_some_and(|deadline| deadline <= now)
                || matches!(auth.provider_expiry, ProviderExpiry::ExpiresAt { at } if at <= now)
            {
                report.record(id, "expired");
            }
            report.evaluated += 1;
        }
        if credential.credential_type != CredentialType::WebsiteLogin {
            continue;
        }
        if credential.lifecycle_state == core::LIFECYCLE_ARCHIVED {
            report.not_evaluated += 1;
            report.record(id, "not_evaluated");
            continue;
        }
        let login = vault
            .decrypt_credential_value_in_project(project, &credential.name)
            .ok()
            .and_then(|raw| serde_json::from_str::<WebsiteLoginPayload>(&Zeroizing::new(raw)).ok());
        let Some(mut login) = login else {
            report.not_evaluated += 1;
            report.record(id, "not_evaluated");
            continue;
        };
        login.username.zeroize();
        let password = Zeroizing::new(login.password);
        let first = password.chars().next();
        if password.chars().count() < 12 || password.chars().all(|c| Some(c) == first) {
            report.record(id, "weak_password");
        }
        let tag = ring::hmac::sign(&key, password.as_bytes());
        groups
            .entry(tag.as_ref().to_vec())
            .or_default()
            .push(credential.id);
        report.evaluated += 1;
    }
    for group in groups.values().filter(|g| g.len() > 1) {
        for id in group {
            report.record(id, "reused_password")
        }
    }
    report.findings.sort_by(|a, b| a.id.cmp(&b.id));
    pin.validate(&vault)?;
    tx.commit()?;
    Ok(report)
}
