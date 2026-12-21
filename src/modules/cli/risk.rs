use crate::core::{self, CredentialType, Vault, WebsiteLoginPayload, auth::ProviderExpiry};
use chrono::Utc;
use serde::Serialize;
use std::{
    collections::HashMap,
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

#[derive(clap::Subcommand)]
pub enum RiskCommand {
    /// Scan named UTF-8 files below this directory. Locations use one-based argument numbers.
    Scan {
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Evaluate eligible website logins and registered deadlines in one unlocked project.
    Vault {
        #[arg(long)]
        project: Option<String>,
    },
}

#[derive(Serialize)]
struct Finding {
    id: String,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential_id: Option<String>,
}

#[derive(Default, Serialize)]
struct Report {
    evaluated: usize,
    not_evaluated: usize,
    findings: Vec<Finding>,
}

impl Report {
    fn record(&mut self, id: &str, kind: &'static str) {
        self.findings.push(Finding {
            id: format!("{kind}:{id}"),
            kind,
            file: None,
            line: None,
            credential_id: Some(id.to_owned()),
        });
    }
}

pub fn handle_risk(command: RiskCommand) {
    let report = match command {
        RiskCommand::Scan { files } => scan(&files),
        RiskCommand::Vault { project } => {
            vault_health(&project.unwrap_or_else(core::resolve_active_project))
        }
    };
    let code = if report.not_evaluated > 0 {
        2
    } else {
        i32::from(!report.findings.is_empty())
    };
    super::shared::print_json(
        serde_json::json!({"complete":code!=2,"breach_feed":"not_checked","report":report}),
    );
    if code != 0 {
        super::exit(code)
    }
}

fn read_file(path: &Path) -> Option<Zeroizing<String>> {
    const LIMIT: u64 = 1024 * 1024;
    let mut local = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => continue,
            Component::Normal(name) => local.push(name),
            _ => return None,
        }
        let metadata = fs::symlink_metadata(&local).ok()?;
        if metadata.is_symlink() {
            return None;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || local.as_os_str().as_encoded_bytes().contains(&b':')
            {
                return None;
            }
        }
    }
    let metadata = fs::symlink_metadata(&local).ok()?;
    if !metadata.is_file() || metadata.len() > LIMIT {
        return None;
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(local).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut body = Zeroizing::new(String::new());
    file.take(LIMIT + 1).read_to_string(&mut body).ok()?;
    (body.len() <= LIMIT as usize && !body.contains('\0')).then_some(body)
}

fn scan(files: &[PathBuf]) -> Report {
    let mut report = Report::default();
    for (index, path) in files.iter().enumerate() {
        let Some(body) = read_file(path) else {
            report.not_evaluated += 1;
            report.findings.push(Finding {
                id: format!("unreadable:{}", index + 1),
                kind: "not_evaluated",
                file: Some(index + 1),
                line: None,
                credential_id: None,
            });
            continue;
        };
        report.evaluated += 1;
        let key = ring::digest::digest(&ring::digest::SHA256, path.as_os_str().as_encoded_bytes());
        let location = uuid::Uuid::from_slice(&key.as_ref()[..16]).expect("fixed digest length");
        for (line, text) in body.lines().enumerate() {
            if let Some(kind) = super::guard::leaked_secret_kind(text) {
                report.findings.push(Finding {
                    id: format!("{location}:{}:{kind}", line + 1),
                    kind,
                    file: Some(index + 1),
                    line: Some(line + 1),
                    credential_id: None,
                });
            }
        }
    }
    report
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
