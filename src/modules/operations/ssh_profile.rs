//! Owner-private SSH profile validation and operation binding. No requester-supplied data establishes authority.
use super::{CheckReport, catalog, credential_set};
use crate::core::relay::valid_operation_id;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use std::collections::HashSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profiles {
    version: u32,
    profile: Vec<Profile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    id: String,
    project_id: String,
    requester_principal: String,
    expires_at: String,
    max_grant_seconds: u32,
    ssh: catalog::RawSshTarget,
    helper_config_sha256: Option<String>,
    allow: Vec<Permission>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum Permission {
    Exec {
        program: String,
        args: Vec<String>,
    },
    Upload {
        root: String,
        overwrite: bool,
    },
    Download {
        root: String,
        #[serde(default)]
        overwrite: bool,
    },
}

impl Permission {
    fn valid(&self) -> bool {
        match self {
            Self::Exec { program, args } => {
                catalog::valid_file_path(program)
                    && (program.starts_with('/') || program.ends_with(".exe"))
                    && args.len() <= 16
                    && args
                        .iter()
                        .all(|arg| arg.len() <= 255 && !arg.chars().any(char::is_control))
            }
            Self::Upload { root, .. } | Self::Download { root, .. } => {
                catalog::valid_file_path(root)
            }
        }
    }
}

#[derive(clap::Subcommand)]
pub enum SshRequest {
    /// Match a program and its complete argument list
    Exec {
        program: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Check an upload destination
    Upload {
        path: String,
        #[arg(long)]
        overwrite: bool,
    },
    /// Check a download source
    Download {
        path: String,
        #[arg(long)]
        overwrite: bool,
    },
}

// A component boundary is mandatory. The destination must also check open
// handles before performing I/O. A lexical check cannot detect symlinks.
fn beneath(root: &str, path: &str) -> bool {
    catalog::valid_file_path(path)
        && path
            .strip_prefix(root)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

impl SshRequest {
    fn permitted(&self, permissions: &[Permission]) -> bool {
        match self {
            Self::Exec { program, args } => permissions.iter().any(|rule|
                matches!(rule, Permission::Exec { program: p, args: a } if p == program && a == args)),
            Self::Download { path, overwrite } => permissions.iter().any(|rule|
                matches!(rule, Permission::Download { root, overwrite: allowed } if beneath(root, path) && (!overwrite || *allowed))),
            Self::Upload { path, overwrite } => permissions.iter().any(|rule| {
                matches!(rule, Permission::Upload { root, overwrite: allowed }
                    if beneath(root, path) && (!overwrite || *allowed))
            }),
        }
    }
}

pub(super) fn check(
    raw: &str,
    name: &str,
    request: Option<&SshRequest>,
) -> Result<CheckReport, &'static str> {
    validate(raw, name, request)?;
    Ok(CheckReport {
        configuration_valid: true,
        checked_operations: 1,
        catalog_revision: credential_set::sha256_hex(raw.as_bytes()),
        credential_verified: false,
        live_target_verified: false,
        execution_available: false,
        execution_authorized: false,
        requester_authenticated: false,
    })
}

struct ValidatedProfile {
    project_id: String,
    requester: String,
    expires_at: DateTime<Utc>,
    lifetime: u32,
    target: catalog::SshTarget,
    helper_digest: Option<String>,
    permissions: Vec<Permission>,
}

pub(super) struct ReviewedCommand {
    pub digest: String,
    pub revision: String,
    pub display: String,
}

fn bound_profile(
    entry: &catalog::Operation,
    target: &catalog::SshTarget,
) -> Result<(ValidatedProfile, String), &'static str> {
    let raw = super::identity::read_private_catalog(
        &crate::core::Vault::vault_dir().join("ssh-profiles.toml"),
    )
    .map_err(|_| "SSH profile file is unavailable or unsafe")?;
    let profile = validate(&raw, &entry.id, None)?;
    if profile.project_id != entry.project_id
        || profile.requester != entry.requester_principal
        || profile.expires_at < entry.expires_at
        || profile.lifetime < entry.max_grant_seconds
        || &profile.target != target
    {
        return Err("SSH profile does not match operation");
    }
    Ok((profile, credential_set::sha256_hex(raw.as_bytes())))
}

pub(super) fn bind_transfer(entry: &catalog::Operation) -> Result<Option<String>, &'static str> {
    let catalog::OperationKind::Sftp(ssh, manifest) = &entry.kind else {
        return Ok(None);
    };
    let (profile, revision) = bound_profile(entry, ssh)?;
    if !manifest.files.iter().all(|file| {
        let path = manifest.remote_path(file);
        let request = if manifest.upload() {
            SshRequest::Upload {
                path,
                overwrite: manifest.overwrite,
            }
        } else {
            SshRequest::Download {
                path,
                overwrite: manifest.overwrite,
            }
        };
        request.permitted(&profile.permissions)
    }) {
        return Err("transfer outside SSH profile scope");
    }
    Ok(Some(revision))
}

pub(super) fn bind_command(
    entry: &catalog::Operation,
) -> Result<Option<ReviewedCommand>, &'static str> {
    let catalog::OperationKind::SshCredentialSet(set) = &entry.kind else {
        return Ok(None);
    };
    if set.helper_version != Some(credential_set::TOKEN_PROTOCOL) {
        return Ok(None);
    }
    let (profile, revision) = bound_profile(entry, &set.ssh)?;
    if profile.helper_digest.as_ref() != Some(&set.helper_config_sha256) {
        return Err("SSH profile does not match operation");
    }
    let mut commands = profile.permissions.iter().filter_map(|rule| match rule {
        Permission::Exec { program, args } => Some((program, args)),
        _ => None,
    });
    let Some((program, args)) = commands.next() else {
        return Err("SSH profile requires a command");
    };
    if commands.next().is_some() {
        return Err("SSH operation requires one exact command");
    }
    Ok(Some(ReviewedCommand {
        digest: credential_set::command_digest(program, args),
        revision,
        display: serde_json::to_string(&(program, args)).map_err(|_| "invalid SSH command")?,
    }))
}

fn validate(
    raw: &str,
    name: &str,
    request: Option<&SshRequest>,
) -> Result<ValidatedProfile, &'static str> {
    let profiles: Profiles = toml::from_str(raw).map_err(|_| "invalid SSH profiles")?;
    if profiles.version != 3 || !(1..=32).contains(&profiles.profile.len()) {
        return Err("invalid SSH profile version or count");
    }
    let mut matched = None;
    let mut ids = HashSet::new();
    let now = Utc::now();
    for profile in profiles.profile {
        let selected = profile.id == name;
        if !valid_operation_id(&profile.id)
            || !ids.insert(profile.id)
            || (profile.project_id != "default" && !catalog::canonical_uuid(&profile.project_id))
            || !profile
                .requester_principal
                .strip_prefix("relay:")
                .is_some_and(catalog::valid_relay_key)
                && !profile
                    .requester_principal
                    .strip_prefix("instance:")
                    .is_some_and(catalog::canonical_uuid)
        {
            return Err("invalid SSH profile scope");
        }
        let expiry = DateTime::parse_from_rfc3339(&profile.expires_at)
            .map_err(|_| "invalid SSH profile expiry")?
            .with_timezone(&Utc);
        if expiry <= now
            || expiry.to_rfc3339_opts(SecondsFormat::Secs, true) != profile.expires_at
            || !(1..=300).contains(&profile.max_grant_seconds)
        {
            return Err("expired or invalid SSH profile lifetime");
        }
        let target = catalog::parse_ssh_target(profile.ssh, &[])?;
        let exec = profile
            .allow
            .iter()
            .any(|rule| matches!(rule, Permission::Exec { .. }));
        if target.identity_credential_id.is_none()
            || target.helper_path.is_some() != exec
            || profile.helper_config_sha256.is_some() != exec
            || profile
                .helper_config_sha256
                .as_deref()
                .is_some_and(|digest| !credential_set::valid_sha256(digest))
        {
            return Err("invalid SSH profile identity or helper pin");
        }
        if !(1..=32).contains(&profile.allow.len()) || !profile.allow.iter().all(Permission::valid)
        {
            return Err("invalid SSH permission");
        }
        if selected && request.is_some_and(|r| !r.permitted(&profile.allow)) {
            return Err("SSH request outside profile scope");
        }
        let mut upload_roots: Vec<String> = Vec::new();
        let mut download_roots: Vec<String> = Vec::new();
        for permission in &profile.allow {
            let (root, roots) = match permission {
                Permission::Upload { root, .. } => (root, &mut upload_roots),
                Permission::Download { root, .. } => (root, &mut download_roots),
                Permission::Exec { .. } => continue,
            };
            let key = if root.starts_with('/') {
                root.clone()
            } else {
                root.to_ascii_lowercase()
            };
            if roots.iter().any(|other| {
                other == &key
                    || key.starts_with(&format!("{other}/"))
                    || other.starts_with(&format!("{key}/"))
            }) {
                return Err("overlapping SSH transfer roots");
            }
            roots.push(key);
        }
        if selected {
            matched = Some(ValidatedProfile {
                project_id: profile.project_id,
                requester: profile.requester_principal,
                expires_at: expiry,
                lifetime: profile.max_grant_seconds,
                target,
                helper_digest: profile.helper_config_sha256,
                permissions: profile.allow,
            });
        }
    }
    matched.ok_or("SSH profile not found")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(raw: &str, name: &str) -> Result<CheckReport, &'static str> {
        super::check(raw, name, None)
    }

    #[test]
    fn exact_command_and_transfer_permissions_never_authorize_other_paths() {
        let nested = format!(
            "{PROFILE}\n[[profile.allow]]\nkind='upload'\nroot='C:/work/INPUT/sub'\noverwrite=true"
        );
        assert!(check(&nested, "worker").is_err());
        let allowed = |r| super::check(PROFILE, "worker", Some(&r)).is_ok();
        assert!(allowed(SshRequest::Exec {
            program: "/usr/bin/true".into(),
            args: vec![]
        }));
        assert!(!allowed(SshRequest::Exec {
            program: "/usr/bin/true".into(),
            args: vec!["extra".into()]
        }));
        let upload = |path: &str, overwrite| SshRequest::Upload {
            path: path.into(),
            overwrite,
        };
        assert!(allowed(upload("C:/Work/input/a.txt", false)));
        assert!(!allowed(upload("C:/Work/input/a.txt", true)));
        for path in [
            "C:/Work/input2/a",
            "C:/Work/input/../a",
            "C:/Work/input/NUL.txt",
            "/work/output/a",
        ] {
            assert!(!allowed(upload(path, false)));
        }
        assert!(allowed(SshRequest::Download {
            overwrite: false,
            path: "/work/output/a".into()
        }));
        assert!(!allowed(SshRequest::Download {
            overwrite: false,
            path: "/work/output-old/a".into()
        }));
    }

    const PROFILE: &str = r#"version = 3
[[profile]]
id = "worker"
project_id = "default"
requester_principal = "instance:00000000-0000-4000-8000-000000000001"
expires_at = "2099-01-01T00:00:00Z"
max_grant_seconds = 60
helper_config_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
[profile.ssh]
address = "192.0.2.1"
port = 22
account = "restricted"
host_key_algorithm = "ssh-ed25519"
host_key_sha256 = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
helper_path = "/usr/local/libexec/wispkey-helper"
identity_credential_id = "00000000-0000-4000-8000-000000000009"
[[profile.allow]]
kind = "exec"
program = "/usr/bin/true"
args = []
[[profile.allow]]
kind = "upload"
root = "C:/Work/input"
overwrite = false
[[profile.allow]]
kind = "download"
root = "/work/output"
"#;

    #[test]
    fn profile_check_never_grants_access_or_returns_private_metadata() {
        let result = check(PROFILE, "worker").unwrap();
        assert!(!result.execution_available && !result.execution_authorized);
        assert!(
            !result.requester_authenticated
                && !result.credential_verified
                && !result.live_target_verified
        );
        let json = serde_json::to_string(&result).unwrap();
        for value in [
            "192.0.2.1",
            "restricted",
            "C:/Work",
            "/work/output",
            "instance:",
        ] {
            assert!(!json.contains(value));
        }
        assert!(check(PROFILE, "missing").is_err());
        assert_ne!(
            result.catalog_revision,
            check(&PROFILE.replace("false", "true"), "worker")
                .unwrap()
                .catalog_revision
        );
    }

    #[test]
    fn rejects_unscoped_profiles_and_ambiguous_permissions() {
        for (from, to) in [
            ("2099-", "2000-"),
            ("instance:", "unknown:"),
            ("60", "301"),
            ("C:/Work/input", "C:/Work/../private"),
            ("C:/Work/input", "C:/Work/NUL.txt"),
            ("/work/output", "/"),
            ("overwrite = false", ""),
            ("kind = \"exec\"", "kind = \"shell\""),
            ("args = []", "args = []\nforward_agent = true"),
            ("identity_credential_id", "identity_file"),
            ("ssh-ed25519", "ssh-rsa"),
        ] {
            assert!(
                check(&PROFILE.replace(from, to), "worker").is_err(),
                "{from}"
            );
        }
        assert!(check(&format!("{PROFILE}\n[[profile.allow]]\nkind='upload'\nroot='C:/work/INPUT'\noverwrite=true"), "worker").is_err());
    }
}
