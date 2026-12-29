//! Strict, secret-free configuration preflight for the first cross-node operation slice.
//! Parsing does not authenticate a requester or contact a destination.

use super::credential_set::{BindingType, valid_bindings, valid_sha256};
use crate::core::relay::valid_operation_id as valid_slug;
use std::collections::HashSet;
use std::net::IpAddr;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const MAX_CATALOG_BYTES: usize = 64 * 1024;
const MAX_OPERATIONS: usize = 32;
const MAX_FIELD_BYTES: usize = 255;

#[derive(Clone, Serialize)]
pub struct Catalog {
    pub version: u32,
    pub operations: Vec<Operation>,
}

#[derive(Clone, Serialize)]
pub struct Operation {
    pub id: String,
    pub project_id: String,
    pub credential_id: String,
    pub requester_principal: String,
    pub environment_id: String,
    pub target_id: String,
    pub expires_at: DateTime<Utc>,
    pub max_grant_seconds: u32,
    pub max_runtime_seconds: u32,
    pub connect_timeout_seconds: u32,
    pub max_concurrency: u32,
    pub kind: OperationKind,
}

#[derive(Clone, Serialize)]
pub enum OperationKind {
    SshHelper(SshTarget),
    SshCommand(SshTarget, FixedCommand),
    Sftp(SshTarget, super::transfer::Manifest),
    SshCredentialSet(SshCredentialSet),
    HttpLoopback(super::loopback_http::HttpTarget),
    KubernetesSecret(super::environment::KubernetesTarget),
    PostgresPassword(super::postgres::PostgresTarget),
}

/// SSH exec carries one string. Only the owner's catalog can build it, from
/// an absolute program and bounded words that need no shell quoting.
#[derive(Clone, Serialize)]
pub struct FixedCommand(String);

impl FixedCommand {
    pub(super) fn line(&self) -> &str {
        &self.0
    }

    pub(super) fn review(&self, target: &SshTarget) -> String {
        format!(
            "{}@{} ({}), command: {}",
            target.account,
            std::net::SocketAddr::new(target.address, target.port),
            target.host_key_sha256,
            self.0
        )
    }
}

impl Operation {
    pub(crate) fn command_review(&self) -> Option<String> {
        match &self.kind {
            OperationKind::SshCommand(target, command) => Some(command.review(target)),
            _ => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCommand {
    program: String,
    args: Vec<String>,
}

impl RawCommand {
    fn validate(self) -> Result<FixedCommand, &'static str> {
        let mut line = self.program;
        if !valid_helper_path(&line) || self.args.len() > 16 {
            return Err("invalid SSH command");
        }
        for arg in self.args {
            if arg.is_empty()
                || !arg.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'_' | b'-' | b'.' | b'/' | b'=' | b':')
                })
            {
                return Err("invalid SSH command argument");
            }
            line.push(' ');
            line.push_str(&arg);
        }
        if line.len() > MAX_FIELD_BYTES {
            return Err("SSH command too long");
        }
        Ok(FixedCommand(line))
    }
}

#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct SshTarget {
    pub address: IpAddr,
    pub port: u16,
    pub account: String,
    pub host_key_algorithm: String,
    pub host_key_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub helper_path: Option<String>,
    /// Dedicated client key on disk. Exactly one identity source is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
    /// Vault-held client key. WispKey uses it in process for public-key
    /// authentication to the pinned host and never delivers or exports it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_credential_id: Option<String>,
}

/// One pinned helper that receives every listed credential or none of them.
#[derive(Clone, Serialize)]
pub struct SshCredentialSet {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub helper_version: Option<u8>,
    pub ssh: SshTarget,
    pub helper_config_sha256: String,
    pub bindings: Vec<CredentialBinding>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialBinding {
    pub name: String,
    pub credential_id: String,
    #[serde(rename = "type")]
    pub binding_type: BindingType,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCatalog {
    version: u32,
    operation: Vec<RawOperation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOperation {
    id: String,
    kind: String,
    project_id: String,
    credential_id: String,
    requester_principal: String,
    environment_id: String,
    target_id: String,
    expires_at: String,
    max_grant_seconds: u32,
    max_runtime_seconds: u32,
    connect_timeout_seconds: u32,
    max_concurrency: u32,
    ssh: Option<RawSshTarget>,
    command: Option<RawCommand>,
    credential_set: Option<RawCredentialSet>,
    transfer: Option<super::transfer::Manifest>,
    http: Option<super::loopback_http::HttpTarget>,
    kubernetes: Option<super::environment::KubernetesTarget>,
    postgres: Option<super::postgres::PostgresTarget>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCredentialSet {
    helper_version: Option<u8>,
    helper_config_sha256: String,
    binding: Vec<CredentialBinding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawSshTarget {
    address: String,
    port: u16,
    account: String,
    host_key_algorithm: String,
    host_key_sha256: String,
    helper_path: Option<String>,
    identity_file: Option<String>,
    identity_credential_id: Option<String>,
}

/// Parses bounded v1 preflight or v2 runtime catalogs. Errors never contain input text.
pub fn parse_catalog(raw: &str) -> Result<Catalog, &'static str> {
    if raw.len() > MAX_CATALOG_BYTES {
        return Err("catalog too large");
    }
    if raw.bytes().any(|byte| {
        !byte.is_ascii() || (byte.is_ascii_control() && !matches!(byte, b'\r' | b'\n' | b'\t'))
    }) {
        return Err("invalid catalog");
    }
    let parsed: RawCatalog = toml::from_str(raw).map_err(|_| "invalid catalog")?;
    if !matches!(parsed.version, 1 | 2) {
        return Err("unsupported catalog version");
    }
    if parsed.operation.is_empty() || parsed.operation.len() > MAX_OPERATIONS {
        return Err("invalid operation count");
    }

    let mut seen = HashSet::with_capacity(parsed.operation.len());
    let mut operations = Vec::with_capacity(parsed.operation.len());
    for operation in parsed.operation {
        if !valid_slug(&operation.id) || !seen.insert(operation.id.clone()) {
            return Err("invalid operation id");
        }
        if operation.kind != "ssh-helper"
            && !(parsed.version == 2
                && matches!(
                    operation.kind.as_str(),
                    "kubernetes-secret"
                        | "postgres-password"
                        | "ssh-credential-set"
                        | "ssh-command"
                        | "sftp"
                        | "http-loopback"
                ))
        {
            return Err("unsupported operation kind");
        }
        if operation.project_id != "default" && !canonical_uuid(&operation.project_id) {
            return Err("invalid project id");
        }
        if !canonical_uuid(&operation.credential_id) {
            return Err("invalid credential id");
        }
        let instance_principal = !matches!(
            operation.kind.as_str(),
            "ssh-credential-set" | "sftp" | "http-loopback"
        ) && operation
            .requester_principal
            .strip_prefix("instance:")
            .is_some_and(canonical_uuid);
        let relay_principal = matches!(
            operation.kind.as_str(),
            "ssh-helper" | "ssh-command" | "ssh-credential-set" | "sftp" | "http-loopback"
        ) && operation
            .requester_principal
            .strip_prefix("relay:")
            .is_some_and(valid_relay_key);
        if (parsed.version == 1 && !valid_principal(&operation.requester_principal))
            || (parsed.version == 2 && !instance_principal && !relay_principal)
        {
            return Err("invalid requester principal");
        }
        if !valid_slug(&operation.environment_id) || !valid_slug(&operation.target_id) {
            return Err("invalid target scope");
        }
        let expires_at = DateTime::parse_from_rfc3339(&operation.expires_at)
            .map_err(|_| "invalid expiry")?
            .with_timezone(&Utc);
        if expires_at.to_rfc3339_opts(SecondsFormat::Secs, true) != operation.expires_at
            || expires_at <= Utc::now()
        {
            return Err("invalid expiry");
        }
        if !(1..=300).contains(&operation.max_grant_seconds)
            || !(1..=60).contains(&operation.max_runtime_seconds)
            || !(1..=30).contains(&operation.connect_timeout_seconds)
            || operation.connect_timeout_seconds > operation.max_runtime_seconds
            || operation.max_concurrency != 1
        {
            return Err("invalid operation bounds");
        }
        if operation.transfer.is_some() != (operation.kind == "sftp") {
            return Err("invalid transfer configuration");
        }
        if operation.command.is_some() != (operation.kind == "ssh-command") {
            return Err("invalid SSH command configuration");
        }
        if operation.http.is_some() != (operation.kind == "http-loopback") {
            return Err("invalid HTTP configuration");
        }
        let kind = match (
            operation.kind.as_str(),
            operation.ssh,
            operation.credential_set,
            operation.kubernetes,
            operation.postgres,
        ) {
            ("ssh-command" | "sftp", Some(ssh), None, None, None) => {
                let target = parse_ssh_target(ssh, &[])?;
                if target.helper_path.is_some()
                    || target.identity_credential_id.as_deref() != Some(&operation.credential_id)
                {
                    return Err("SSH operation requires the approved vault identity");
                }
                if let Some(command) = operation.command {
                    OperationKind::SshCommand(target, command.validate()?)
                } else {
                    let manifest = operation.transfer.ok_or("missing transfer")?;
                    manifest.validate()?;
                    OperationKind::Sftp(target, manifest)
                }
            }
            ("http-loopback", None, None, None, None) => {
                let target = operation.http.ok_or("missing HTTP target")?;
                target.url()?;
                OperationKind::HttpLoopback(target)
            }
            ("ssh-helper", Some(ssh), None, None, None) => {
                OperationKind::SshHelper(parse_ssh_target(ssh, &[&operation.credential_id])?)
            }
            ("ssh-credential-set", Some(ssh), Some(set), None, None) if parsed.version == 2 => {
                OperationKind::SshCredentialSet(parse_credential_set(
                    ssh,
                    set,
                    &operation.credential_id,
                )?)
            }
            ("kubernetes-secret", None, None, Some(target), None) if parsed.version == 2 => {
                target.validate()?;
                if target.environment_id != operation.environment_id
                    || target.provider_credential_id == operation.credential_id
                {
                    return Err("invalid environment credential scope");
                }
                OperationKind::KubernetesSecret(target)
            }
            ("postgres-password", None, None, None, Some(target)) if parsed.version == 2 => {
                target.validate()?;
                if target.environment_id != operation.environment_id
                    || target.provider_credential_id == operation.credential_id
                    || target.previous_credential_id == operation.credential_id
                {
                    return Err("invalid database credential scope");
                }
                OperationKind::PostgresPassword(target)
            }
            _ => return Err("invalid operation target"),
        };
        operations.push(Operation {
            id: operation.id,
            project_id: operation.project_id,
            credential_id: operation.credential_id,
            requester_principal: operation.requester_principal,
            environment_id: operation.environment_id,
            target_id: operation.target_id,
            expires_at,
            max_grant_seconds: operation.max_grant_seconds,
            max_runtime_seconds: operation.max_runtime_seconds,
            connect_timeout_seconds: operation.connect_timeout_seconds,
            max_concurrency: operation.max_concurrency,
            kind,
        });
    }
    Ok(Catalog {
        version: parsed.version,
        operations,
    })
}

fn parse_credential_set(
    ssh: RawSshTarget,
    set: RawCredentialSet,
    primary_credential_id: &str,
) -> Result<SshCredentialSet, &'static str> {
    if !valid_sha256(&set.helper_config_sha256) {
        return Err("invalid helper configuration digest");
    }
    let mut credential_ids = HashSet::new();
    let version = set
        .helper_version
        .unwrap_or(super::credential_set::LOGIN_PROTOCOL);
    if !valid_bindings(
        version,
        set.binding
            .iter()
            .map(|binding| (binding.name.as_str(), binding.binding_type)),
    ) || !set.binding.iter().all(|binding| {
        canonical_uuid(&binding.credential_id) && credential_ids.insert(&binding.credential_id)
    }) || set.binding[0].credential_id != primary_credential_id
    {
        return Err("invalid credential bindings");
    }
    let released: Vec<&str> = set
        .binding
        .iter()
        .map(|binding| binding.credential_id.as_str())
        .collect();
    let ssh = parse_ssh_target(ssh, &released)?;
    if version == super::credential_set::TOKEN_PROTOCOL && ssh.identity_credential_id.is_none() {
        return Err("token delivery requires a vault identity");
    }
    Ok(SshCredentialSet {
        helper_version: set.helper_version,
        ssh,
        helper_config_sha256: set.helper_config_sha256,
        bindings: set.binding,
    })
}

/// `released` lists the credentials this operation delivers. The identity is
/// never delivered, so it cannot also be one of them.
pub(super) fn parse_ssh_target(
    raw: RawSshTarget,
    released: &[&str],
) -> Result<SshTarget, &'static str> {
    if !bounded_ascii(&raw.address) || raw.address.contains('%') || raw.port == 0 {
        return Err("invalid ssh destination");
    }
    let address = raw
        .address
        .parse::<IpAddr>()
        .map_err(|_| "invalid ssh destination")?;
    if address.to_string() != raw.address
        || address.is_unspecified()
        || address.is_multicast()
        || matches!(address, IpAddr::V4(v4) if v4 == std::net::Ipv4Addr::BROADCAST)
    {
        return Err("invalid ssh destination");
    }
    if !valid_account(&raw.account) {
        return Err("invalid ssh account");
    }
    if raw.host_key_algorithm != "ssh-ed25519" {
        return Err("invalid host key algorithm");
    }
    let Some(fingerprint) = raw.host_key_sha256.strip_prefix("SHA256:") else {
        return Err("invalid host key fingerprint");
    };
    let decoded = STANDARD_NO_PAD
        .decode(fingerprint)
        .map_err(|_| "invalid host key fingerprint")?;
    if decoded.len() != 32 || STANDARD_NO_PAD.encode(decoded) != fingerprint {
        return Err("invalid host key fingerprint");
    }
    if raw
        .helper_path
        .as_deref()
        .is_some_and(|path| !valid_helper_path(path))
        || (!released.is_empty() && raw.helper_path.is_none())
    {
        return Err("invalid helper path");
    }
    match (&raw.identity_file, &raw.identity_credential_id) {
        (Some(path), None) if valid_file_path(path) => {}
        (Some(_), None) => return Err("invalid identity file path"),
        (None, Some(id)) if canonical_uuid(id) && !released.contains(&id.as_str()) => {}
        _ => return Err("invalid ssh identity"),
    }
    Ok(SshTarget {
        address,
        port: raw.port,
        account: raw.account,
        host_key_algorithm: raw.host_key_algorithm,
        host_key_sha256: raw.host_key_sha256,
        helper_path: raw.helper_path,
        identity_file: raw.identity_file,
        identity_credential_id: raw.identity_credential_id,
    })
}

fn bounded_ascii(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_FIELD_BYTES
        && value.is_ascii()
        && !value.bytes().any(|byte| byte.is_ascii_control())
}

pub(super) fn valid_relay_key(value: &str) -> bool {
    URL_SAFE_NO_PAD
        .decode(value)
        .is_ok_and(|key| key.len() == 32 && URL_SAFE_NO_PAD.encode(key) == value)
}

pub(super) fn canonical_uuid(value: &str) -> bool {
    bounded_ascii(value)
        && Uuid::parse_str(value).is_ok_and(|id| !id.is_nil() && id.to_string() == value)
}

fn valid_principal(value: &str) -> bool {
    if !bounded_ascii(value) {
        return false;
    }
    if let Some(uid) = value.strip_prefix("unix-uid:") {
        return !uid.is_empty()
            && (uid == "0" || !uid.starts_with('0'))
            && uid.bytes().all(|byte| byte.is_ascii_digit())
            && uid.parse::<u32>().is_ok();
    }
    if let Some(sid) = value.strip_prefix("windows-sid:S-1-") {
        let parts: Vec<_> = sid.split('-').collect();
        if !(2..=16).contains(&parts.len()) {
            return false;
        }
        let canonical_number = |part: &str| {
            !part.is_empty()
                && (part == "0" || !part.starts_with('0'))
                && part.bytes().all(|byte| byte.is_ascii_digit())
        };
        return canonical_number(parts[0])
            && parts[0]
                .parse::<u64>()
                .is_ok_and(|authority| authority < (1_u64 << 48))
            && parts[1..]
                .iter()
                .all(|part| canonical_number(part) && part.parse::<u32>().is_ok());
    }
    false
}

fn valid_account(value: &str) -> bool {
    value != "root"
        && value.len() <= 32
        && value
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first == b'_')
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

fn valid_helper_path(value: &str) -> bool {
    valid_absolute_path(value, false) || (value.ends_with(".exe") && valid_windows_path(value))
}

pub(super) fn valid_file_path(value: &str) -> bool {
    valid_absolute_path(value, true) || valid_windows_path(value)
}

pub(super) fn valid_windows_path(value: &str) -> bool {
    // Windows OpenSSH accepts forward slashes. Reject ambiguous relative,
    // UNC/device, backslash, and alternate-data-stream path forms.
    let bytes = value.as_bytes();
    if !bounded_ascii(value)
        || bytes.len() < 4
        || !bytes[0].is_ascii_uppercase()
        || bytes[1] != b':'
        || bytes[2] != b'/'
    {
        return false;
    }
    // Win32 also recognizes device names before extensions and strips trailing dots.
    valid_path_segments(&value[3..], true)
        && value[3..].split('/').all(|part| {
            let stem = part
                .split('.')
                .next()
                .unwrap_or_default()
                .to_ascii_uppercase();
            !part.ends_with('.')
                && !matches!(stem.as_str(), "CON" | "NUL" | "AUX" | "PRN")
                && !(stem.len() == 4
                    && (stem.starts_with("COM") || stem.starts_with("LPT"))
                    && stem.as_bytes()[3].is_ascii_digit())
        })
}

fn valid_absolute_path(value: &str, identity: bool) -> bool {
    if !bounded_ascii(value) || !value.starts_with('/') || value == "/" {
        return false;
    }
    valid_path_segments(&value[1..], identity)
}

fn valid_path_segments(path: &str, identity: bool) -> bool {
    path.split('/').all(|part| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'_' | b'-')
                    || (identity && byte == b'.')
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> String {
        format!(
            r#"version = 1
[[operation]]
id = "maintenance"
kind = "ssh-helper"
project_id = "default"
credential_id = "00000000-0000-4000-8000-000000000001"
requester_principal = "unix-uid:1000"
environment_id = "dev-one"
target_id = "node-one"
expires_at = "2099-01-01T00:00:00Z"
max_grant_seconds = 300
max_runtime_seconds = 60
connect_timeout_seconds = 30
max_concurrency = 1
[operation.ssh]
address = "192.0.2.1"
port = 22
account = "restricted"
host_key_algorithm = "ssh-ed25519"
host_key_sha256 = "SHA256:{}"
helper_path = "/usr/local/libexec/wispkey-helper"
identity_file = "/home/runner/.ssh/restricted_key"
"#,
            STANDARD_NO_PAD.encode([0x5au8; 32])
        )
    }

    fn replace(raw: &str, from: &str, to: &str) -> String {
        assert!(raw.contains(from));
        raw.replacen(from, to, 1)
    }

    #[test]
    fn accepts_one_bounded_ssh_helper() {
        let catalog = parse_catalog(&valid()).unwrap();
        assert_eq!(catalog.operations.len(), 1);
        assert!(matches!(
            catalog.operations[0].kind,
            OperationKind::SshHelper(_)
        ));
    }

    #[test]
    fn runtime_catalog_requires_canonical_enrolled_instance() {
        let raw = valid().replace("version = 1", "version = 2").replace(
            "unix-uid:1000",
            "instance:5af05c13-1c0a-4394-a7a3-7f457ff74a40",
        );
        assert_eq!(parse_catalog(&raw).unwrap().version, 2);
        for bad in [
            "instance:nil",
            "instance:00000000-0000-0000-0000-000000000000",
            "unix-uid:1000",
            "agent:worker",
        ] {
            assert!(
                parse_catalog(&raw.replace("instance:5af05c13-1c0a-4394-a7a3-7f457ff74a40", bad))
                    .is_err()
            );
        }
    }

    fn valid_credential_set() -> String {
        let raw = valid()
            .replace("version = 1", "version = 2")
            .replace("\"ssh-helper\"", "\"ssh-credential-set\"")
            .replace(
                "unix-uid:1000",
                &format!("relay:{}", URL_SAFE_NO_PAD.encode([0x5au8; 32])),
            );
        let mut set = format!(
            "{raw}[operation.credential_set]\nhelper_config_sha256 = \"{}\"\n",
            "5a".repeat(32)
        );
        for (index, (name, binding_type)) in [
            ("build-login", "basic_auth"),
            ("read-token", "bearer_token"),
            ("source-token", "bearer_token"),
        ]
        .into_iter()
        .enumerate()
        {
            set.push_str(&format!(
                "[[operation.credential_set.binding]]\nname = \"{name}\"\ntype = \"{binding_type}\"\ncredential_id = \"00000000-0000-4000-8000-00000000000{}\"\n",
                index + 1
            ));
        }
        set
    }

    #[test]
    fn credential_set_requires_one_login_and_up_to_two_tokens_for_a_relay_device() {
        let valid = valid_credential_set();
        let relay = format!("relay:{}", URL_SAFE_NO_PAD.encode([0x5au8; 32]));
        let marker = "[[operation.credential_set.binding]]";
        let (two, last) = valid.rsplit_once(marker).unwrap();
        let (one, _) = two.rsplit_once(marker).unwrap();
        for (raw, count) in [(one, 1), (two, 2), (valid.as_str(), 3)] {
            let catalog = parse_catalog(raw).unwrap();
            let OperationKind::SshCredentialSet(set) = &catalog.operations[0].kind else {
                panic!("expected a credential set");
            };
            assert_eq!(set.bindings.len(), count);
        }
        let fourth = last
            .replace("source-token", "extra-token")
            .replace("000000000003", "000000000004");
        let (no_set, _) = valid.split_once("[operation.credential_set]").unwrap();
        for bad in [
            replace(&valid, "version = 2", "version = 1"),
            replace(
                &valid,
                &relay,
                "instance:5af05c13-1c0a-4394-a7a3-7f457ff74a40",
            ),
            replace(&valid, "\"ssh-credential-set\"", "\"ssh-helper\""),
            replace(&valid, "\"bearer_token\"", "\"basic_auth\""),
            replace(&valid, "\"basic_auth\"", "\"bearer_token\""),
            replace(&valid, "\"bearer_token\"", "\"api_key\""),
            replace(&valid, "\"read-token\"", "\"source-token\""),
            replace(&valid, "000000000003", "000000000002"),
            replace(&valid, "000000000001", "000000000004"),
            replace(&valid, &"5a".repeat(32), "5a"),
            replace(&valid, &"5a".repeat(32), &"5A".repeat(32)),
            replace(&valid, "name = \"read", "command = \"sh\"\nname = \"read"),
            format!("{valid}{marker}{fourth}"),
            replace(one, "basic_auth", "bearer_token"),
            replace(two, "bearer_token", "basic_auth"),
            format!("{}binding = []", one.split_once(marker).unwrap().0),
            no_set.to_string(),
        ] {
            assert!(parse_catalog(&bad).is_err(), "accepted:\n{bad}");
        }
    }

    #[test]
    fn denies_unknown_or_unsupported_surfaces() {
        let valid = valid();
        for bad in [
            replace(&valid, "version = 1", "version = 2"),
            replace(
                &valid,
                "kind = \"ssh-helper\"",
                "kind = \"kubernetes-secret\"",
            ),
            replace(
                &valid,
                "kind = \"ssh-helper\"",
                "kind = \"ssh-helper\"\ncommand = \"sh -c secret\"",
            ),
            replace(
                &valid,
                "[operation.ssh]",
                "password_channel = \"env\"\n[operation.ssh]",
            ),
            replace(
                &valid,
                "port = 22",
                "port = 22\nproxy_jump = \"other-host\"",
            ),
            replace(&valid, "port = 22", "port = 22\naskpass = true"),
            replace(
                &valid,
                "port = 22",
                "port = 22\nknown_hosts = \"/tmp/attacker\"",
            ),
            replace(&valid, "version = 1", "version = 1\nextra = \"secret\""),
            format!("{valid}# nonascii ☃\n"),
            format!("{valid}# control \u{0000}\n"),
        ] {
            assert!(parse_catalog(&bad).is_err());
        }
    }

    #[test]
    fn denies_scope_identity_and_expiry_substitution() {
        let valid = valid();
        for bad in [
            replace(&valid, "unix-uid:1000", "agent-supplied"),
            replace(&valid, "unix-uid:1000", "unix-uid:01000"),
            replace(&valid, "unix-uid:1000", "windows-sid:S-1-5-x"),
            replace(&valid, "dev-one", "dev_☃"),
            replace(&valid, "node-one", "node-one\nother"),
            replace(&valid, "2099-01-01T00:00:00Z", "2020-01-01T00:00:00Z"),
            replace(&valid, "2099-01-01T00:00:00Z", "2099-01-01T00:00:00+01:00"),
            replace(&valid, "00000000-0000-4000-8000-000000000001", "missing"),
            replace(
                &valid,
                "00000000-0000-4000-8000-000000000001",
                "00000000-0000-0000-0000-000000000000",
            ),
            replace(
                &valid,
                "project_id = \"default\"",
                "project_id = \"00000000-0000-0000-0000-000000000000\"",
            ),
        ] {
            assert!(parse_catalog(&bad).is_err());
        }
    }

    #[test]
    fn accepts_windows_sid_principal_syntax() {
        let raw = replace(&valid(), "unix-uid:1000", "windows-sid:S-1-5-21-42");
        assert!(parse_catalog(&raw).is_ok());
        let max_authority = replace(
            &valid(),
            "unix-uid:1000",
            "windows-sid:S-1-281474976710655-42",
        );
        assert!(parse_catalog(&max_authority).is_ok());
        let too_large_authority = replace(
            &valid(),
            "unix-uid:1000",
            "windows-sid:S-1-281474976710656-42",
        );
        assert!(parse_catalog(&too_large_authority).is_err());
        let many_subauthorities = format!("windows-sid:S-1-5{}", "-1".repeat(16));
        assert!(parse_catalog(&replace(&valid(), "unix-uid:1000", &many_subauthorities)).is_err());
    }

    #[test]
    fn accepts_canonical_windows_identity_file_path() {
        let raw = replace(
            &valid(),
            "/home/runner/.ssh/restricted_key",
            "C:/Users/runner/.ssh/restricted_key",
        );
        assert!(parse_catalog(&raw).is_ok());
        for path in [
            "C:/Users/runner./key",
            "C:/Users/runner/nul.pub",
            "C:/Users/AUX/key",
            "C:/Users/runner/com1",
            "C:/Users/runner/Lpt9.key",
            "C:relative/key",
            "c:/Users/runner/key",
            "C:/Users/../key",
            "C:/Users/runner/key:ads",
            "C:/Users/runner\\key",
            "\\\\server\\share\\key",
            "C:/",
        ] {
            let bad = replace(&valid(), "/home/runner/.ssh/restricted_key", path);
            assert!(parse_catalog(&bad).is_err(), "accepted unsafe path form");
        }
    }

    #[test]
    fn denies_ssh_aliases_keys_and_untrusted_paths() {
        let valid = valid();
        for bad in [
            replace(&valid, "192.0.2.1", "example.invalid"),
            replace(&valid, "192.0.2.1", "192.0.2.01"),
            replace(&valid, "192.0.2.1", "fe80::1%eth0"),
            replace(&valid, "192.0.2.1", "0.0.0.0"),
            replace(&valid, "192.0.2.1", "224.0.0.1"),
            replace(&valid, "192.0.2.1", "255.255.255.255"),
            replace(&valid, "port = 22", "port = 0"),
            replace(&valid, "account = \"restricted\"", "account = \"root\""),
            replace(&valid, "restricted", "root;id"),
            replace(&valid, "ssh-ed25519", "ssh-rsa"),
            replace(&valid, "SHA256:", "MD5:"),
            replace(&valid, "SHA256:", "SHA256:abc"),
            replace(
                &valid,
                "/usr/local/libexec/wispkey-helper",
                "/usr/../bin/sh",
            ),
            replace(
                &valid,
                "/usr/local/libexec/wispkey-helper",
                "/tmp/helper.sh",
            ),
            replace(
                &valid,
                "/usr/local/libexec/wispkey-helper",
                "C:/Tools/CON.exe",
            ),
            replace(
                &valid,
                "/usr/local/libexec/wispkey-helper",
                "C:/Tools./helper.exe",
            ),
            replace(&valid, "/home/runner/.ssh/restricted_key", "../key"),
        ] {
            assert!(parse_catalog(&bad).is_err());
        }
    }

    #[test]
    fn denies_unbounded_limits_duplicates_and_oversize() {
        let valid = valid();
        let block = valid.trim_start_matches("version = 1\n");
        let mut too_many = String::from("version = 1\n");
        for index in 0..=MAX_OPERATIONS {
            too_many.push_str(&replace(
                block,
                "id = \"maintenance\"",
                &format!("id = \"maintenance-{index}\""),
            ));
        }
        for bad in [
            replace(&valid, "max_grant_seconds = 300", "max_grant_seconds = 301"),
            replace(
                &valid,
                "max_runtime_seconds = 60",
                "max_runtime_seconds = 0",
            ),
            replace(
                &valid,
                "connect_timeout_seconds = 30",
                "connect_timeout_seconds = 31",
            ),
            replace(&valid, "max_concurrency = 1", "max_concurrency = 2"),
            replace(
                &valid,
                "max_runtime_seconds = 60",
                "max_runtime_seconds = 10",
            ),
            format!("{valid}{}", valid.trim_start_matches("version = 1\n")),
            too_many,
            format!("{valid}{}", "#".repeat(MAX_CATALOG_BYTES)),
        ] {
            assert!(parse_catalog(&bad).is_err());
        }
    }

    #[test]
    fn token_only_delivery_requires_explicit_protocol_and_vault_identity() {
        let tokens = valid_credential_set().replace("basic_auth", "bearer_token");
        assert!(parse_catalog(&tokens).is_err());
        let v3 = tokens.replace(
            "[operation.credential_set]",
            "[operation.credential_set]\nhelper_version = 3",
        );
        assert!(parse_catalog(&v3).is_err());
        let pinned = vault_identity(&v3, IDENTITY);
        assert!(parse_catalog(&pinned).is_ok());
        for bad in [
            pinned.replace("helper_version = 3", "helper_version = 4"),
            pinned.replacen("bearer_token", "basic_auth", 1),
            pinned.replace(IDENTITY, PRIMARY),
        ] {
            assert!(parse_catalog(&bad).is_err());
        }
    }

    const PRIMARY: &str = "00000000-0000-4000-8000-000000000001";
    const IDENTITY: &str = "00000000-0000-4000-8000-000000000009";
    const FILE_IDENTITY: &str = "identity_file = \"/home/runner/.ssh/restricted_key\"";

    #[test]
    fn ssh_command_binds_one_key_and_only_literal_catalog_words() {
        let raw = vault_identity(&valid(), "00000000-0000-4000-8000-000000000001")
            .replace("version = 1", "version = 2")
            .replace("unix-uid:1000", &format!("instance:{IDENTITY}"))
            .replace("kind = \"ssh-helper\"", "kind = \"ssh-command\"")
            .replace("helper_path = \"/usr/local/libexec/wispkey-helper\"", "");
        let command = "\n[operation.command]\nprogram = \"/usr/bin/uname\"\nargs = [\"-s\"]\n";
        let valid = format!("{raw}{command}");
        let parsed = parse_catalog(&valid).unwrap();
        let entry = &parsed.operations[0];
        let review = entry.command_review().unwrap();
        for part in ["restricted@192.0.2.1:22", "SHA256:", "/usr/bin/uname -s"] {
            assert!(review.contains(part));
        }
        let relay = replace(
            &valid,
            &format!("instance:{IDENTITY}"),
            &format!("relay:{}", URL_SAFE_NO_PAD.encode([1; 32])),
        );
        assert!(parse_catalog(&relay).is_ok());
        for invalid in [
            raw,
            replace(&valid, "version = 2", "version = 1"),
            replace(&valid, "ssh-command", "ssh-helper"),
            replace(
                &valid,
                "[operation.command]",
                "helper_path = \"/bin/helper\"\n[operation.command]",
            ),
            replace(
                &valid,
                "identity_credential_id = \"00000000-0000-4000-8000-000000000001\"",
                FILE_IDENTITY,
            ),
            replace(
                &valid,
                "identity_credential_id = \"00000000-0000-4000-8000-000000000001\"",
                &format!("identity_credential_id = \"{IDENTITY}\""),
            ),
            replace(&valid, "/usr/bin/uname", "uname"),
            replace(&valid, "/usr/bin/uname", "/bin/../uname"),
            replace(&valid, "-s", &"a".repeat(256)),
            format!("{valid}stdin = \"ignored\""),
        ] {
            assert!(parse_catalog(&invalid).is_err());
        }
        for arg in [
            "", "a b", "x;", "$x", "a|b", ">x", "<x", "a&b", "`x`", "*", "x\n", "x'",
        ] {
            assert!(parse_catalog(&replace(&valid, "\"-s\"", &format!("\"{arg}\""))).is_err());
        }
    }

    fn vault_identity(raw: &str, id: &str) -> String {
        replace(
            raw,
            FILE_IDENTITY,
            &format!("identity_credential_id = \"{id}\""),
        )
    }

    #[test]
    fn accepts_one_vault_identity_and_keeps_legacy_encoding() {
        let legacy = serde_json::to_string(&parse_catalog(&valid()).unwrap()).unwrap();
        assert!(legacy.contains("\"identity_file\":\"/home/runner/.ssh/restricted_key\""));
        assert!(!legacy.contains("identity_credential_id"));
        for raw in [
            vault_identity(&valid(), IDENTITY),
            vault_identity(&valid_credential_set(), IDENTITY),
        ] {
            let catalog = parse_catalog(&raw).unwrap();
            let target = match &catalog.operations[0].kind {
                OperationKind::SshHelper(target) => target,
                OperationKind::SshCredentialSet(set) => &set.ssh,
                _ => unreachable!(),
            };
            assert_eq!(target.identity_file, None);
            assert_eq!(target.identity_credential_id.as_deref(), Some(IDENTITY));
        }
    }

    #[test]
    fn denies_ambiguous_or_delivered_identities() {
        let identity = vault_identity(&valid(), IDENTITY);
        for bad in [
            replace(
                &identity,
                "[operation.ssh]",
                &format!("[operation.ssh]\n{FILE_IDENTITY}"),
            ),
            replace(&valid(), &format!("{FILE_IDENTITY}\n"), ""),
            vault_identity(&valid(), PRIMARY),
            vault_identity(&valid(), "not-a-uuid"),
            vault_identity(
                &valid_credential_set(),
                "00000000-0000-4000-8000-000000000002",
            ),
        ] {
            assert!(parse_catalog(&bad).is_err(), "accepted:\n{bad}");
        }
    }

    const RELAY_REQUESTER: &str = "relay:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn valid_loopback_http() -> String {
        format!(
            r#"version = 2
[[operation]]
id = "local-health"
kind = "http-loopback"
project_id = "default"
credential_id = "{PRIMARY}"
requester_principal = "{RELAY_REQUESTER}"
environment_id = "dev-one"
target_id = "local-service"
expires_at = "2099-01-01T00:00:00Z"
max_grant_seconds = 60
max_runtime_seconds = 10
connect_timeout_seconds = 2
max_concurrency = 1
[operation.http]
address = "127.0.0.1"
port = 8080
method = "GET"
path = "/v1/health"
"#
        )
    }

    #[test]
    fn accepts_one_fixed_loopback_http_request() {
        let valid = valid_loopback_http();
        for (raw, url) in [
            (valid.clone(), "http://127.0.0.1:8080/v1/health"),
            (
                replace(&valid, "127.0.0.1", "::1"),
                "http://[::1]:8080/v1/health",
            ),
        ] {
            let catalog = parse_catalog(&raw).unwrap();
            let OperationKind::HttpLoopback(target) = &catalog.operations[0].kind else {
                panic!("expected a loopback HTTP operation");
            };
            assert_eq!(target.url().unwrap().as_str(), url);
        }
    }

    #[test]
    fn denies_any_other_http_destination() {
        let valid = valid_loopback_http();
        for address in [
            "localhost",
            "service.localhost",
            "0.0.0.0",
            "::",
            "192.0.2.1",
            "10.0.0.1",
            "169.254.169.254",
            "::ffff:127.0.0.1",
            "127.1",
            "2130706433",
            "127.0.0.1:9000",
            "user@127.0.0.1",
            "",
        ] {
            let bad = replace(&valid, "\"127.0.0.1\"", &format!("\"{address}\""));
            assert!(parse_catalog(&bad).is_err(), "accepted address {address}");
        }
        for path in [
            "",
            "v1/health",
            "/v1?token=synthetic",
            "/v1#fragment",
            "/v1/../admin",
            "/v1/%2e%2e/admin",
            "/v1/./health",
            "/v1\\\\admin",
            "/v1 health",
            "/v1\\r\\nx: y",
            "@192.0.2.1/",
        ] {
            let bad = replace(&valid, "/v1/health", path);
            assert!(parse_catalog(&bad).is_err(), "accepted path {path}");
        }
        let long = format!("/{}", "a".repeat(255));
        assert!(parse_catalog(&replace(&valid, "/v1/health", &long)).is_err());
        for (from, to) in [
            ("port = 8080", "port = 0"),
            ("\"GET\"", "\"DELETE\""),
            ("\"GET\"", "\"get\""),
            ("method = \"GET\"\n", ""),
            ("version = 2", "version = 1"),
            (
                RELAY_REQUESTER,
                "instance:5af05c13-1c0a-4394-a7a3-7f457ff74a40",
            ),
            (RELAY_REQUESTER, "unix-uid:1000"),
            ("[operation.http]", "[operation.http]\nurl = \"http://x\""),
            ("[operation.http]", "[operation.http]\nredirects = 1"),
            ("http-loopback", "ssh-helper"),
        ] {
            let bad = replace(&valid, from, to);
            assert!(parse_catalog(&bad).is_err(), "accepted:\n{bad}");
        }
        let missing = &valid[..valid.find("[operation.http]").unwrap()];
        assert!(parse_catalog(missing).is_err());
        let http = &valid[valid.find("[operation.http]").unwrap()..];
        let on_ssh = format!("{}{http}", self::valid());
        assert!(parse_catalog(&on_ssh).is_err());
    }

    #[test]
    fn errors_do_not_reflect_input() {
        let raw = replace(&valid(), "port = 22", "port = \"secret-canary\"");
        let error = parse_catalog(&raw).err().unwrap();
        assert!(!error.contains("secret-canary"));
    }
}
