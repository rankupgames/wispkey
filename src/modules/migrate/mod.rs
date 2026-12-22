/*
 * Author: Miguel A. Lopez
 * Company: RankUp Games LLC
 * Project: WispKey
 * Description: .env file importer -- parses env files, auto-detects credential types
 *              via regex heuristics, encrypts and stores them, outputs a .env.wispkey
 *              file with wisp tokens.
 * Created: 2026-04-07
 * Last Modified: 2026-04-08
 */

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::ops::Range;
use std::path::Path;

use fs2::FileExt;
use serde::Serialize;
use uuid::Uuid;

use crate::audit;
use crate::core::local_import::is_valid_env_key;
use crate::core::{AddCredentialRequest, CredentialType, Vault, VaultError};
use crate::secure_files;

/// Summary of a `.env` file import operation.
pub struct ImportResults {
    pub imported: usize,
    pub skipped: usize,
    pub errors: usize,
    pub output_path: String,
}

/// One directory that could not be read during `.env` discovery.
#[derive(Debug, Serialize)]
pub struct EnvDiscoveryWarning {
    pub path: String,
    pub error: String,
}

/// Absolute paths and explicit traversal warnings from `.env` discovery.
pub struct EnvDiscoveryResults {
    pub directory: String,
    pub files: Vec<String>,
    pub warnings: Vec<EnvDiscoveryWarning>,
}

/// One environment variable attached to a vault credential.
#[derive(Debug, Serialize)]
pub struct AttachedEnvCredential {
    pub env_key: String,
    pub credential: String,
    pub wisp_token: String,
}

/// Summary of an in-place `.env` attachment.
#[derive(Debug, Serialize)]
pub struct AttachEnvResults {
    pub path: String,
    pub project: String,
    pub environment: String,
    pub partition: String,
    pub imported: usize,
    pub reused: usize,
    pub already_attached: usize,
    pub updated: usize,
    pub project_created: bool,
    pub environment_created: bool,
    pub credentials: Vec<AttachedEnvCredential>,
}

struct EnvEntry {
    key: String,
    value: String,
}

#[derive(Debug)]
pub(crate) struct SelectedEnvEntry {
    pub(crate) key: String,
    pub(crate) value: String,
    pub(crate) value_range: Range<usize>,
}

struct AttachPlan {
    entry: SelectedEnvEntry,
    credential_name: String,
    credential: Option<crate::core::Credential>,
    already_tokenized: bool,
}

const MAX_ATTACH_FILE_BYTES: u64 = 10 * 1024 * 1024;
const RESERVED_ENV_FILES: &[&str] = &[
    ".env.example",
    ".env.keys",
    ".env.me",
    ".env.project",
    ".env.wispkey",
    ".env.x",
];
const SKIPPED_DIRECTORIES: &[&str] = &[".git", ".hg", ".svn", "node_modules", "target"];

/// Recursively finds attachable `.env` files without reading their contents.
pub fn discover_env_files(directory: &str) -> std::io::Result<EnvDiscoveryResults> {
    let root = fs::canonicalize(directory)?;
    if !root.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a directory", root.display()),
        ));
    }

    let mut files = Vec::new();
    let mut warnings = Vec::new();
    let mut directories = vec![root.clone()];

    while let Some(current) = directories.pop() {
        let entries = match fs::read_dir(&current) {
            Ok(entries) => entries,
            Err(error) if current == root => return Err(error),
            Err(error) => {
                warnings.push(EnvDiscoveryWarning {
                    path: current.to_string_lossy().into_owned(),
                    error: error.to_string(),
                });
                continue;
            }
        };

        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    warnings.push(EnvDiscoveryWarning {
                        path: current.to_string_lossy().into_owned(),
                        error: error.to_string(),
                    });
                    continue;
                }
            };
            let path = entry.path();
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(error) => {
                    warnings.push(EnvDiscoveryWarning {
                        path: path.to_string_lossy().into_owned(),
                        error: error.to_string(),
                    });
                    continue;
                }
            };

            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                if !is_skipped_directory(&entry.file_name()) {
                    directories.push(path);
                }
                continue;
            }
            if file_type.is_file() && is_attachable_env_file(&entry.file_name()) {
                files.push(path.to_string_lossy().into_owned());
            }
        }
    }

    files.sort();
    warnings.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(EnvDiscoveryResults {
        directory: root.to_string_lossy().into_owned(),
        files,
        warnings,
    })
}

/// Imports selected `.env` entries into a project/environment and atomically
/// replaces their plaintext values with WispKey tokens in the same file.
pub fn attach_env_file(
    vault: &Vault,
    path: &str,
    keys: &[String],
    project: &str,
    environment_override: Option<&str>,
    hosts: Option<&str>,
) -> crate::core::Result<AttachEnvResults> {
    let input_path = Path::new(path);
    if project.trim().is_empty() {
        return Err(VaultError::InvalidEnvFile(
            "project name must not be empty".into(),
        ));
    }
    let input_metadata = fs::symlink_metadata(input_path)?;
    if input_metadata.file_type().is_symlink() || !input_metadata.is_file() {
        return Err(VaultError::InvalidEnvFile(format!(
            "{} must be a regular, non-symlink file",
            input_path.display()
        )));
    }
    if input_metadata.len() > MAX_ATTACH_FILE_BYTES {
        return Err(VaultError::InvalidEnvFile(format!(
            "{} exceeds the {} byte size limit",
            input_path.display(),
            MAX_ATTACH_FILE_BYTES
        )));
    }

    let canonical_path = fs::canonicalize(input_path)?;
    let _attachment_lock = lock_env_file(&canonical_path)?;
    let locked_metadata = fs::symlink_metadata(&canonical_path)?;
    if locked_metadata.file_type().is_symlink() || !locked_metadata.is_file() {
        return Err(VaultError::InvalidEnvFile(format!(
            "{} must remain a regular, non-symlink file",
            canonical_path.display()
        )));
    }
    if locked_metadata.len() > MAX_ATTACH_FILE_BYTES {
        return Err(VaultError::InvalidEnvFile(format!(
            "{} exceeds the {} byte size limit",
            canonical_path.display(),
            MAX_ATTACH_FILE_BYTES
        )));
    }
    let original = fs::read_to_string(&canonical_path)?;
    let entries = selected_env_entries(&original, keys)?;
    let environment = resolve_environment_name(&canonical_path, environment_override)?;
    let host_patterns = hosts.map(parse_host_patterns);
    if let Some(host_patterns) = host_patterns.as_ref()
        && !has_meaningful_host_restriction(host_patterns)
    {
        return Err(VaultError::InvalidEnvFile(
            "--hosts must contain a meaningful host restriction".into(),
        ));
    }

    let mut credential_names = HashSet::new();
    let mut named_entries = Vec::with_capacity(entries.len());
    for entry in entries {
        let credential_name = format!("{}-{}", environment, env_key_to_credential_name(&entry.key));
        if !credential_names.insert(credential_name.clone()) {
            return Err(VaultError::InvalidEnvFile(format!(
                "selected keys map to duplicate credential '{credential_name}'"
            )));
        }
        named_entries.push((entry, credential_name));
    }

    // Scope creation, reuse checks and all new credentials share one writer
    // reservation. Errors before commit cannot leave an empty project behind.
    let transaction =
        rusqlite::Transaction::new_unchecked(vault.db(), rusqlite::TransactionBehavior::Immediate)?;
    let project_exists = match vault.get_project(project) {
        Ok(_) => true,
        Err(VaultError::ProjectNotFound(_)) => {
            if let Some((entry, _)) = named_entries
                .iter()
                .find(|(entry, _)| is_wisp_token(&entry.value))
            {
                return Err(VaultError::EnvCredentialConflict(format!(
                    "token for '{}' cannot be attached because project '{project}' does not exist",
                    entry.key
                )));
            }
            false
        }
        Err(error) => return Err(error),
    };
    let existing_partition = if project_exists {
        match vault.get_partition_in_project(project, &environment) {
            Ok(partition) => Some(partition),
            Err(VaultError::PartitionNotFound(_)) => {
                if let Some((entry, _)) = named_entries
                    .iter()
                    .find(|(entry, _)| is_wisp_token(&entry.value))
                {
                    return Err(VaultError::EnvCredentialConflict(format!(
                        "token for '{}' cannot be attached because environment '{environment}' does not exist",
                        entry.key
                    )));
                }
                for (_, credential_name) in &named_entries {
                    match vault.get_credential_in_project(project, credential_name) {
                        Ok(_) => {
                            return Err(VaultError::EnvCredentialConflict(format!(
                                "credential '{credential_name}' belongs to a different environment"
                            )));
                        }
                        Err(VaultError::CredentialNotFound(_)) => {}
                        Err(error) => return Err(error),
                    }
                }
                None
            }
            Err(error) => return Err(error),
        }
    } else {
        None
    };

    let mut plans = Vec::with_capacity(named_entries.len());
    for (entry, credential_name) in named_entries {
        let already_tokenized = is_wisp_token(&entry.value);
        let credential = if !project_exists {
            None
        } else {
            match vault.get_credential_in_project(project, &credential_name) {
                Ok(credential) => {
                    if existing_partition
                        .as_ref()
                        .map(|partition| partition.id.as_str())
                        != credential.partition_id.as_deref()
                    {
                        return Err(VaultError::EnvCredentialConflict(format!(
                            "credential '{credential_name}' belongs to a different environment"
                        )));
                    }
                    if already_tokenized {
                        if credential.wisp_token != entry.value {
                            return Err(VaultError::EnvCredentialConflict(format!(
                                "token for '{}' does not match credential '{credential_name}'",
                                entry.key
                            )));
                        }
                    } else {
                        let existing_value =
                            vault.decrypt_credential_value_in_project(project, &credential_name)?;
                        if existing_value != entry.value {
                            return Err(VaultError::EnvCredentialConflict(format!(
                                "credential '{credential_name}' already stores a different value"
                            )));
                        }
                    }
                    Some(credential)
                }
                Err(VaultError::CredentialNotFound(_)) if already_tokenized => {
                    return Err(VaultError::EnvCredentialConflict(format!(
                        "token for '{}' is not attached to credential '{credential_name}'",
                        entry.key
                    )));
                }
                Err(VaultError::CredentialNotFound(_)) => None,
                Err(error) => return Err(error),
            }
        };

        plans.push(AttachPlan {
            entry,
            credential_name,
            credential,
            already_tokenized,
        });
    }

    for plan in &plans {
        if let Some(credential) = plan.credential.as_ref() {
            if !has_meaningful_host_restriction(&credential.hosts) {
                return Err(VaultError::EnvCredentialConflict(format!(
                    "existing credential '{}' must have a meaningful host restriction",
                    plan.credential_name
                )));
            }
        } else if host_patterns.is_none() {
            return Err(VaultError::EnvCredentialConflict(format!(
                "new credential '{}' requires --hosts with a meaningful host restriction",
                plan.credential_name
            )));
        }
    }

    let project_created = if project_exists {
        false
    } else {
        vault.create_project(project, "")?;
        true
    };
    let environment_created = if existing_partition.is_some() {
        false
    } else {
        vault.create_partition(
            &environment,
            "Environment attached from a .env file",
            Some(project),
        )?;
        true
    };

    let mut imported = 0;
    let mut reused = 0;
    let mut already_attached = 0;
    let requests: Vec<_> = plans
        .iter()
        .filter(|plan| plan.credential.is_none())
        .map(|plan| AddCredentialRequest {
            name: &plan.credential_name,
            credential_type: detect_credential_type(&plan.entry.value),
            value: &plan.entry.value,
            description: None,
            hosts,
            tags: Some("attached"),
            partition: Some(&environment),
            project: Some(project),
            origin: None,
            lifecycle_state: None,
            review_at: None,
        })
        .collect();
    let created = requests
        .iter()
        .cloned()
        .map(|request| vault.insert_transport_credential(request))
        .collect::<crate::core::Result<Vec<_>>>()?;
    drop(requests);
    let mut created = created.into_iter();
    for plan in &mut plans {
        if plan.credential.is_none() {
            let credential = created
                .next()
                .expect("atomic attachment insert must return one credential per request");
            audit::log_event(
                vault.db(),
                "CredentialAdded",
                Some(&credential.name),
                Some(&credential.wisp_token),
                None,
                None,
                None,
                None,
                false,
                None,
                Some(project),
            );
            plan.credential = Some(credential);
            imported += 1;
        } else if plan.already_tokenized {
            already_attached += 1;
        } else {
            reused += 1;
        }
    }
    transaction.commit()?;

    let mut replacements = Vec::new();
    let mut credentials = Vec::with_capacity(plans.len());
    for plan in plans {
        let credential = plan
            .credential
            .expect("attach plan must resolve a credential before file replacement");
        if !plan.already_tokenized {
            replacements.push((plan.entry.value_range, credential.wisp_token.clone()));
        }
        credentials.push(AttachedEnvCredential {
            env_key: plan.entry.key,
            credential: credential.name,
            wisp_token: credential.wisp_token,
        });
    }

    let updated = replacements.len();
    let publish = (|| -> crate::core::Result<()> {
        if updated > 0 {
            replacements.sort_by_key(|replacement| std::cmp::Reverse(replacement.0.start));
            let mut attached = original.clone();
            for (range, token) in replacements {
                attached.replace_range(range, &token);
            }
            replace_env_file(&canonical_path, original.as_bytes(), attached.as_bytes())?;
        }
        secure_files::harden_existing_file(&canonical_path)
    })();
    publish.map_err(|error| {
        VaultError::InvalidEnvFile(format!(
            "credentials are stored in project '{project}' and environment '{environment}', but source file update failed: {error}"
        ))
    })?;

    Ok(AttachEnvResults {
        path: canonical_path.to_string_lossy().into_owned(),
        project: project.to_string(),
        environment: environment.clone(),
        partition: environment,
        imported,
        reused,
        already_attached,
        updated,
        project_created,
        environment_created,
        credentials,
    })
}

fn is_skipped_directory(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    SKIPPED_DIRECTORIES.contains(&name.as_ref())
}

pub(crate) fn is_attachable_env_file(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    (name == ".env" || name.starts_with(".env."))
        && !name.ends_with(".previous")
        && !name.ends_with(".example")
        && !name.ends_with(".sample")
        && !name.ends_with(".template")
        && !name.ends_with(".wispkey.lock")
        && !RESERVED_ENV_FILES.contains(&name.as_ref())
}

fn resolve_environment_name(
    path: &Path,
    environment_override: Option<&str>,
) -> crate::core::Result<String> {
    let file_name = path
        .file_name()
        .ok_or_else(|| VaultError::InvalidEnvFile("missing file name".into()))?;
    if !is_attachable_env_file(file_name) {
        return Err(VaultError::InvalidEnvFile(format!(
            "{} is not an attachable .env file",
            path.display()
        )));
    }

    let raw_name = if let Some(environment) = environment_override {
        environment.to_string()
    } else {
        let file_name = file_name.to_string_lossy();
        if file_name == ".env" {
            "default".to_string()
        } else {
            file_name
                .strip_prefix(".env.")
                .expect("attachable environment file has .env. prefix")
                .to_string()
        }
    };

    let normalized = normalize_scope_component(&raw_name);
    if normalized.is_empty() {
        return Err(VaultError::InvalidEnvFile(
            "environment name must contain an ASCII letter or number".into(),
        ));
    }
    if normalized != raw_name {
        return Err(VaultError::InvalidEnvFile(format!(
            "environment '{raw_name}' is not canonical; use '{normalized}'"
        )));
    }
    Ok(normalized)
}

fn is_wisp_token(value: &str) -> bool {
    if let Some(slug) = value.strip_prefix("wk_env_") {
        return !slug.is_empty()
            && slug
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_');
    }

    let Some(body) = value.strip_prefix("wk_") else {
        return false;
    };
    let Some((slug, random)) = body.rsplit_once('_') else {
        return false;
    };
    !slug.is_empty()
        && slug
            .chars()
            .all(|character| character.is_alphanumeric() || character == '_')
        && random.len() == 8
        && random
            .chars()
            .all(|character| character.is_ascii_alphanumeric())
}

fn parse_host_patterns(hosts: &str) -> Vec<String> {
    hosts
        .split(',')
        .map(str::trim)
        .filter(|pattern| !pattern.is_empty())
        .map(str::to_string)
        .collect()
}

fn has_meaningful_host_restriction(hosts: &[String]) -> bool {
    !hosts.iter().all(|pattern| pattern.trim().is_empty())
        && hosts
            .iter()
            .filter(|pattern| !pattern.trim().is_empty())
            .all(|pattern| pattern.chars().any(char::is_alphanumeric))
}

fn lock_env_file(path: &Path) -> crate::core::Result<fs::File> {
    let lock = open_env_lock(path)?;
    lock.lock_exclusive()?;
    Ok(lock)
}

/// Import must not wait for another writer while holding its plan-store mutex.
pub(crate) fn try_lock_env_file(path: &Path) -> crate::core::Result<fs::File> {
    let lock = open_env_lock(path)?;
    lock.try_lock_exclusive()?;
    Ok(lock)
}

fn open_env_lock(path: &Path) -> crate::core::Result<fs::File> {
    let parent = path.parent().unwrap_or(Path::new("."));
    let file_name = path.file_name().unwrap_or_default().to_string_lossy();
    let lock_path = parent.join(format!("{file_name}.wispkey.lock"));
    let _created = secure_files::create_private_in_existing_directory(&lock_path, b"")?;
    let lock = OpenOptions::new().read(true).write(true).open(&lock_path)?;
    Ok(lock)
}

fn normalize_scope_component(value: &str) -> String {
    let mut normalized = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_ascii_alphanumeric() {
            normalized.push(character.to_ascii_lowercase());
        } else if !normalized.is_empty() && !normalized.ends_with('-') {
            normalized.push('-');
        }
    }
    normalized.trim_matches('-').to_string()
}

pub(crate) fn selected_env_entries(
    content: &str,
    keys: &[String],
) -> crate::core::Result<Vec<SelectedEnvEntry>> {
    if keys.is_empty() {
        return Err(VaultError::InvalidEnvFile(
            "select at least one secret key with --key".into(),
        ));
    }

    let mut selected = HashSet::new();
    for key in keys {
        if !is_valid_env_key(key) {
            return Err(VaultError::InvalidEnvFile(format!(
                "'{key}' is not a portable environment variable name"
            )));
        }
        selected.insert(key.as_str());
    }

    let mut entries = Vec::with_capacity(selected.len());
    let mut found = HashSet::new();
    for key in find_selected_keys(content, &selected)? {
        let Some(value_start) = key.value_start else {
            return Err(VaultError::InvalidEnvFile(format!(
                "selected key '{}' has an unsupported value",
                key.name
            )));
        };
        let entry = parse_selected_value(content, key.name, value_start)?;
        if !found.insert(entry.key.clone()) {
            return Err(VaultError::InvalidEnvFile(format!(
                "selected key '{}' is defined more than once",
                entry.key
            )));
        }
        if entry.value.is_empty() {
            return Err(VaultError::InvalidEnvFile(format!(
                "selected key '{}' has an empty value",
                entry.key
            )));
        }
        entries.push(entry);
    }

    let mut missing: Vec<&str> = selected
        .into_iter()
        .filter(|key| !found.contains(*key))
        .collect();
    if !missing.is_empty() {
        missing.sort_unstable();
        return Err(VaultError::InvalidEnvFile(format!(
            "selected key(s) not found: {}",
            missing.join(", ")
        )));
    }

    Ok(entries)
}

/// A selected key found by one reading. A start of `None` marks a key whose
/// value or form cannot be attached.
struct SelectedKey<'a> {
    name: &'a str,
    value_start: Option<usize>,
    previous: Option<usize>,
}

#[derive(Clone, Copy, PartialEq)]
enum Position {
    LineStart,
    Value { plain: bool, comment_allowed: bool },
    Quoted { quote: u8, starts_value: bool },
}

#[derive(Clone, Copy, PartialEq)]
enum ValueKind {
    Unselected,
    SelectedQuoted,
    /// Only checks whether a selected unquoted value continues on another line.
    SelectedContinuation,
}

/// One way to read the file. Some apostrophes are either text or quotes, so
/// readings split there and merge again when they reach the same position.
#[derive(Clone, Copy)]
struct Reading {
    at: usize,
    position: Position,
    kind: ValueKind,
    last_key: Option<usize>,
    /// Selected a key that another live reading does not select.
    disputed_key: bool,
    /// Left a quote on a line that is not a setting.
    stray_quote: bool,
}

impl Reading {
    fn merge(self, other: Self) -> crate::core::Result<Self> {
        if self.last_key == other.last_key {
            return Ok(Self {
                stray_quote: self.stray_quote && other.stray_quote,
                disputed_key: self.disputed_key || other.disputed_key,
                ..self
            });
        }
        match (self.stray_quote, other.stray_quote) {
            (true, false) if !other.disputed_key => Ok(other),
            (false, true) if !self.disputed_key => Ok(self),
            _ => Err(ambiguous_quotes()),
        }
    }
}

fn ambiguous_quotes() -> VaultError {
    VaultError::InvalidEnvFile("ambiguous quotes near a selected key; quote the full value".into())
}

struct EnvScanner<'a> {
    content: &'a str,
    selected: &'a HashSet<&'a str>,
    keys: Vec<SelectedKey<'a>>,
    readings: Vec<Reading>,
}

/// Find selected keys in one pass without evaluating other values. Quoted text
/// can contain lines that look like separate settings.
fn find_selected_keys<'a>(
    content: &'a str,
    selected: &'a HashSet<&'a str>,
) -> crate::core::Result<Vec<SelectedKey<'a>>> {
    // Offsets refer to the original file, including a possible UTF-8 signature.
    let start = if content.starts_with('\u{feff}') {
        '\u{feff}'.len_utf8()
    } else {
        0
    };
    let mut scanner = EnvScanner {
        content,
        selected,
        keys: Vec::new(),
        readings: vec![Reading {
            at: start,
            position: Position::LineStart,
            kind: ValueKind::Unselected,
            last_key: None,
            disputed_key: false,
            stray_quote: false,
        }],
    };
    while let Some(next) = (0..scanner.readings.len())
        .min_by_key(|&index| scanner.readings[index].at)
        .filter(|&index| scanner.readings[index].at < content.len())
    {
        let alone = scanner.readings.len() == 1;
        let reading = scanner.readings.swap_remove(next);
        match reading.position {
            Position::LineStart => scanner.read_line_start(reading, alone)?,
            Position::Value {
                plain,
                comment_allowed,
            } => scanner.read_value(reading, plain, comment_allowed)?,
            Position::Quoted {
                quote,
                starts_value,
            } => scanner.read_quoted(reading, quote, starts_value)?,
        }
        if let [only] = scanner.readings.as_mut_slice() {
            only.disputed_key = false;
            only.stray_quote = false;
        }
    }
    scanner.finish()
}

impl<'a> EnvScanner<'a> {
    fn push(&mut self, reading: Reading) -> crate::core::Result<()> {
        for existing in &mut self.readings {
            if existing.at == reading.at
                && existing.position == reading.position
                && existing.kind == reading.kind
            {
                *existing = existing.merge(reading)?;
                return Ok(());
            }
        }
        self.readings.push(reading);
        Ok(())
    }

    fn select(&mut self, reading: &mut Reading, name: &'a str, value_start: Option<usize>) {
        self.keys.push(SelectedKey {
            name,
            value_start,
            previous: reading.last_key,
        });
        reading.last_key = Some(self.keys.len() - 1);
    }

    /// Record that this reading gives the current selected key an unsupported value.
    fn reject_value(&mut self, reading: &mut Reading) {
        let name = reading.last_key.map_or("", |key| self.keys[key].name);
        self.select(reading, name, None);
        reading.disputed_key = true;
        reading.kind = ValueKind::Unselected;
    }

    fn next_line(&self, at: usize) -> usize {
        self.content[at..]
            .find('\n')
            .map_or(self.content.len(), |length| at + length + 1)
    }

    fn read_line_start(&mut self, mut reading: Reading, alone: bool) -> crate::core::Result<()> {
        let next_line = self.next_line(reading.at);
        let line = self.content[reading.at..next_line].trim_end_matches(['\r', '\n']);
        let mut setting = line.trim_start_matches(|c: char| c.is_ascii_whitespace());
        if let Some(exported) = setting
            .strip_prefix("export")
            .filter(|rest| rest.starts_with(|c: char| c.is_ascii_whitespace()))
        {
            setting = exported.trim_start_matches(|c: char| c.is_ascii_whitespace());
        }
        let is_comment = line.trim_start().starts_with('#');
        let (name, value) = match setting.split_once('=') {
            Some((name, value)) if !is_comment => (name.trim_end(), Some(value)),
            _ => (setting.trim_end(), None),
        };
        reading.stray_quote |= !is_comment && name.contains(['\'', '"', '`']);
        let is_selected = !is_comment && self.selected.contains(name);
        reading.disputed_key |= is_selected && !alone;

        let Some(value) = value else {
            if is_selected {
                self.select(&mut reading, name, None);
            }
            reading.at = next_line;
            return self.push(reading);
        };
        let value = value.trim_start_matches(|c: char| c.is_ascii_whitespace());
        let value_start = reading.at + line.len() - value.len();
        if is_selected {
            self.select(&mut reading, name, Some(value_start));
        }
        if let Some(&quote @ (b'\'' | b'"' | b'`')) = value.as_bytes().first() {
            if is_selected {
                reading.kind = ValueKind::SelectedQuoted;
            }
            reading.at = value_start + 1;
            reading.position = Position::Quoted {
                quote,
                starts_value: true,
            };
            return self.push(reading);
        }
        if is_selected {
            self.push(Reading {
                at: next_line,
                ..reading
            })?;
            reading.kind = ValueKind::SelectedContinuation;
        }
        reading.at = value_start;
        reading.position = Position::Value {
            plain: true,
            comment_allowed: true,
        };
        self.push(reading)
    }

    fn read_value(
        &mut self,
        mut reading: Reading,
        plain: bool,
        comment_allowed: bool,
    ) -> crate::core::Result<()> {
        let bytes = self.content.as_bytes();
        let at = reading.at;
        let byte = bytes[at];
        reading.at += 1;
        match byte {
            b'\n' | b'#' if byte == b'\n' || comment_allowed => {
                if reading.kind == ValueKind::SelectedContinuation {
                    // The value ends on its own line, as its literal reading assumes.
                    return Ok(());
                }
                reading.at = self.next_line(at);
                reading.position = Position::LineStart;
                return self.push(reading);
            }
            b'\\' => {
                let rest = &bytes[at + 1..];
                if rest.starts_with(b"\n") || rest.starts_with(b"\r\n") {
                    if reading.kind == ValueKind::SelectedContinuation {
                        self.reject_value(&mut reading);
                    }
                    reading.at += if rest[0] == b'\r' { 2 } else { 1 };
                    // A continuation keeps the comment boundary of the current word.
                    reading.position = Position::Value {
                        plain: false,
                        comment_allowed,
                    };
                    return self.push(reading);
                }
                reading.at += 1;
            }
            b'\'' | b'"' | b'`' => {
                if byte == b'\''
                    && plain
                    && bytes[at - 1].is_ascii_alphabetic()
                    && bytes.get(at + 1).is_some_and(u8::is_ascii_alphabetic)
                    && !self.word_has_closing_quote(at)
                {
                    // This can be an apostrophe in a word such as don't.
                    self.push(Reading {
                        position: Position::Value {
                            plain,
                            comment_allowed: false,
                        },
                        ..reading
                    })?;
                }
                reading.position = Position::Quoted {
                    quote: byte,
                    starts_value: false,
                };
                return self.push(reading);
            }
            _ => {}
        }
        reading.position = Position::Value {
            plain,
            comment_allowed: byte.is_ascii_whitespace(),
        };
        self.push(reading)
    }

    // A paired quote on the same word as the opening quote is a segment,
    // not two independent contractions. Stop at the first non-word byte.
    fn word_has_closing_quote(&self, at: usize) -> bool {
        let rest = self.content[at + 1..].trim_start_matches(|c: char| c.is_ascii_alphanumeric());
        rest.strip_prefix('\'')
            .is_some_and(|after| !after.starts_with(|c: char| c.is_ascii_alphanumeric()))
    }

    fn read_quoted(
        &mut self,
        mut reading: Reading,
        quote: u8,
        starts_value: bool,
    ) -> crate::core::Result<()> {
        let bytes = self.content.as_bytes();
        let at = reading.at;
        if bytes[at] == quote {
            return self.close_quote(reading);
        }
        reading.at += 1;
        if bytes[at] == b'\\' {
            if quote != b'\'' {
                reading.at += 1;
            } else if self.content[at + 1..]
                .strip_prefix('\'')
                .is_some_and(escaped_apostrophe)
            {
                // In a joined value the next quote can open another segment.
                let tail = &self.content[at + 2..];
                let in_word = bytes[at - 1].is_ascii_alphabetic()
                    && tail.starts_with(|c: char| c.is_ascii_alphabetic());
                let before_hash = tail.trim_start_matches([' ', '\t']).starts_with('#');
                let complete_escape = starts_value
                    && (in_word || before_hash)
                    && tail
                        .find(['\'', '\r', '\n'])
                        .and_then(|i| tail[i..].strip_prefix('\''))
                        .is_some_and(|rest| {
                            let rest = rest.trim_start_matches([' ', '\t']);
                            rest.is_empty() || rest.starts_with(['#', '\r', '\n'])
                        });
                if !complete_escape {
                    let mut closed = reading;
                    if closed.kind == ValueKind::SelectedQuoted {
                        self.reject_value(&mut closed);
                    }
                    self.close_quote(closed)?;
                }
                reading.at += 1;
            }
        }
        if reading.kind == ValueKind::SelectedContinuation
            && bytes[at..reading.at.min(bytes.len())].contains(&b'\n')
        {
            self.reject_value(&mut reading);
        }
        self.push(reading)
    }

    fn close_quote(&mut self, mut reading: Reading) -> crate::core::Result<()> {
        reading.at += 1;
        reading.position = Position::Value {
            plain: false,
            comment_allowed: false,
        };
        if reading.kind == ValueKind::SelectedQuoted {
            reading.kind = ValueKind::Unselected;
            let next_line = self.next_line(reading.at);
            // A directly adjacent hash can also continue the shell word.
            // Reject that form if it carries the setting onto another line.
            let suffix = &self.content[reading.at..next_line];
            if suffix.starts_with('#') {
                self.push(Reading {
                    kind: ValueKind::SelectedContinuation,
                    ..reading
                })?;
            }
            if suffix.trim_start().starts_with('#') {
                reading.at = next_line;
                reading.position = Position::LineStart;
            }
        }
        self.push(reading)
    }

    /// Readings inside a quote at the end of the file are invalid.
    fn finish(mut self) -> crate::core::Result<Vec<SelectedKey<'a>>> {
        let mut result: Option<Reading> = None;
        for reading in std::mem::take(&mut self.readings) {
            if matches!(reading.position, Position::Quoted { .. })
                || reading.kind == ValueKind::SelectedContinuation
            {
                continue;
            }
            result = Some(match result {
                Some(existing) => existing.merge(reading)?,
                None => reading,
            });
        }
        let Some(reading) = result else {
            return Err(VaultError::InvalidEnvFile(
                "unterminated quoted value".into(),
            ));
        };
        if reading.stray_quote {
            return Err(ambiguous_quotes());
        }
        let mut used = HashSet::new();
        let mut key = reading.last_key;
        while let Some(index) = key {
            used.insert(index);
            key = self.keys[index].previous;
        }
        Ok(self
            .keys
            .into_iter()
            .enumerate()
            .filter_map(|(index, key)| used.contains(&index).then_some(key))
            .collect())
    }
}

fn parse_selected_value(
    content: &str,
    key: &str,
    value_start: usize,
) -> crate::core::Result<SelectedEnvEntry> {
    let source = &content[value_start..];
    let line = source.split('\n').next().unwrap_or_default();
    let line = line.strip_suffix('\r').unwrap_or(line);
    let bytes = line.as_bytes();
    let (value, range) = if let Some(&quote @ (b'\'' | b'"' | b'`')) = bytes.first() {
        let value_end = quoted_value_end(source, 1, quote)?;
        let tail = source[value_end + 1..].split('\n').next();
        let trailing = tail.unwrap_or_default().trim_start();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            return Err(VaultError::InvalidEnvFile(
                "invalid content after quoted value".into(),
            ));
        }
        let raw_value = &source[1..value_end];
        (
            match quote {
                b'"' => decode_double_quoted_value(raw_value),
                b'\'' => raw_value.replace("\\'", "'"),
                _ => raw_value.to_string(),
            },
            value_start + 1..value_start + value_end,
        )
    } else {
        let comment = (0..bytes.len()).find(|&index| {
            bytes[index] == b'#' && (index == 0 || bytes[index - 1].is_ascii_whitespace())
        });
        let value = line[..comment.unwrap_or(line.len())]
            .trim_end_matches(|c: char| c.is_ascii_whitespace());
        (value.to_string(), value_start..value_start + value.len())
    };

    Ok(SelectedEnvEntry {
        key: key.to_string(),
        value,
        value_range: range,
    })
}

/// Find the closing quote at or after `cursor`, which is inside the quoted value.
fn quoted_value_end(source: &str, mut cursor: usize, quote: u8) -> crate::core::Result<usize> {
    let bytes = source.as_bytes();
    while cursor < bytes.len() && bytes[cursor] != quote {
        let escape = bytes[cursor] == b'\\'
            && (quote != b'\''
                || source[cursor + 1..]
                    .strip_prefix('\'')
                    .is_some_and(escaped_apostrophe));
        cursor += if escape { 2 } else { 1 };
    }
    if cursor >= bytes.len() {
        return Err(VaultError::InvalidEnvFile(
            "unterminated quoted value".into(),
        ));
    }
    Ok(cursor)
}

/// After a backslash and apostrophe, a line ending closes a literal path.
/// Before a possible comment, prefer a later quote on the same line so that
/// embedded hash signs stay in the value. Never look into the next assignment.
fn escaped_apostrophe(tail: &str) -> bool {
    let tail = tail.trim_start_matches([' ', '\t']);
    match tail.as_bytes().first() {
        None | Some(b'\n' | b'\r') => false,
        Some(b'#') => tail.bytes().find(|b| matches!(b, b'\'' | b'\n' | b'\r')) == Some(b'\''),
        _ => true,
    }
}

fn decode_double_quoted_value(value: &str) -> String {
    let mut decoded = String::with_capacity(value.len());
    let mut characters = value.chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            decoded.push(character);
            continue;
        }

        match characters.next() {
            Some('n') => decoded.push('\n'),
            Some('r') => decoded.push('\r'),
            Some('t') => decoded.push('\t'),
            Some('"') => decoded.push('"'),
            Some('\\') => decoded.push('\\'),
            Some(other) => {
                decoded.push('\\');
                decoded.push(other);
            }
            None => decoded.push('\\'),
        }
    }
    decoded
}

pub(crate) fn replace_env_file(
    path: &Path,
    original: &[u8],
    attached: &[u8],
) -> crate::core::Result<()> {
    if fs::read(path)? != original {
        return Err(VaultError::InvalidEnvFile(format!(
            "{} changed while it was being attached; retry",
            path.display()
        )));
    }

    let parent = path.parent().unwrap_or(Path::new("."));
    let file_name = path.file_name().unwrap_or_default().to_string_lossy();
    let temp_path = parent.join(format!(".{file_name}.wispkey-{}.tmp", Uuid::new_v4()));
    if !secure_files::create_private_in_existing_directory(&temp_path, attached)? {
        return Err(VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!(
                "temporary attachment file already exists: {}",
                temp_path.display()
            ),
        )));
    }
    if let Err(error) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(VaultError::Io(error));
    }
    Ok(())
}

/// Parses a `.env` file, auto-detects credential types, and imports each entry into the vault.
pub fn import_env_file(
    vault: &Vault,
    path: &str,
    prefix: Option<&str>,
    partition: Option<&str>,
    project: Option<&str>,
) -> crate::core::Result<ImportResults> {
    let content = fs::read_to_string(path).map_err(VaultError::Io)?;
    let entries = parse_env(&content);

    if entries.is_empty() {
        return Ok(ImportResults {
            imported: 0,
            skipped: 0,
            errors: 0,
            output_path: String::new(),
        });
    }

    let mut imported = 0;
    let mut skipped = 0;
    let mut errors = 0;
    let mut output_lines: Vec<String> = Vec::with_capacity(entries.len());

    let prefix_str = prefix.unwrap_or("");

    for entry in &entries {
        let base_name = env_key_to_credential_name(&entry.key);
        let cred_name = if prefix_str.is_empty() {
            base_name
        } else {
            format!("{}-{}", prefix_str, base_name)
        };
        let detected_type = detect_credential_type(&entry.value);

        match vault.add_credential(AddCredentialRequest {
            name: &cred_name,
            credential_type: detected_type,
            value: &entry.value,
            description: None,
            hosts: None,
            tags: Some("imported"),
            partition,
            project,
            origin: None,
            lifecycle_state: None,
            review_at: None,
        }) {
            Ok(cred) => {
                audit::log_event(
                    vault.db(),
                    "CredentialAdded",
                    Some(&cred_name),
                    Some(&cred.wisp_token),
                    None,
                    None,
                    None,
                    None,
                    false,
                    None,
                    None,
                );
                output_lines.push(format!("{}={}", entry.key, cred.wisp_token));
                eprintln!(
                    "  + {} -> {} ({})",
                    entry.key,
                    cred.wisp_token,
                    cred.credential_type.display_name()
                );
                imported += 1;
            }
            Err(VaultError::DuplicateCredential(_)) => {
                eprintln!("  ~ {} skipped (already exists)", entry.key);
                skipped += 1;
            }
            Err(e) => {
                eprintln!("  ! {} error: {}", entry.key, e);
                errors += 1;
            }
        }
    }

    let mut output_path = String::new();
    if !output_lines.is_empty() {
        let env_path = Path::new(path);
        let out_name = format!(
            "{}.wispkey",
            env_path.file_name().unwrap_or_default().to_string_lossy()
        );
        let out_path = env_path.parent().unwrap_or(Path::new(".")).join(out_name);
        let header = "# Generated by WispKey -- use these wisp tokens instead of real credentials\n# Set HTTP_PROXY to the address shown by this build of WispKey with `proxy status`\n\n";
        secure_files::write_private(
            &out_path,
            format!("{}{}\n", header, output_lines.join("\n")).as_bytes(),
        )?;
        output_path = out_path.to_string_lossy().to_string();
    }

    Ok(ImportResults {
        imported,
        skipped,
        errors,
        output_path,
    })
}

fn parse_env(content: &str) -> Vec<EnvEntry> {
    let mut entries = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let line_content = trimmed.strip_prefix("export ").unwrap_or(trimmed);

        if let Some(eq_pos) = line_content.find('=') {
            let key = line_content[..eq_pos].trim().to_string();
            let mut value = line_content[eq_pos + 1..].trim().to_string();

            if (value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\''))
            {
                value = value[1..value.len() - 1].to_string();
            }

            if is_valid_env_key(&key) && !value.is_empty() {
                entries.push(EnvEntry { key, value });
            }
        }
    }

    entries
}

fn env_key_to_credential_name(key: &str) -> String {
    let mut result = String::with_capacity(key.len() + 8);
    let chars: Vec<char> = key.chars().collect();

    for (index, &character) in chars.iter().enumerate() {
        if character == '_' {
            if !result.is_empty() && !result.ends_with('-') {
                result.push('-');
            }
            continue;
        }

        if character.is_uppercase() && index > 0 {
            let previous = chars[index - 1];
            if previous.is_lowercase() || previous.is_ascii_digit() {
                if !result.ends_with('-') {
                    result.push('-');
                }
            } else if previous.is_uppercase()
                && let Some(&next) = chars.get(index + 1)
                && next.is_lowercase()
                && !result.ends_with('-')
            {
                result.push('-');
            }
        }

        result.push(character.to_ascii_lowercase());
    }

    result.trim_matches('-').to_string()
}

fn detect_credential_type(value: &str) -> CredentialType {
    if value.len() == 20
        && value.starts_with("AKIA")
        && value[4..]
            .chars()
            .all(|character| character.is_ascii_uppercase() || character.is_ascii_digit())
    {
        return CredentialType::ApiKey;
    }

    CredentialType::BearerToken
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn naming_screaming_snake() {
        assert_eq!(env_key_to_credential_name("DB_PASSWORD"), "db-password");
        assert_eq!(
            env_key_to_credential_name("AUTH_SERVICE_BASE"),
            "auth-service-base"
        );
        assert_eq!(
            env_key_to_credential_name("REDIS_SSL_HOST"),
            "redis-ssl-host"
        );
    }

    #[test]
    fn naming_camel_case() {
        assert_eq!(env_key_to_credential_name("simpleKey"), "simple-key");
        assert_eq!(
            env_key_to_credential_name("MareSynchronosJwt"),
            "mare-synchronos-jwt"
        );
    }

    #[test]
    fn naming_camel_case_with_acronym() {
        assert_eq!(
            env_key_to_credential_name("MareSynchronosDiscordOAuthClientSecret"),
            "mare-synchronos-discord-o-auth-client-secret"
        );
        assert_eq!(env_key_to_credential_name("HTTPSProxy"), "https-proxy");
    }

    #[test]
    fn naming_single_word() {
        assert_eq!(env_key_to_credential_name("PORT"), "port");
        assert_eq!(env_key_to_credential_name("port"), "port");
    }

    #[test]
    fn naming_mixed_underscores_and_camel() {
        assert_eq!(
            env_key_to_credential_name("MareSynchronos_VanityRoles"),
            "mare-synchronos-vanity-roles"
        );
    }

    #[test]
    fn naming_no_leading_trailing_hyphens() {
        assert_eq!(env_key_to_credential_name("_PRIVATE_KEY_"), "private-key");
    }

    #[test]
    fn detect_openai_key() {
        assert_eq!(
            detect_credential_type("sk-abcdefghijklmnopqrstuvwxyz1234567890abcd").display_name(),
            "bearer_token"
        );
    }

    #[test]
    fn detect_github_pat() {
        assert_eq!(
            detect_credential_type("ghp_abcdefghijklmnopqrstuvwxyz1234567890").display_name(),
            "bearer_token"
        );
    }

    #[test]
    fn encoded_basic_auth_is_not_encoded_again() {
        assert_eq!(
            detect_credential_type("Basic dXNlcjpwYXNz").display_name(),
            "bearer_token"
        );
    }

    #[test]
    fn detect_aws_access_key() {
        assert_eq!(
            detect_credential_type("AKIAIOSFODNN7EXAMPLE").display_name(),
            "api_key"
        );
    }

    #[test]
    fn detect_generic_falls_back_to_bearer() {
        assert_eq!(
            detect_credential_type("some-random-value-123").display_name(),
            "bearer_token"
        );
    }

    #[test]
    fn recognizes_only_complete_wisp_token_shapes() {
        assert!(is_wisp_token("wk_default_api_token_a1B2c3D4"));
        assert!(is_wisp_token("wk_env_openai_api_key"));
        assert!(!is_wisp_token("wk_customer-secret"));
        assert!(!is_wisp_token("wk_default_api_token_short"));
    }

    #[test]
    fn parse_env_basic() {
        let content = "KEY1=value1\nKEY2=value2\n# comment\n\nKEY3=\"quoted\"";
        let entries = parse_env(content);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].key, "KEY1");
        assert_eq!(entries[0].value, "value1");
        assert_eq!(entries[2].value, "quoted");
    }

    #[test]
    fn parse_env_export_prefix() {
        let content = "export MY_KEY=my_value";
        let entries = parse_env(content);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].key, "MY_KEY");
        assert_eq!(entries[0].value, "my_value");
    }

    #[test]
    fn parse_env_skips_empty_values() {
        let content = "EMPTY=\nVALID=yes";
        let entries = parse_env(content);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].key, "VALID");
    }

    #[test]
    fn parse_env_rejects_nonportable_keys() {
        let content = "SAFE_KEY=value\ntrue; attacker-command #=value\n1INVALID=value";
        let entries = parse_env(content);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].key, "SAFE_KEY");
    }

    #[test]
    fn selected_ranges_preserve_bom_and_unselected_multiline_values() {
        let content =
            "\u{feff}FIRST='one\r\ntwo'\r\nSKIP=\"x\\\"y\nLAST=hidden\nz\"\nLAST=real # end";
        let entries = selected_env_entries(content, &["FIRST".into(), "LAST".into()]).unwrap();
        assert_eq!(entries.len(), 2);
        let mut updated = content.to_owned();
        for entry in entries.iter().rev() {
            updated.replace_range(entry.value_range.clone(), "token");
        }
        assert_eq!(
            updated,
            "\u{feff}FIRST='token'\r\nSKIP=\"x\\\"y\nLAST=hidden\nz\"\nLAST=token # end"
        );
    }

    /// Read selected keys with LF and CRLF endings and check each source range.
    fn select_values(content: &str, keys: &[&str]) -> Result<Vec<String>, String> {
        let keys: Vec<String> = keys.iter().map(ToString::to_string).collect();
        let select = |content: &str| {
            selected_env_entries(content, &keys)
                .map(|entries| {
                    entries
                        .into_iter()
                        .map(|entry| {
                            assert_eq!(&content[entry.value_range], entry.value);
                            entry.value
                        })
                        .collect::<Vec<_>>()
                })
                .map_err(|error| error.to_string())
        };
        let result = select(content);
        assert_eq!(
            select(&content.replace('\n', "\r\n")),
            result,
            "{content:?}"
        );
        if let Err(error) = &result {
            assert!(!error.contains("hidden") && !error.contains("top"));
        }
        result
    }

    #[test]
    fn literal_apostrophes_keep_later_selected_keys() {
        for source in [
            "A='Let\\'s go'\nREAL=top\nB=won't\n",
            "A=don't\nREAL=top\n",
            "A=don't\nREAL=top",
            "REAL=top\nA=don't\nB=won't\n",
            "A=don't or won't or can't\nREAL=top\nB='quoted'\n",
            "A=\\'don't\nREAL=top\nB=x:'quoted'\n",
            "A=don't\nREAL=top\n# OLD='value'\n",
            "A=don't\nREAL=top\nB=\"it's\"\n",
            "A=don't\nREAL=top\nB=\"one\nit's\"\n",
            "A=plain'x'\nREAL=top\n# it's\n",
            "A=plain'x':$B\nREAL=top\nB=won't\n",
            "A='Let\\'s go'\nB='can\\' # wait' # tail\nREAL=top\n",
            "A='C:\\'\nREAL=top\nB=won't\n",
            "it's not a setting\nREAL=top\n",
        ] {
            assert_eq!(
                select_values(source, &["REAL"]),
                Ok(vec!["top".into()]),
                "{source:?}"
            );
        }
    }

    #[test]
    fn multiline_values_never_expose_selected_keys() {
        for hidden in [
            "A=don't\nB='x\nREAL=hidden\ny'\n",
            "A=don't 'x\nREAL=hidden\ny'\n",
            "A=don't\nB='\nREAL=hidden\n'\n",
            "A=don't\nB=\"one\nit's\"\nC=\"x\nREAL=hidden\ny\"\n",
            "A=plain'x\nREAL=hidden\ny'\n",
            "A=plain'x\nREAL=hidden\ny' # tail\n",
            "A=plain'x\nREAL=hidden\ny'suffix\n",
            "A=plain'x\nREAL=hidden\ny'\"more\"\n",
            "A=plain'x\nREAL=hidden\nB=y'\n",
            "A=plain'x'y'z\nREAL=hidden\nlast'\n",
            "O='C:\\':'x\nREAL=hidden\ny'\n",
            "O='C:\\'#'x\nREAL=hidden\ny'\n",
            "O='C:\\':'\nREAL=hidden\ny'\n",
            "O='C:\\'suffix'x\nREAL=hidden\ny'\n",
            "O='C:\\':x\nB='y\nREAL=hidden\nz'\n",
            "OTHER=\"first\":'C:\\'#'\nREAL=hidden\nlast'\n",
            "OTHER=\"first\":'dir\\'p'\nREAL=hidden\nlast'\n",
            "O='Let\\'s\nREAL=hidden\ngo'\n",
        ] {
            let error = select_values(hidden, &["REAL"]).unwrap_err();
            assert!(error.contains("not found"), "{hidden:?}: {error}");
            for real in ["REAL=top", "REAL='top'"] {
                let source = format!("{hidden}{real}\n");
                assert_eq!(
                    select_values(&source, &["REAL"]),
                    Ok(vec!["top".into()]),
                    "{source:?}"
                );
            }
        }
    }

    #[test]
    fn ambiguous_quotes_near_selected_keys_are_rejected() {
        for source in [
            "A='the users\\''\nREAL=top\n# it's\n",
            "A=don't\nREAL=top\nB=won't\n",
            "A=don't\nREAL=top\n# the users' notes\n",
            "A=plain'x\nREAL=hidden\nB=y'suffix\n",
            "A=plain'x\nREAL=hidden\n# it's both\n",
            "A=don't\nB=plain'x\nREAL=hidden\nC=y'z\n",
            "A=don't 'x\nREAL=hidden\n# y'\n",
            "A=plain'x\nREAL=hidden\nB='z\nit's\n",
            "O='C:\\':'x\nREAL=hidden\nB=y'z\n",
            "O='C:\\':'\nREAL=hidden\nB=y'z\n",
            "O='C:\\''\nREAL=hidden\nB=y'z\n",
            "REAL=don't\nB=won't\n",
        ] {
            let error = select_values(source, &["REAL"]).unwrap_err();
            assert!(error.contains("ambiguous"), "{source:?}: {error}");
        }
    }

    #[test]
    fn selected_values_that_continue_on_another_line_are_rejected() {
        for source in [
            "A=plain:'x\nREAL=hidden\ny'\n",
            "A=plain:\"x\nREAL=hidden\ny\"\n",
            "A=plain'x\nREAL=hidden\nB=y'\n",
            "A=plain\\\nREAL=hidden\n",
            "A='first':'x\nREAL=hidden\ny'\n",
            "A='first'#'x\nREAL=hidden\ny'\n",
            "A='C:\\':'x\nREAL=hidden\ny'\n",
            "A='C:\\':'\nREAL=hidden\ny'\n",
        ] {
            for keys in [&["A"][..], &["A", "REAL"]] {
                assert!(select_values(source, keys).is_err(), "{source:?}");
            }
        }
        for value in [
            "don't",
            "{\"key\":'value'}",
            "pass\"word",
            "C:\\new\\path",
            "x#y",
        ] {
            let source = format!("A={value} # it's\nREAL=top\nB='x'\nC=\"y\"\n");
            assert_eq!(
                select_values(&source, &["A", "REAL"]),
                Ok(vec![value.into(), "top".into()]),
                "{source:?}"
            );
        }
        let escaped = "B='Let\\'s go'\nA='can\\' # wait' # tail\n";
        let entries = selected_env_entries(escaped, &["A".into()]).unwrap();
        assert_eq!(entries[0].value, "can' # wait");
        let content = "A='x'#it's\nREAL=top\n";
        assert_eq!(
            selected_env_entries(content, &["A".into()]).unwrap()[0].value,
            "x"
        );
    }

    #[test]
    fn scanning_many_ambiguous_quotes_stays_bounded() {
        for repeated in ["A=a'a\n", "a'", "'\\'", "\\'", "'\\' #", "REAL=a'b\n"] {
            let source = format!("X='{}", repeated.repeat(40_000));
            let _ = selected_env_entries(&source, &["REAL".into()]);
        }
    }

    #[test]
    fn selected_entry_decodes_double_quoted_escapes_and_preserves_byte_range() {
        let content = "PORT=3000\r\nPRIVATE_KEY=\"first\\nsecond\" # comment\r\n";
        let entries = selected_env_entries(content, &["PRIVATE_KEY".to_string()]).unwrap();

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].value, "first\nsecond");
        assert_eq!(&content[entries[0].value_range.clone()], "first\\nsecond");
    }
}
