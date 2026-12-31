//! Restricted target-side executor. It is intentionally a separate binary with
//! fixed production paths and no operation, command, or config CLI arguments.
#![cfg_attr(not(any(unix, windows)), allow(dead_code, unused_imports))]

use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(any(unix, windows))]
use std::process::Stdio;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
#[cfg(any(unix, windows))]
use tokio::process::Command;
use tokio::time::{Instant, timeout_at};
use zeroize::Zeroizing;

use credential_set::CredentialSet;

#[cfg(unix)]
const CONFIG_PATH: &str = "/etc/wispkey/helper.toml";
#[cfg(unix)]
const STORE_PATH: &str = "/var/lib/wispkey-helper/attempts.db";
const MAX_HELLO: usize = 512;
const MAX_DELIVERY: usize = 96 * 1024;
const MAX_SECRET: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    version: u8,
    program: String,
    #[serde(default)]
    args: Vec<String>,
    credential_set: Option<CredentialSet>,
}

/// The only values that reach the fixed child.
struct ChildInput<'a> {
    stdin: Zeroizing<Vec<u8>>,
    environment: Vec<(&'a str, Zeroizing<String>)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    version: u8,
    attempt_id: String,
    phase: String,
    remaining_ms: u64,
    deadline_unix_ms: i64,
    operation: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delivery {
    version: u8,
    attempt_id: String,
    phase: String,
    credential_b64: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cancel {
    version: u8,
    attempt_id: String,
    phase: String,
}

#[derive(Serialize)]
struct Ready<'a> {
    version: u8,
    attempt_id: &'a str,
    phase: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    config_sha256: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    command_sha256: Option<String>,
}

#[derive(Serialize)]
struct Completion<'a> {
    version: u8,
    attempt_id: &'a str,
    outcome: &'static str,
    count: u32,
    exit_code: Option<i32>,
}

/// Reads the private configuration and records the digest that a credential-set
/// owner pins in the operation catalog.
#[cfg(any(unix, windows))]
pub(super) fn parse_config(raw: &str) -> Result<Config, ()> {
    let mut config: Config = toml::from_str(raw).map_err(|_| ())?;
    if !config_valid(&config) {
        return Err(());
    }
    if let Some(set) = &mut config.credential_set {
        set.config_sha256 = super::credential_set::sha256_hex(raw.as_bytes());
    }
    Ok(config)
}

fn config_valid(config: &Config) -> bool {
    let set_valid = match &config.credential_set {
        None => config.version == 1,
        Some(set) => set.valid(config.version, &config.program, &config.args),
    };
    if !set_valid || config.args.len() > 16 || !absolute_program(&config.program) {
        return false;
    }
    config.args.iter().all(|arg| {
        arg.len() <= 255 && !arg.bytes().any(|byte| byte == 0 || byte.is_ascii_control())
    })
}

#[cfg(not(windows))]
fn absolute_program(path: &str) -> bool {
    absolute_file(path)
}

#[cfg(not(windows))]
fn absolute_file(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 255
        && path.split('/').skip(1).all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        })
}

#[cfg(windows)]
fn absolute_program(path: &str) -> bool {
    path.ends_with(".exe") && absolute_file(path)
}

#[cfg(windows)]
fn absolute_file(path: &str) -> bool {
    super::catalog::valid_windows_path(path)
}

fn canonical_attempt(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok_and(|parsed| !parsed.is_nil() && parsed.to_string() == id)
}

async fn bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>, ()> {
    timeout_at(deadline, async {
        let mut line = Vec::new();
        loop {
            let chunk = reader.fill_buf().await.map_err(|_| ())?;
            if chunk.is_empty() {
                return Err(());
            }
            let count = chunk
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(chunk.len(), |index| index + 1);
            if line
                .len()
                .checked_add(count)
                .is_none_or(|size| size > limit)
            {
                return Err(());
            }
            line.extend_from_slice(&chunk[..count]);
            reader.consume(count);
            if line.last() == Some(&b'\n') {
                line.pop();
                if line
                    .iter()
                    .any(|byte| !byte.is_ascii() || *byte < b' ' || *byte == b'\r')
                {
                    return Err(());
                }
                return Ok(line);
            }
        }
    })
    .await
    .map_err(|_| ())?
}

fn reserve(store: &Path, attempt_id: &str) -> Result<Connection, ()> {
    let mut db = Connection::open_with_flags(
        store,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| ())?;
    db.pragma_update(None, "journal_mode", "DELETE")
        .map_err(|_| ())?;
    db.pragma_update(None, "synchronous", "FULL")
        .map_err(|_| ())?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS attempts (id TEXT PRIMARY KEY, state TEXT NOT NULL CHECK(state IN ('started','succeeded','failed_child','outcome_unknown')));").map_err(|_| ())?;
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|_| ())?;
    tx.execute(
        "INSERT INTO attempts (id,state) VALUES (?1,'started')",
        params![attempt_id],
    )
    .map_err(|_| ())?;
    tx.commit().map_err(|_| ())?;
    Ok(db)
}

#[cfg(test)]
fn attempt_exists(store: &Path, attempt_id: &str) -> bool {
    let Ok(db) = Connection::open_with_flags(
        store,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return false;
    };
    db.query_row(
        "SELECT 1 FROM attempts WHERE id=?1",
        params![attempt_id],
        |_| Ok(()),
    )
    .is_ok()
}

fn finish(db: &mut Connection, attempt_id: &str, state: &'static str) -> Result<(), ()> {
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|_| ())?;
    if tx
        .execute(
            "UPDATE attempts SET state=?2 WHERE id=?1 AND state='started'",
            params![attempt_id, state],
        )
        .map_err(|_| ())?
        != 1
    {
        return Err(());
    }
    tx.commit().map_err(|_| ())
}

async fn emit<W: AsyncWrite + Unpin>(
    writer: &mut W,
    value: impl Serialize,
    deadline: Instant,
) -> Result<(), ()> {
    let mut line = serde_json::to_vec(&value).map_err(|_| ())?;
    line.push(b'\n');
    timeout_at(deadline, async {
        writer.write_all(&line).await.map_err(|_| ())?;
        writer.flush().await.map_err(|_| ())
    })
    .await
    .map_err(|_| ())?
}

#[cfg(any(unix, windows))]
fn kill_group(child: &mut tokio::process::Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id().and_then(|pid| i32::try_from(pid).ok()) {
        // SAFETY: this helper starts the child in its own process group, so -pid is
        // its process group. ESRCH means it has already exited.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
    let _ = child.start_kill();
}

#[cfg(any(unix, windows))]
async fn run_child<R: AsyncBufRead + Unpin>(
    config: &Config,
    input: &ChildInput<'_>,
    attempt_id: &str,
    reader: &mut R,
    deadline: Instant,
) -> (&'static str, u32, Option<i32>) {
    let mut command = Command::new(&config.program);
    command
        .args(&config.args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);
    #[cfg(windows)]
    if let Some(directory) = Path::new(&config.program).parent() {
        command
            .current_dir(directory)
            .env("TEMP", directory)
            .env("TMP", directory);
    }
    #[cfg(unix)]
    if config.credential_set.is_some() {
        command.current_dir("/");
    }
    for (name, value) in &input.environment {
        command.env(name, value.as_str());
    }
    #[cfg(unix)]
    let Ok(mut child) = command.spawn() else {
        return ("failed_child", 0, None);
    };
    #[cfg(windows)]
    let Ok((mut child, job)) = windows::Job::spawn(&mut command) else {
        return ("failed_child", 0, None);
    };
    let Some(mut stdin) = child.stdin.take() else {
        kill_group(&mut child);
        return ("outcome_unknown", 0, None);
    };
    if !matches!(
        timeout_at(deadline, stdin.write_all(&input.stdin)).await,
        Ok(Ok(()))
    ) {
        kill_group(&mut child);
        let _ = timeout_at(deadline, child.wait()).await;
        return ("outcome_unknown", 0, None);
    }
    if !matches!(timeout_at(deadline, stdin.shutdown()).await, Ok(Ok(()))) {
        kill_group(&mut child);
        let _ = timeout_at(deadline, child.wait()).await;
        return ("outcome_unknown", 0, None);
    }
    drop(stdin);
    tokio::select! {
        result = child.wait() => match result {
            Ok(status) => match status.code() {
                Some(0) => {
                    #[cfg(windows)]
                    if job.keep_running().is_err() {
                        return ("outcome_unknown", 0, None);
                    }
                    ("succeeded", 1, Some(0))
                }
                Some(code @ 1..=255) => ("failed_child", 0, Some(code)),
                _ => ("outcome_unknown", 0, None),
            },
            Err(_) => ("outcome_unknown", 0, None),
        },
        line = bounded_line(reader, MAX_HELLO, deadline) => {
            let _canceled = line.ok().and_then(|raw| serde_json::from_slice::<Cancel>(&raw).ok())
                .is_some_and(|message| message.version == config.version && message.attempt_id == attempt_id && message.phase == "cancel");
            kill_group(&mut child);
            let _ = timeout_at(deadline, child.wait()).await;
            ("outcome_unknown", 0, None)
        },
        _ = tokio::time::sleep_until(deadline) => {
            kill_group(&mut child);
            let _ = timeout_at(deadline, child.wait()).await;
            ("outcome_unknown", 0, None)
        }
    }
}

#[cfg(not(any(unix, windows)))]
async fn run_child<R: AsyncBufRead + Unpin>(
    _config: &Config,
    _input: &ChildInput<'_>,
    _attempt_id: &str,
    _reader: &mut R,
    _deadline: Instant,
) -> (&'static str, u32, Option<i32>) {
    ("failed_child", 0, None)
}

fn single_credential(attempt_id: &str, raw: &[u8]) -> Result<ChildInput<'static>, ()> {
    let Delivery {
        version,
        attempt_id: delivered_attempt,
        phase,
        credential_b64,
    } = serde_json::from_slice(raw).map_err(|_| ())?;
    let encoded = Zeroizing::new(credential_b64);
    if version != 1 || phase != "deliver" || delivered_attempt != attempt_id {
        return Err(());
    }
    let secret = Zeroizing::new(STANDARD.decode(encoded.as_bytes()).map_err(|_| ())?);
    if secret.is_empty() || secret.len() > MAX_SECRET {
        return Err(());
    }
    Ok(ChildInput {
        stdin: secret,
        environment: Vec::new(),
    })
}

pub(super) async fn run_with<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    config: &Config,
    store: &Path,
    input: R,
    mut output: W,
) -> i32 {
    if !config_valid(config) {
        return 1;
    }
    let mut input = BufReader::new(input);
    let initial_deadline = Instant::now() + Duration::from_secs(5);
    let Ok(raw) = bounded_line(&mut input, MAX_HELLO, initial_deadline).await else {
        return 1;
    };
    let Ok(hello) = serde_json::from_slice::<Hello>(&raw) else {
        return 1;
    };
    let now_ms = chrono::Utc::now().timestamp_millis();
    let set = config.credential_set.as_ref();
    if hello.version != config.version
        || hello.operation.as_deref() != set.map(|set| set.operation.as_str())
        || hello.phase != "hello"
        || !canonical_attempt(&hello.attempt_id)
        || hello.remaining_ms == 0
        || hello.remaining_ms > 60_000
        || hello.deadline_unix_ms <= now_ms
        || hello.deadline_unix_ms > now_ms.saturating_add(60_000)
    {
        return 1;
    }
    let wall_remaining = (hello.deadline_unix_ms - now_ms) as u64;
    let deadline = Instant::now() + Duration::from_millis(hello.remaining_ms.min(wall_remaining));
    if set.is_some_and(|set| set.verified_stdin().is_err()) {
        return 1;
    }
    let mut db = match reserve(store, &hello.attempt_id) {
        Ok(db) => db,
        Err(_) => {
            let _ = emit(
                &mut output,
                Completion {
                    version: config.version,
                    attempt_id: &hello.attempt_id,
                    outcome: "outcome_unknown",
                    count: 0,
                    exit_code: None,
                },
                deadline,
            )
            .await;
            return 1;
        }
    };
    if emit(
        &mut output,
        Ready {
            version: config.version,
            attempt_id: &hello.attempt_id,
            phase: "ready",
            config_sha256: set.map(|set| set.config_sha256.as_str()),
            command_sha256: (config.version == super::credential_set::TOKEN_PROTOCOL)
                .then(|| super::credential_set::command_digest(&config.program, &config.args)),
        },
        deadline,
    )
    .await
    .is_err()
    {
        return 1;
    }
    let raw = match bounded_line(&mut input, MAX_DELIVERY, deadline).await {
        Ok(raw) => Zeroizing::new(raw),
        Err(_) => return 1,
    };
    // The operator can update a pinned program while the owner is releasing
    // the credentials. Recheck after the network wait, before starting it.
    let child_input = match set {
        Some(set) => set
            .verified_stdin()
            .and_then(|stdin| set.child_input(config.version, &hello.attempt_id, &raw, stdin)),
        None => single_credential(&hello.attempt_id, &raw),
    };
    drop(raw);
    let Ok(child_input) = child_input else {
        return 1;
    };
    if Instant::now() >= deadline {
        return 1;
    }
    let (outcome, count, exit_code) = run_child(
        config,
        &child_input,
        &hello.attempt_id,
        &mut input,
        deadline,
    )
    .await;
    drop(child_input);
    if finish(&mut db, &hello.attempt_id, outcome).is_err() {
        return 1;
    }
    if emit(
        &mut output,
        Completion {
            version: config.version,
            attempt_id: &hello.attempt_id,
            outcome,
            count,
            exit_code,
        },
        deadline,
    )
    .await
    .is_err()
    {
        return 1;
    }
    if outcome == "succeeded" { 0 } else { 1 }
}

impl Config {
    /// Both preflight and execution must check every path before reading pinned files.
    fn required_files(&self) -> impl Iterator<Item = &Path> {
        let pinned = self
            .credential_set
            .iter()
            .flat_map(|set| set.pinned_files());
        std::iter::once(Path::new(&self.program)).chain(pinned.map(|file| Path::new(&file.path)))
    }
}

#[cfg(unix)]
fn production_config() -> Result<Config, ()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    // Config and state locations must be installed by an operator, owned by
    // root, and free of path component symlinks.
    for path in [
        Path::new(CONFIG_PATH),
        Path::new(STORE_PATH),
        Path::new(STORE_PATH).parent().ok_or(())?,
    ] {
        let mut prefix = PathBuf::new();
        for component in path.components() {
            prefix.push(component.as_os_str());
            let metadata = std::fs::symlink_metadata(&prefix).map_err(|_| ())?;
            if metadata.file_type().is_symlink() {
                return Err(());
            }
        }
    }
    let metadata = std::fs::metadata(CONFIG_PATH).map_err(|_| ())?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.permissions().mode() & 0o077 != 0 {
        return Err(());
    }
    let parent = std::fs::metadata(Path::new(STORE_PATH).parent().ok_or(())?).map_err(|_| ())?;
    if !parent.is_dir() || parent.uid() != 0 || parent.permissions().mode() & 0o077 != 0 {
        return Err(());
    }
    let store = std::fs::metadata(STORE_PATH).map_err(|_| ())?;
    if !store.is_file() || store.uid() != 0 || store.permissions().mode() & 0o077 != 0 {
        return Err(());
    }
    let raw = super::identity::read_private_catalog(Path::new(CONFIG_PATH)).map_err(|_| ())?;
    let config = parse_config(&raw)?;
    config.required_files().try_for_each(root_owned_file)?;
    Ok(config)
}

/// Facts about a valid destination configuration. No field is a secret.
#[derive(Serialize)]
pub(crate) struct ConfigReport {
    pub(crate) configuration_valid: bool,
    /// The owner catalog pins this digest. Only a credential set has one.
    pub(crate) helper_config_sha256: Option<String>,
}

/// Checks a configuration on its destination with the rules of the installed
/// helper, which refuses without a reason. It starts no process.
pub(crate) fn check_config(path: &Path) -> Result<ConfigReport, &'static str> {
    let raw = super::identity::read_private_catalog(path)
        .map_err(|_| "helper configuration is missing or not a private file")?;
    inspect_config(&raw)
}

fn inspect_config(raw: &str) -> Result<ConfigReport, &'static str> {
    let config = parse_config(raw).map_err(|_| "helper configuration is invalid")?;
    for path in config.required_files() {
        #[cfg(unix)]
        let protected = root_owned_file(path).is_ok();
        #[cfg(windows)]
        let protected = super::identity::verify_private_path(path, false).is_ok();
        if !protected {
            return Err("the program or a pinned file is missing or not protected");
        }
    }
    inspect_pinned_files(config)
}

// Call only after checking path protection. Another file type can block the read.
fn inspect_pinned_files(config: Config) -> Result<ConfigReport, &'static str> {
    if let Some(set) = &config.credential_set {
        set.verified_stdin()
            .map_err(|_| "a pinned file is too large or changed")?;
    }
    Ok(ConfigReport {
        configuration_valid: true,
        helper_config_sha256: config.credential_set.map(|set| set.config_sha256),
    })
}

/// Only root can replace this file or any directory above it.
#[cfg(unix)]
fn root_owned_file(path: &Path) -> Result<(), ()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mut prefix = PathBuf::new();
    for component in path.components() {
        prefix.push(component.as_os_str());
        let metadata = std::fs::symlink_metadata(&prefix).map_err(|_| ())?;
        if metadata.file_type().is_symlink()
            || metadata.uid() != 0
            || metadata.permissions().mode() & 0o022 != 0
        {
            return Err(());
        }
        if prefix == path && !metadata.is_file() {
            return Err(());
        }
    }
    Ok(())
}

/// Binary entry point. Fixed paths and root-owned local policy are mandatory.
pub async fn run() -> i32 {
    #[cfg(unix)]
    {
        // Single-purpose helper: files it creates cannot inherit broad read access.
        unsafe {
            libc::umask(0o077);
        }
        let Ok(config) = production_config() else {
            return 1;
        };
        run_with(
            &config,
            Path::new(STORE_PATH),
            tokio::io::stdin(),
            tokio::io::stdout(),
        )
        .await
    }
    #[cfg(windows)]
    {
        let Ok((config, store)) = windows::production_config() else {
            return 1;
        };
        run_with(&config, &store, tokio::io::stdin(), tokio::io::stdout()).await
    }
    #[cfg(not(any(unix, windows)))]
    {
        1
    }
}

#[path = "helper_credential_set.rs"]
mod credential_set;

#[cfg(windows)]
#[path = "helper_windows.rs"]
pub(crate) mod windows;

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(unix, windows))]
    const CHANNEL_CANARY: &str = "synthetic-helper-channel-canary";

    #[cfg(any(unix, windows))]
    fn synthetic_output_representations(input: &[u8]) -> Vec<String> {
        let text = String::from_utf8(input.to_vec()).unwrap();
        vec![
            text.clone(),
            STANDARD.encode(input),
            input.iter().map(|byte| format!("%{byte:02X}")).collect(),
            input.iter().map(|byte| format!("\\u{byte:04x}")).collect(),
            format!("+ child --value '{text}'"),
            serde_json::json!({"error": {"detail": text}}).to_string(),
        ]
    }

    #[cfg(any(unix, windows))]
    #[test]
    #[ignore = "launched only by stdin_only_child_keeps_canaries_out_of_output_and_store"]
    fn channel_probe_child() {
        use std::io::{Read, Write};
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::JobObjects::{
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
                JobObjectExtendedLimitInformation, QueryInformationJobObject,
            };

            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: a null handle queries the calling process's job. The
            // output buffer is valid for the extended information class.
            let queried = unsafe {
                QueryInformationJobObject(
                    std::ptr::null_mut(),
                    JobObjectExtendedLimitInformation,
                    std::ptr::from_mut(&mut limits).cast(),
                    std::mem::size_of_val(&limits) as u32,
                    std::ptr::null_mut(),
                )
            };
            assert_ne!(queried, 0, "the fixed child must start inside a job");
            assert_ne!(
                limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                0,
                "the job must already enforce cleanup before the child reads stdin"
            );
        }
        assert!(std::env::args_os().all(|arg| !arg.to_string_lossy().contains(CHANNEL_CANARY)));
        for (key, value) in std::env::vars_os() {
            // CoreFoundation initializes its own encoding metadata on macOS,
            // even when exec receives an empty environment. No inherited
            // application variables or credential bytes are allowed.
            assert!(!value.to_string_lossy().contains(CHANNEL_CANARY));
            #[cfg(windows)]
            assert!(
                ["TEMP", "TMP", "SYSTEMROOT"]
                    .iter()
                    .any(|name| key.to_string_lossy().eq_ignore_ascii_case(name))
            );
            #[cfg(unix)]
            {
                assert!(
                    cfg!(target_os = "macos") && key == "__CF_USER_TEXT_ENCODING",
                    "unexpected child environment entry"
                );
                assert!(
                    value
                        .to_string_lossy()
                        .chars()
                        .all(|c| c.is_ascii_hexdigit() || c == 'x' || c == ':')
                );
            }
        }
        let mut input = Vec::new();
        std::io::stdin().read_to_end(&mut input).unwrap();
        assert!(
            input == CHANNEL_CANARY.as_bytes(),
            "stdin must contain the selected value"
        );
        // Emit actual received data, including chunked and encoded forms. The
        // helper must discard all bytes, not attempt pattern-based redaction.
        for chunk in input.chunks(3) {
            std::io::stdout().write_all(chunk).unwrap();
            std::io::stdout().flush().unwrap();
            std::io::stderr().write_all(chunk).unwrap();
        }
        for representation in synthetic_output_representations(&input) {
            for chunk in representation.as_bytes().chunks(2) {
                std::io::stdout().write_all(chunk).unwrap();
                std::io::stdout().flush().unwrap();
                std::io::stderr().write_all(chunk).unwrap();
                std::io::stderr().flush().unwrap();
            }
        }
        std::process::exit(42);
    }

    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn stdin_only_child_keeps_canaries_out_of_output_and_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("attempts.db");
        Connection::open(&store).unwrap();
        // Jenkins build paths can contain characters the fixed-program policy rejects.
        // Keep the executable's compiled canary separate from the output/store fixture.
        let probe_dir = tempfile::tempdir().unwrap();
        let probe_program = probe_dir.path().join(if cfg!(windows) {
            "channel-probe.exe"
        } else {
            "channel-probe"
        });
        std::fs::copy(std::env::current_exe().unwrap(), &probe_program).unwrap();
        let config = Config {
            version: 1,
            program: probe_program.to_str().unwrap().replace('\\', "/"),
            args: vec![
                "--exact".into(),
                "modules::operations::helper::tests::channel_probe_child".into(),
                "--ignored".into(),
                "--nocapture".into(),
            ],
            credential_set: None,
        };
        assert!(config_valid(&config));
        let id = uuid::Uuid::new_v4().to_string();
        let (caller, helper) = tokio::io::duplex(4096);
        let (helper_input, helper_output) = tokio::io::split(helper);
        let task = tokio::spawn({
            let store = store.clone();
            async move { run_with(&config, &store, helper_input, helper_output).await }
        });
        let (caller_input, mut caller_output) = tokio::io::split(caller);
        let mut caller_input = BufReader::new(caller_input);
        caller_output
            .write_all(hello(&id, 5000).as_bytes())
            .await
            .unwrap();
        let mut ready = String::new();
        caller_input.read_line(&mut ready).await.unwrap();
        assert!(ready.contains("\"ready\""));
        let delivery = serde_json::json!({"version":1,"attempt_id":id,"phase":"deliver","credential_b64":STANDARD.encode(CHANNEL_CANARY)});
        caller_output
            .write_all(format!("{delivery}\n").as_bytes())
            .await
            .unwrap();
        let mut output = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut caller_input, &mut output)
            .await
            .unwrap();
        assert_eq!(task.await.unwrap(), 1);
        let completion: serde_json::Value = serde_json::from_str(&output).unwrap();
        // A failed child assertion exits 101, so 42 also proves the stdin,
        // argv and environment-isolation assertions actually ran successfully.
        assert_eq!(completion["exit_code"], 42);
        assert_eq!(completion["outcome"], "failed_child");
        assert!(attempt_exists(&store, &id));
        for forbidden in synthetic_output_representations(CHANNEL_CANARY.as_bytes()) {
            assert!(!ready.contains(&forbidden) && !output.contains(&forbidden));
            for entry in std::fs::read_dir(dir.path()).unwrap() {
                let bytes = std::fs::read(entry.unwrap().path()).unwrap();
                assert!(
                    !bytes
                        .windows(forbidden.len())
                        .any(|part| part == forbidden.as_bytes()),
                    "canary persisted in helper fixture"
                );
            }
        }
    }

    #[test]
    fn config_and_protocol_reject_unknown_or_unsafe_fields() {
        assert!(
            toml::from_str::<Config>("version = 1\nprogram = '/bin/true'\nunknown = 1").is_err()
        );
        assert!(!config_valid(&Config {
            version: 1,
            program: "/bin/../bin/sh".into(),
            args: vec![],
            credential_set: None
        }));
        assert!(!config_valid(&Config {
            version: 1,
            program: "/bin/true".into(),
            args: vec!["x\nsecret".into()],
            credential_set: None
        }));
        assert!(serde_json::from_slice::<Hello>(br#"{"version":2,"attempt_id":"5af05c13-1c0a-4394-a7a3-7f457ff74a40","phase":"hello","remaining_ms":10,"deadline_unix_ms":1,"extra":"x"}"#).is_err());
        assert!(serde_json::from_slice::<Delivery>(br#"{"version":1,"attempt_id":"5af05c13-1c0a-4394-a7a3-7f457ff74a40","phase":"deliver","credential_b64":"eA==","command":"sh"}"#).is_err());
    }

    #[cfg(unix)]
    fn fixture() -> (tempfile::TempDir, Config, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("fixed_helper_child");
        // A successful consumer must read stdin before exiting. Otherwise a
        // fast shell can close the pipe before delivery and correctly produce
        // outcome_unknown instead of the success this fixture expects.
        std::fs::write(&program, b"#!/bin/sh\n/bin/cat >/dev/null\nprintf 'synthetic-stdout-canary\\n'\nprintf 'synthetic-stderr-canary\\n' >&2\n").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = dir.path().join("attempts.db");
        Connection::open(&store).unwrap();
        let config = Config {
            version: 1,
            program: program.to_string_lossy().into_owned(),
            args: Vec::new(),
            credential_set: None,
        };
        (dir, config, store)
    }

    #[cfg(any(unix, windows))]
    fn hello(id: &str, duration_ms: u64) -> String {
        format!(
            "{{\"version\":1,\"attempt_id\":\"{id}\",\"phase\":\"hello\",\"remaining_ms\":{duration_ms},\"deadline_unix_ms\":{}}}\n",
            chrono::Utc::now().timestamp_millis() + duration_ms as i64
        )
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn child_canaries_are_suppressed_and_replay_never_gets_ready() {
        const ID: &str = "5af05c13-1c0a-4394-a7a3-7f457ff74a40";
        let (_dir, config, store) = fixture();
        let (caller, helper) = tokio::io::duplex(128 * 1024);
        let (helper_input, helper_output) = tokio::io::split(helper);
        let task = tokio::spawn({
            let store = store.clone();
            async move { run_with(&config, &store, helper_input, helper_output).await }
        });
        let (caller_input, mut caller_output) = tokio::io::split(caller);
        let mut caller_input = BufReader::new(caller_input);
        caller_output
            .write_all(hello(ID, 5000).as_bytes())
            .await
            .unwrap();
        let mut ready = String::new();
        caller_input.read_line(&mut ready).await.unwrap();
        assert!(ready.contains("\"ready\""));
        assert!(!ready.contains("canary"));
        let delivery = format!(
            "{{\"version\":1,\"attempt_id\":\"{ID}\",\"phase\":\"deliver\",\"credential_b64\":\"{}\"}}\n",
            STANDARD.encode("synthetic-secret-canary")
        );
        caller_output.write_all(delivery.as_bytes()).await.unwrap();
        let mut result = String::new();
        caller_input.read_line(&mut result).await.unwrap();
        assert!(result.contains("\"succeeded\""));
        assert!(!result.contains("canary"));
        assert_eq!(task.await.unwrap(), 0);

        let (caller, helper) = tokio::io::duplex(4096);
        let (helper_input, helper_output) = tokio::io::split(helper);
        let replay_task = tokio::spawn({
            let store = store.clone();
            let config = Config {
                version: 1,
                program: "/bin/true".into(),
                args: vec![],
                credential_set: None,
            };
            async move { run_with(&config, &store, helper_input, helper_output).await }
        });
        let (caller_input, mut caller_output) = tokio::io::split(caller);
        let mut caller_input = BufReader::new(caller_input);
        caller_output
            .write_all(hello(ID, 5000).as_bytes())
            .await
            .unwrap();
        let mut replay = String::new();
        caller_input.read_line(&mut replay).await.unwrap();
        assert!(replay.contains("\"outcome_unknown\""));
        assert!(!replay.contains("\"ready\""));
        assert_eq!(replay_task.await.unwrap(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn child_exit_42_is_preserved_and_signal_has_no_exit_code() {
        for (script, outcome, code) in [
            (
                "#!/bin/sh\n/bin/cat >/dev/null\nexit 42\n",
                "failed_child",
                Some(42),
            ),
            (
                "#!/bin/sh\n/bin/cat >/dev/null\nkill -TERM $$\n",
                "outcome_unknown",
                None,
            ),
        ] {
            let (_dir, config, store) = fixture();
            std::fs::write(&config.program, script).unwrap();
            let (caller, helper) = tokio::io::duplex(4096);
            let (helper_input, helper_output) = tokio::io::split(helper);
            let task = tokio::spawn({
                let store = store.clone();
                async move { run_with(&config, &store, helper_input, helper_output).await }
            });
            let (caller_input, mut caller_output) = tokio::io::split(caller);
            let mut caller_input = BufReader::new(caller_input);
            let id = "9a2d2a42-826f-4f2d-a1da-8899b337c985";
            caller_output
                .write_all(hello(id, 5000).as_bytes())
                .await
                .unwrap();
            let mut ready = String::new();
            caller_input.read_line(&mut ready).await.unwrap();
            assert!(ready.contains("\"ready\""));
            let delivery = format!(
                "{{\"version\":1,\"attempt_id\":\"{id}\",\"phase\":\"deliver\",\"credential_b64\":\"{}\"}}\n",
                STANDARD.encode("synthetic-secret")
            );
            caller_output.write_all(delivery.as_bytes()).await.unwrap();
            let mut line = String::new();
            caller_input.read_line(&mut line).await.unwrap();
            let completion: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(completion["outcome"], outcome);
            assert_eq!(completion["exit_code"], serde_json::json!(code));
            assert_eq!(task.await.unwrap(), 1);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn expired_or_unknown_hello_never_reserves_attempt() {
        const ID: &str = "5af05c13-1c0a-4394-a7a3-7f457ff74a40";
        let (_dir, config, store) = fixture();
        let (mut caller, helper) = tokio::io::duplex(4096);
        let (helper_input, helper_output) = tokio::io::split(helper);
        let task = tokio::spawn({
            let store = store.clone();
            async move { run_with(&config, &store, helper_input, helper_output).await }
        });
        let invalid = format!(
            "{{\"version\":1,\"attempt_id\":\"{ID}\",\"phase\":\"hello\",\"remaining_ms\":0,\"deadline_unix_ms\":1}}\n"
        );
        caller.write_all(invalid.as_bytes()).await.unwrap();
        assert_eq!(task.await.unwrap(), 1);
        assert!(!attempt_exists(&store, ID));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_kills_child_group_and_persists_uncertain_outcome() {
        use std::ffi::CString;
        use std::io::Read;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::OpenOptionsExt;

        const ID: &str = "726f3ec9-e50d-4bd4-a59c-944a76f713c6";
        let (dir, mut config, store) = fixture();
        let started = dir.path().join("child-started");
        let fifo = dir.path().join("descendant-lifetime");
        let fifo_name = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: fifo_name is a valid NUL-terminated path in this test's directory.
        assert_eq!(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) }, 0);
        let mut lifetime = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
            .unwrap();
        config.args = vec![
            started.to_str().unwrap().to_owned(),
            fifo.to_str().unwrap().to_owned(),
        ];
        std::fs::write(
            &config.program,
            b"#!/bin/sh\nexec 3>\"$2\"\n/bin/sleep 30 &\nprintf started > \"$1\"\nwait\n",
        )
        .unwrap();
        let (caller, helper) = tokio::io::duplex(4096);
        let (helper_input, helper_output) = tokio::io::split(helper);
        let task = tokio::spawn({
            let store = store.clone();
            async move { run_with(&config, &store, helper_input, helper_output).await }
        });
        let (caller_input, mut caller_output) = tokio::io::split(caller);
        let mut caller_input = BufReader::new(caller_input);
        caller_output
            .write_all(hello(ID, 5000).as_bytes())
            .await
            .unwrap();
        let mut ready = String::new();
        caller_input.read_line(&mut ready).await.unwrap();
        assert!(ready.contains("\"ready\""));
        let delivery = format!(
            "{{\"version\":1,\"attempt_id\":\"{ID}\",\"phase\":\"deliver\",\"credential_b64\":\"{}\"}}\n",
            STANDARD.encode("synthetic-secret-canary")
        );
        caller_output.write_all(delivery.as_bytes()).await.unwrap();
        let mut result = String::new();
        tokio::time::timeout(Duration::from_secs(10), caller_input.read_line(&mut result))
            .await
            .unwrap()
            .unwrap();
        if !result.is_empty() {
            let completion: serde_json::Value = serde_json::from_str(&result).unwrap();
            assert_eq!(completion["version"], 1);
            assert_eq!(completion["attempt_id"], ID);
            assert_eq!(completion["outcome"], "outcome_unknown");
            assert_eq!(completion["count"], 0);
            assert_eq!(completion["exit_code"], serde_json::Value::Null);
        }
        assert_eq!(task.await.unwrap(), 1);
        // The timeout must exercise a dispatched child, not an expired handshake.
        // A 150 ms whole-handshake budget raced fixture setup on busy CI runners.
        assert_eq!(std::fs::read(&started).unwrap(), b"started");
        // Both shell and descendant inherit fd 3. Killing only the direct
        // child leaves the FIFO open even when that child has been reaped.
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut retry = tokio::time::interval(Duration::from_millis(10));
            loop {
                match lifetime.read(&mut [0u8; 1]) {
                    Ok(0) => break,
                    Ok(_) => panic!("lifetime FIFO must not carry data"),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        retry.tick().await;
                    }
                    Err(error) => panic!("read descendant lifetime FIFO: {error}"),
                }
            }
        })
        .await
        .expect("a descendant kept the inherited FIFO open after helper timeout");
        let db = Connection::open(&store).unwrap();
        let state: String = db
            .query_row(
                "SELECT state FROM attempts WHERE id=?1",
                params![ID],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(state, "outcome_unknown");
    }
}
