//! In-process, pinned SSH transport for one owner-approved operation.
//! The caller must reserve the one-use grant and persist `started` before calling this module.
//! No user SSH configuration, agent, forwarding or terminal is consulted.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use russh::ChannelMsg;
use russh::client;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};
use zeroize::Zeroizing;

use super::catalog::{FixedCommand, SshTarget};
#[cfg(test)]
use super::credential_set;
use super::credential_set::BindingType;
use super::relay_audit::{failed, step};

const MAX_LINE: usize = 1024;
const MAX_OUTPUT: usize = 2048;
const MAX_SECRET: usize = 64 * 1024;

// Hybrid ML-KEM-768 + X25519 is the only offered key exchange; a classical-only
// peer fails negotiation before authentication. The client extension markers
// keep ext-info and OpenSSH strict-KEX enabled as in russh's default list.
const KEX_ALLOWLIST: &[russh::kex::Name] = &[
    russh::kex::MLKEM768X25519_SHA256,
    russh::kex::EXTENSION_SUPPORT_AS_CLIENT,
    russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];

fn transport_config() -> client::Config {
    client::Config {
        preferred: russh::Preferred {
            kex: std::borrow::Cow::Borrowed(KEX_ALLOWLIST),
            ..russh::Preferred::DEFAULT
        },
        ..client::Config::default()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SshOutcome {
    Succeeded,
    FailedChild,
    TimedOut,
    Canceled,
    OutcomeUnknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SshResult {
    pub outcome: SshOutcome,
    pub exit_code: Option<i32>,
}

impl SshResult {
    fn new(outcome: SshOutcome) -> Self {
        Self {
            outcome,
            exit_code: None,
        }
    }
}

#[derive(Clone)]
struct PinnedHost(String);

impl client::Handler for PinnedHost {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // Certificates are a different trust model and cannot satisfy a raw-key pin.
        let PublicKeyOrCertificate::PublicKey { key, .. } = server_public_key else {
            return Ok(false);
        };
        Ok(key.algorithm().as_str() == "ssh-ed25519"
            && key.fingerprint(HashAlg::Sha256).to_string() == self.0)
    }
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct Hello<'a> {
    version: u8,
    attempt_id: &'a str,
    phase: &'static str,
    remaining_ms: u64,
    deadline_unix_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation: Option<&'a str>,
}

#[derive(Serialize)]
struct Delivery<'a> {
    version: u8,
    attempt_id: &'a str,
    phase: &'static str,
    credential_b64: &'a str,
}

#[derive(Serialize)]
struct SetDelivery<'a> {
    version: u8,
    attempt_id: &'a str,
    phase: &'static str,
    credentials: Vec<DeliveredCredential<'a>>,
}

#[derive(Serialize)]
struct DeliveredCredential<'a> {
    name: &'a str,
    #[serde(rename = "type")]
    binding_type: BindingType,
    credential_b64: &'a str,
}

/// The helper installation that the owner pinned for one credential set.
pub(crate) struct PinnedHelper<'a> {
    pub version: u8,
    pub operation: &'a str,
    pub config_sha256: &'a str,
    pub command_sha256: Option<&'a str>,
}

/// One released member of a credential set, in catalog order.
pub(crate) struct ReleasedCredential<'a> {
    pub name: &'a str,
    pub binding_type: BindingType,
    pub value: Zeroizing<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ready {
    version: u8,
    attempt_id: String,
    phase: String,
    config_sha256: Option<String>,
    command_sha256: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Completion {
    version: u8,
    attempt_id: String,
    outcome: String,
    count: u32,
    exit_code: RequiredExitCode,
}

// A protocol v1 completion must explicitly carry null when no child exit code
// exists. An older helper omitting the field is not a valid acknowledgement.
struct RequiredExitCode(Option<i32>);

impl<'de> Deserialize<'de> for RequiredExitCode {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        match value {
            serde_json::Value::Null => Ok(Self(None)),
            serde_json::Value::Number(number) => number
                .as_i64()
                .and_then(|code| i32::try_from(code).ok())
                .map(|code| Self(Some(code)))
                .ok_or_else(|| serde::de::Error::custom("invalid child exit code")),
            _ => Err(serde::de::Error::custom("invalid child exit code")),
        }
    }
}

#[derive(Default)]
struct Output {
    line: Vec<u8>,
    total: usize,
}

impl Output {
    fn append(&mut self, data: &[u8]) -> Result<Option<Vec<u8>>, ()> {
        self.total = self.total.checked_add(data.len()).ok_or(())?;
        if self.total > MAX_OUTPUT {
            return Err(());
        }
        for (index, byte) in data.iter().enumerate() {
            if *byte == b'\n' {
                if index + 1 != data.len() || self.line.len() > MAX_LINE {
                    return Err(());
                }
                return Ok(Some(std::mem::take(&mut self.line)));
            }
            if !byte.is_ascii() || *byte == b'\r' || *byte < b' ' {
                return Err(());
            }
            self.line.push(*byte);
            if self.line.len() > MAX_LINE {
                return Err(());
            }
        }
        Ok(None)
    }
}

enum Stop {
    Timeout,
    Cancel,
}

async fn guarded<T>(
    future: impl Future<Output = T>,
    deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
) -> Result<T, Stop> {
    if *cancel.borrow() {
        return Err(Stop::Cancel);
    }
    tokio::select! {
        biased;
        _ = cancel.changed() => Err(Stop::Cancel),
        _ = tokio::time::sleep_until(deadline) => Err(Stop::Timeout),
        value = future => Ok(value),
    }
}

fn stopped(stop: Stop, released: bool) -> SshResult {
    if released {
        SshResult::new(SshOutcome::OutcomeUnknown)
    } else {
        SshResult::new(match stop {
            Stop::Timeout => SshOutcome::TimedOut,
            Stop::Cancel => SshOutcome::Canceled,
        })
    }
}

/// Run one already-authorized attempt. `load_identity` is invoked only for a
/// vault-held identity, after the pinned host key is verified; the key stays in
/// this process. `load_secret` is invoked only after the pinned host, fixed
/// account, and versioned helper-ready message are verified.
/// Its error must be a fixed code; neither it nor SSH diagnostics are returned.
pub(crate) async fn execute<I, F>(
    target: &SshTarget,
    attempt_id: &str,
    deadline: Instant,
    connect_timeout: Duration,
    cancel: watch::Receiver<bool>,
    load_identity: I,
    load_secret: F,
) -> SshResult
where
    I: FnOnce() -> Result<Zeroizing<Vec<u8>>, &'static str>,
    F: FnOnce() -> Result<Vec<u8>, &'static str>,
{
    run(
        target,
        None,
        attempt_id,
        deadline,
        connect_timeout,
        cancel,
        load_identity,
        || {
            let secret = Zeroizing::new(load_secret().ok()?);
            if secret.is_empty() || secret.len() > MAX_SECRET {
                return None;
            }
            let encoded = Zeroizing::new(STANDARD.encode(&secret));
            serde_json::to_vec(&Delivery {
                version: 1,
                attempt_id,
                phase: "deliver",
                credential_b64: &encoded,
            })
            .ok()
            .map(Zeroizing::new)
        },
    )
    .await
}

/// Run one already-authorized credential-set attempt. `load_credentials` is
/// invoked only after the helper also proves the pinned configuration digest.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_credential_set<'a, I, F>(
    target: &SshTarget,
    helper: &PinnedHelper<'_>,
    attempt_id: &str,
    deadline: Instant,
    connect_timeout: Duration,
    cancel: watch::Receiver<bool>,
    load_identity: I,
    load_credentials: F,
) -> SshResult
where
    I: FnOnce() -> Result<Zeroizing<Vec<u8>>, &'static str>,
    F: FnOnce() -> Result<Vec<ReleasedCredential<'a>>, &'static str>,
{
    run(
        target,
        Some(helper),
        attempt_id,
        deadline,
        connect_timeout,
        cancel,
        load_identity,
        || {
            let mut released = Vec::new();
            for credential in load_credentials().ok()? {
                let mut value = credential.value;
                let value = credential
                    .binding_type
                    .accept(std::mem::take(&mut *value))?;
                released.push((
                    credential.name,
                    credential.binding_type,
                    Zeroizing::new(STANDARD.encode(value.as_bytes())),
                ));
            }
            serde_json::to_vec(&SetDelivery {
                version: helper.version,
                attempt_id,
                phase: "deliver",
                credentials: released
                    .iter()
                    .map(|(name, binding_type, encoded)| DeliveredCredential {
                        name,
                        binding_type: *binding_type,
                        credential_b64: encoded,
                    })
                    .collect(),
            })
            .ok()
            .map(Zeroizing::new)
        },
    )
    .await
}

async fn authenticated_channel<I>(
    target: &SshTarget,
    connect_deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
    load_identity: I,
) -> Result<(client::Handle<PinnedHost>, russh::Channel<client::Msg>), SshResult>
where
    I: FnOnce() -> Result<Zeroizing<Vec<u8>>, &'static str>,
{
    let address = SocketAddr::new(target.address, target.port);
    let config = Arc::new(transport_config());
    let host = PinnedHost(target.host_key_sha256.clone());
    step("RelaySshConnecting");
    let mut session = match guarded(
        client::connect(config, address, host),
        connect_deadline,
        cancel,
    )
    .await
    {
        Ok(Ok(session)) => session,
        Ok(Err(error)) => {
            failed(match error {
                russh::Error::UnknownKey => "host_key_rejected",
                russh::Error::NoCommonAlgo { .. } => "algorithm_mismatch",
                russh::Error::IO(e) => match e.kind() {
                    std::io::ErrorKind::PermissionDenied => "network_permission_denied",
                    std::io::ErrorKind::ConnectionRefused => "connection_refused",
                    std::io::ErrorKind::HostUnreachable
                    | std::io::ErrorKind::NetworkUnreachable => "unreachable",
                    _ => "network_io",
                },
                _ => "handshake_failed",
            });
            return Err(SshResult::new(SshOutcome::FailedChild));
        }
        Err(stop) => return Err(stopped(stop, false)),
    };
    // Only the catalog's dedicated identity is used. No SSH agent or password
    // fallback. Connecting above already verified the pinned host key.
    step("RelaySshHostVerified");
    let key = match &target.identity_file {
        Some(path) => super::identity::read_private_catalog(std::path::Path::new(path))
            .ok()
            .map(Zeroizing::new)
            .and_then(|pem| russh::keys::decode_secret_key(&pem, None).ok()),
        // Parsed from the wiped buffer, without another plaintext copy here.
        None => load_identity()
            .ok()
            .and_then(|pem| russh::keys::PrivateKey::from_openssh(&*pem).ok())
            .filter(|key| !key.is_encrypted()),
    };
    let Some(key) = key.map(Arc::new) else {
        failed("identity_unavailable");
        return Err(SshResult::new(SshOutcome::FailedChild));
    };
    step("RelaySshIdentityLoaded");
    let auth = guarded(
        session.authenticate_publickey(&target.account, PrivateKeyWithHashAlg::new(key, None)),
        connect_deadline,
        cancel,
    )
    .await;
    match auth {
        Ok(Ok(result)) if result.success() => {}
        Ok(_) => {
            failed("authentication_failed");
            return Err(SshResult::new(SshOutcome::FailedChild));
        }
        Err(stop) => return Err(stopped(stop, false)),
    }
    step("RelaySshAuthenticated");
    let channel = match guarded(session.channel_open_session(), connect_deadline, cancel).await {
        Ok(Ok(channel)) => channel,
        Ok(_) => {
            failed("channel_failed");
            return Err(SshResult::new(SshOutcome::FailedChild));
        }
        Err(stop) => return Err(stopped(stop, false)),
    };
    step("RelaySshChannelOpened");
    Ok((session, channel))
}

/// Commands and SFTP use a single vault key and never invoke a helper.
async fn vault_channel<I>(
    target: &SshTarget,
    connect_deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
    load_identity: I,
) -> Result<(client::Handle<PinnedHost>, russh::Channel<client::Msg>), SshResult>
where
    I: FnOnce() -> Result<Zeroizing<Vec<u8>>, &'static str>,
{
    if target.helper_path.is_some()
        || target.identity_file.is_some()
        || target.identity_credential_id.is_none()
        || Instant::now() >= connect_deadline
    {
        return Err(SshResult::new(SshOutcome::FailedChild));
    }
    authenticated_channel(target, connect_deadline, cancel, load_identity).await
}

/// Execute the exact catalog line. The server gets no stdin, agent, PTY or
/// environment. Consume both output streams privately and return status only.
pub(super) async fn execute_command<I, F>(
    target: &SshTarget,
    command: &FixedCommand,
    deadline: Instant,
    connect_timeout: Duration,
    mut cancel: watch::Receiver<bool>,
    load_identity: I,
    recheck: F,
) -> SshResult
where
    I: FnOnce() -> Result<Zeroizing<Vec<u8>>, &'static str>,
    F: FnOnce() -> Result<(), &'static str>,
{
    let connect_deadline = deadline.min(Instant::now() + connect_timeout);
    let (_session, mut channel) =
        match vault_channel(target, connect_deadline, &mut cancel, load_identity).await {
            Ok(pair) => pair,
            Err(result) => return result,
        };
    // A slow sign-in can outlive the reviewed command, session or key.
    if recheck().is_err() {
        failed("approval_recheck_failed");
        return SshResult::new(SshOutcome::Canceled);
    }
    if Instant::now() >= deadline {
        return SshResult::new(SshOutcome::TimedOut);
    }
    step("RelaySshCommandStarting");
    let run = async {
        channel.exec(true, command.line().as_bytes()).await.ok()?;
        let mut accepted = false;
        let mut exit_code = None;
        loop {
            match channel.wait().await {
                Some(ChannelMsg::Success) if !accepted => {
                    accepted = true;
                    channel.eof().await.ok()?;
                }
                Some(ChannelMsg::Failure) if !accepted => {
                    return Some(SshResult::new(SshOutcome::FailedChild));
                }
                Some(ChannelMsg::WindowAdjusted { .. }) => {}
                Some(
                    ChannelMsg::Data { .. } | ChannelMsg::ExtendedData { .. } | ChannelMsg::Eof,
                ) if accepted => {}
                Some(ChannelMsg::ExitStatus { exit_status }) if accepted && exit_code.is_none() => {
                    exit_code = Some(i32::try_from(exit_status).ok()?);
                }
                Some(ChannelMsg::Close) | None => {
                    return Some(SshResult {
                        outcome: if exit_code? == 0 {
                            SshOutcome::Succeeded
                        } else {
                            SshOutcome::FailedChild
                        },
                        exit_code,
                    });
                }
                _ => return None,
            }
        }
    };
    // Once dispatch starts, a lost acknowledgement or timeout is never safe to retry.
    match guarded(run, deadline, &mut cancel).await {
        Ok(Some(result)) => result,
        _ => SshResult::new(SshOutcome::OutcomeUnknown),
    }
}

pub(super) async fn transfer<I>(
    target: &SshTarget,
    plan: &super::transfer::Manifest,
    operation: &str,
    deadline: Instant,
    connect_timeout: Duration,
    mut cancel: watch::Receiver<bool>,
    load_identity: I,
) -> SshResult
where
    I: FnOnce() -> Result<Zeroizing<Vec<u8>>, &'static str>,
{
    let connect_deadline = deadline.min(Instant::now() + connect_timeout);
    let (_session, mut channel) =
        match vault_channel(target, connect_deadline, &mut cancel, load_identity).await {
            Ok(pair) => pair,
            Err(result) => return result,
        };
    step("RelaySshSftpOpening");
    let open = async {
        channel.request_subsystem(true, "sftp").await.ok()?;
        loop {
            match channel.wait().await? {
                ChannelMsg::Success => break,
                ChannelMsg::WindowAdjusted { .. } => continue,
                _ => return None,
            }
        }
        russh_sftp::client::SftpSession::new(channel.into_stream())
            .await
            .ok()
    };
    let sftp = match guarded(open, connect_deadline, &mut cancel).await {
        Ok(Some(sftp)) => sftp,
        Ok(None) => return SshResult::new(SshOutcome::FailedChild),
        Err(stop) => return stopped(stop, false),
    };
    step("RelaySshSftpReady");
    let base = crate::core::Vault::vault_dir()
        .join("ssh-files")
        .join(operation);
    let result = plan.run(&sftp, &base, deadline, &mut cancel).await;
    let _ = sftp.close().await;
    SshResult::new(result)
}

/// Runs the pinned transport. `load_delivery` returns the complete delivery
/// line without its newline, or nothing when the release is refused.
#[allow(clippy::too_many_arguments)]
async fn run<I, F>(
    target: &SshTarget,
    helper: Option<&PinnedHelper<'_>>,
    attempt_id: &str,
    deadline: Instant,
    connect_timeout: Duration,
    mut cancel: watch::Receiver<bool>,
    load_identity: I,
    load_delivery: F,
) -> SshResult
where
    I: FnOnce() -> Result<Zeroizing<Vec<u8>>, &'static str>,
    F: FnOnce() -> Option<Zeroizing<Vec<u8>>>,
{
    let Some(helper_path) = &target.helper_path else {
        return SshResult::new(SshOutcome::FailedChild);
    };
    let version = helper.map_or(1, |helper| helper.version);
    if uuid::Uuid::parse_str(attempt_id).is_err()
        || target.host_key_algorithm != "ssh-ed25519"
        || !target.host_key_sha256.starts_with("SHA256:")
        || connect_timeout.is_zero()
        || Instant::now() >= deadline
        || target.identity_file.is_some() == target.identity_credential_id.is_some()
    {
        return SshResult::new(SshOutcome::FailedChild);
    }
    // A caller cannot accidentally extend execution past the contract's maximum.
    let deadline = deadline.min(Instant::now() + Duration::from_secs(60));
    let connect_deadline = deadline.min(Instant::now() + connect_timeout);
    let (_session, mut channel) =
        match authenticated_channel(target, connect_deadline, &mut cancel, load_identity).await {
            Ok(pair) => pair,
            Err(result) => return result,
        };
    step("RelaySshHelperStarting");
    // SSH exec sends exactly one catalog path. POSIX SSH servers usually pass
    // this to a shell; its restricted ASCII path grammar makes it one token.
    match guarded(
        channel.exec(true, helper_path.as_bytes()),
        connect_deadline,
        &mut cancel,
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(_) => return SshResult::new(SshOutcome::FailedChild),
        Err(stop) => return stopped(stop, false),
    }
    let remaining_ms = deadline
        .saturating_duration_since(Instant::now())
        .as_millis()
        .min(60_000) as u64;
    if remaining_ms == 0 {
        return SshResult::new(SshOutcome::TimedOut);
    }
    let deadline_unix_ms = chrono::Utc::now()
        .timestamp_millis()
        .saturating_add(remaining_ms as i64);
    let mut hello = match serde_json::to_vec(&Hello {
        version,
        attempt_id,
        phase: "hello",
        remaining_ms,
        deadline_unix_ms,
        operation: helper.map(|helper| helper.operation),
    }) {
        Ok(line) => line,
        Err(_) => return SshResult::new(SshOutcome::FailedChild),
    };
    hello.push(b'\n');
    match guarded(channel.data_bytes(hello), connect_deadline, &mut cancel).await {
        Ok(Ok(())) => {}
        Ok(_) => return SshResult::new(SshOutcome::FailedChild),
        Err(stop) => return stopped(stop, false),
    }
    step("RelaySshHelloSent");
    let mut output = Output::default();
    let ready = loop {
        let event = guarded(channel.wait(), connect_deadline, &mut cancel).await;
        match event {
            Ok(Some(ChannelMsg::Data { data })) => match output.append(&data) {
                Ok(Some(line)) => {
                    if serde_json::from_slice::<Completion>(&line).is_ok_and(|reply| {
                        reply.version == version
                            && reply.attempt_id == attempt_id
                            && reply.outcome == "outcome_unknown"
                            && reply.count == 0
                            && reply.exit_code.0.is_none()
                    }) {
                        return SshResult::new(SshOutcome::OutcomeUnknown);
                    }
                    break serde_json::from_slice::<Ready>(&line).ok();
                }
                Ok(None) => {}
                Err(_) => return SshResult::new(SshOutcome::FailedChild),
            },
            Ok(Some(ChannelMsg::ExtendedData { .. }))
            | Ok(Some(ChannelMsg::Failure))
            | Ok(Some(ChannelMsg::Close))
            | Ok(None) => return SshResult::new(SshOutcome::FailedChild),
            // OpenSSH adjusts its receive window before the helper-ready line.
            // Flow control carries no helper acknowledgement or credential data.
            Ok(Some(ChannelMsg::Success | ChannelMsg::WindowAdjusted { .. })) => {}
            Ok(Some(_)) => return SshResult::new(SshOutcome::FailedChild),
            Err(stop) => return stopped(stop, false),
        }
    };
    if !ready.is_some_and(|ready| {
        ready.version == version
            && ready.attempt_id == attempt_id
            && ready.phase == "ready"
            && ready.command_sha256.as_deref() == helper.and_then(|h| h.command_sha256)
            && ready.command_sha256.is_some() == (version == super::credential_set::TOKEN_PROTOCOL)
            && ready.config_sha256.as_deref() == helper.map(|helper| helper.config_sha256)
    }) {
        failed("helper_ready_mismatch");
        return SshResult::new(SshOutcome::FailedChild);
    }
    if *cancel.borrow() {
        return SshResult::new(SshOutcome::Canceled);
    }
    if Instant::now() >= deadline {
        return SshResult::new(SshOutcome::TimedOut);
    }
    step("RelaySshHelperReady");
    let Some(mut delivery) = load_delivery() else {
        failed("credential_release_failed");
        return SshResult::new(SshOutcome::FailedChild);
    };
    if *cancel.borrow() {
        return SshResult::new(SshOutcome::Canceled);
    }
    if Instant::now() >= deadline {
        return SshResult::new(SshOutcome::TimedOut);
    }
    step("RelaySshCredentialsPrepared");
    delivery.push(b'\n');
    // Once this write starts, an absent acknowledgement leaves a remote outcome unknown.
    let send = guarded(
        channel.data(std::io::Cursor::new(delivery.as_slice())),
        deadline,
        &mut cancel,
    )
    .await;
    match send {
        Ok(Ok(())) => {}
        Ok(_) => return SshResult::new(SshOutcome::OutcomeUnknown),
        Err(stop) => {
            best_effort_cancel(&channel, version, attempt_id, deadline).await;
            return stopped(stop, true);
        }
    }
    step("RelaySshDeliverySent");
    let mut completion: Option<Completion> = None;
    let mut helper_exit_code: Option<i32> = None;
    loop {
        let event = guarded(channel.wait(), deadline, &mut cancel).await;
        match event {
            Ok(Some(ChannelMsg::Data { data })) if completion.is_none() => {
                match output.append(&data) {
                    Ok(Some(line)) => {
                        let parsed = serde_json::from_slice::<Completion>(&line).ok();
                        if !matches!(&parsed, Some(c) if c.version == version && c.attempt_id == attempt_id && matches!(c.outcome.as_str(), "succeeded" | "failed_child" | "outcome_unknown") && match c.outcome.as_str() {
                            "succeeded" => c.count == 1 && c.exit_code.0 == Some(0),
                            "failed_child" => c.count == 0 && c.exit_code.0.is_none_or(|code| (1..=255).contains(&code)),
                            "outcome_unknown" => c.count == 0 && c.exit_code.0.is_none(),
                            _ => false,
                        }) {
                            return SshResult::new(SshOutcome::OutcomeUnknown);
                        }
                        completion = parsed;
                    }
                    Ok(None) => {}
                    Err(_) => return SshResult::new(SshOutcome::OutcomeUnknown),
                }
            }
            Ok(Some(ChannelMsg::ExitStatus { exit_status }))
                if helper_exit_code.is_none() && exit_status <= i32::MAX as u32 =>
            {
                helper_exit_code = Some(exit_status as i32)
            }
            Ok(Some(ChannelMsg::Close)) | Ok(None) => break,
            Ok(Some(ChannelMsg::ExtendedData { .. }))
            | Ok(Some(ChannelMsg::Data { .. }))
            | Ok(Some(ChannelMsg::ExitSignal { .. }))
            | Ok(Some(ChannelMsg::Failure)) => return SshResult::new(SshOutcome::OutcomeUnknown),
            Ok(Some(_)) => {}
            Err(stop) => {
                best_effort_cancel(&channel, version, attempt_id, deadline).await;
                return stopped(stop, true);
            }
        }
    }
    if !output.line.is_empty() {
        return SshResult::new(SshOutcome::OutcomeUnknown);
    }
    match (completion, helper_exit_code) {
        (Some(c), Some(0)) if c.outcome == "succeeded" => SshResult {
            outcome: SshOutcome::Succeeded,
            exit_code: c.exit_code.0,
        },
        (Some(c), Some(1)) if c.outcome == "failed_child" => SshResult {
            outcome: SshOutcome::FailedChild,
            exit_code: c.exit_code.0,
        },
        (Some(c), Some(1)) if c.outcome == "outcome_unknown" => {
            SshResult::new(SshOutcome::OutcomeUnknown)
        }
        _ => SshResult::new(SshOutcome::OutcomeUnknown),
    }
}

async fn best_effort_cancel(
    channel: &russh::Channel<client::Msg>,
    version: u8,
    attempt_id: &str,
    deadline: Instant,
) {
    let line = serde_json::to_vec(
        &serde_json::json!({"version":version,"attempt_id":attempt_id,"phase":"cancel"}),
    )
    .unwrap_or_default();
    let mut line = line;
    line.push(b'\n');
    let until = deadline.min(Instant::now() + Duration::from_millis(100));
    let _ = timeout_at(until, channel.data_bytes(line)).await;
    let _ = timeout_at(until, channel.eof()).await;
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use russh::keys::{Algorithm, PrivateKey};
    use russh::{Channel, ChannelId, server};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct FixtureServer {
        received: Arc<AtomicUsize>,
        helper_ready: bool,
        pending: Vec<u8>,
        saw_secret: Arc<AtomicBool>,
        emit_canary: bool,
        expected_secret: Vec<u8>,
        child_outcome: &'static str,
        child_exit_code: Option<i32>,
        /// When set, the only client key this server accepts.
        client_key: Option<russh::keys::PublicKey>,
    }

    pub(crate) fn no_identity() -> Result<Zeroizing<Vec<u8>>, &'static str> {
        Err("identity not configured")
    }

    #[tokio::test]
    async fn ssh_command_rechecks_authority_after_authentication() {
        use crate::operations::{catalog, command_fixture::Host};
        let host = Host::start().await;
        let raw = host.catalog(
            &uuid::Uuid::new_v4().to_string(),
            &format!("instance:{}", uuid::Uuid::new_v4()),
        );
        let catalog = catalog::parse_catalog(&toml::to_string(&raw).unwrap()).unwrap();
        let catalog::OperationKind::SshCommand(target, command) = &catalog.operations[0].kind
        else {
            panic!("expected a fixed command");
        };
        let (_sender, cancel) = watch::channel(false);
        let result = execute_command(
            target,
            command,
            Instant::now() + Duration::from_secs(10),
            Duration::from_secs(5),
            cancel,
            || Ok(Zeroizing::new(host.key.as_bytes().to_vec())),
            || Err("session revoked"),
        )
        .await;
        assert_eq!(result.outcome, SshOutcome::Canceled);
        host.check(0);
    }

    /// Accepts only the fixture's client key on the fixed account.
    fn fixture_auth(
        expected: Option<&russh::keys::PublicKey>,
        account: &str,
        key: &server::VerifiedPublicKey<'_>,
    ) -> server::Auth {
        if account == "restricted"
            && expected.is_none_or(|expected| expected.key_data() == key.public_key.key_data())
        {
            server::Auth::Accept
        } else {
            server::Auth::reject()
        }
    }

    #[test]
    fn completion_requires_explicit_exit_code_field() {
        let missing = br#"{"version":1,"attempt_id":"5af05c13-1c0a-4394-a7a3-7f457ff74a40","outcome":"outcome_unknown","count":0}"#;
        assert!(serde_json::from_slice::<Completion>(missing).is_err());
        let unknown = br#"{"version":1,"attempt_id":"5af05c13-1c0a-4394-a7a3-7f457ff74a40","outcome":"outcome_unknown","count":0,"exit_code":null}"#;
        assert!(
            serde_json::from_slice::<Completion>(unknown)
                .unwrap()
                .exit_code
                .0
                .is_none()
        );
    }

    pub(crate) struct SuccessFixture {
        pub target: SshTarget,
        pub received: Arc<AtomicUsize>,
        pub saw_secret: Arc<AtomicBool>,
        pub server_task: tokio::task::JoinHandle<()>,
        /// The only client key the server accepts, for vault-identity tests.
        pub client_key_openssh: Zeroizing<String>,
        _directory: tempfile::TempDir,
    }

    const HYBRID_SERVER_KEX: &[russh::kex::Name] = &[
        russh::kex::MLKEM768X25519_SHA256,
        russh::kex::EXTENSION_SUPPORT_AS_SERVER,
        russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
    ];
    const CLASSICAL_SERVER_KEX: &[russh::kex::Name] = &[
        russh::kex::CURVE25519,
        russh::kex::CURVE25519_PRE_RFC_8731,
        russh::kex::DH_G14_SHA256,
        russh::kex::EXTENSION_SUPPORT_AS_SERVER,
        russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
    ];

    pub(crate) async fn spawn_success_fixture(expected_secret: Vec<u8>) -> SuccessFixture {
        spawn_fixture(expected_secret, "succeeded", Some(0), HYBRID_SERVER_KEX).await
    }

    async fn spawn_fixture(
        expected_secret: Vec<u8>,
        child_outcome: &'static str,
        child_exit_code: Option<i32>,
        server_kex: &'static [russh::kex::Name],
    ) -> SuccessFixture {
        let received = Arc::new(AtomicUsize::new(0));
        let saw_secret = Arc::new(AtomicBool::new(false));
        let handler = {
            let (received, saw_secret) = (received.clone(), saw_secret.clone());
            move |client_key| FixtureServer {
                received: received.clone(),
                helper_ready: false,
                pending: Vec::new(),
                saw_secret: saw_secret.clone(),
                emit_canary: false,
                expected_secret: expected_secret.clone(),
                child_outcome,
                child_exit_code,
                client_key: Some(client_key),
            }
        };
        let (target, server_task, directory, client_key_openssh) =
            serve_fixture(server_kex, handler).await;
        SuccessFixture {
            target,
            received,
            saw_secret,
            server_task,
            client_key_openssh,
            _directory: directory,
        }
    }

    /// Serves one connection after another on a pinned synthetic host.
    async fn serve_fixture<H>(
        server_kex: &'static [russh::kex::Name],
        handler: impl Fn(russh::keys::PublicKey) -> H + Send + 'static,
    ) -> (
        SshTarget,
        tokio::task::JoinHandle<()>,
        tempfile::TempDir,
        Zeroizing<String>,
    )
    where
        H: server::Handler<Error = russh::Error> + Send + 'static,
    {
        let host_key =
            PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
        let client_key =
            PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
        let fingerprint = host_key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();
        let directory = tempfile::tempdir().unwrap();
        // macOS temp paths can contain /var -> /private/var; the production
        // private-file reader correctly refuses any linked path component.
        let identity = directory
            .path()
            .canonicalize()
            .unwrap()
            .join("restricted_key");
        let client_key_openssh = client_key
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap();
        std::fs::write(&identity, client_key_openssh.as_bytes()).unwrap();
        private_test_file(&identity);
        let client_public = client_key.public_key().clone();
        let mut server_config = server::Config::default();
        server_config.keys.push(host_key);
        server_config.preferred.kex = std::borrow::Cow::Borrowed(server_kex);
        // Force receive-window adjustments during the hello/ready exchange,
        // matching the control messages sent by an actual OpenSSH destination.
        server_config.window_size = 128;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server_config = Arc::new(server_config);
        let server_task = tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let session = server::run_stream(
                    server_config.clone(),
                    socket,
                    handler(client_public.clone()),
                )
                .await
                .unwrap();
                let _ = session.await;
            }
        });
        let target = SshTarget {
            address: address.ip(),
            port: address.port(),
            account: "restricted".into(),
            host_key_algorithm: "ssh-ed25519".into(),
            host_key_sha256: fingerprint,
            helper_path: Some("/usr/local/libexec/wispkey-helper".into()),
            identity_file: Some(identity.to_string_lossy().into_owned()),
            identity_credential_id: None,
        };
        (target, server_task, directory, client_key_openssh)
    }

    /// Runs the real helper, with a synthetic credential set, behind SSH.
    #[cfg(unix)]
    pub(crate) struct HelperFixture {
        pub target: SshTarget,
        pub config_sha256: String,
        /// The only client key the server accepts, for vault-identity tests.
        pub client_key_openssh: Zeroizing<String>,
        directory: tempfile::TempDir,
        _identity: tempfile::TempDir,
        server_task: tokio::task::JoinHandle<()>,
    }

    #[cfg(unix)]
    impl HelperFixture {
        pub(crate) fn program(&self) -> std::path::PathBuf {
            self.directory.path().join("fixed-child")
        }

        pub(crate) fn dispatched(&self) -> bool {
            self.directory.path().join("observed").try_exists().unwrap()
        }

        pub(crate) fn change_request(&self) {
            std::fs::write(self.directory.path().join("request.json"), b"{}").unwrap();
        }

        pub(crate) fn clear_observed(&self) {
            std::fs::remove_file(self.directory.path().join("observed")).unwrap();
        }
    }

    #[cfg(unix)]
    impl Drop for HelperFixture {
        fn drop(&mut self) {
            self.server_task.abort();
        }
    }

    #[cfg(unix)]
    struct HelperServer {
        sftp_channel: Option<Channel<server::Msg>>,
        raw_config: String,
        store: std::path::PathBuf,
        client_key: russh::keys::PublicKey,
    }

    #[cfg(unix)]
    impl server::Handler for HelperServer {
        type Error = russh::Error;

        async fn auth_publickey(
            &mut self,
            account: &str,
            key: server::VerifiedPublicKey<'_>,
        ) -> Result<server::Auth, Self::Error> {
            Ok(fixture_auth(Some(&self.client_key), account, &key))
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<server::Msg>,
            reply: server::ChannelOpenHandle,
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            if self.raw_config.is_empty() {
                self.sftp_channel = Some(channel);
                return Ok(());
            }
            let (id, handle) = (channel.id(), session.handle());
            let config = super::super::helper::parse_config(&self.raw_config).unwrap();
            let store = self.store.clone();
            tokio::spawn(async move {
                let (input, output) = tokio::io::split(channel.into_stream());
                let status = super::super::helper::run_with(&config, &store, input, output).await;
                let _ = handle.exit_status_request(id, status as u32).await;
                let _ = handle.close(id).await;
            });
            Ok(())
        }

        async fn subsystem_request(
            &mut self,
            id: ChannelId,
            name: &str,
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            let Some(channel) = self
                .sftp_channel
                .take()
                .filter(|c| c.id() == id && name == "sftp")
            else {
                return session.channel_failure(id);
            };
            let mut child =
                tokio::process::Command::new(std::env::var_os("WISPKEY_TEST_SFTP_SERVER").unwrap())
                    .env_clear()
                    .current_dir(&self.store)
                    .kill_on_drop(true)
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .unwrap();
            session.channel_success(id)?;
            tokio::spawn(async move {
                let (mut read, mut write) = tokio::io::split(channel.into_stream());
                let mut stdin = child.stdin.take().unwrap();
                let mut stdout = child.stdout.take().unwrap();
                tokio::select! {
                    _ = tokio::io::copy(&mut read,&mut stdin) => {},
                    _ = tokio::io::copy(&mut stdout,&mut write) => {},
                }
                let _ = child.kill().await;
            });
            Ok(())
        }

        async fn exec_request(
            &mut self,
            channel: ChannelId,
            _: &[u8],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)
        }
    }

    #[cfg(unix)]
    pub(crate) async fn sftp_fixture(root: std::path::PathBuf) -> HelperFixture {
        let (target, server_task, identity, client_key_openssh) =
            serve_fixture(HYBRID_SERVER_KEX, move |client_key| HelperServer {
                raw_config: String::new(),
                store: root.clone(),
                client_key,
                sftp_channel: None,
            })
            .await;
        HelperFixture {
            target,
            server_task,
            _identity: identity,
            client_key_openssh,
            directory: tempfile::tempdir().unwrap(),
            config_sha256: String::new(),
        }
    }

    #[cfg(unix)]
    pub(crate) async fn spawn_helper_fixture(binding_count: usize) -> HelperFixture {
        spawn_versioned_helper(binding_count, credential_set::LOGIN_PROTOCOL).await
    }

    #[cfg(unix)]
    pub(crate) async fn spawn_versioned_helper(binding_count: usize, version: u8) -> HelperFixture {
        use std::os::unix::fs::PermissionsExt;
        const REQUEST: &str = "{\"repository\":\"fixture/image\",\"revision\":\"abc1234\"}\n";
        // Compare synthetic inputs in the child. Persist only the dispatch marker.
        const CHILD: &str = r#"#!/bin/sh
set -e
IFS= read -r request
test "$request" = '{"repository":"fixture/image","revision":"abc1234"}'
test "$BUILD_AUTH" = "synthetic-owner:synthetic-password"
if test "$1" -ge 2; then test "$READ_TOKEN" = "synthetic-token-one"; else test -z "${READ_TOKEN+x}"; fi
if test "$1" -ge 3; then test "$SOURCE_TOKEN" = "synthetic-token-two"; else test -z "${SOURCE_TOKEN+x}"; fi
: > "${0%/*}/observed"
"#;
        let directory = tempfile::tempdir().unwrap();
        let request = directory.path().join("request.json");
        std::fs::write(&request, REQUEST).unwrap();
        let program = directory.path().join("fixed-child");
        std::fs::write(&program, CHILD).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = directory.path().join("attempts.db");
        rusqlite::Connection::open(&store).unwrap();
        let bindings = [
            (
                "build-login",
                if version == 3 {
                    "bearer_token"
                } else {
                    "basic_auth"
                },
                "BUILD_AUTH",
            ),
            ("read-token", "bearer_token", "READ_TOKEN"),
            ("source-token", "bearer_token", "SOURCE_TOKEN"),
        ];
        let bindings: Vec<_> = bindings[..binding_count]
            .iter()
            .map(|(name, kind, env)| serde_json::json!({"name":name, "type":kind, "env":env}))
            .collect();
        let raw_config = toml::to_string(&serde_json::json!({
            "version": version, "program": program, "args": [binding_count.to_string()],
            "credential_set": {
                "operation": "fixture-dispatch",
                "stdin_file": request,
                "pinned_file": [
                    {"path": program, "sha256": credential_set::sha256_hex(CHILD.as_bytes())},
                    {"path": request, "sha256": credential_set::sha256_hex(REQUEST.as_bytes())}
                ],
                "binding": bindings
            }
        }))
        .unwrap();
        let config_sha256 = credential_set::sha256_hex(raw_config.as_bytes());
        let (target, server_task, identity, client_key_openssh) =
            serve_fixture(HYBRID_SERVER_KEX, move |client_key| HelperServer {
                sftp_channel: None,
                raw_config: raw_config.clone(),
                store: store.clone(),
                client_key,
            })
            .await;
        HelperFixture {
            target,
            config_sha256,
            client_key_openssh,
            directory,
            _identity: identity,
            server_task,
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn token_helper_pins_version_before_releasing_independent_inputs() {
        let fixture = spawn_versioned_helper(3, credential_set::TOKEN_PROTOCOL).await;
        let target = SshTarget {
            identity_file: None,
            identity_credential_id: Some("00000000-0000-4000-8000-000000000009".into()),
            ..fixture.target.clone()
        };
        let program = fixture.program();
        let digest = credential_set::command_digest(program.to_str().unwrap(), &["3".into()]);
        for (version, command_sha256, matched) in [
            (credential_set::LOGIN_PROTOCOL, None, false),
            (credential_set::TOKEN_PROTOCOL, Some("wrong"), false),
            (credential_set::TOKEN_PROTOCOL, Some(digest.as_str()), true),
        ] {
            let loaded = AtomicBool::new(false);
            let (_cancel, rx) = watch::channel(false);
            let result = execute_credential_set(
                &target,
                &PinnedHelper {
                    version,
                    operation: "fixture-dispatch",
                    config_sha256: &fixture.config_sha256,
                    command_sha256,
                },
                &uuid::Uuid::new_v4().to_string(),
                Instant::now() + Duration::from_secs(10),
                Duration::from_secs(5),
                rx,
                || {
                    Ok(Zeroizing::new(
                        fixture.client_key_openssh.as_bytes().to_vec(),
                    ))
                },
                || {
                    loaded.store(true, Ordering::SeqCst);
                    Ok([
                        ("build-login", "synthetic-owner:synthetic-password"),
                        ("read-token", "synthetic-token-one"),
                        ("source-token", "synthetic-token-two"),
                    ]
                    .into_iter()
                    .map(|(name, value)| ReleasedCredential {
                        name,
                        binding_type: BindingType::BearerToken,
                        value: Zeroizing::new(value.as_bytes().to_vec()),
                    })
                    .collect())
                },
            )
            .await;
            assert_eq!(loaded.load(Ordering::SeqCst), matched);
            assert_eq!(result.outcome == SshOutcome::Succeeded, matched);
            assert_eq!(fixture.dispatched(), matched);
        }
    }

    /// An older helper answers with version 1 and no configuration digest.
    #[tokio::test]
    async fn older_helper_never_receives_a_credential_set() {
        let fixture = spawn_success_fixture(Vec::new()).await;
        let loaded = AtomicBool::new(false);
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let result = execute_credential_set(
            &fixture.target,
            &PinnedHelper {
                version: credential_set::LOGIN_PROTOCOL,
                operation: "fixture-dispatch",
                config_sha256: &"0".repeat(64),
                command_sha256: None,
            },
            "5af05c13-1c0a-4394-a7a3-7f457ff74a40",
            Instant::now() + Duration::from_secs(10),
            Duration::from_secs(5),
            cancel_rx,
            no_identity,
            || {
                loaded.store(true, Ordering::SeqCst);
                Err("not released")
            },
        )
        .await;
        assert_eq!(result.outcome, SshOutcome::FailedChild);
        assert!(fixture.received.load(Ordering::SeqCst) > 0);
        assert!(!loaded.load(Ordering::SeqCst));
        fixture.server_task.abort();
    }

    impl server::Handler for FixtureServer {
        type Error = russh::Error;

        async fn auth_publickey(
            &mut self,
            account: &str,
            key: server::VerifiedPublicKey<'_>,
        ) -> Result<server::Auth, Self::Error> {
            Ok(fixture_auth(self.client_key.as_ref(), account, &key))
        }

        async fn channel_open_session(
            &mut self,
            _: Channel<server::Msg>,
            reply: server::ChannelOpenHandle,
            _: &mut server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn exec_request(
            &mut self,
            channel: ChannelId,
            command: &[u8],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            if command == b"/usr/local/libexec/wispkey-helper" {
                session.channel_success(channel)?;
            } else {
                session.channel_failure(channel)?;
            }
            Ok(())
        }

        async fn data(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            self.received.fetch_add(data.len(), Ordering::SeqCst);
            self.pending.extend_from_slice(data);
            if let Some(end) = self.pending.iter().position(|byte| *byte == b'\n') {
                let line: serde_json::Value = serde_json::from_slice(&self.pending[..end]).unwrap();
                self.pending.drain(..=end);
                if !self.helper_ready {
                    assert_eq!(line["phase"], "hello");
                    self.helper_ready = true;
                    let ready = format!(
                        "{{\"version\":1,\"attempt_id\":\"{}\",\"phase\":\"ready\"}}\n",
                        line["attempt_id"].as_str().unwrap()
                    );
                    session.data(channel, ready.into_bytes())?;
                } else {
                    assert_eq!(line["phase"], "deliver");
                    let secret = STANDARD
                        .decode(line["credential_b64"].as_str().unwrap())
                        .unwrap();
                    self.saw_secret
                        .store(secret == self.expected_secret, Ordering::SeqCst);
                    if self.emit_canary {
                        session.extended_data(channel, 1, b"synthetic-stderr-canary".to_vec())?;
                    } else {
                        let completion = format!(
                            "{{\"version\":1,\"attempt_id\":\"{}\",\"outcome\":\"{}\",\"count\":{},\"exit_code\":{}}}\n",
                            line["attempt_id"].as_str().unwrap(),
                            self.child_outcome,
                            if self.child_outcome == "succeeded" {
                                1
                            } else {
                                0
                            },
                            serde_json::to_string(&self.child_exit_code).unwrap(),
                        );
                        session.data(channel, completion.into_bytes())?;
                    }
                    session.exit_status_request(
                        channel,
                        if self.child_outcome == "succeeded" {
                            0
                        } else {
                            1
                        },
                    )?;
                    session.close(channel)?;
                }
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn mismatched_live_host_key_never_invokes_secret_callback() {
        let host_key =
            PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
        let wrong_key =
            PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
        let mut server_config = server::Config::default();
        server_config.keys.push(host_key);
        let server_config = Arc::new(server_config);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let received = Arc::new(AtomicUsize::new(0));
        let received_server = received.clone();
        let server_task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let session = server::run_stream(
                server_config,
                socket,
                FixtureServer {
                    received: received_server,
                    helper_ready: false,
                    pending: Vec::new(),
                    saw_secret: Arc::new(AtomicBool::new(false)),
                    emit_canary: false,
                    expected_secret: b"synthetic-secret-canary".to_vec(),
                    child_outcome: "succeeded",
                    child_exit_code: Some(0),
                    client_key: None,
                },
            )
            .await
            .unwrap();
            let _ = session.await;
        });
        let target = SshTarget {
            address: address.ip(),
            port: address.port(),
            account: "restricted".into(),
            host_key_algorithm: "ssh-ed25519".into(),
            host_key_sha256: wrong_key
                .public_key()
                .fingerprint(HashAlg::Sha256)
                .to_string(),
            helper_path: Some("/usr/local/libexec/wispkey-helper".into()),
            identity_file: Some("/not/read/when/host/rejected".into()),
            identity_credential_id: None,
        };
        let called = AtomicBool::new(false);
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let result = execute(
            &target,
            "5af05c13-1c0a-4394-a7a3-7f457ff74a40",
            Instant::now() + Duration::from_secs(5),
            Duration::from_secs(3),
            cancel_rx,
            no_identity,
            || {
                called.store(true, Ordering::SeqCst);
                Ok(b"synthetic-secret-canary".to_vec())
            },
        )
        .await;
        assert_eq!(result.outcome, SshOutcome::FailedChild);
        assert!(!called.load(Ordering::SeqCst));
        let _ = tokio::time::timeout(Duration::from_secs(3), server_task).await;
        assert_eq!(received.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn pinned_host_and_ready_helper_receive_only_stdin_credential() {
        let host_key =
            PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
        let client_key =
            PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
        let fingerprint = host_key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();
        let directory = tempfile::tempdir().unwrap();
        let identity = directory
            .path()
            .canonicalize()
            .unwrap()
            .join("restricted_key");
        std::fs::write(
            &identity,
            client_key
                .to_openssh(russh::keys::ssh_key::LineEnding::LF)
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
        private_test_file(&identity);
        let mut server_config = server::Config::default();
        server_config.keys.push(host_key);
        let server_config = Arc::new(server_config);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let received = Arc::new(AtomicUsize::new(0));
        let saw_secret = Arc::new(AtomicBool::new(false));
        let received_server = received.clone();
        let saw_secret_server = saw_secret.clone();
        let server_task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let session = server::run_stream(
                server_config,
                socket,
                FixtureServer {
                    received: received_server,
                    helper_ready: false,
                    pending: Vec::new(),
                    saw_secret: saw_secret_server,
                    emit_canary: false,
                    expected_secret: b"synthetic-secret-canary".to_vec(),
                    child_outcome: "succeeded",
                    child_exit_code: Some(0),
                    client_key: None,
                },
            )
            .await
            .unwrap();
            let _ = session.await;
        });
        let target = SshTarget {
            address: address.ip(),
            port: address.port(),
            account: "restricted".into(),
            host_key_algorithm: "ssh-ed25519".into(),
            host_key_sha256: fingerprint,
            helper_path: Some("/usr/local/libexec/wispkey-helper".into()),
            identity_file: Some(identity.to_string_lossy().into_owned()),
            identity_credential_id: None,
        };
        let called = AtomicBool::new(false);
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let result = execute(
            &target,
            "5af05c13-1c0a-4394-a7a3-7f457ff74a40",
            Instant::now() + Duration::from_secs(10),
            Duration::from_secs(5),
            cancel_rx,
            no_identity,
            || {
                called.store(true, Ordering::SeqCst);
                Ok(b"synthetic-secret-canary".to_vec())
            },
        )
        .await;
        assert_eq!(
            result,
            SshResult {
                outcome: SshOutcome::Succeeded,
                exit_code: Some(0)
            }
        );
        assert!(called.load(Ordering::SeqCst));
        assert!(saw_secret.load(Ordering::SeqCst));
        assert!(received.load(Ordering::SeqCst) > 0);
        let _ = tokio::time::timeout(Duration::from_secs(3), server_task).await;
    }

    #[tokio::test]
    async fn child_exit_code_comes_from_completion_not_helper_status() {
        for (outcome, child_code, expected) in [
            (
                "failed_child",
                Some(42),
                SshResult {
                    outcome: SshOutcome::FailedChild,
                    exit_code: Some(42),
                },
            ),
            (
                "outcome_unknown",
                None,
                SshResult {
                    outcome: SshOutcome::OutcomeUnknown,
                    exit_code: None,
                },
            ),
        ] {
            let fixture = spawn_fixture(
                b"synthetic-secret-canary".to_vec(),
                outcome,
                child_code,
                HYBRID_SERVER_KEX,
            )
            .await;
            let (_cancel_tx, cancel_rx) = watch::channel(false);
            let result = execute(
                &fixture.target,
                "5af05c13-1c0a-4394-a7a3-7f457ff74a40",
                Instant::now() + Duration::from_secs(10),
                Duration::from_secs(5),
                cancel_rx,
                no_identity,
                || Ok(b"synthetic-secret-canary".to_vec()),
            )
            .await;
            assert_eq!(result, expected);
            assert!(fixture.saw_secret.load(Ordering::SeqCst));
            fixture.server_task.abort();
        }
    }

    #[tokio::test]
    async fn classical_only_peer_is_rejected_before_authentication() {
        let mut fixture = spawn_fixture(
            b"synthetic-secret-canary".to_vec(),
            "succeeded",
            Some(0),
            CLASSICAL_SERVER_KEX,
        )
        .await;
        fixture.target.identity_file = None;
        fixture.target.identity_credential_id = Some(uuid::Uuid::new_v4().to_string());
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let result = execute(
            &fixture.target,
            "5af05c13-1c0a-4394-a7a3-7f457ff74a40",
            Instant::now() + Duration::from_secs(10),
            Duration::from_secs(5),
            cancel_rx,
            || panic!("identity loaded before hybrid negotiation"),
            || panic!("credential released before hybrid negotiation"),
        )
        .await;
        assert_eq!(result, SshResult::new(SshOutcome::FailedChild));
        fixture.server_task.abort();
        assert_eq!(fixture.received.load(Ordering::SeqCst), 0);
        assert!(!fixture.saw_secret.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn remote_stderr_canary_is_suppressed() {
        let host_key =
            PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
        let client_key =
            PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
        let fingerprint = host_key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();
        let directory = tempfile::tempdir().unwrap();
        let identity = directory
            .path()
            .canonicalize()
            .unwrap()
            .join("restricted_key");
        std::fs::write(
            &identity,
            client_key
                .to_openssh(russh::keys::ssh_key::LineEnding::LF)
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
        private_test_file(&identity);
        let mut server_config = server::Config::default();
        server_config.keys.push(host_key);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let session = server::run_stream(
                Arc::new(server_config),
                socket,
                FixtureServer {
                    received: Arc::new(AtomicUsize::new(0)),
                    helper_ready: false,
                    pending: Vec::new(),
                    saw_secret: Arc::new(AtomicBool::new(false)),
                    emit_canary: true,
                    expected_secret: b"synthetic-secret-canary".to_vec(),
                    child_outcome: "succeeded",
                    child_exit_code: Some(0),
                    client_key: None,
                },
            )
            .await
            .unwrap();
            let _ = session.await;
        });
        let target = SshTarget {
            address: address.ip(),
            port: address.port(),
            account: "restricted".into(),
            host_key_algorithm: "ssh-ed25519".into(),
            host_key_sha256: fingerprint,
            helper_path: Some("/usr/local/libexec/wispkey-helper".into()),
            identity_file: Some(identity.to_string_lossy().into_owned()),
            identity_credential_id: None,
        };
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let result = execute(
            &target,
            "5af05c13-1c0a-4394-a7a3-7f457ff74a40",
            Instant::now() + Duration::from_secs(10),
            Duration::from_secs(5),
            cancel_rx,
            no_identity,
            || Ok(b"synthetic-secret-canary".to_vec()),
        )
        .await;
        assert_eq!(result.outcome, SshOutcome::OutcomeUnknown);
        assert!(!format!("{result:?}").contains("canary"));
        let _ = tokio::time::timeout(Duration::from_secs(3), server_task).await;
    }

    fn vault_target(fixture: &SuccessFixture) -> SshTarget {
        SshTarget {
            identity_file: None,
            identity_credential_id: Some("00000000-0000-4000-8000-000000000009".into()),
            ..fixture.target.clone()
        }
    }

    /// Runs one attempt with `key` as the vault identity. Returns the outcome
    /// and whether the identity and then the credential were loaded.
    async fn run_vault_attempt(target: &SshTarget, key: &str) -> (SshOutcome, bool, bool) {
        let (identity, secret) = (AtomicBool::new(false), AtomicBool::new(false));
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let result = execute(
            target,
            "5af05c13-1c0a-4394-a7a3-7f457ff74a40",
            Instant::now() + Duration::from_secs(10),
            Duration::from_secs(5),
            cancel_rx,
            || {
                identity.store(true, Ordering::SeqCst);
                Ok(Zeroizing::new(key.as_bytes().to_vec()))
            },
            || {
                secret.store(true, Ordering::SeqCst);
                Ok(b"synthetic-secret-canary".to_vec())
            },
        )
        .await;
        (
            result.outcome,
            identity.load(Ordering::SeqCst),
            secret.load(Ordering::SeqCst),
        )
    }

    #[tokio::test]
    async fn vault_identity_authenticates_without_a_key_file() {
        let fixture = spawn_success_fixture(b"synthetic-secret-canary".to_vec()).await;
        assert_eq!(
            run_vault_attempt(&vault_target(&fixture), &fixture.client_key_openssh).await,
            (SshOutcome::Succeeded, true, true)
        );
        assert!(fixture.saw_secret.load(Ordering::SeqCst));
        fixture.server_task.abort();
    }

    #[tokio::test]
    async fn refused_vault_identity_releases_nothing() {
        let fixture = spawn_success_fixture(b"synthetic-secret-canary".to_vec()).await;
        let other = PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519)
            .unwrap()
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap();
        for key in [other.as_str(), "not a private key"] {
            assert_eq!(
                run_vault_attempt(&vault_target(&fixture), key).await,
                (SshOutcome::FailedChild, true, false)
            );
        }
        assert_eq!(fixture.received.load(Ordering::SeqCst), 0);
        fixture.server_task.abort();
    }

    #[tokio::test]
    async fn vault_identity_is_not_loaded_for_an_unpinned_host_or_with_a_file() {
        let fixture = spawn_success_fixture(Vec::new()).await;
        let mut unpinned = vault_target(&fixture);
        unpinned.host_key_sha256 =
            PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519)
                .unwrap()
                .public_key()
                .fingerprint(HashAlg::Sha256)
                .to_string();
        let mut ambiguous = vault_target(&fixture);
        ambiguous.identity_file = fixture.target.identity_file.clone();
        for target in [unpinned, ambiguous] {
            assert_eq!(
                run_vault_attempt(&target, &fixture.client_key_openssh).await,
                (SshOutcome::FailedChild, false, false)
            );
        }
        fixture.server_task.abort();
    }

    #[cfg(unix)]
    fn private_test_file(path: &std::path::Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[cfg(windows)]
    fn private_test_file(path: &std::path::Path) {
        let principal = super::super::identity::current_principal().unwrap();
        let sid = principal.strip_prefix("windows-sid:").unwrap();
        let status = std::process::Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r", &format!("*{sid}:F")])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        // Elevated Windows runners may create files owned by Administrators.
        // The private reader requires the process account as the actual owner.
        let status = std::process::Command::new("icacls")
            .arg(path)
            .args(["/setowner", &format!("*{sid}")])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        assert!(super::super::identity::read_private_catalog(path).is_ok());
    }

    #[test]
    fn line_parser_rejects_noise_and_oversize_without_reflecting_it() {
        let mut output = Output::default();
        assert!(output.append(b"{\"version\":1,").unwrap().is_none());
        assert!(output.append(b"\"phase\":\"ready\"}\n").unwrap().is_some());
        assert!(
            Output::default()
                .append(b"synthetic-secret-canary\nnoise")
                .is_err()
        );
        assert!(
            Output::default()
                .append(&vec![b'a'; MAX_OUTPUT + 1])
                .is_err()
        );
    }
}
