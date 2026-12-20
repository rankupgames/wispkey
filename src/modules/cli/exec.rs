use std::fs;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::process::{Child, ChildStdin, Command};

use crate::audit;
use crate::core::{self, Vault};
use crate::secure_files;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const ASKPASS_HANDOFF_ENV: &str = "WISPKEY_ASKPASS_HANDOFF";
const ASKPASS_HANDOFF_MAX_BYTES: u64 = 4096;
/// How long a child may run after a forwarded terminate or hangup.
#[cfg(unix)]
const CHILD_STOP_GRACE: Duration = Duration::from_secs(5);
/// How long a child has to act on an interrupt before the wrapper forwards it.
#[cfg(unix)]
const INTERRUPT_GRACE: Duration = Duration::from_secs(1);
/// How long a stdin write may finish after the child ends, so its result,
/// not the order of completion, decides delivery.
const DELIVERY_DRAIN: Duration = Duration::from_secs(1);

#[derive(Deserialize, Serialize)]
struct AskpassHandoff {
    capability: String,
    credential: String,
    project: String,
}

pub struct ExecArgs<'a> {
    pub credential: &'a str,
    pub project: Option<&'a str>,
    pub stdin: bool,
    pub env: &'a [String],
    pub askpass: bool,
    pub command: &'a [String],
}

pub async fn handle_exec(args: ExecArgs<'_>) {
    if !args.stdin && args.env.is_empty() && !args.askpass {
        eprintln!("Error: at least one channel is required: --stdin, --env, or --askpass");
        crate::cli::exit(1);
    }

    if args.command.is_empty() {
        eprintln!("Error: missing child command after --");
        crate::cli::exit(1);
    }

    let project = args
        .project
        .map(String::from)
        .unwrap_or_else(core::resolve_active_project);
    let vault = open_unlocked_vault();
    let secret = match vault.decrypt_credential_for_owner_egress(&project, args.credential) {
        Ok(value) => Zeroizing::new(value),
        Err(error) => {
            eprintln!("Error: {error}");
            crate::cli::exit(1);
        }
    };

    let mut command = Command::new(&args.command[0]);
    command.args(&args.command[1..]);

    if args.stdin {
        command.stdin(Stdio::piped());
    } else if args.askpass {
        command.stdin(Stdio::null());
    }

    for env_name in args.env {
        command.env(env_name, secret.as_str());
    }

    // Register before release so a stopping session cannot end the wrapper
    // while the child runs and leave the attempt without an outcome.
    let mut session_signals = match SessionSignals::register() {
        Ok(signals) => signals,
        Err(_) => {
            eprintln!("Error: cannot handle session signals; no secret released");
            crate::cli::exit(1);
        }
    };

    super::egress::require_attempt(
        &vault,
        "CredentialExecAttempted",
        args.credential,
        Some(&args.command[0]),
        Some(&channel_summary(&args)),
        "exec",
        &project,
    );

    let askpass_handoff = if args.askpass {
        Some(configure_askpass_env(
            &mut command,
            args.credential,
            &project,
        ))
    } else {
        None
    };

    super::command_step("ToolChildStarting");
    let mut child = match command.spawn() {
        Ok(child) => {
            super::command_step("ToolChildStarted");
            child
        }
        Err(e) => {
            cleanup_askpass_handoff(askpass_handoff.as_deref());
            eprintln!("Error: failed to spawn child command: {}", e);
            crate::cli::exit(1);
        }
    };

    let stdin = if args.stdin {
        let stdin = child.stdin.take();
        if stdin.is_none() {
            let _ = child.kill().await;
            cleanup_askpass_handoff(askpass_handoff.as_deref());
            eprintln!("Error: child stdin was unavailable");
            audit_credential_exec(
                &vault,
                args.credential,
                &args.command[0],
                &channel_summary(&args),
                Some(1),
                &project,
            );
            crate::cli::exit(1);
        }
        stdin
    } else {
        None
    };

    let supervise = session_signals.supervise(child.id());
    let status = match wait_for_child(&mut child, stdin, &secret, supervise).await {
        Ok(ChildEnd::Exited(status)) => status,
        Ok(ChildEnd::DeliveryFailed(e)) => {
            // Never report the child status when the secret was not fully written.
            let _ = child.kill().await;
            cleanup_askpass_handoff(askpass_handoff.as_deref());
            eprintln!("Error: failed to write secret to child stdin: {}", e);
            audit_credential_exec(
                &vault,
                args.credential,
                &args.command[0],
                &channel_summary(&args),
                Some(1),
                &project,
            );
            crate::cli::exit(1);
        }
        Err(e) => {
            let _ = child.kill().await;
            cleanup_askpass_handoff(askpass_handoff.as_deref());
            eprintln!("Error: failed to wait for child command: {}", e);
            // The child result is unknown: record the outcome without a status.
            audit_credential_exec(
                &vault,
                args.credential,
                &args.command[0],
                &channel_summary(&args),
                None,
                &project,
            );
            crate::cli::exit(1);
        }
    };
    cleanup_askpass_handoff(askpass_handoff.as_deref());
    let exit_code = exit_code(status);
    audit_credential_exec(
        &vault,
        args.credential,
        &args.command[0],
        &channel_summary(&args),
        Some(exit_code),
        &project,
    );
    crate::cli::exit(exit_code);
}

pub async fn handle_askpass() {
    let handoff = match read_askpass_handoff() {
        Ok(handoff) => handoff,
        Err(error) => {
            eprintln!("Error: {error}");
            crate::cli::exit(1);
        }
    };
    let vault = open_unlocked_vault();
    let secret =
        match vault.decrypt_credential_for_owner_egress(&handoff.project, &handoff.credential) {
            Ok(value) => value,
            Err(e) => {
                eprintln!("Error: {}", e);
                crate::cli::exit(1);
            }
        };

    super::egress::require_attempt(
        &vault,
        "CredentialExecAttempted",
        &handoff.credential,
        Some("askpass"),
        Some("askpass"),
        "exec",
        &handoff.project,
    );
    audit_credential_exec(
        &vault,
        &handoff.credential,
        "askpass",
        "askpass",
        None,
        &handoff.project,
    );
    print!("{}", secret);
}

pub fn askpass_mode_enabled() -> bool {
    std::env::var(ASKPASS_HANDOFF_ENV).is_ok()
}

pub(super) fn open_unlocked_vault() -> Vault {
    match Vault::open_with_session() {
        Ok(vault) => vault,
        Err(e) => {
            eprintln!("Error: {}", e);
            crate::cli::exit(1);
        }
    }
}

fn configure_askpass_env(command: &mut Command, credential: &str, project: &str) -> PathBuf {
    let helper = match std::env::current_exe() {
        Ok(path) => path,
        Err(e) => {
            eprintln!("Error: failed to locate askpass helper: {}", e);
            crate::cli::exit(1);
        }
    };
    let handoff_path = create_askpass_handoff(credential, project);

    command
        .env("SUDO_ASKPASS", &helper)
        .env("SSH_ASKPASS", &helper)
        .env("GIT_ASKPASS", &helper)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env(ASKPASS_HANDOFF_ENV, &handoff_path);
    handoff_path
}

fn create_askpass_handoff(credential: &str, project: &str) -> PathBuf {
    let capability = match crate::random::alphanumeric(32, false) {
        Ok(capability) => capability,
        Err(e) => {
            eprintln!("Error: failed to create askpass handoff: {}", e);
            crate::cli::exit(1);
        }
    };
    let handoff = AskpassHandoff {
        capability: capability.clone(),
        credential: credential.to_string(),
        project: project.to_string(),
    };
    let payload = match serde_json::to_vec(&handoff) {
        Ok(payload) => payload,
        Err(e) => {
            eprintln!("Error: failed to encode askpass handoff: {}", e);
            crate::cli::exit(1);
        }
    };
    let path = Vault::vault_dir()
        .join("askpass")
        .join(format!("{capability}.json"));
    if let Err(e) = secure_files::write_private(&path, &payload) {
        eprintln!("Error: failed to write askpass handoff: {}", e);
        crate::cli::exit(1);
    }
    path
}

fn read_askpass_handoff() -> Result<AskpassHandoff, String> {
    let path = match std::env::var(ASKPASS_HANDOFF_ENV) {
        Ok(value) if !value.is_empty() => PathBuf::from(value),
        _ => return Err("askpass helper is not enabled".to_string()),
    };
    let raw = secure_files::read_private_string(&path, ASKPASS_HANDOFF_MAX_BYTES)
        .map_err(|error| format!("invalid askpass handoff: {error}"))?;
    fs::remove_file(&path).map_err(|error| format!("cannot consume askpass handoff: {error}"))?;
    let handoff = serde_json::from_str::<AskpassHandoff>(&raw)
        .map_err(|error| format!("invalid askpass handoff: {error}"))?;
    if handoff.capability.len() != 32 || handoff.credential.is_empty() || handoff.project.is_empty()
    {
        return Err("invalid askpass handoff".to_string());
    }
    Ok(handoff)
}

fn cleanup_askpass_handoff(path: Option<&Path>) {
    if let Some(path) = path {
        let _ = fs::remove_file(path);
    }
}

fn channel_summary(args: &ExecArgs<'_>) -> String {
    let mut channels = Vec::new();
    if args.stdin {
        channels.push("stdin");
    }
    if !args.env.is_empty() {
        channels.push("env");
    }
    if args.askpass {
        channels.push("askpass");
    }
    channels.join(",")
}

fn audit_credential_exec(
    vault: &Vault,
    credential: &str,
    child_program: &str,
    channels: &str,
    exit_status: Option<i32>,
    project: &str,
) {
    audit::log_event(
        vault.db(),
        "CredentialExec",
        Some(credential),
        None,
        Some(child_program),
        Some(channels),
        Some("exec"),
        exit_status.and_then(|code| u16::try_from(code).ok()),
        false,
        None,
        Some(project),
    );
}

enum ChildEnd {
    Exited(ExitStatus),
    DeliveryFailed(std::io::Error),
}

/// Writes the stdin secret, handles session signals and waits for the child
/// together, so a stopping session is handled while a write is blocked.
async fn wait_for_child(
    child: &mut Child,
    stdin: Option<ChildStdin>,
    secret: &str,
    supervise: impl std::future::Future<Output = ()>,
) -> std::io::Result<ChildEnd> {
    // Without a stdin channel there is nothing to deliver.
    let mut delivered = stdin.is_none();
    let delivery = async move {
        if let Some(mut stdin) = stdin {
            stdin.write_all(secret.as_bytes()).await?;
            stdin.write_all(b"\n").await?;
            // On Windows a write can return while it is still queued; the
            // flush returns its result.
            stdin.flush().await?;
        }
        Ok::<(), std::io::Error>(())
    };
    tokio::pin!(delivery);
    tokio::pin!(supervise);
    loop {
        tokio::select! {
            status = child.wait() => {
                let status = status?;
                if delivered {
                    return Ok(ChildEnd::Exited(status));
                }
                // A child can read the whole secret and exit before the write
                // completes here. A write that cannot finish fails closed.
                return Ok(match tokio::time::timeout(DELIVERY_DRAIN, &mut delivery).await {
                    Ok(Ok(())) => ChildEnd::Exited(status),
                    Ok(Err(e)) => ChildEnd::DeliveryFailed(e),
                    Err(_) => ChildEnd::DeliveryFailed(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "child ended before the secret was written",
                    )),
                });
            }
            result = &mut delivery, if !delivered => match result {
                Ok(()) => delivered = true,
                Err(e) => return Ok(ChildEnd::DeliveryFailed(e)),
            },
            () = &mut supervise => {}
        }
    }
}

/// Keeps the wrapper alive until the child ends. Handlers reset to the default
/// in the child at exec, so the child keeps its normal signal behavior.
#[cfg(unix)]
struct SessionSignals {
    interrupt: tokio::signal::unix::Signal,
    quit: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
    hangup: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl SessionSignals {
    fn register() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            quit: signal(SignalKind::quit())?,
            terminate: signal(SignalKind::terminate())?,
            hangup: signal(SignalKind::hangup())?,
        })
    }

    /// Acts on the child until the caller stops polling. `pid` stays valid
    /// because the caller polls `Child::wait`, which reaps it, in the same loop.
    ///
    /// A terminate or hangup is forwarded, and a child still running after the
    /// grace period is killed. A terminal interrupt or quit already reached the
    /// child, so it is forwarded only when this process group is not in the
    /// terminal foreground and the child is still running after a short grace.
    async fn supervise(&mut self, pid: Option<u32>) {
        use tokio::time::{Instant, sleep_until};
        let send = |signal: libc::c_int| {
            if let Some(pid) = pid {
                unsafe { libc::kill(pid as libc::pid_t, signal) };
            }
        };
        let mut interrupt: Option<(Instant, libc::c_int)> = None;
        let mut stop_deadline: Option<Instant> = None;
        loop {
            let interrupted = |signal| {
                (!terminal_foreground()).then(|| (Instant::now() + INTERRUPT_GRACE, signal))
            };
            tokio::select! {
                _ = self.interrupt.recv() => {
                    interrupt = interrupt.or_else(|| interrupted(libc::SIGINT));
                }
                _ = self.quit.recv() => {
                    interrupt = interrupt.or_else(|| interrupted(libc::SIGQUIT));
                }
                _ = self.terminate.recv() => {
                    send(libc::SIGTERM);
                    stop_deadline.get_or_insert_with(|| Instant::now() + CHILD_STOP_GRACE);
                }
                _ = self.hangup.recv() => {
                    send(libc::SIGHUP);
                    stop_deadline.get_or_insert_with(|| Instant::now() + CHILD_STOP_GRACE);
                }
                _ = async move { sleep_until(interrupt.unwrap().0).await }, if interrupt.is_some() => {
                    send(interrupt.take().unwrap().1);
                }
                _ = async move { sleep_until(stop_deadline.unwrap()).await }, if stop_deadline.is_some() => {
                    send(libc::SIGKILL);
                    stop_deadline = None;
                }
            }
        }
    }
}

/// True when this process group receives the controlling terminal's interrupts.
#[cfg(unix)]
fn terminal_foreground() -> bool {
    use std::os::fd::AsRawFd;
    std::fs::File::open("/dev/tty")
        .is_ok_and(|tty| unsafe { libc::tcgetpgrp(tty.as_raw_fd()) == libc::getpgrp() })
}

#[cfg(not(unix))]
struct SessionSignals;

#[cfg(not(unix))]
impl SessionSignals {
    fn register() -> std::io::Result<Self> {
        Ok(Self)
    }

    async fn supervise(&mut self, _pid: Option<u32>) {
        std::future::pending::<()>().await
    }
}

pub(super) fn exit_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status.signal().map_or(1, |signal| 128 + signal)
    }

    #[cfg(not(unix))]
    {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_exited_child_without_stdin_reports_its_status() {
        // A cached exit status makes `child.wait()` ready on the first poll,
        // racing the delivery branch in the randomized select.
        // The test binary lists its tests and exits 0 on every platform.
        let mut child = Command::new(std::env::current_exe().expect("test binary"))
            .arg("--list")
            .stdout(Stdio::null())
            .spawn()
            .expect("start child");
        child.wait().await.expect("reap child");
        for _ in 0..64 {
            let end = wait_for_child(&mut child, None, "", std::future::pending())
                .await
                .expect("cached status");
            assert!(matches!(end, ChildEnd::Exited(status) if status.success()));
        }
    }

    const CONSUME_STDIN: &str = "WISPKEY_TEST_CONSUME_STDIN";

    /// Child helper: reads all of stdin when started by the delivery test.
    #[test]
    fn stdin_consumer() {
        if std::env::var_os(CONSUME_STDIN).is_some() {
            std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).expect("read stdin");
        }
    }

    /// Delivery is decided by the write result, on every platform: a child
    /// that closes stdin early fails it, and a child that reads all of it and
    /// exits at once succeeds.
    #[tokio::test]
    async fn stdin_delivery_reports_the_write_result() {
        // Larger than a pipe buffer, so the write is still in flight.
        let secret = "x".repeat(512 * 1024);
        let helper = module_path!().split_once("::").expect("crate path").1;
        for (consume, delivered) in [(false, false), (true, true)] {
            for _ in 0..8 {
                let mut command = Command::new(std::env::current_exe().expect("test binary"));
                if consume {
                    command
                        .args(["--exact", &format!("{helper}::stdin_consumer")])
                        .env(CONSUME_STDIN, "1");
                } else {
                    command.arg("--list");
                }
                let mut child = command
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .spawn()
                    .expect("start child");
                let stdin = child.stdin.take();
                let end = wait_for_child(&mut child, stdin, &secret, std::future::pending())
                    .await
                    .expect("child status");
                match end {
                    ChildEnd::Exited(status) => assert!(delivered && status.success()),
                    ChildEnd::DeliveryFailed(_) => assert!(!delivered),
                }
            }
        }
    }
}
