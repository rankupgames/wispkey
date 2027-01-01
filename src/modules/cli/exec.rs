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

/// Noninteractive launches can own a process group without taking the
/// foreground terminal away from an interactive child.
pub(super) struct ChildScope {
    #[cfg(unix)]
    grouped: bool,
    #[cfg(windows)]
    job: crate::operations::helper::windows::Job,
}

impl ChildScope {
    pub(super) fn spawn(command: &mut Command) -> std::io::Result<(Child, Self)> {
        #[cfg(unix)]
        {
            use std::io::IsTerminal;
            let grouped = !std::io::stdin().is_terminal();
            if grouped {
                command.process_group(0);
            }
            Ok((command.spawn()?, Self { grouped }))
        }
        #[cfg(windows)]
        {
            crate::operations::helper::windows::Job::spawn(command)
                .map(|(child, job)| (child, Self { job }))
                .map_err(|_| std::io::Error::other("cannot supervise child process"))
        }
        #[cfg(not(any(unix, windows)))]
        Ok((command.spawn()?, Self {}))
    }

    pub(super) fn finished(&self) {
        #[cfg(windows)]
        if self.job.keep_running().is_err() {
            eprintln!("Error: cannot release child process group");
            super::exit(1);
        }
    }

    pub(super) async fn stop(&self, child: &mut Child) {
        #[cfg(unix)]
        if self.grouped
            && let Some(pid) = child.id().and_then(|id| i32::try_from(id).ok())
        {
            // SAFETY: the unreaped child leads a new group. Keep its PID
            // reserved until the final signal, even if it exits on TERM.
            unsafe {
                libc::kill(-pid, libc::SIGTERM);
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }

        let _ = child.kill().await;
    }
}

const ASKPASS_HANDOFF_ENV: &str = "WISPKEY_ASKPASS_HANDOFF";
const ASKPASS_HANDOFF_MAX_BYTES: u64 = 4096;
/// How long a child may run after a forwarded terminate or hangup.
#[cfg(unix)]
const CHILD_STOP_GRACE: Duration = Duration::from_secs(5);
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
    // Register before decryption, so a quit cannot dump the secret, and before
    // release, so a stopping session cannot end the wrapper while the child
    // runs and leave the attempt without an outcome.
    let mut session_signals = match SessionSignals::register() {
        Ok(signals) => signals,
        Err(_) => {
            eprintln!("Error: cannot handle session signals; no secret released");
            crate::cli::exit(1);
        }
    };
    let vault = open_unlocked_vault_while(|| stop_before_release(&mut session_signals, None));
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

    stop_before_release(&mut session_signals, None);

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
    stop_before_release(&mut session_signals, askpass_handoff.as_deref());
    let (mut child, scope) = match super::exec::ChildScope::spawn(&mut command) {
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
    // `audited` is None when the child result is unknown.
    let outcome = tokio::time::timeout(
        super::remaining(),
        wait_for_child(&mut child, stdin, &secret, supervise),
    )
    .await;
    let timed_out = outcome.is_err();
    let (status, audited) = match outcome {
        Err(_) => {
            scope.stop(&mut child).await;
            eprintln!("Error: child deadline exceeded");
            (None, None)
        }
        Ok(Ok(ChildEnd::Exited(status))) => (Some(status), Some(exit_code(status))),
        Ok(Ok(ChildEnd::DeliveryFailed(e))) => {
            // Never report the child status when the secret was not fully written.
            let _ = child.kill().await;
            eprintln!("Error: failed to write secret to child stdin: {}", e);
            (None, Some(1))
        }
        Ok(Err(e)) => {
            let _ = child.kill().await;
            eprintln!("Error: failed to wait for child command: {}", e);
            (None, None)
        }
    };
    cleanup_askpass_handoff(askpass_handoff.as_deref());
    audit_credential_exec(
        &vault,
        args.credential,
        &args.command[0],
        &channel_summary(&args),
        audited,
        &project,
    );
    if timed_out {
        super::exit(124);
    }
    if status.is_some() {
        scope.finished();
    }
    if audited == Some(0) && !args.askpass {
        crate::usage::record(crate::usage::Event::CredentialUsed).await;
    }
    session_signals.exit(audited.unwrap_or(1), status)
}

/// Ends the command without a child when the session stopped before release,
/// or when its signal reports cannot be read. This covers signals up to this
/// check only: a later one is handled after the child starts.
fn stop_before_release(session_signals: &mut SessionSignals, askpass_handoff: Option<&Path>) {
    match session_signals.take_reports() {
        Ok(false) => return,
        Ok(true) => eprintln!("Error: stopped by a signal; no secret released"),
        Err(e) => eprintln!("Error: cannot read session signals: {e}; no secret released"),
    }
    cleanup_askpass_handoff(askpass_handoff);
    session_signals.exit(1, None)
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
    open_unlocked_vault_while(|| {})
}

fn open_unlocked_vault_while(on_wait: impl FnMut()) -> Vault {
    match crate::owner_unlock::open_vault_while(on_wait) {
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

/// Session signals that the wrapper acts on. An inherited ignored signal stays
/// ignored, for the wrapper and the child, so `nohup` and background jobs keep
/// their behavior.
#[cfg(unix)]
const SESSION_SIGNALS: [libc::c_int; 4] =
    [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP];
/// Marks a signal that a process sent with `kill`, not the terminal.
#[cfg(unix)]
const SENT_BY_PROCESS: u8 = 0x80;
/// Write end of the pipe that the signal handler reports to.
#[cfg(unix)]
static SIGNAL_PIPE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// Reports one signal and its origin to the pipe. Async-signal-safe.
#[cfg(unix)]
extern "C" fn report_signal(
    signal: libc::c_int,
    info: *mut libc::siginfo_t,
    _context: *mut libc::c_void,
) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let errno = unsafe { libc::__errno_location() };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let errno = unsafe { libc::__error() };
    unsafe {
        let saved = *errno;
        let sent_by_process = !info.is_null() && sent_by_process(&*info);
        let report = signal as u8 | if sent_by_process { SENT_BY_PROCESS } else { 0 };
        let pipe = SIGNAL_PIPE.load(std::sync::atomic::Ordering::Relaxed);
        libc::write(pipe, (&report as *const u8).cast(), 1);
        *errno = saved;
    }
}

/// True when a process sent the signal, not the terminal or kernel. Linux
/// reports user-space senders with a non-positive code, and hides a sender in
/// an ancestor PID namespace as PID 0.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn sent_by_process(info: &libc::siginfo_t) -> bool {
    info.si_code <= 0
}

/// True when a process sent the signal, not the terminal. These systems give
/// a terminal signal the same code as `kill`, with the PID of the process that
/// wrote the key, such as the terminal host, or no PID. A terminal signal
/// reaches only the foreground process group, and its host is outside this
/// session. Async-signal-safe.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn sent_by_process(info: &libc::siginfo_t) -> bool {
    let sender = unsafe { info.si_pid() };
    unsafe {
        let terminal = libc::open(
            c"/dev/tty".as_ptr(),
            libc::O_RDONLY | libc::O_NOCTTY | libc::O_CLOEXEC,
        );
        if terminal < 0 {
            return true;
        }
        let foreground = libc::tcgetpgrp(terminal) == libc::getpgrp();
        libc::close(terminal);
        !foreground || sender_is_process(sender)
    }
}

/// True unless the sender is the terminal: no PID, or a live process in another
/// session. A sender that has already been reaped could have been anywhere, so
/// the signal is forwarded rather than lost. Async-signal-safe.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn sender_is_process(sender: libc::pid_t) -> bool {
    if sender <= 0 {
        return false;
    }
    match unsafe { libc::getsid(sender) } {
        -1 => std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH),
        session => session == unsafe { libc::getsid(0) },
    }
}

/// Keeps the wrapper alive until the child ends. Handlers reset to the default
/// in the child at exec, so the child keeps its normal signal behavior.
#[cfg(unix)]
struct SessionSignals {
    reports: tokio::net::unix::pipe::Receiver,
    /// The latest session signal the wrapper received.
    received: Option<libc::c_int>,
}

#[cfg(unix)]
impl SessionSignals {
    fn register() -> std::io::Result<Self> {
        use std::os::fd::{IntoRawFd, OwnedFd};
        let (reader, writer) = std::io::pipe()?;
        let writer = OwnedFd::from(writer);
        // A full pipe drops a report instead of blocking the handler.
        if unsafe {
            libc::fcntl(
                std::os::fd::AsRawFd::as_raw_fd(&writer),
                libc::F_SETFL,
                libc::O_NONBLOCK,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let reports = tokio::net::unix::pipe::Receiver::from_owned_fd(OwnedFd::from(reader))?;
        SIGNAL_PIPE.store(writer.into_raw_fd(), std::sync::atomic::Ordering::Relaxed);
        for signal in SESSION_SIGNALS {
            unsafe {
                let mut previous: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(signal, std::ptr::null(), &mut previous) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if previous.sa_sigaction == libc::SIG_IGN {
                    continue;
                }
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = report_signal as *const () as libc::sighandler_t;
                action.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
                libc::sigemptyset(&mut action.sa_mask);
                if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
        }
        Ok(Self {
            reports,
            received: None,
        })
    }

    /// Acts on the child until the caller stops polling. `pid` stays valid
    /// because the caller polls `Child::wait`, which reaps it, in the same loop.
    ///
    /// A terminate or hangup is always forwarded, and a child still running
    /// after the grace period is killed. A terminal interrupt or quit already
    /// reached the child's process group, so only one a process sent is
    /// forwarded.
    async fn supervise(&mut self, pid: Option<u32>) {
        use tokio::io::AsyncReadExt;
        use tokio::time::{Instant, sleep_until};
        let send = |signal: libc::c_int| {
            if let Some(pid) = pid {
                unsafe { libc::kill(pid as libc::pid_t, signal) };
            }
        };
        let (reports, received) = (&mut self.reports, &mut self.received);
        let mut report = [0u8];
        let mut listening = true;
        let mut kill_deadline: Option<Instant> = None;
        loop {
            tokio::select! {
                read = reports.read_exact(&mut report), if listening => {
                    if read.is_err() {
                        listening = false;
                        continue;
                    }
                    let signal = libc::c_int::from(report[0] & !SENT_BY_PROCESS);
                    *received = Some(signal);
                    // The kernel can send a terminal hangup to the session
                    // leader alone, so a stop always reaches the child.
                    let stop = matches!(signal, libc::SIGTERM | libc::SIGHUP);
                    if stop || report[0] & SENT_BY_PROCESS != 0 {
                        send(signal);
                    }
                    if stop {
                        kill_deadline.get_or_insert_with(|| Instant::now() + CHILD_STOP_GRACE);
                    }
                }
                () = async move { sleep_until(kill_deadline.unwrap()).await }, if kill_deadline.is_some() => {
                    send(libc::SIGKILL);
                    kill_deadline = None;
                }
                else => std::future::pending().await,
            }
        }
    }

    /// Records reports that `supervise` has not read, without waiting. True
    /// when the wrapper received a session signal.
    fn take_reports(&mut self) -> std::io::Result<bool> {
        use std::os::fd::AsRawFd;
        let mut report = [0u8];
        loop {
            // Read the pipe itself: Tokio reports it empty until its driver
            // has seen the pipe become readable.
            let read =
                unsafe { libc::read(self.reports.as_raw_fd(), report.as_mut_ptr().cast(), 1) };
            if read == 1 {
                self.received = Some(libc::c_int::from(report[0] & !SENT_BY_PROCESS));
                continue;
            }
            if read == 0 {
                break;
            }
            let error = std::io::Error::last_os_error();
            match error.kind() {
                std::io::ErrorKind::Interrupted => continue,
                std::io::ErrorKind::WouldBlock => break,
                _ => return Err(error),
            }
        }
        Ok(self.received.is_some())
    }

    /// Exits with `code`. When the session stopped the wrapper and the child
    /// ended by a signal, or was stopped by the wrapper, the wrapper ends by
    /// the signal it received, so a calling shell stops as well. A quit is
    /// not raised again: its default action can dump the wrapper's memory,
    /// which holds the secret.
    fn exit(&mut self, code: i32, status: Option<ExitStatus>) -> ! {
        use std::os::unix::process::ExitStatusExt;
        // An unreadable report leaves the received signal as it was.
        let _ = self.take_reports();
        let child_signaled = status.is_none_or(|status| status.signal().is_some());
        let Some(signal) = self
            .received
            .filter(|&signal| child_signaled && signal != libc::SIGQUIT)
        else {
            crate::cli::exit(code);
        };
        super::finish_command(code);
        unsafe {
            libc::signal(signal, libc::SIG_DFL);
            let mut unblock: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut unblock);
            libc::sigaddset(&mut unblock, signal);
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &unblock, std::ptr::null_mut());
            libc::raise(signal);
        }
        std::process::exit(code)
    }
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

    fn take_reports(&mut self) -> std::io::Result<bool> {
        Ok(false)
    }

    fn exit(&mut self, code: i32, _status: Option<ExitStatus>) -> ! {
        crate::cli::exit(code)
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

    /// The code decides, so a sender in an ancestor PID namespace, reported
    /// as PID 0 with a user-space code, counts as a process.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn signal_origin_follows_the_linux_code() {
        let report = |code| {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            info.si_code = code;
            sent_by_process(&info)
        };
        assert!(report(libc::SI_USER));
        assert!(report(libc::SI_TKILL));
        assert!(!report(libc::SI_KERNEL));
    }

    /// No PID or a live sender in another session is the terminal; a sender in
    /// this session, or one already reaped, is a process.
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
    #[test]
    fn signal_sender_session_decides_forwarding() {
        let mut reaped = std::process::Command::new("true").spawn().unwrap();
        let reaped_pid = reaped.id() as libc::pid_t;
        reaped.wait().unwrap();
        assert!(sender_is_process(reaped_pid));
        assert!(sender_is_process(std::process::id() as libc::pid_t));
        assert!(!sender_is_process(0));
        assert!(!sender_is_process(1));
    }

    /// A report queued before the I/O driver has polled the pipe still counts.
    #[cfg(unix)]
    #[test]
    fn queued_signal_reports_are_read_before_the_driver_runs() {
        use std::io::Write;
        // The runtime is never driven, so Tokio never sees the pipe readable.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .expect("runtime");
        let _context = runtime.enter();
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        let mut signals = SessionSignals {
            reports: tokio::net::unix::pipe::Receiver::from_owned_fd(reader.into())
                .expect("receiver"),
            received: None,
        };
        assert!(!signals.take_reports().expect("empty pipe"));
        writer
            .write_all(&[libc::SIGINT as u8, libc::SIGTERM as u8 | SENT_BY_PROCESS])
            .expect("queue reports");
        assert!(signals.take_reports().expect("queued reports"));
        assert_eq!(signals.received, Some(libc::SIGTERM));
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
