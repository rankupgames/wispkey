//! Asks the owner to unlock in the tray when a local credential command needs it.
//! The tray decides how: this client never scans, reads a password or approves.

use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};

use crate::core::{Result, Vault, VaultError};
use prompt::{Prompt, Step};

/// Shorter than the 60-second tool deadline common to MCP clients, and long
/// enough to cancel the scan and type the master password.
const WAIT: Duration = Duration::from_secs(45);
const POLL: Duration = Duration::from_millis(250);
/// Another process normally holds the session lock for a few milliseconds.
const BUSY_POLL: Duration = Duration::from_millis(50);

const BUSY: VaultError = VaultError::AuthRejected(
    "the vault session is busy -- finish or cancel the unlock in the tray, then try again",
);
const UNLOCKED_LATE: VaultError = VaultError::AuthRejected(
    "WispKey was locked or busy when this request arrived. It is unlocked now. Nothing was changed or issued. Send the request again if you still need it.",
);

/// Opens the vault for an MCP tool that changes or issues something. A locked
/// vault prompts the owner, but a request that arrived before the unlock never
/// takes effect: its client can have cancelled it or gone away during the wait.
pub(crate) fn open_vault(arrived: DateTime<Utc>) -> Result<Vault> {
    let (vault, waited) = open(|| {})?;
    if waited || vault.session_issued_at().is_none_or(|at| at > arrived) {
        return Err(UNLOCKED_LATE);
    }
    Ok(vault)
}

/// Opens the vault for a credential command. A locked vault opens the tray once
/// and waits a bounded time. Status, health and inventory reads must use
/// [`Vault::open_with_session`] instead, because it never prompts.
/// `on_wait` runs before each wait, so a caller can act on a pending signal.
pub(crate) fn open_vault_while(on_wait: impl FnMut()) -> Result<Vault> {
    open(on_wait).map(|(vault, _)| vault)
}

fn open(on_wait: impl FnMut()) -> Result<(Vault, bool)> {
    wait_until_open(
        WAIT,
        Vault::try_open_with_session,
        prompt::for_present_owner,
        on_wait,
    )
}

/// Calls `open` until it returns a value. `None` means that another process
/// holds the session lock, for example during a scan. Every attempt returns at
/// once, so the wait stays bounded and `on_wait` keeps running. Also returns
/// whether the caller waited for an unlock or longer than one poll.
fn wait_until_open<T>(
    wait: Duration,
    mut open: impl FnMut() -> Result<Option<T>>,
    prompt: impl FnOnce() -> Option<Prompt>,
    mut on_wait: impl FnMut(),
) -> Result<(T, bool)> {
    let started = Instant::now();
    let mut start_prompt = Some(prompt);
    let mut prompt: Option<Prompt> = None;
    let mut locked = None;
    loop {
        let mut pause = POLL;
        match open() {
            Ok(Some(value)) => {
                if let Some(prompt) = &prompt {
                    prompt.unlocked();
                }
                let waited = locked.is_some() || started.elapsed() >= POLL;
                return Ok((value, waited));
            }
            Ok(None) => pause = BUSY_POLL,
            Err(
                error @ (VaultError::Locked
                | VaultError::SessionExpired
                | VaultError::SessionInvalid),
            ) => {
                // An expired session is removed, so later attempts say only "locked".
                let error = locked.take().unwrap_or(error);
                if let Some(start_prompt) = start_prompt.take() {
                    prompt = start_prompt();
                }
                match prompt.as_mut().map_or(Step::Stop, Prompt::advance) {
                    Step::Stop => return Err(error),
                    Step::Reopen => {
                        locked = Some(error);
                        continue;
                    }
                    Step::Wait => locked = Some(error),
                }
            }
            Err(error) => return Err(error),
        }
        if started.elapsed() >= wait {
            return Err(locked.unwrap_or(BUSY));
        }
        on_wait();
        std::thread::sleep(pause);
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod prompt {
    use std::ffi::OsString;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::path::Path;
    use std::process::Child;
    use std::time::Duration;

    use fs2::FileExt;

    use crate::secure_files;

    const REQUEST_FILE: &str = "unlock-request";
    /// A retrying agent cannot prompt again until this ends.
    const COOLDOWN: Duration = Duration::from_secs(5 * 60);

    type Launch = Box<dyn FnOnce() -> std::io::Result<Child>>;

    pub(super) enum Step {
        Wait,
        /// Read the session again before the next step.
        Reopen,
        Stop,
    }

    /// Launches the tray once for all concurrent callers. The lock holder
    /// prompts. A caller that gets the lock after a prompt ended without an
    /// unlock takes that outcome and does not prompt.
    pub(super) struct Prompt {
        file: File,
        holds_lock: bool,
        launch: Option<Launch>,
        tray: Option<Child>,
    }

    impl Prompt {
        pub(super) fn new(dir: &Path, launch: Launch) -> Option<Self> {
            let path = dir.join(REQUEST_FILE);
            secure_files::create_private(&path, b"").ok()?;
            secure_files::inspect_private_file(&path).ok()?;
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .ok()?;
            Some(Self {
                file,
                holds_lock: false,
                launch: Some(launch),
                tray: None,
            })
        }

        /// Takes the next step for a vault that was just read as locked.
        pub(super) fn advance(&mut self) -> Step {
            if let Some(tray) = &mut self.tray {
                return match tray.try_wait() {
                    Ok(Some(status)) if !status.success() => Step::Stop,
                    _ => Step::Wait,
                };
            }
            if !self.holds_lock {
                if self.file.try_lock_exclusive().is_err() {
                    return Step::Wait;
                }
                self.holds_lock = true;
                // The previous holder can have seen an unlock since the last read.
                return Step::Reopen;
            }
            if prompted_recently(&mut self.file) || self.file.write_all(b"1").is_err() {
                return Step::Stop;
            }
            self.tray = self.launch.take().and_then(|launch| launch().ok());
            if self.tray.is_some() {
                Step::Wait
            } else {
                Step::Stop
            }
        }

        /// Lets the next lock prompt again.
        pub(super) fn unlocked(&self) {
            if self.tray.is_some() {
                let _ = self.file.set_len(0);
            }
        }
    }

    /// True when the owner can see a prompt for their own default vault.
    fn owner_present(
        vault: &Path,
        default_vault: &Path,
        env: impl Fn(&str) -> Option<OsString>,
        graphic_session: impl FnOnce() -> bool,
    ) -> bool {
        vault == default_vault
            && ["CI", "SSH_CONNECTION", "SSH_TTY", "WISPKEY_PASSWORD"]
                .iter()
                .all(|name| env(name).is_none())
            && graphic_session()
    }

    /// The file holds a mark from the start of a prompt until an unlock.
    fn prompted_recently(file: &mut std::fs::File) -> bool {
        let mut mark = Vec::new();
        let marked = file.read_to_end(&mut mark).is_ok() && !mark.is_empty();
        let _ = std::io::Seek::rewind(file);
        marked
            && file
                .metadata()
                .and_then(|metadata| metadata.modified())
                .is_ok_and(|time| time.elapsed().is_ok_and(|age| age < COOLDOWN))
    }

    #[cfg(not(target_os = "macos"))]
    pub(super) fn for_present_owner() -> Option<Prompt> {
        None
    }

    #[cfg(target_os = "macos")]
    pub(super) fn for_present_owner() -> Option<Prompt> {
        use crate::core::Vault;
        let dir = Vault::vault_dir();
        if crate::IS_DEV
            || !owner_present(
                &dir,
                &Vault::default_vault_dir(),
                |name| std::env::var_os(name),
                graphic_session,
            )
        {
            return None;
        }
        Prompt::new(
            &dir,
            Box::new(|| {
                let tray = launch_tray()?;
                eprintln!("WispKey is locked. Unlock it in the tray to continue.");
                Ok(tray)
            }),
        )
    }

    /// Runs the installed `wispkey tray`, which shows a running tray or starts one.
    #[cfg(target_os = "macos")]
    fn launch_tray() -> std::io::Result<Child> {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        let cli = std::env::current_exe()?.canonicalize()?;
        if !cli.with_file_name("wispkey-tray").is_file() {
            return Err(std::io::ErrorKind::NotFound.into());
        }
        let mut command = Command::new(cli);
        // The tray outlives this command. Keep the caller's secrets, project
        // scope, terminal and signals out of it.
        command.arg("tray").env_clear();
        for name in ["HOME", "LANG", "LOGNAME", "PATH", "TMPDIR", "USER"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        command
            .env(crate::owner_ipc::UNLOCK_ENV, "1")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
    }

    /// False for a daemon or remote session, which has no window server.
    #[cfg(target_os = "macos")]
    fn graphic_session() -> bool {
        const CALLER_SESSION: u32 = u32::MAX;
        const HAS_GRAPHIC_ACCESS: u32 = 0x10;
        #[link(name = "Security", kind = "framework")]
        unsafe extern "C" {
            fn SessionGetInfo(session: u32, id: *mut u32, attributes: *mut u32) -> i32;
        }
        let (mut id, mut attributes) = (0, 0);
        let status = unsafe { SessionGetInfo(CALLER_SESSION, &mut id, &mut attributes) };
        status == 0 && attributes & HAS_GRAPHIC_ACCESS != 0
    }

    #[cfg(all(test, unix))]
    mod tests {
        use super::super::{BUSY, POLL, wait_until_open};
        use super::*;
        use crate::core::{Result, VaultError};
        use std::process::Command;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
        use std::time::Instant;

        const SHORT: Duration = Duration::from_millis(600);

        /// A synthetic vault. `launch` stands in for `wispkey tray`, which exits
        /// at once when a tray is already running.
        #[derive(Clone, Default)]
        struct Fixture {
            unlocked: Arc<AtomicBool>,
            launches: Arc<AtomicUsize>,
        }

        impl Fixture {
            fn read(&self) -> Result<Option<()>> {
                if self.unlocked.load(SeqCst) {
                    Ok(Some(()))
                } else {
                    Err(VaultError::Locked)
                }
            }

            fn prompt(&self, dir: &Path, tray: &'static str, unlocks: bool) -> Option<Prompt> {
                let fixture = self.clone();
                Prompt::new(
                    dir,
                    Box::new(move || {
                        fixture.launches.fetch_add(1, SeqCst);
                        fixture.unlocked.store(unlocks, SeqCst);
                        Command::new(tray).spawn()
                    }),
                )
            }

            fn attempt(&self, dir: &Path, unlocks: bool) -> Result<((), bool)> {
                wait_until_open(
                    SHORT,
                    || self.read(),
                    || self.prompt(dir, "true", unlocks),
                    || {},
                )
            }
        }

        #[test]
        fn only_a_present_owner_of_the_default_vault_is_prompted() {
            let home = Path::new("/synthetic/.wispkey");
            let none = |_: &str| None;
            assert!(owner_present(home, home, none, || true));
            assert!(!owner_present(home, home, none, || false));
            assert!(!owner_present(
                Path::new("/synthetic/other"),
                home,
                none,
                || true
            ));
            for blocked in ["CI", "SSH_CONNECTION", "SSH_TTY", "WISPKEY_PASSWORD"] {
                let env = |name: &str| (name == blocked).then(|| OsString::from("synthetic"));
                assert!(!owner_present(home, home, env, || true), "{blocked}");
            }
        }

        #[test]
        fn a_cancelled_unlock_is_not_prompted_again_by_a_retry() {
            let dir = tempfile::tempdir().unwrap();
            let vault = Fixture::default();
            for _ in 0..2 {
                let result = vault.attempt(dir.path(), false);
                assert!(matches!(result, Err(VaultError::Locked)));
            }
            assert_eq!(vault.launches.load(SeqCst), 1);
        }

        #[test]
        fn an_unlock_permits_a_prompt_after_the_next_lock() {
            let dir = tempfile::tempdir().unwrap();
            let vault = Fixture::default();
            for launches in 1..=2 {
                vault.unlocked.store(false, SeqCst);
                let ((), waited) = vault.attempt(dir.path(), true).unwrap();
                assert!(waited, "the caller must know that it waited for an unlock");
                assert_eq!(vault.launches.load(SeqCst), launches);
            }
        }

        #[test]
        fn concurrent_commands_share_one_prompt_and_its_outcome() {
            for unlocks in [true, false] {
                let dir = tempfile::tempdir().unwrap();
                let vault = Fixture::default();
                let start = std::sync::Barrier::new(4);
                std::thread::scope(|scope| {
                    let callers: Vec<_> = (0..4)
                        .map(|_| {
                            scope.spawn(|| {
                                start.wait();
                                vault.attempt(dir.path(), unlocks).is_ok()
                            })
                        })
                        .collect();
                    for caller in callers {
                        assert_eq!(caller.join().unwrap(), unlocks);
                    }
                });
                assert_eq!(vault.launches.load(SeqCst), 1);
            }
        }

        #[test]
        fn a_tray_that_cannot_start_ends_the_wait() {
            let dir = tempfile::tempdir().unwrap();
            let vault = Fixture::default();
            let started = Instant::now();
            let result = wait_until_open(
                Duration::from_secs(30),
                || vault.read(),
                || vault.prompt(dir.path(), "false", false),
                || {},
            );
            assert!(matches!(result, Err(VaultError::Locked)));
            assert!(started.elapsed() < Duration::from_secs(15));
        }

        #[test]
        fn a_held_session_lock_never_prompts_and_ends_at_the_deadline() {
            let mut waits = 0;
            let result = wait_until_open(
                SHORT,
                || Ok(None::<()>),
                || panic!("a busy session is not a locked vault"),
                || waits += 1,
            );
            assert_eq!(result.unwrap_err().to_string(), BUSY.to_string());
            assert!(waits > 1, "a signal must be seen during contention");
        }

        #[test]
        fn a_session_that_is_busy_after_the_prompt_lock_does_not_launch_a_tray() {
            let dir = tempfile::tempdir().unwrap();
            let vault = Fixture::default();
            // Locked, then busy when the prompt lock is taken, then unlocked by
            // the command that held the prompt lock before.
            let mut reads = [Err(VaultError::Locked), Ok(None), Ok(Some(()))].into_iter();
            let ((), waited) = wait_until_open(
                SHORT,
                || reads.next().unwrap(),
                || vault.prompt(dir.path(), "true", false),
                || {},
            )
            .unwrap();
            assert!(waited);
            assert_eq!(vault.launches.load(SeqCst), 0);
        }

        #[test]
        fn the_wait_reports_the_first_reason_and_runs_the_signal_check() {
            let dir = tempfile::tempdir().unwrap();
            let vault = Fixture::default();
            let mut reads = [Ok(None), Err(VaultError::SessionExpired)].into_iter();
            let mut waits = 0;
            let result = wait_until_open(
                POLL * 3,
                || {
                    reads
                        .next()
                        .unwrap_or(Err::<Option<()>, _>(VaultError::Locked))
                },
                || vault.prompt(dir.path(), "true", false),
                || waits += 1,
            );
            assert!(matches!(result, Err(VaultError::SessionExpired)));
            assert!(waits > 2);
        }
    }
}
