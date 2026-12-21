//! Asks the owner to unlock in the tray when a local credential command needs it.
//! The tray decides how: this client never scans, reads a password or approves.

use crate::core::{Result, Vault};

/// Opens the vault for a credential command. A locked vault opens the tray once
/// and waits a bounded time. Status, health and inventory reads must use
/// [`Vault::open_with_session`] instead, because it never prompts.
pub(crate) fn open_vault() -> Result<Vault> {
    open_vault_while(|| {})
}

/// `on_wait` runs before each wait, so a caller can act on a pending signal.
#[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
pub(crate) fn open_vault_while(on_wait: impl FnMut()) -> Result<Vault> {
    #[cfg(not(target_os = "macos"))]
    return Vault::open_with_session();

    #[cfg(target_os = "macos")]
    use crate::core::VaultError;
    #[cfg(target_os = "macos")]
    match Vault::open_with_session() {
        Err(
            error @ (VaultError::Locked | VaultError::SessionExpired | VaultError::SessionInvalid),
        ) => prompt::from_tray(on_wait).ok_or(error),
        result => result,
    }
}

#[cfg(any(target_os = "macos", all(test, unix)))]
mod prompt {
    use std::ffi::OsString;
    use std::io::{Read, Write};
    use std::path::Path;
    use std::process::Child;
    use std::time::{Duration, Instant};

    use fs2::FileExt;

    use crate::secure_files;

    const REQUEST_FILE: &str = "unlock-request";
    /// Shorter than the 60-second tool deadline common to MCP clients, and long
    /// enough to cancel the scan and type the master password.
    #[cfg(target_os = "macos")]
    const WAIT: Duration = Duration::from_secs(45);
    /// A retrying agent cannot prompt again until this ends.
    const COOLDOWN: Duration = Duration::from_secs(5 * 60);
    const POLL: Duration = Duration::from_millis(250);

    /// True when the owner can see a prompt for their own default vault.
    pub(super) fn owner_present(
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

    /// Launches the tray once for all concurrent callers. The lock holder
    /// prompts. A caller that gets the lock after a prompt ended without an
    /// unlock takes that outcome and does not prompt.
    pub(super) fn request<T>(
        dir: &Path,
        wait: Duration,
        mut opened: impl FnMut() -> Option<T>,
        launch: impl FnOnce() -> std::io::Result<Child>,
        mut on_wait: impl FnMut(),
    ) -> Option<T> {
        let path = dir.join(REQUEST_FILE);
        secure_files::create_private(&path, b"").ok()?;
        secure_files::inspect_private_file(&path).ok()?;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .ok()?;
        let deadline = Instant::now() + wait;
        let mut launch = Some(launch);
        let mut tray = None;
        loop {
            if let Some(value) = opened() {
                if tray.is_some() {
                    // The next lock may prompt again.
                    let _ = file.set_len(0);
                }
                return Some(value);
            }
            if tray.is_none() && file.try_lock_exclusive().is_ok() {
                if prompted_recently(&mut file) {
                    return opened();
                }
                file.write_all(b"1").ok()?;
                tray = Some(launch.take()?().ok()?);
            }
            let failed = tray.as_mut().is_some_and(
                |tray: &mut Child| matches!(tray.try_wait(), Ok(Some(status)) if !status.success()),
            );
            if failed || Instant::now() >= deadline {
                return None;
            }
            on_wait();
            std::thread::sleep(POLL);
        }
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

    #[cfg(target_os = "macos")]
    pub(super) fn from_tray(on_wait: impl FnMut()) -> Option<crate::core::Vault> {
        use crate::core::Vault;
        let dir = Vault::vault_dir();
        if !owner_present(
            &dir,
            &Vault::default_vault_dir(),
            |name| std::env::var_os(name),
            graphic_session,
        ) {
            return None;
        }
        let session = dir.join("session");
        request(
            &dir,
            WAIT,
            // A scan holds the session lock. Open only once a session exists,
            // so this wait stays interruptible.
            || {
                session
                    .exists()
                    .then(|| Vault::open_with_session().ok())
                    .flatten()
            },
            || {
                let tray = launch_tray()?;
                eprintln!("WispKey is locked. Unlock it in the tray to continue.");
                Ok(tray)
            },
            on_wait,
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

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::process::Command;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        const SHORT: Duration = Duration::from_millis(600);

        // A stand-in for `wispkey tray` that exits like the real command does
        // when a tray is already running.
        fn shown() -> std::io::Result<Child> {
            Command::new("true").spawn()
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
            let launches = AtomicUsize::new(0);
            let attempt = || {
                request(
                    dir.path(),
                    SHORT,
                    || None::<()>,
                    || {
                        launches.fetch_add(1, Ordering::SeqCst);
                        shown()
                    },
                    || {},
                )
            };
            assert!(attempt().is_none());
            assert!(attempt().is_none());
            assert_eq!(launches.load(Ordering::SeqCst), 1);
        }

        #[test]
        fn an_unlock_permits_a_prompt_after_the_next_lock() {
            let dir = tempfile::tempdir().unwrap();
            for _ in 0..2 {
                let unlocked = AtomicBool::new(false);
                let opened = request(
                    dir.path(),
                    SHORT,
                    || unlocked.load(Ordering::SeqCst).then_some(()),
                    || {
                        unlocked.store(true, Ordering::SeqCst);
                        shown()
                    },
                    || {},
                );
                assert!(opened.is_some());
                assert!(unlocked.into_inner(), "each lock needs its own prompt");
            }
        }

        #[test]
        fn concurrent_commands_share_one_prompt_and_its_outcome() {
            for unlocks in [true, false] {
                let dir = tempfile::tempdir().unwrap();
                let launches = AtomicUsize::new(0);
                let unlocked = AtomicBool::new(false);
                let start = std::sync::Barrier::new(4);
                std::thread::scope(|scope| {
                    let callers: Vec<_> = (0..4)
                        .map(|_| {
                            scope.spawn(|| {
                                start.wait();
                                request(
                                    dir.path(),
                                    SHORT,
                                    || unlocked.load(Ordering::SeqCst).then_some(()),
                                    || {
                                        launches.fetch_add(1, Ordering::SeqCst);
                                        unlocked.store(unlocks, Ordering::SeqCst);
                                        shown()
                                    },
                                    || {},
                                )
                                .is_some()
                            })
                        })
                        .collect();
                    for caller in callers {
                        assert_eq!(caller.join().unwrap(), unlocks);
                    }
                });
                assert_eq!(launches.into_inner(), 1);
            }
        }

        #[test]
        fn a_tray_that_cannot_start_ends_the_wait() {
            let dir = tempfile::tempdir().unwrap();
            let started = Instant::now();
            let opened = request(
                dir.path(),
                Duration::from_secs(30),
                || None::<()>,
                || Command::new("false").spawn(),
                || {},
            );
            assert!(opened.is_none());
            assert!(started.elapsed() < Duration::from_secs(15));
        }
    }
}
