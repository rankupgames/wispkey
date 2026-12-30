//! One icon per user and build identity, independent of the selected vault.
//! Only an unlock request for the same vault can reach the macOS window.

use fs2::FileExt;
use std::fs::File;
use std::io;
use std::path::Path;

pub(super) fn claim() -> io::Result<Option<File>> {
    let home = std::env::home_dir()
        .filter(|path| path.is_absolute())
        .ok_or_else(|| io::Error::other("cannot locate the user's home directory"))?;
    claim_in(&home, wispkey::IS_DEV)
}

fn claim_in(home: &Path, dev: bool) -> io::Result<Option<File>> {
    let name = if dev {
        ".wispkey-dev-tray.lock"
    } else {
        ".wispkey-tray.lock"
    };
    // Keep the file in place. Removing it would allow a racing process to lock
    // a different inode while the first tray is still running.
    let lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(home.join(name))?;
    match lock.try_lock_exclusive() {
        Ok(()) => Ok(Some(lock)),
        Err(error) if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "macos")]
pub(super) fn request_unlock(vault: &Path) -> io::Result<()> {
    use std::os::unix::net::UnixStream;
    let socket = vault.join("tray.sock");
    // A second launch can arrive before the first tray binds its socket.
    let mut retries = 20;
    loop {
        match UnixStream::connect(&socket) {
            Ok(_) => return Ok(()),
            Err(error) if retries == 0 => return Err(error),
            Err(_) => retries -= 1,
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

#[cfg(target_os = "macos")]
pub(super) fn listen(vault: &Path, show: impl Fn() -> bool) -> io::Result<()> {
    use std::os::unix::net::UnixListener;
    let socket = vault.join("tray.sock");
    match std::fs::remove_file(&socket) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    for request in UnixListener::bind(socket)?.incoming() {
        request?;
        if !show() {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_build_keeps_one_slot_until_exit() {
        let home = tempfile::tempdir().unwrap();
        let prod = claim_in(home.path(), false).unwrap().unwrap();
        let dev = claim_in(home.path(), true).unwrap().unwrap();
        for identity in [false, true] {
            assert!(claim_in(home.path(), identity).unwrap().is_none());
        }
        drop(prod);
        let _next_prod = claim_in(home.path(), false).unwrap().unwrap();
        assert!(claim_in(home.path(), true).unwrap().is_none());
        drop(dev);
        assert!(claim_in(home.path(), true).unwrap().is_some());
    }

    #[test]
    fn simultaneous_launches_have_one_winner() {
        let home = tempfile::tempdir().unwrap();
        let ready = std::sync::Barrier::new(2);
        let launch = || {
            ready.wait();
            claim_in(home.path(), true).unwrap()
        };
        std::thread::scope(|scope| {
            let contender = scope.spawn(launch);
            let first = launch();
            let second = contender.join().unwrap();
            assert_ne!(first.is_some(), second.is_some());
        });
    }

    #[test]
    fn a_failed_lock_open_is_not_a_running_tray() {
        let home = tempfile::tempdir().unwrap();
        assert!(claim_in(&home.path().join("missing"), true).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn unlock_reaches_the_same_vault_and_listener_exit_does_not_release_the_slot() {
        let home = tempfile::tempdir().unwrap();
        let vault = tempfile::tempdir().unwrap();
        let _running = claim_in(home.path(), true).unwrap().unwrap();
        drop(std::os::unix::net::UnixListener::bind(vault.path().join("tray.sock")).unwrap());
        std::thread::scope(|scope| {
            let listener = scope.spawn(|| listen(vault.path(), || false));
            request_unlock(vault.path()).unwrap();
            listener.join().unwrap().unwrap();
        });
        assert!(claim_in(home.path(), true).unwrap().is_none());
    }
}
