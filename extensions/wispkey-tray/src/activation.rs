//! Lets a local command show the running tray instead of adding a second icon.
//! A connection carries no data. The private vault directory limits it to the
//! owner, and the tray applies its normal unlock rules.

use std::fs::{self, File};
use std::io;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use fs2::FileExt;

pub(super) struct Instance {
    lock: File,
    socket: PathBuf,
}

/// Returns `None` when a running tray keeps the only icon. `unlock` asks that
/// tray to show the unlock. A normal launch is not `single` and keeps its icon:
/// an update starts the new tray before the old one exits.
pub(super) fn claim(vault_dir: &Path, single: bool, unlock: bool) -> io::Result<Option<Instance>> {
    let instance = Instance {
        lock: fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(vault_dir.join("tray.lock"))?,
        socket: vault_dir.join("tray.sock"),
    };
    if instance.lock.try_lock_exclusive().is_ok() || !single {
        return Ok(Some(instance));
    }
    if !unlock {
        return Ok(None);
    }
    // The running tray can hold the lock just before its socket is ready.
    let mut attempts = 0;
    loop {
        match UnixStream::connect(&instance.socket) {
            Ok(_) => return Ok(None),
            Err(error) if attempts == 20 => return Err(error),
            Err(_) => attempts += 1,
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

impl Instance {
    /// Waits for any earlier tray to exit, then reports requests until `show`
    /// returns false.
    pub(super) fn listen(self, show: impl Fn() -> bool) -> io::Result<()> {
        self.lock.lock_exclusive()?;
        match fs::remove_file(&self.socket) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        for request in UnixListener::bind(&self.socket)?.incoming() {
            request?;
            if !show() {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn an_unlock_request_reaches_the_running_tray_without_a_second_instance() {
        let dir = tempfile::tempdir().unwrap();
        // A socket left by a crashed tray must not block the next one.
        drop(UnixListener::bind(dir.path().join("tray.sock")).unwrap());
        let running = claim(dir.path(), true, true).unwrap().unwrap();
        let (sender, shown) = mpsc::channel();
        std::thread::spawn(move || running.listen(|| sender.send(()).is_ok()));

        assert!(claim(dir.path(), true, true).unwrap().is_none());
        shown.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(claim(dir.path(), false, false).unwrap().is_some());
        // A login start with an unlocked vault adds no icon and shows nothing.
        assert!(claim(dir.path(), true, false).unwrap().is_none());
        assert!(shown.try_recv().is_err());
    }
}
