//! An isolated synthetic vault and process helpers for the CLI test targets.

use std::env;
use std::io::Write;
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;

pub const PASSWORD: &str = "synthetic-wispkey-vault-password";
pub const SECRET: &str = "synthetic-api-value";

pub struct VaultFixture {
    pub directory: TempDir,
}

impl VaultFixture {
    pub fn new() -> Self {
        Self {
            directory: tempfile::tempdir().expect("isolated vault"),
        }
    }

    pub fn process(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_wispkey"));
        self.isolate(&mut command);
        command
    }

    /// Points a command and its descendants at this fixture only. Removes every
    /// inherited or preset WispKey variable first.
    pub fn isolate(&self, command: &mut Command) {
        let preset: Vec<_> = command.get_envs().map(|(key, _)| key.to_owned()).collect();
        for key in env::vars_os().map(|(key, _)| key).chain(preset) {
            if key
                .to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("WISPKEY_")
            {
                command.env_remove(key);
            }
        }
        command
            .current_dir(self.directory.path())
            .env("WISPKEY_VAULT_PATH", self.directory.path().join("vault"))
            .env("WISPKEY_PROTECTOR", "file");
    }

    pub fn command(&self, args: &[&str], input: &[u8]) -> Output {
        let mut command = self.process();
        if matches!(args.first(), Some(&"init" | &"unlock")) {
            command.env("WISPKEY_PASSWORD", PASSWORD);
        }
        let mut child = command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start WispKey from the test build");
        child
            .stdin
            .take()
            .expect("child stdin")
            .write_all(input)
            .expect("write fixture input");
        child.wait_with_output().expect("WispKey result")
    }

    pub fn cli(&self, args: &[&str], input: &[u8]) -> Output {
        let output = self.command(args, input);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }
}

#[cfg(unix)]
#[track_caller]
pub fn wait_for_pid(path: &std::path::Path) -> i32 {
    let started = std::time::Instant::now();
    loop {
        if let Some(pid) = std::fs::read_to_string(path)
            .ok()
            .and_then(|text| text.trim().parse::<i32>().ok())
        {
            return pid;
        }
        assert!(started.elapsed().as_secs() < 20, "child start");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[cfg(unix)]
#[track_caller]
pub fn wait_for_exit(wrapper: &mut std::process::Child, child: i32) -> std::process::ExitStatus {
    let stopped = std::time::Instant::now();
    loop {
        if let Some(status) = wrapper.try_wait().expect("exec state") {
            return status;
        }
        if stopped.elapsed().as_secs() > 20 {
            let _ = wrapper.kill();
            let _ = unsafe { libc::kill(child, libc::SIGKILL) };
            panic!("exec did not stop");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Gives `command` the default action for the signals these tests send, unblocked.
/// A test runner can start the tests with some ignored or blocked, and the
/// wrapper rightly keeps that for its child.
#[cfg(unix)]
pub fn default_signals(command: &mut Command) {
    use std::os::unix::process::CommandExt;

    const SENT: [libc::c_int; 4] = [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP];
    unsafe {
        command.pre_exec(|| {
            let mut sent = std::mem::zeroed();
            libc::sigemptyset(&mut sent);
            for signal in SENT {
                libc::sigaddset(&mut sent, signal);
                if libc::signal(signal, libc::SIG_DFL) == libc::SIG_ERR {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if libc::sigprocmask(libc::SIG_UNBLOCK, &sent, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}
