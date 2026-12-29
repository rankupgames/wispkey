//! The renderer can check, download, or install the native updater's candidate.
//! Release URLs, file paths and program arguments never come from the webview.

mod install;

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fs2::FileExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use wispkey::release::{
    self, Release, attest, checksum, host_program, lowercase_hex, quiet, stable_version,
};

use crate::owner_client::failure;

const CURRENT: &str = env!("CARGO_PKG_VERSION");
const CHECK_INTERVAL: Duration = Duration::from_secs(30 * 60);
const INSTALL_ARG: &str = "--apply-desktop-update";
const RESULT_ENV: &str = "WISPKEY_DESKTOP_UPDATE_RESULT";

const CLI: &str = if cfg!(windows) {
    "wispkey.exe"
} else {
    "wispkey"
};
const TRAY: &str = if cfg!(windows) {
    "wispkey-tray.exe"
} else {
    "wispkey-tray"
};
const FILES: [&str; 5] = [CLI, TRAY, "VERSION", "README.md", "LICENSE"];

/// Reports how an update restarted this tray. Development builds never update,
/// so they ignore a value inherited from an installed tray.
pub(super) fn restart_result() -> Option<String> {
    if wispkey::IS_DEV {
        return None;
    }
    std::env::var(RESULT_ENV).ok()
}

enum Phase {
    Idle,
    Checking,
    Available(Release),
    Downloading(Release, u64),
    Verifying(Release),
    Ready(Prepared),
    Failed(Release, &'static str),
    Installing(String),
}

struct State {
    phase: Phase,
    checked: Option<Instant>,
    note: Option<&'static str>,
}

struct Prepared {
    release: Release,
    staging: TempDir,
    install: PathBuf,
}

pub(super) struct Updater {
    state: Arc<Mutex<State>>,
    handoff: Option<File>,
}

impl Default for Updater {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                phase: Phase::Idle,
                checked: None,
                note: match restart_result().as_deref() {
                    Some("installed") => {
                        Some("Update installed. Reconnect WispKey in any open T3 sessions.")
                    }
                    Some("failed") => {
                        Some("Installation failed. The previous release was restarted.")
                    }
                    _ => None,
                },
            })),
            handoff: None,
        }
    }
}

impl Updater {
    pub(super) fn status(&self) -> Value {
        let mut state = self.state.lock().unwrap();
        if matches!(state.phase, Phase::Idle | Phase::Available(_))
            && state
                .checked
                .is_none_or(|checked| checked.elapsed() >= CHECK_INTERVAL)
            && platform_archive().is_some()
            && managed_install().is_some()
        {
            state.checked = Some(Instant::now());
            state.phase = Phase::Checking;
            let state = Arc::clone(&self.state);
            std::thread::spawn(move || {
                let release = find_release().ok().flatten();
                state.lock().unwrap().phase = release.map_or(Phase::Idle, Phase::Available);
            });
        }
        // The renderer keeps the restart notice until the next navigation.
        let notice = state.note.take();
        let (phase, version, error) = match &state.phase {
            Phase::Idle | Phase::Checking => ("current", None, None),
            Phase::Available(r) => ("available", Some(&r.version), None),
            Phase::Downloading(r, _) => ("downloading", Some(&r.version), None),
            Phase::Verifying(r) => ("verifying", Some(&r.version), None),
            Phase::Ready(p) => ("ready", Some(&p.release.version), None),
            Phase::Failed(r, error) => ("failed", Some(&r.version), Some(*error)),
            Phase::Installing(version) => ("installing", Some(version), None),
        };
        let progress = match &state.phase {
            Phase::Downloading(release, bytes) => Some((*bytes * 100 / release.bytes) as u8),
            _ => None,
        };
        json!({"ok":true,"result":{"phase":phase,"version":version,"error":error,"notice":notice,"progress":progress,
            "installFailed":restart_result().as_deref() == Some("failed") && notice.is_some()}})
    }

    pub(super) fn download(&self) -> Value {
        let mut state = self.state.lock().unwrap();
        let release = match &state.phase {
            Phase::Available(release) | Phase::Failed(release, _) => release.clone(),
            _ => return failure("update_unavailable", "An update is not ready to download"),
        };
        state.note = None;
        state.phase = Phase::Downloading(release.clone(), 0);
        let shared = self.state.clone();
        std::thread::spawn(move || {
            let prepared = prepare(
                &release,
                |bytes| {
                    if let Phase::Downloading(_, downloaded) = &mut shared.lock().unwrap().phase {
                        *downloaded = bytes;
                    }
                },
                || shared.lock().unwrap().phase = Phase::Verifying(release.clone()),
            );
            shared.lock().unwrap().phase = match prepared {
                Ok(prepared) => Phase::Ready(prepared),
                Err(error) => Phase::Failed(release, error),
            };
        });
        json!({"ok":true,"result":{"started":true}})
    }

    pub(super) fn install(&mut self) -> Value {
        let mut state = self.state.lock().unwrap();
        let Phase::Ready(prepared) = &state.phase else {
            return failure("update_unavailable", "Verify the update before installing");
        };
        match install::launch(prepared) {
            Ok(lock) => {
                let Phase::Ready(prepared) = std::mem::replace(&mut state.phase, Phase::Idle)
                else {
                    unreachable!()
                };
                state.phase = Phase::Installing(prepared.release.version);
                let _ = prepared.staging.keep();
                self.handoff = Some(lock);
                json!({"ok":true,"result":{"started":true}})
            }
            Err(_) => failure(
                "update_install",
                "Could not start the installer. Try again.",
            ),
        }
    }

    pub(super) fn restarting(&self) -> bool {
        self.handoff.is_some()
    }
}

fn newest_release<'a>(list: &'a Value, current: &str) -> Option<&'a Value> {
    let current = stable_version(current)?;
    list.as_array()?
        .iter()
        .filter(|entry| entry["draft"] == false && entry["prerelease"] == false)
        .filter_map(|entry| {
            let tag = entry["tag_name"].as_str()?;
            let version = stable_version(tag.strip_prefix("desktop-v")?)?;
            (version > current).then_some((version, entry))
        })
        .max_by_key(|(version, _)| *version)
        .map(|(_, entry)| entry)
}

fn platform_archive() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Some("wispkey-with-tray-aarch64-apple-darwin.tar.gz"),
        ("macos", "x86_64") => Some("wispkey-with-tray-x86_64-apple-darwin.tar.gz"),
        ("windows", "x86_64") => Some("wispkey-with-tray-x86_64-pc-windows-msvc.zip"),
        _ => None,
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, &'static str> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "Could not start the release client")
}

fn find_release() -> Result<Option<Release>, &'static str> {
    runtime()?.block_on(async {
        let archive =
            platform_archive().ok_or("Desktop updates are unavailable on this platform")?;
        let client = release::http()?;
        let list = release::api(&client, "releases?per_page=100").await?;
        let Some(release) = newest_release(&list, CURRENT) else {
            return Ok(None);
        };
        let version = release["tag_name"]
            .as_str()
            .and_then(|tag| tag.strip_prefix("desktop-v"))
            .ok_or("Invalid release metadata")?;
        release::resolve(&client, release, version, archive)
            .await
            .map(Some)
    })
}

fn manifest(path: &Path) -> Option<(String, String)> {
    let content = fs::read_to_string(path.join("VERSION")).ok()?;
    let mut lines = content.lines();
    if lines.next()? != "name: wispkey" {
        return None;
    }
    let version = lines.next()?.strip_prefix("version: ")?;
    let commit = lines.next()?.strip_prefix("commit: ")?;
    stable_version(version)?;
    lowercase_hex(commit, 40).then_some((version.to_owned(), commit.to_owned()))
}

fn exact_bundle(path: &Path) -> bool {
    let Ok(entries) = fs::read_dir(path) else {
        return false;
    };
    let Ok(entries) = entries.collect::<io::Result<Vec<_>>>() else {
        return false;
    };
    entries.len() == FILES.len()
        && entries.iter().all(|entry| {
            entry.file_type().is_ok_and(|kind| kind.is_file())
                && FILES.iter().any(|name| entry.file_name() == *name)
        })
}

/// Every check, download and install requires a managed release directory.
fn managed_install() -> Option<PathBuf> {
    if wispkey::IS_DEV {
        return None;
    }
    let executable = std::env::current_exe().ok()?.canonicalize().ok()?;
    let install = executable.parent()?;
    if !executable.ends_with(TRAY) || manifest(install)?.0 != CURRENT || !exact_bundle(install) {
        return None;
    }
    Some(install.to_owned())
}

fn prepare(
    release: &Release,
    on_bytes: impl Fn(u64),
    on_verify: impl FnOnce(),
) -> Result<Prepared, &'static str> {
    let install = managed_install().ok_or("This installation does not support in-place updates")?;
    if host_program("gh").is_none() {
        return Err("Install GitHub CLI and sign in to verify updates.");
    }
    let staging = tempfile::Builder::new()
        .prefix(".wispkey-update-")
        .tempdir_in(install.parent().ok_or("Invalid install location")?)
        .map_err(|_| "The install folder is inaccessible")?;
    let archive = staging.path().join(&release.archive);
    runtime()?.block_on(release::download(release, &archive, on_bytes))?;
    on_verify();
    if !checksum(&archive, release).unwrap_or(false) {
        return Err("Update checksum verification failed");
    }
    attest(&archive, &release.commit)?;
    Ok(Prepared {
        release: release.clone(),
        staging,
        install,
    })
}

fn stage_bundle(
    archive: &Path,
    bundle: &Path,
    version: &str,
    commit: &str,
) -> Result<(), &'static str> {
    extract(archive, bundle).map_err(|_| "Could not extract the verified bundle")?;
    if manifest(bundle) != Some((version.to_owned(), commit.to_owned())) {
        return Err("The archive version or commit does not match the release");
    }
    let mut command = Command::new(bundle.join(CLI));
    command.arg("--version").env_remove("WISPKEY_PASSWORD");
    let expected = format!("wispkey {version}");
    if !quiet(command).output().is_ok_and(|output| {
        output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == expected
    }) {
        return Err("The packaged executable version does not match the release");
    }
    Ok(())
}

fn extract(archive: &Path, bundle: &Path) -> io::Result<()> {
    let tar = if cfg!(target_os = "macos") {
        PathBuf::from("/usr/bin/tar")
    } else {
        let root = std::env::var_os("SystemRoot")
            .ok_or_else(|| io::Error::other("Windows system path unavailable"))?;
        PathBuf::from(root).join("System32").join("tar.exe")
    };
    let mut command = Command::new(&tar);
    command.arg("-tf").arg(archive);
    let members = quiet(command).output()?;
    let listing = String::from_utf8_lossy(&members.stdout);
    let mut names: Vec<_> = listing.lines().collect();
    names.sort_unstable();
    let mut expected = FILES;
    expected.sort_unstable();
    if !members.status.success() || names != expected {
        return Err(io::Error::other("unexpected archive contents"));
    }
    for name in FILES {
        // Stream only known members to fresh files. The extractor never writes paths.
        let mut command = Command::new(&tar);
        command
            .arg("-xOf")
            .arg(archive)
            .arg(name)
            .stdout(Stdio::from(File::create(bundle.join(name))?));
        if !quiet(command).status()?.success() {
            return Err(io::Error::other("missing bundle member"));
        }
        #[cfg(unix)]
        if name == CLI || name == TRAY {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(bundle.join(name), fs::Permissions::from_mode(0o755))?;
        }
    }
    Ok(())
}

pub(super) fn run_helper() -> Option<i32> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(INSTALL_ARG.as_ref()) {
        return None;
    }
    if wispkey::IS_DEV {
        eprintln!("WispKey Dev cannot install desktop updates");
        return Some(1);
    }
    let result = match (args.next(), args.next(), args.next(), args.next()) {
        (Some(path), Some(version), Some(commit), None) => {
            match (version.to_str(), commit.to_str()) {
                (Some(version), Some(commit)) => install::apply(Path::new(&path), version, commit),
                _ => Err(io::Error::other("invalid installer arguments")),
            }
        }
        _ => Err(io::Error::other("invalid installer arguments")),
    };
    Some(match result {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("WispKey update: {error}");
            1
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_highest_newer_stable_desktop_version_only() {
        let release =
            |tag, draft, prerelease| json!({"tag_name":tag,"draft":draft,"prerelease":prerelease});
        let list = json!([
            release("v90.2.0", false, false),
            release("desktop-v0.9.1-rc.1", false, true),
            release("desktop-v0.8.2", false, false),
            release("desktop-v0.8.3", false, false),
            release("desktop-v0.08.40", false, false),
            release("desktop-v0.12.0", true, false),
            release("desktop-v0.11.0", false, true),
            release("desktop-v0.10.0", false, false)
        ]);
        assert_eq!(
            newest_release(&list, "0.8.2").unwrap()["tag_name"],
            "desktop-v0.10.0"
        );
        assert_eq!(newest_release(&list, "0.10.0"), None);
    }
}
