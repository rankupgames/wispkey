//! The renderer can check, download, or install the native updater's candidate.
//! Release URLs, file paths and program arguments never come from the webview.

mod install;

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fs2::FileExt;
use ring::digest::{Context, SHA256};
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::owner_client::failure;

const REPO: &str = "rankupgames/wispkey";
const WORKFLOW: &str = "rankupgames/wispkey/.github/workflows/release.yml";
const CURRENT: &str = env!("CARGO_PKG_VERSION");
const CHECK_INTERVAL: Duration = Duration::from_secs(30 * 60);
const MAX_BUNDLE_BYTES: u64 = 128 * 1024 * 1024;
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

#[derive(Clone)]
struct Release {
    version: String,
    tag: String,
    commit: String,
    archive: &'static str,
    digest: String,
    bytes: u64,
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

fn attest(path: &Path, commit: &str) -> Result<(), &'static str> {
    let mut command =
        Command::new(host_program("gh").ok_or("Install GitHub CLI to verify updates")?);
    command
        .args(["attestation", "verify"])
        .arg(path)
        .args([
            "--repo",
            REPO,
            "--signer-workflow",
            WORKFLOW,
            "--source-digest",
            commit,
            "--deny-self-hosted-runners",
        ])
        .env("GH_PROMPT_DISABLED", "1")
        .stdout(Stdio::null());
    if install::quiet(command)
        .status()
        .is_ok_and(|status| status.success())
    {
        return Ok(());
    }
    Err("Could not verify the release attestation. Check GitHub CLI sign-in and try again.")
}

fn host_program(name: &str) -> Option<PathBuf> {
    let executable = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    let path = std::env::var_os("PATH").unwrap_or_default();
    let dirs = std::env::split_paths(&path);
    #[cfg(target_os = "macos")]
    let dirs = mac_program_dirs(dirs);
    dirs.filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(&executable))
        .find(|path| path.is_file())
}

// A login agent does not load the owner's shell profile.
#[cfg(target_os = "macos")]
fn mac_program_dirs(dirs: impl Iterator<Item = PathBuf>) -> impl Iterator<Item = PathBuf> {
    dirs.chain(["/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin"].map(PathBuf::from))
}

fn stable_version(version: &str) -> Option<[u32; 3]> {
    let mut parts = version.split('.');
    let result = [
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ];
    if parts.next().is_none() && version == format!("{}.{}.{}", result[0], result[1], result[2]) {
        Some(result)
    } else {
        None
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

fn release_asset<'a>(release: &'a Value, name: &str) -> Option<(&'a str, u64)> {
    let asset = release["assets"]
        .as_array()?
        .iter()
        .find(|asset| asset["name"] == name)?;
    let digest = asset["digest"].as_str()?.strip_prefix("sha256:")?;
    let bytes = asset["size"].as_u64()?;
    (valid_hex(digest, 64) && bytes > 0 && bytes <= MAX_BUNDLE_BYTES).then_some((digest, bytes))
}

fn valid_hex(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn http() -> Result<reqwest::Client, &'static str> {
    reqwest::Client::builder()
        .user_agent(concat!("WispKey-Desktop/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .timeout(Duration::from_secs(120))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            let hosts = [
                "api.github.com",
                "github.com",
                "release-assets.githubusercontent.com",
            ];
            if attempt.previous().len() < 4
                && attempt.url().scheme() == "https"
                && attempt
                    .url()
                    .host_str()
                    .is_some_and(|host| hosts.contains(&host))
            {
                attempt.follow()
            } else {
                attempt.error("unexpected release redirect")
            }
        }))
        .build()
        .map_err(|_| "Could not start the release client")
}

fn runtime() -> Result<tokio::runtime::Runtime, &'static str> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "Could not start the release client")
}

async fn api(client: &reqwest::Client, route: &str) -> Result<Value, &'static str> {
    client
        .get(format!("https://api.github.com/repos/{REPO}/{route}"))
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|_| "Could not read GitHub release metadata")?
        .json()
        .await
        .map_err(|_| "Invalid release metadata")
}

fn find_release() -> Result<Option<Release>, &'static str> {
    runtime()?.block_on(async {
        let archive =
            platform_archive().ok_or("Desktop updates are unavailable on this platform")?;
        let client = http()?;
        let list = api(&client, "releases?per_page=100").await?;
        let Some(release) = newest_release(&list, CURRENT) else {
            return Ok(None);
        };
        let tag = release["tag_name"].as_str().unwrap();
        let (digest, bytes) =
            release_asset(release, archive).ok_or("Missing desktop archive or digest")?;
        let commit = api(&client, &format!("commits/{tag}")).await?;
        let commit = commit["sha"]
            .as_str()
            .filter(|sha| valid_hex(sha, 40))
            .ok_or("Invalid release commit")?;
        Ok(Some(Release {
            version: tag.strip_prefix("desktop-v").unwrap().to_owned(),
            tag: tag.to_owned(),
            commit: commit.to_owned(),
            archive,
            digest: digest.to_owned(),
            bytes,
        }))
    })
}

async fn download_archive(
    release: &Release,
    path: &Path,
    on_bytes: impl Fn(u64),
) -> Result<(), &'static str> {
    let url = format!(
        "https://github.com/{REPO}/releases/download/{}/{}",
        release.tag, release.archive
    );
    let mut response = http()?
        .get(url)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|_| "Could not download the desktop bundle")?;
    if response
        .content_length()
        .is_some_and(|len| len != release.bytes)
    {
        return Err("The download size does not match the release");
    }
    let mut output = File::create_new(path).map_err(|_| "Could not stage the download")?;
    let mut downloaded = 0u64;
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "The download was interrupted")?
    {
        downloaded += chunk.len() as u64;
        if downloaded > release.bytes {
            return Err("The download size does not match the release");
        }
        output
            .write_all(&chunk)
            .map_err(|_| "Could not write the download")?;
        on_bytes(downloaded);
    }
    if downloaded != release.bytes {
        return Err("The download size does not match the release");
    }
    Ok(())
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
    valid_hex(commit, 40).then_some((version.to_owned(), commit.to_owned()))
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

fn checksum(path: &Path, release: &Release) -> io::Result<bool> {
    let mut archive = File::open(path)?;
    if archive.metadata()?.len() != release.bytes {
        return Ok(false);
    }
    let mut hash = Context::new(&SHA256);
    let mut buffer = [0; 64 * 1024];
    let mut remaining = release.bytes;
    while remaining > 0 {
        let count = archive.read(&mut buffer)?;
        if count == 0 || count as u64 > remaining {
            return Ok(false);
        }
        hash.update(&buffer[..count]);
        remaining -= count as u64;
    }
    let digest: String = hash
        .finish()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(digest.eq_ignore_ascii_case(&release.digest))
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
    let archive = staging.path().join(release.archive);
    runtime()?.block_on(download_archive(release, &archive, on_bytes))?;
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
    if !install::quiet(command).output().is_ok_and(|output| {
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
    let members = install::quiet(command).output()?;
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
        if !install::quiet(command).status()?.success() {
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

    #[cfg(target_os = "macos")]
    #[test]
    fn login_path_includes_macports_after_explicit_directories() {
        let mut dirs =
            mac_program_dirs(std::env::split_paths(std::ffi::OsStr::new("/usr/bin:/bin")));
        assert_eq!(dirs.next().unwrap(), Path::new("/usr/bin"));
        assert!(dirs.any(|dir| dir.join("gh") == Path::new("/opt/local/bin/gh")));
    }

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

    #[test]
    fn rejects_missing_unverifiable_or_oversized_desktop_assets() {
        let asset = |digest: String, size| json!({"assets":[{"name":"desktop.zip","size":size,"digest":digest}]});
        let valid = format!("sha256:{}", "d".repeat(64));
        assert!(release_asset(&asset(valid.clone(), 5), "desktop.zip").is_some());
        assert!(release_asset(&asset(valid, MAX_BUNDLE_BYTES + 1), "desktop.zip").is_none());
        assert!(release_asset(&asset("sha256:a".to_owned(), 5), "desktop.zip").is_none());
    }
}
