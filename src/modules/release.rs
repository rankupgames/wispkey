//! The only release source WispKey accepts: attested GitHub release archives.
//! Callers choose a version. Repository, workflow, hosts and file names are fixed here.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use ring::digest::{Context, SHA256};
use serde_json::Value;

pub use crate::core::relay::{lowercase_hex, stable_version};

const REPO: &str = "rankupgames/wispkey";
const WORKFLOW: &str = "rankupgames/wispkey/.github/workflows/release.yml";
const MAX_BUNDLE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Clone)]
pub struct Release {
    pub version: String,
    pub commit: String,
    pub archive: String,
    pub bytes: u64,
    tag: String,
    digest: String,
}

/// Runs a helper without a console window, input or error output.
pub fn quiet(mut command: Command) -> Command {
    command.stdin(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    command
}

pub fn host_program(name: &str) -> Option<PathBuf> {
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

/// Verifies that the release workflow of this repository built the file from `commit`.
pub fn attest(path: &Path, commit: &str) -> Result<(), &'static str> {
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
    if quiet(command).status().is_ok_and(|status| status.success()) {
        return Ok(());
    }
    Err("Could not verify the release attestation. Check GitHub CLI sign-in and try again.")
}

pub fn http() -> Result<reqwest::Client, &'static str> {
    reqwest::Client::builder()
        .user_agent(concat!("WispKey/", env!("CARGO_PKG_VERSION")))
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

pub async fn api(client: &reqwest::Client, route: &str) -> Result<Value, &'static str> {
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

fn release_asset<'a>(release: &'a Value, name: &str) -> Option<(&'a str, u64)> {
    let asset = release["assets"]
        .as_array()?
        .iter()
        .find(|asset| asset["name"] == name)?;
    let digest = asset["digest"].as_str()?.strip_prefix("sha256:")?;
    let bytes = asset["size"].as_u64()?;
    (lowercase_hex(digest, 64) && bytes > 0 && bytes <= MAX_BUNDLE_BYTES).then_some((digest, bytes))
}

/// Binds one archive of a published release to its digest, size and source commit.
pub async fn resolve(
    client: &reqwest::Client,
    release: &Value,
    version: &str,
    archive: &str,
) -> Result<Release, &'static str> {
    let tag = release["tag_name"]
        .as_str()
        .filter(|tag| {
            tag.strip_prefix("desktop-v")
                .or_else(|| tag.strip_prefix('v'))
                == Some(version)
        })
        .ok_or("Invalid release metadata")?;
    let (digest, bytes) =
        release_asset(release, archive).ok_or("Missing release archive or digest")?;
    let commit = api(client, &format!("commits/{tag}")).await?;
    let commit = commit["sha"]
        .as_str()
        .filter(|sha| lowercase_hex(sha, 40))
        .ok_or("Invalid release commit")?;
    Ok(Release {
        version: version.to_owned(),
        commit: commit.to_owned(),
        archive: archive.to_owned(),
        bytes,
        tag: tag.to_owned(),
        digest: digest.to_owned(),
    })
}

pub async fn download(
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
        .map_err(|_| "Could not download the release archive")?;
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

pub fn checksum(path: &Path, release: &Release) -> io::Result<bool> {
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
    Ok(digest == release.digest)
}

/// The two archives that the release workflow attests for a platform.
fn candidates(version: &str, platform: &str) -> [(String, String); 2] {
    let extension = if platform.contains("windows") {
        "zip"
    } else {
        "tar.gz"
    };
    [
        (
            format!("desktop-v{version}"),
            format!("wispkey-with-tray-{platform}.{extension}"),
        ),
        (
            format!("v{version}"),
            format!("wispkey-{platform}.{extension}"),
        ),
    ]
}

/// True only for a published stable release that lists the approved digest.
fn approved(entry: &Value, tag: &str, archive: &str, sha256: &str) -> bool {
    entry["tag_name"] == tag
        && entry["draft"] == false
        && entry["prerelease"] == false
        && release_asset(entry, archive).is_some_and(|(digest, _)| digest == sha256)
}

/// Downloads the approved archive to a private temporary folder, verifies its
/// digest and publisher attestation, then removes it. It installs nothing.
pub(crate) async fn verify_update(
    version: &str,
    platform: &str,
    sha256: &str,
) -> Result<(), &'static str> {
    let client = http()?;
    let mut found = None;
    for (tag, archive) in candidates(version, platform) {
        let Ok(entry) = api(&client, &format!("releases/tags/{tag}")).await else {
            continue;
        };
        if approved(&entry, &tag, &archive, sha256) {
            found = Some(resolve(&client, &entry, version, &archive).await?);
            break;
        }
    }
    let release = found.ok_or("No published release has the approved digest")?;
    let staging = tempfile::tempdir().map_err(|_| "Could not stage the download")?;
    let path = staging.path().join(&release.archive);
    download(&release, &path, |_| {}).await?;
    tokio::task::spawn_blocking(move || {
        let _staging = staging;
        if !checksum(&path, &release).unwrap_or(false) {
            return Err("Update checksum verification failed");
        }
        attest(&path, &release.commit)
    })
    .await
    .map_err(|_| "Could not verify the update")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[cfg(target_os = "macos")]
    #[test]
    fn login_path_includes_macports_after_explicit_directories() {
        let mut dirs =
            mac_program_dirs(std::env::split_paths(std::ffi::OsStr::new("/usr/bin:/bin")));
        assert_eq!(dirs.next().unwrap(), Path::new("/usr/bin"));
        assert!(dirs.any(|dir| dir.join("gh") == Path::new("/opt/local/bin/gh")));
    }

    #[test]
    fn rejects_missing_unverifiable_or_oversized_assets() {
        let asset = |digest: String, size| json!({"assets":[{"name":"desktop.zip","size":size,"digest":digest}]});
        let valid = format!("sha256:{}", "d".repeat(64));
        assert!(release_asset(&asset(valid.clone(), 5), "desktop.zip").is_some());
        assert!(release_asset(&asset(valid, MAX_BUNDLE_BYTES + 1), "desktop.zip").is_none());
        assert!(release_asset(&asset("sha256:a".to_owned(), 5), "desktop.zip").is_none());
    }

    #[test]
    fn only_the_approved_digest_of_a_published_release_is_accepted() {
        let [(tag, archive), (cli_tag, cli_archive)] =
            candidates("0.8.17", "x86_64-pc-windows-msvc");
        assert_eq!(
            (tag.as_str(), archive.as_str()),
            (
                "desktop-v0.8.17",
                "wispkey-with-tray-x86_64-pc-windows-msvc.zip"
            )
        );
        assert_eq!(
            (cli_tag.as_str(), cli_archive.as_str()),
            ("v0.8.17", "wispkey-x86_64-pc-windows-msvc.zip")
        );
        let digest = "d".repeat(64);
        let entry = json!({"tag_name":tag,"draft":false,"prerelease":false,
            "assets":[{"name":archive,"size":5,"digest":format!("sha256:{digest}")}]});
        assert!(approved(&entry, &tag, &archive, &digest));
        assert!(!approved(&entry, &tag, &archive, &"e".repeat(64)));
        assert!(!approved(&entry, &cli_tag, &archive, &digest));
        for field in ["draft", "prerelease"] {
            let mut hidden = entry.clone();
            hidden[field] = json!(true);
            assert!(!approved(&hidden, &tag, &archive, &digest), "{field}");
        }
    }

    #[test]
    fn checksum_rejects_changed_bytes_and_sizes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("archive");
        std::fs::write(&path, b"synthetic").unwrap();
        let mut release = Release {
            version: "0.8.17".into(),
            commit: "c".repeat(40),
            archive: "archive".into(),
            bytes: 9,
            tag: "v0.8.17".into(),
            digest: ring::digest::digest(&SHA256, b"synthetic")
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        };
        assert!(checksum(&path, &release).unwrap());
        std::fs::write(&path, b"Synthetic").unwrap();
        assert!(!checksum(&path, &release).unwrap());
        release.bytes = 8;
        assert!(!checksum(&path, &release).unwrap());
    }
}
