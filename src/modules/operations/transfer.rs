//! Named SFTP transfers. All paths and content digests come from the owner's
//! private catalog. Requesters cannot supply paths or receive file bytes.
use super::{catalog, credential_set, identity, ssh::SshOutcome};
use russh_sftp::{
    client::{SftpSession, error::Error},
    protocol::{FileAttributes, OpenFlags, StatusCode},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::watch,
    time::Instant,
};
use zeroize::Zeroizing;

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Direction {
    Upload,
    Download,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    direction: Direction,
    remote_root: String,
    pub overwrite: bool,
    pub files: Vec<Entry>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    path: String,
    size: u64,
    sha256: String,
}

impl Manifest {
    pub fn upload(&self) -> bool {
        self.direction == Direction::Upload
    }
    pub fn remote_path(&self, file: &Entry) -> String {
        format!("{}/{}", self.remote_root, file.path)
    }
    pub fn description(&self, operation: &str) -> String {
        format!(
            "{} {} files, ssh-files/{operation}, remote {}, overwrite {}, manifest {}",
            if self.upload() { "upload" } else { "download" },
            self.files.len(),
            self.remote_root,
            self.overwrite,
            credential_set::sha256_hex(&serde_json::to_vec(self).expect("transfer metadata"))
        )
    }
    pub fn validate(&self) -> Result<(), &'static str> {
        if !catalog::valid_file_path(&self.remote_root) || !(1..=256).contains(&self.files.len()) {
            return Err("invalid transfer root or file count");
        }
        let mut paths = HashSet::new();
        for file in &self.files {
            if !catalog::valid_windows_path(&format!("C:/{}", file.path))
                || !catalog::valid_file_path(&self.remote_path(file))
                || !paths.insert(file.path.to_ascii_lowercase())
                || !credential_set::valid_sha256(&file.sha256)
                || file.size > 64 * 1024 * 1024
            {
                return Err("invalid transfer entry");
            }
        }
        if paths.iter().any(|path| {
            path.match_indices('/')
                .any(|(end, _)| paths.contains(&path[..end]))
        }) {
            return Err("transfer path is both file and directory");
        }
        Ok(())
    }
    pub async fn run(
        &self,
        sftp: &SftpSession,
        base: &Path,
        deadline: Instant,
        cancel: &mut watch::Receiver<bool>,
    ) -> SshOutcome {
        if self.validate().is_err() {
            return SshOutcome::FailedChild;
        }
        let mut batch = Batch::default();
        let signal = cancel.clone();
        let result = tokio::select! {
            biased;
            _ = cancel.changed() => Err(()),
            _ = tokio::time::sleep_until(deadline) => Err(()),
            result = self.deliver(sftp,base,&mut batch,deadline,&signal) => result,
        };
        if result.is_ok() {
            return SshOutcome::Succeeded;
        }
        // Cancellation must not cancel cleanup itself. An unanswered mutation
        // cannot be reported as a clean refusal.
        let clean = tokio::time::timeout(Duration::from_secs(3), batch.cleanup(sftp)).await;
        if batch.uncertain || !matches!(clean, Ok(true)) {
            SshOutcome::OutcomeUnknown
        } else if *signal.borrow() {
            SshOutcome::Canceled
        } else if Instant::now() >= deadline {
            SshOutcome::TimedOut
        } else {
            SshOutcome::FailedChild
        }
    }

    async fn deliver(
        &self,
        sftp: &SftpSession,
        base: &Path,
        batch: &mut Batch,
        deadline: Instant,
        signal: &watch::Receiver<bool>,
    ) -> Result<(), ()> {
        identity::reject_linked_components(base).map_err(|_| ())?;
        if !base.is_dir() {
            return Err(());
        }
        let active = || {
            if *signal.borrow() || Instant::now() >= deadline {
                Err(())
            } else {
                Ok(())
            }
        };
        for file in &self.files {
            active()?;
            let local = base.join(&file.path);
            let remote = self.remote_path(file);
            let (destination, data) = if self.upload() {
                identity::reject_linked_components(&local).map_err(|_| ())?;
                if !local.is_file() {
                    return Err(());
                }
                let source = tokio::fs::File::open(&local).await.map_err(|_| ())?;
                (Destination::Remote(remote), file.read(source).await?)
            } else {
                check_remote_parents(sftp, &remote).await?;
                if !destination_exists(sftp, &remote).await? {
                    return Err(());
                }
                (
                    Destination::Local(local),
                    file.read(sftp.open(remote.as_str()).await.map_err(|_| ())?)
                        .await?,
                )
            };
            active()?;
            batch
                .parents(sftp, base, &self.remote_root, &file.path, self.upload())
                .await?;
            let replace = destination.exists(sftp).await?;
            if replace && (!self.overwrite || batch.staged.iter().any(|f| f.replace)) {
                return Err(());
            }
            let temporary = destination.temporary();
            match &temporary {
                Destination::Remote(path) => {
                    let mut attrs = FileAttributes::empty();
                    attrs.permissions = Some(0o600);
                    batch.uncertain = true;
                    let mut output = sftp
                        .open_with_flags_and_attributes(
                            path.as_str(),
                            OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE,
                            attrs,
                        )
                        .await
                        .map_err(|_| ())?;
                    batch.uncertain = false;
                    batch.staged.push(Staged {
                        temporary: temporary.clone(),
                        destination,
                        replace,
                    });
                    output.write_all(&data).await.map_err(|_| ())?;
                    output.close().await.map_err(|_| ())?;
                    drop(data);
                    file.read(sftp.open(path.as_str()).await.map_err(|_| ())?)
                        .await?;
                }
                Destination::Local(path) => {
                    if !crate::secure_files::create_private_in_existing_directory(path, &data)
                        .map_err(|_| ())?
                    {
                        return Err(());
                    }
                    batch.staged.push(Staged {
                        temporary: temporary.clone(),
                        destination,
                        replace,
                    });
                    fs::OpenOptions::new()
                        .write(true)
                        .open(path)
                        .and_then(|f| f.sync_all())
                        .map_err(|_| ())?;
                }
            }
        }
        batch.publish(sftp, active).await
    }
}

#[derive(Clone)]
enum Destination {
    Local(PathBuf),
    Remote(String),
}
impl Destination {
    fn temporary(&self) -> Self {
        let suffix = format!(".wk-{}", uuid::Uuid::new_v4());
        match self {
            Self::Local(p) => Self::Local(p.with_file_name(suffix)),
            Self::Remote(p) => {
                Self::Remote(format!("{}/{}", p.rsplit_once('/').unwrap().0, suffix))
            }
        }
    }
    async fn exists(&self, sftp: &SftpSession) -> Result<bool, ()> {
        match self {
            Self::Local(p) => {
                identity::reject_linked_components(p.parent().ok_or(())?).map_err(|_| ())?;
                match fs::symlink_metadata(p) {
                    Ok(meta) if meta.is_file() => {
                        identity::reject_linked_components(p).map_err(|_| ())?;
                        Ok(true)
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
                    _ => Err(()),
                }
            }
            Self::Remote(p) => {
                check_remote_parents(sftp, p).await?;
                destination_exists(sftp, p).await
            }
        }
    }
}

struct Staged {
    temporary: Destination,
    destination: Destination,
    replace: bool,
}
#[derive(Default)]
struct Batch {
    staged: Vec<Staged>,
    published: Vec<Destination>,
    directories: Vec<Destination>,
    uncertain: bool,
}

impl Batch {
    async fn publish(
        &mut self,
        sftp: &SftpSession,
        active: impl Fn() -> Result<(), ()>,
    ) -> Result<(), ()> {
        // Publish new names first. The only irreversible replacement must be last.
        self.staged.sort_by_key(|file| !file.replace);
        while let Some(file) = self.staged.last() {
            if file.destination.exists(sftp).await? != file.replace {
                return Err(());
            }
            active()?;
            self.uncertain = true;
            match (&file.temporary, &file.destination) {
                (Destination::Remote(from), Destination::Remote(to)) => {
                    if file.replace {
                        if !sftp
                            .posix_rename(from.as_str(), to.as_str())
                            .await
                            .map_err(|_| ())?
                        {
                            return Err(());
                        }
                    } else {
                        sftp.rename(from.as_str(), to.as_str())
                            .await
                            .map_err(|_| ())?;
                    }
                }
                (Destination::Local(from), Destination::Local(to)) => {
                    if file.replace {
                        fs::rename(from, to).map_err(|_| ())?;
                    } else {
                        fs::hard_link(from, to).map_err(|_| ())?;
                        self.published.push(file.destination.clone());
                        fs::remove_file(from).map_err(|_| ())?;
                    }
                }
                _ => unreachable!("temporary file is beside its destination"),
            }
            if !file.replace && matches!(file.destination, Destination::Remote(_)) {
                self.published.push(file.destination.clone());
            }
            self.staged.pop();
            self.uncertain = false;
        }
        Ok(())
    }

    async fn parents(
        &mut self,
        sftp: &SftpSession,
        base: &Path,
        root: &str,
        relative: &str,
        upload: bool,
    ) -> Result<(), ()> {
        if upload {
            check_remote_parents(sftp, &format!("{root}/")).await?;
        }
        for (end, _) in relative.match_indices('/') {
            let parent = &relative[..end];
            if upload {
                let path = format!("{root}/{parent}");
                match sftp.symlink_metadata(path.as_str()).await {
                    Ok(attrs) if attrs.file_type().is_dir() => continue,
                    Err(Error::Status(status)) if status.status_code == StatusCode::NoSuchFile => {}
                    _ => return Err(()),
                }
                self.uncertain = true;
                sftp.create_dir(path.as_str()).await.map_err(|_| ())?;
                self.uncertain = false;
                self.directories.push(Destination::Remote(path));
            } else {
                let path = base.join(parent);
                match fs::symlink_metadata(&path) {
                    Ok(metadata) if metadata.is_dir() => {
                        identity::reject_linked_components(&path).map_err(|_| ())?
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        fs::create_dir(&path).map_err(|_| ())?;
                        self.directories.push(Destination::Local(path.clone()));
                        crate::secure_files::ensure_private_directory(&path).map_err(|_| ())?;
                    }
                    _ => return Err(()),
                }
            }
        }
        Ok(())
    }

    async fn cleanup(&self, sftp: &SftpSession) -> bool {
        let mut ok = true;
        for path in self
            .staged
            .iter()
            .map(|f| &f.temporary)
            .chain(self.published.iter().rev())
        {
            ok &= match path {
                Destination::Local(p) => {
                    identity::reject_linked_components(p).is_ok() && fs::remove_file(p).is_ok()
                }
                Destination::Remote(p) => {
                    check_remote_parents(sftp, p).await.is_ok()
                        && sftp.remove_file(p.as_str()).await.is_ok()
                }
            };
        }
        for path in self.directories.iter().rev() {
            ok &= match path {
                Destination::Local(p) => {
                    identity::reject_linked_components(p).is_ok() && fs::remove_dir(p).is_ok()
                }
                Destination::Remote(p) => {
                    check_remote_parents(sftp, p).await.is_ok()
                        && sftp.remove_dir(p.as_str()).await.is_ok()
                }
            };
        }
        ok
    }
}

impl Entry {
    async fn read(
        &self,
        input: impl tokio::io::AsyncRead + Unpin,
    ) -> Result<Zeroizing<Vec<u8>>, ()> {
        let mut data = Zeroizing::new(Vec::new());
        input
            .take(self.size + 1)
            .read_to_end(&mut data)
            .await
            .map_err(|_| ())?;
        if data.len() as u64 != self.size || credential_set::sha256_hex(&data) != self.sha256 {
            return Err(());
        }
        Ok(data)
    }
}

async fn check_remote_parents(sftp: &SftpSession, path: &str) -> Result<(), ()> {
    for (end, _) in path.match_indices('/') {
        if end == 0 || (end == 2 && path.as_bytes()[1] == b':') {
            continue;
        }
        if !sftp
            .symlink_metadata(&path[..end])
            .await
            .map_err(|_| ())?
            .file_type()
            .is_dir()
        {
            return Err(());
        }
    }
    Ok(())
}

async fn destination_exists(sftp: &SftpSession, path: &str) -> Result<bool, ()> {
    match sftp.symlink_metadata(path).await {
        Ok(attrs) if attrs.file_type().is_file() => Ok(true),
        Err(Error::Status(status)) if status.status_code == StatusCode::NoSuchFile => Ok(false),
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str) -> Entry {
        Entry {
            path: path.into(),
            size: 3,
            sha256: credential_set::sha256_hex(b"abc"),
        }
    }

    #[test]
    fn manifest_rejects_ambiguous_or_unbounded_entries() {
        let mut plan = Manifest {
            direction: Direction::Upload,
            remote_root: "/work/output".into(),
            overwrite: false,
            files: vec![entry("sub/file")],
        };
        assert!(plan.validate().is_ok());
        for path in [
            "../escape",
            "sub/../file",
            "/absolute",
            "C:/file",
            "sub/NUL",
            "sub/file:stream",
            "sub//file",
            "sub\\file",
            "",
        ] {
            plan.files = vec![entry(path)];
            assert!(plan.validate().is_err(), "{path}");
        }
        plan.files = vec![entry("A"), entry("a/child")];
        assert!(plan.validate().is_err());
        plan.files = vec![entry("A"), entry("a")];
        assert!(plan.validate().is_err());
        plan.files = vec![entry("file")];
        plan.files[0].size = 64 * 1024 * 1024 + 1;
        assert!(plan.validate().is_err());
        plan.files.clear();
        assert!(plan.validate().is_err());
    }

    #[tokio::test]
    async fn content_must_match_both_length_and_digest() {
        let file = entry("file");
        for input in ["ab", "abcx", "abd"] {
            assert!(file.read(input.as_bytes()).await.is_err());
        }
        assert!(file.read(&b"abc"[..]).await.is_ok());
    }

    #[tokio::test]
    #[ignore = "requires WISPKEY_TEST_SFTP_SERVER pointing to a local OpenSSH sftp-server"]
    async fn synthetic_sftp_cleanup() {
        let directory = tempfile::tempdir().unwrap();
        let base = directory.path().canonicalize().unwrap();
        let remote = base.join("remote");
        let local = base.join("local");
        fs::create_dir(&remote).unwrap();
        fs::create_dir(&local).unwrap();
        let server = std::env::var_os("WISPKEY_TEST_SFTP_SERVER").unwrap();
        let root = remote.to_str().unwrap().trim_start_matches(r"\\?\");
        // An explicitly selected Linux executable uses WSL's path mapping.
        // A native server failure never switches to a different server.
        #[cfg(windows)]
        let (mut command, root) = if server.to_str().unwrap().starts_with('/') {
            let system = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap());
            let wsl = || {
                let mut c = tokio::process::Command::new(system.join("System32/wsl.exe"));
                c.env_clear().env("SystemRoot", &system).arg("--exec");
                c
            };
            let mapped = wsl().args(["wslpath", "-u", root]).output().await.unwrap();
            assert!(mapped.status.success());
            let mut c = wsl();
            c.arg(server);
            (
                c,
                String::from_utf8(mapped.stdout).unwrap().trim().to_owned(),
            )
        } else {
            let mut c = tokio::process::Command::new(server);
            // Win32 OpenSSH requires ProgramData before it reads the SFTP handshake.
            c.env_clear().env("ProgramData", directory.path());
            (c, root.replace('\\', "/"))
        };
        #[cfg(not(windows))]
        let (mut command, root) = {
            let mut c = tokio::process::Command::new(server);
            c.env_clear();
            (c, root.to_owned())
        };
        let mut child = command
            .current_dir(&remote)
            .kill_on_drop(true)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let stream = tokio::io::join(child.stdout.take().unwrap(), child.stdin.take().unwrap());
        let sftp = SftpSession::new(stream).await.unwrap();
        let mut plan = Manifest {
            direction: Direction::Upload,
            remote_root: root,
            overwrite: false,
            files: vec![entry("a"), entry("dir/b")],
        };
        fs::create_dir(local.join("dir")).unwrap();
        for path in ["a", "dir/b"] {
            fs::write(local.join(path), b"abc").unwrap();
        }
        let (stop, mut cancel) = watch::channel(false);
        let deadline = || Instant::now() + Duration::from_secs(20);
        assert_eq!(
            plan.run(&sftp, &local, Instant::now(), &mut cancel).await,
            SshOutcome::TimedOut
        );
        assert_eq!(
            plan.run(&sftp, &local, deadline(), &mut cancel).await,
            SshOutcome::Succeeded
        );
        for path in ["a", "dir/b"] {
            assert_eq!(fs::read(remote.join(path)).unwrap(), b"abc");
            fs::remove_file(local.join(path)).unwrap();
        }
        fs::remove_dir(local.join("dir")).unwrap();
        plan.direction = Direction::Download;
        let interrupt = async {
            loop {
                if fs::read_dir(&local)
                    .unwrap()
                    .any(|f| f.unwrap().file_name().to_string_lossy().starts_with(".wk-"))
                {
                    stop.send(true).unwrap();
                    break;
                }
                tokio::task::yield_now().await;
            }
        };
        let (outcome, ()) = tokio::time::timeout(Duration::from_secs(25), async {
            tokio::join!(plan.run(&sftp, &local, deadline(), &mut cancel), interrupt)
        })
        .await
        .unwrap();
        assert_eq!(outcome, SshOutcome::Canceled);
        assert_eq!(fs::read_dir(&local).unwrap().count(), 0);
        let (_stop, mut cancel) = watch::channel(false);
        assert_eq!(
            plan.run(&sftp, &local, deadline(), &mut cancel).await,
            SshOutcome::Succeeded
        );
        for path in ["a", "dir/b"] {
            assert_eq!(fs::read(local.join(path)).unwrap(), b"abc");
        }
        plan.overwrite = true;
        fs::write(local.join("a"), b"old").unwrap();
        assert_eq!(
            plan.run(&sftp, &local, deadline(), &mut cancel).await,
            SshOutcome::FailedChild
        );
        assert_eq!(fs::read(local.join("a")).unwrap(), b"old");
        sftp.close().await.unwrap();
        let _ = child.kill().await;
    }
}
