use super::{Finding, Report, ScanArgs, git, rules::Rules};
use std::{
    fs::File,
    io::Read,
    path::{Component, Path},
};
use zeroize::Zeroizing;

const MAX_FINDINGS: usize = 10_000;
const MAX_RULES_BYTES: u64 = 64 * 1024;

pub(super) struct Source<'a> {
    /// One-based position in the scan input.
    pub index: usize,
    pub named: bool,
    pub commit: Option<&'a str>,
    pub path: &'a [u8],
}

/// Report-safe location. `key` identifies the location and never derives from file content.
struct Place {
    file: Option<usize>,
    path: Option<String>,
    commit: Option<String>,
    key: Vec<u8>,
}

pub(super) struct Scanner {
    rules: Rules,
    pub limit: u64,
    pub report: Report,
    full: bool,
}

pub(super) fn run(args: &ScanArgs) -> Report {
    let mut scanner = Scanner {
        rules: Rules::default(),
        limit: args.max_file_mib * 1024 * 1024,
        report: Report::default(),
        full: false,
    };
    let root = open_root();
    if let Some(path) = &args.rules {
        let rules = root
            .as_ref()
            .and_then(|root| read_file(root, path, MAX_RULES_BYTES).ok())
            .and_then(|text| Rules::parse(&text));
        let Some(rules) = rules else {
            scanner.incomplete("invalid_rules");
            return scanner.report;
        };
        scanner.rules = rules;
    }
    if args.staged {
        git::scan_staged(&mut scanner);
    } else if args.history {
        git::scan_history(&mut scanner, args.max_commits);
    } else if let Some(root) = &root {
        for (index, path) in args.files.iter().enumerate() {
            let name = normalized(path);
            let source = Source {
                index: index + 1,
                named: true,
                commit: None,
                path: &name,
            };
            match read_file(root, path, scanner.limit) {
                Ok(text) => scanner.evaluate(&source, &text),
                Err(reason) => scanner.skip(&source, reason),
            }
        }
    } else {
        scanner.incomplete("unreadable");
    }
    if scanner.full {
        scanner.incomplete("finding_limit");
    }
    scanner.report
}

impl Scanner {
    pub(super) fn evaluate(&mut self, source: &Source, text: &str) {
        self.report.evaluated += 1;
        let place = self.place(source);
        for (index, line) in text.lines().enumerate() {
            for kind in self.rules.kinds(line) {
                self.leak(&place, Some(index + 1), kind);
            }
        }
    }

    pub(super) fn skip(&mut self, source: &Source, reason: &'static str) {
        let place = self.place(source);
        self.report.not_evaluated += 1;
        let id = format!("not_evaluated:{}", opaque_id(&[&place.key]));
        self.push(Finding {
            id,
            kind: "not_evaluated".into(),
            reason: Some(reason),
            file: place.file,
            path: place.path,
            commit: place.commit,
            ..Finding::default()
        });
    }

    /// Records a gap that no single file can represent. The finding limit does not drop it.
    pub(super) fn incomplete(&mut self, reason: &'static str) {
        self.report.not_evaluated += 1;
        self.report.findings.push(Finding {
            id: format!("not_evaluated:{reason}"),
            kind: "not_evaluated".into(),
            reason: Some(reason),
            ..Finding::default()
        });
    }

    fn place(&mut self, source: &Source) -> Place {
        let name = String::from_utf8_lossy(source.path);
        let leaks = self.rules.kinds(&name);
        let commit = source.commit.unwrap_or_default();
        // A name that contains a match must not reach the report, even as a digest.
        let key = if leaks.is_empty() {
            [commit.as_bytes(), b"\0path\0", source.path].concat()
        } else {
            format!("{commit}\0index\0{}", source.index).into_bytes()
        };
        let place = Place {
            file: source.named.then_some(source.index),
            path: (leaks.is_empty() && std::str::from_utf8(source.path).is_ok())
                .then(|| name.into_owned()),
            commit: source.commit.map(str::to_owned),
            key,
        };
        for kind in leaks {
            self.leak(&place, None, kind);
        }
        place
    }

    fn leak(&mut self, place: &Place, line: Option<usize>, kind: std::borrow::Cow<'static, str>) {
        let id = format!(
            "leak:{}",
            opaque_id(&[
                &place.key,
                line.unwrap_or(0).to_string().as_bytes(),
                kind.as_bytes(),
            ])
        );
        // A redacted path has only a position, which can refer to another file next time.
        if place.path.is_some() && self.rules.is_suppressed(&id) {
            self.report.suppressed += 1;
            return;
        }
        self.push(Finding {
            id,
            kind,
            file: place.file,
            path: place.path.clone(),
            commit: place.commit.clone(),
            line,
            ..Finding::default()
        });
    }

    fn push(&mut self, finding: Finding) {
        if self.report.findings.len() < MAX_FINDINGS {
            self.report.findings.push(finding);
        } else {
            self.full = true;
        }
    }
}

fn opaque_id(parts: &[&[u8]]) -> uuid::Uuid {
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    for part in parts {
        hash.update(&(part.len() as u64).to_le_bytes());
        hash.update(part);
    }
    uuid::Uuid::from_slice(&hash.finish().as_ref()[..16]).expect("fixed digest length")
}

/// Matches the form Git reports, so a file keeps one finding ID in both scans.
fn normalized(path: &Path) -> Vec<u8> {
    path.components()
        .filter(|part| *part != Component::CurDir)
        .map(|part| part.as_os_str().as_encoded_bytes())
        .collect::<Vec<_>>()
        .join(&b'/')
}

fn read_file(root: &File, path: &Path, limit: u64) -> Result<Zeroizing<String>, &'static str> {
    let file = open_below(root, path).ok_or("unreadable")?;
    let metadata = file.metadata().map_err(|_| "unreadable")?;
    if !metadata.is_file() {
        return Err("unreadable");
    }
    let mut body = Zeroizing::new(Vec::new());
    file.take(limit + 1)
        .read_to_end(&mut body)
        .map_err(|_| "unreadable")?;
    if body.len() as u64 > limit {
        return Err("too_large");
    }
    if body.contains(&0) {
        return Err("not_text");
    }
    let text = std::str::from_utf8(&body).map_err(|_| "not_text")?;
    Ok(Zeroizing::new(text.to_owned()))
}

#[cfg(unix)]
fn open_root() -> Option<File> {
    File::open(".").ok()
}

/// Opens each component relative to the directory already held open. A parent that
/// changes to a link after the scan starts cannot redirect the read.
#[cfg(unix)]
fn open_below(root: &File, path: &Path) -> Option<File> {
    use std::ffi::CString;
    use std::os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    };

    let mut names = Vec::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::Normal(name) => names.push(CString::new(name.as_bytes()).ok()?),
            _ => return None,
        }
    }
    let last = names.len().checked_sub(1)?;
    let mut opened: Option<File> = None;
    for (index, name) in names.iter().enumerate() {
        let kind = if index == last {
            libc::O_NONBLOCK
        } else {
            libc::O_DIRECTORY
        };
        let parent = opened.as_ref().unwrap_or(root);
        // SAFETY: parent is a live descriptor and name is NUL-terminated.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | kind,
            )
        };
        if fd < 0 {
            return None;
        }
        // SAFETY: successful openat returned a new descriptor, owned only here.
        opened = Some(unsafe { File::from_raw_fd(fd) });
    }
    opened
}

#[cfg(windows)]
fn open_root() -> Option<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(".")
        .ok()
}

/// Rejects existing links, then checks where the opened handle resolves. A parent that
/// changes between those steps cannot supply a file outside the root.
#[cfg(windows)]
fn open_below(root: &File, path: &Path) -> Option<File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    let mut local = std::path::PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => continue,
            Component::Normal(name) if !name.as_encoded_bytes().contains(&b':') => {
                local.push(name);
            }
            _ => return None,
        }
        let metadata = std::fs::symlink_metadata(&local).ok()?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return None;
        }
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&local)
        .ok()?;
    if file.metadata().ok()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return None;
    }
    let mut parent = final_path(root)?;
    if parent.last() != Some(&u16::from(b'\\')) {
        parent.push(u16::from(b'\\'));
    }
    final_path(&file)?.starts_with(&parent).then_some(file)
}

#[cfg(windows)]
fn final_path(file: &File) -> Option<Vec<u16>> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
    let mut buffer = vec![0u16; 32 * 1024];
    // SAFETY: file is a live handle and buffer is writable for the given length.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            0,
        )
    } as usize;
    if length == 0 || length >= buffer.len() {
        return None;
    }
    buffer.truncate(length);
    Some(buffer)
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Exchanges two paths atomically, so a reader never sees either one missing.
    fn exchange(left: &CString, right: &CString) {
        // SAFETY: both paths are live NUL-terminated strings.
        #[cfg(target_os = "macos")]
        let result = unsafe { libc::renamex_np(left.as_ptr(), right.as_ptr(), libc::RENAME_SWAP) };
        // SAFETY: both paths are live NUL-terminated strings.
        #[cfg(target_os = "linux")]
        let result = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                left.as_ptr(),
                libc::AT_FDCWD,
                right.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        };
        assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
    }

    #[test]
    fn swapped_parent_directory_never_leaves_the_root() {
        let fixture = tempfile::tempdir().unwrap();
        let [root, outside] = ["root", "outside"].map(|name| fixture.path().join(name));
        let [parent, link] = ["work", "link"].map(|name| root.join(name));
        for (directory, body) in [(&parent, "inside"), (&outside, "outside")] {
            std::fs::create_dir_all(directory).unwrap();
            std::fs::write(directory.join("file"), body).unwrap();
        }
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let handle = File::open(&root).unwrap();
        let read = || read_file(&handle, Path::new("work/file"), 64).ok();
        assert_eq!(read().unwrap().as_str(), "inside");

        let [parent, link] =
            [parent, link].map(|path| CString::new(path.as_os_str().as_encoded_bytes()).unwrap());
        let done = AtomicBool::new(false);
        let (mut inside, mut outside) = (0, 0);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    exchange(&parent, &link);
                }
            });
            for _ in 0..20_000 {
                match read().as_deref().map(String::as_str) {
                    Some("inside") => inside += 1,
                    Some(_) => outside += 1,
                    None => {}
                }
            }
            done.store(true, Ordering::Relaxed);
        });
        assert_eq!(outside, 0);
        assert!(inside > 0 && inside < 20_000, "the race did not run");
    }
}
