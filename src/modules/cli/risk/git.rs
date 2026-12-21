use super::scan::{Scanner, Source};
use std::{
    io::{BufRead, BufReader, Read, Write},
    process::{ChildStdout, Command, Stdio},
};
use zeroize::Zeroizing;

const MAX_BLOBS: usize = 200_000;
const MAX_LISTING_BYTES: u64 = 256 * 1024 * 1024;
const MAX_CONTENT_BYTES: u64 = 1024 * 1024 * 1024;

/// Git exports these to hooks to select the repository and the index being committed.
const REPOSITORY_ENV: [&str; 6] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
];

const RAW: [&str; 5] = [
    "--raw",
    "-z",
    "--no-abbrev",
    "--no-renames",
    "--no-relative",
];

struct Change {
    commit: Option<usize>,
    path: Vec<u8>,
    /// Absent for an unmerged index entry.
    blob: Option<String>,
}

pub(super) fn scan_staged(scanner: &mut Scanner) {
    let mut command = git(&["diff", "--cached", "--no-ext-diff", "--no-textconv"]);
    command.args(RAW);
    scan_changes(scanner, command, &[], &[]);
}

pub(super) fn scan_history(scanner: &mut Scanner, max_commits: u32) {
    let shallow = git(&["rev-parse", "--is-shallow-repository"]).output();
    match shallow {
        Ok(output) if output.status.success() => {
            if output.stdout.trim_ascii() != b"false" {
                scanner.incomplete("shallow_history");
            }
        }
        _ => return scanner.incomplete("git_unavailable"),
    }
    let count = format!("--max-count={}", u64::from(max_commits) + 1);
    let listed = git(&[
        "rev-list",
        "--parents",
        "--all",
        "--date-order",
        "--reverse",
        &count,
    ])
    .output();
    let Some(listed) = listed.ok().filter(|output| output.status.success()) else {
        return scanner.incomplete("git_read_failed");
    };
    let Ok(listed) = String::from_utf8(listed.stdout) else {
        return scanner.incomplete("git_read_failed");
    };
    let mut rows: Vec<_> = listed.lines().collect();
    let limited = rows.len() > max_commits as usize;
    if limited {
        rows.remove(0);
        scanner.incomplete("commit_limit");
    }
    if rows.is_empty() {
        return;
    }
    let commits: Vec<_> = rows
        .iter()
        .map(|row| row.split(' ').next().unwrap())
        .collect();
    let mut command = git(&["diff-tree", "--stdin", "-r", "--root", "-c"]);
    command.args(RAW);
    if !limited {
        return scan_changes(scanner, command, &commits, &lines(&commits));
    }
    let selected: std::collections::HashSet<_> = commits.iter().copied().collect();
    // Compare only with parents whose content is in this scan. Git accepts
    // explicit parents on stdin. With none, it would use the real parents,
    // so mark those commits as roots for this child process only.
    let mut input = String::new();
    let mut roots = String::new();
    for (row, commit) in rows.iter().zip(&commits) {
        input.push_str(commit);
        let mut has_parent = false;
        for parent in row.split(' ').skip(1).filter(|p| selected.contains(p)) {
            input.push(' ');
            input.push_str(parent);
            has_parent = true;
        }
        input.push('\n');
        if !has_parent {
            roots.push_str(commit);
            roots.push('\n');
        }
    }
    let Ok(mut boundary) = tempfile::NamedTempFile::new() else {
        return scanner.incomplete("git_read_failed");
    };
    if boundary.write_all(roots.as_bytes()).is_err() {
        return scanner.incomplete("git_read_failed");
    }
    command.env("GIT_SHALLOW_FILE", boundary.path());
    scan_changes(scanner, command, &commits, input.as_bytes());
}

/// Runs Git as a local reader: no hooks, helpers, replacement objects, index writes or fetches.
fn git(args: &[&str]) -> Command {
    let mut command = Command::new("git");
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if name.starts_with("GIT_") && !REPOSITORY_ENV.contains(&name.as_ref()) {
            command.env_remove(key);
        }
    }
    command
        .args(["-c", "core.fsmonitor=false"])
        .args(args)
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env(
            "GIT_GRAFT_FILE",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    command
}

/// Feeds `input` while `read` consumes the output. Returns `None` if either side fails.
fn stream<T>(
    mut command: Command,
    input: &[u8],
    read: impl FnOnce(&mut BufReader<ChildStdout>) -> Option<T>,
) -> Option<T> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    let mut stdout = BufReader::new(child.stdout.take()?);
    std::thread::scope(|scope| {
        // A failed write means Git stopped; its exit status or short output reports that.
        scope.spawn(move || {
            let _ = stdin.write_all(input);
        });
        let result = read(&mut stdout);
        if result.is_none() {
            let _ = child.kill();
        }
        drop(stdout);
        let status = child.wait().ok()?;
        result.filter(|_| status.success())
    })
}

fn scan_changes(scanner: &mut Scanner, command: Command, commits: &[&str], input: &[u8]) {
    let Some((changes, truncated)) = stream(command, input, |output| list_changes(output, commits))
    else {
        return scanner.incomplete("git_read_failed");
    };
    if truncated {
        scanner.incomplete("blob_limit");
    }
    let source = |index: usize| {
        let change: &Change = &changes[index];
        Source {
            index: index + 1,
            named: false,
            commit: change.commit.map(|commit| commits[commit]),
            path: &change.path,
        }
    };
    let mut present = Vec::new();
    for (index, change) in changes.iter().enumerate() {
        match &change.blob {
            Some(blob) => present.push((index, blob.as_str())),
            None => scanner.skip(&source(index), "unmerged"),
        }
    }
    if present.is_empty() {
        return;
    }
    let blobs: Vec<&str> = present.iter().map(|(_, blob)| *blob).collect();
    let sizes = stream(
        git(&["cat-file", "--batch-check"]),
        &lines(&blobs),
        |output| blobs.iter().map(|blob| header(output, blob)).collect(),
    );
    let Some(sizes): Option<Vec<Option<u64>>> = sizes else {
        return scanner.incomplete("git_read_failed");
    };
    let mut total = 0;
    let mut wanted = Vec::new();
    for ((index, blob), size) in present.into_iter().zip(sizes) {
        match size {
            None => scanner.skip(&source(index), "missing_object"),
            Some(size) if size > scanner.limit => scanner.skip(&source(index), "too_large"),
            Some(size) => {
                total += size;
                if total > MAX_CONTENT_BYTES {
                    scanner.incomplete("content_limit");
                    break;
                }
                wanted.push((index, blob));
            }
        }
    }
    if wanted.is_empty() {
        return;
    }
    let blobs: Vec<&str> = wanted.iter().map(|(_, blob)| *blob).collect();
    let limit = scanner.limit;
    let read = stream(git(&["cat-file", "--batch"]), &lines(&blobs), |output| {
        for (index, blob) in &wanted {
            let size = header(output, blob)?.filter(|size| *size <= limit)?;
            let mut body = Zeroizing::new(vec![0; usize::try_from(size).ok()? + 1]);
            output.read_exact(&mut body).ok()?;
            if body.pop() != Some(b'\n') {
                return None;
            }
            scanner.evaluate(&source(*index), &text(&body));
        }
        Some(())
    });
    if read.is_none() {
        scanner.incomplete("git_read_failed");
    }
}

fn lines(ids: &[&str]) -> Vec<u8> {
    let mut input = ids.join("\n").into_bytes();
    input.push(b'\n');
    input
}

/// Parses raw NUL-delimited entries, with a commit ID before each group in history.
/// The flag is true when a bound stopped the listing.
fn list_changes(
    output: &mut BufReader<ChildStdout>,
    commits: &[&str],
) -> Option<(Vec<Change>, bool)> {
    let positions: std::collections::HashMap<&str, usize> = commits
        .iter()
        .enumerate()
        .map(|(index, commit)| (*commit, index))
        .collect();
    let mut output = output.take(MAX_LISTING_BYTES);
    let mut changes: Vec<Change> = Vec::new();
    let mut truncated = false;
    let mut commit = None;
    while let Some(entry) = field(&mut output)? {
        let entry = String::from_utf8(entry).ok()?;
        if !entry.starts_with(':') {
            commit = Some(*positions.get(entry.as_str())?);
            continue;
        }
        let path = field(&mut output)??;
        // Raw diffs have one colon per parent, then all modes, all object
        // IDs (parents first, result last) and a status for each parent.
        let parents = entry.bytes().take_while(|b| *b == b':').count();
        let parts: Vec<_> = entry[parents..].split(' ').collect();
        if parts.len() != 2 * (parents + 1) + 1 {
            return None;
        }
        let mode = parts[parents];
        let old = &parts[parents + 1..=2 * parents];
        let blob = parts[2 * parents + 1];
        let status = parts[2 * parents + 2];
        // Preserve staged unmerged entries, which can have zero IDs on both sides.
        if mode == "160000" || status.contains('D') || (commit.is_some() && old.contains(&blob)) {
            continue;
        }
        let blob = (status != "U").then(|| blob.to_owned());
        if changes.len() == MAX_BLOBS {
            truncated = true;
            continue;
        }
        changes.push(Change { commit, path, blob });
    }
    Some((changes, truncated))
}

/// `Some(None)` is a clean end. A partial field, including one cut by the listing bound, fails.
fn field(output: &mut impl BufRead) -> Option<Option<Vec<u8>>> {
    let mut value = Vec::new();
    output.read_until(0, &mut value).ok()?;
    match value.pop() {
        None => Some(None),
        Some(0) => Some(Some(value)),
        Some(_) => None,
    }
}

/// Reads one `cat-file` header. `Some(None)` means the requested blob is not present locally.
fn header(output: &mut BufReader<ChildStdout>, blob: &str) -> Option<Option<u64>> {
    let mut line = String::new();
    output.take(256).read_line(&mut line).ok()?;
    let rest = line.strip_suffix('\n')?.strip_prefix(blob)?;
    if rest == " missing" {
        return Some(None);
    }
    rest.strip_prefix(" blob ")?.parse().ok().map(Some)
}

/// Detectors are ASCII-oriented, so other bytes in Git content do not prevent a check.
fn text(body: &[u8]) -> Zeroizing<String> {
    let unit = match body {
        [0xff, 0xfe, ..] => u16::from_le_bytes,
        [0xfe, 0xff, ..] => u16::from_be_bytes,
        _ => return Zeroizing::new(String::from_utf8_lossy(body).into_owned()),
    };
    let units = body[2..]
        .chunks_exact(2)
        .map(|pair| unit([pair[0], pair[1]]));
    Zeroizing::new(
        char::decode_utf16(units)
            .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect(),
    )
}
