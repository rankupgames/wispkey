//! Offline `risk scan` checks against synthetic files and repositories.

#[path = "common/vault.rs"]
#[allow(dead_code)]
mod vault;

use std::path::Path;
use std::process::{Command, Output};

use serde_json::{Value, json};

use vault::VaultFixture;

struct Fixture(VaultFixture);

impl Fixture {
    fn new() -> Self {
        Self(VaultFixture::new())
    }

    fn repository() -> Self {
        let fixture = Self::new();
        fixture.git(&["init", "-q", "-b", "main"]);
        fixture
    }

    fn root(&self) -> &Path {
        self.0.directory.path()
    }

    fn write(&self, name: &str, body: impl AsRef<[u8]>) {
        let path = self.root().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }

    /// Keeps the developer's Git configuration and any enclosing hook out of the fixture.
    fn isolate(&self, command: &mut Command) {
        self.0.isolate(command);
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("GIT_") {
                command.env_remove(key);
            }
        }
        command
            .env("HOME", self.root())
            .env("XDG_CONFIG_HOME", self.root())
            .env("GIT_CONFIG_NOSYSTEM", "1");
    }

    fn try_git(&self, args: &[&str]) -> Output {
        let mut command = Command::new("git");
        self.isolate(&mut command);
        command
            .args(["-c", "user.name=Fixture"])
            .args(["-c", "user.email=fixture@example.test"])
            .args(["-c", "commit.gpgsign=false"])
            .args(["-c", "protocol.file.allow=always"])
            .args(args)
            .output()
            .unwrap()
    }

    fn git(&self, args: &[&str]) -> String {
        let output = self.try_git(args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    fn commit(&self, message: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", message]);
        self.git(&["rev-parse", "HEAD"])
    }

    fn scan_in(&self, directory: &Path, args: &[&str], code: i32) -> Value {
        let mut command = self.0.process();
        self.isolate(&mut command);
        let output = command
            .current_dir(directory)
            .args(["risk", "scan"])
            .args(args)
            .output()
            .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(code), "{args:?}: {text}");
        assert!(output.stderr.is_empty());
        assert!(!text.contains(&canary()), "{args:?} exposed the fixture");
        serde_json::from_str(&text).unwrap()
    }

    fn scan(&self, args: &[&str], code: i32) -> Value {
        self.scan_in(self.root(), args, code)
    }
}

/// Assembled at run time so this source never contains a matching literal.
fn canary() -> String {
    format!("ghp_{}", "Z".repeat(36))
}

fn findings(report: &Value) -> &Vec<Value> {
    report["report"]["findings"].as_array().unwrap()
}

fn reasons(report: &Value) -> Vec<&str> {
    findings(report)
        .iter()
        .filter_map(|finding| finding["reason"].as_str())
        .collect()
}

#[test]
fn supported_patterns_are_found_and_benign_text_is_not() {
    let fixture = Fixture::new();
    let long = "a1".repeat(24);
    let leaks = [
        format!("sk-{long}"),
        canary(),
        format!("ghs_{}", "Y".repeat(36)),
        format!("AKIA{}", "Q".repeat(16)),
        format!("xoxb-{}-", "1".repeat(12)),
        format!("sk_{}_{long}", "test"),
        format!("Bearer {long}"),
        format!("X-API-Key: {long}"),
    ];
    let benign = format!(
        "ordinary text\nBearer wk_{long}\nX-API-Key: wk_{long}\nsk-short\nghp_short\nAKIA_NAME\n"
    );
    fixture.write("leaks.txt", leaks.join("\n"));
    fixture.write("benign.txt", benign);
    let report = fixture.scan(&["leaks.txt", "benign.txt"], 1);
    let found = findings(&report);
    let lines: Vec<u64> = found.iter().map(|f| f["line"].as_u64().unwrap()).collect();
    assert_eq!(lines, (1..=leaks.len() as u64).collect::<Vec<_>>());
    assert!(found.iter().all(|finding| finding["file"] == 1));
    for leak in &leaks {
        assert!(!report.to_string().contains(leak.as_str()));
    }
    fixture.scan(&["benign.txt"], 0);
}

#[test]
fn rules_add_detectors_and_suppress_only_the_named_finding() {
    let fixture = Fixture::new();
    fixture.write("app.txt", "token=itk_12345678\ntoken=wk_fixture_12345678\n");
    fixture.scan(&["app.txt"], 0);
    let detector = "[[detector]]\nid = \"internal\"\npattern = 'token=\\S+'\n";
    fixture.write("rules.toml", detector);
    let args = ["--rules", "rules.toml", "app.txt"];
    let report = fixture.scan(&args, 1);
    assert_eq!(findings(&report).len(), 1);
    assert_eq!(findings(&report)[0]["kind"], "custom:internal");
    assert!(!report.to_string().contains("itk_"));

    let id = findings(&report)[0]["id"].as_str().unwrap();
    let suppress = format!("{detector}[[suppress]]\nid = \"{id}\"\nreason = \"fixture\"\n");
    fixture.write("rules.toml", &suppress);
    let clean = fixture.scan(&args, 0);
    assert_eq!(clean["report"]["suppressed"], 1);
    fixture.write("app.txt", "token=itk_12345678\ntoken=itk_87654321\n");
    assert_eq!(findings(&fixture.scan(&args, 1))[0]["line"], 2);

    for invalid in [
        "[[detector]]\nid = \"internal\"\npattern = 'itk_private('\n".to_owned(),
        "[[detector]]\nid = \"internal\"\npattern = 'x*'\n".to_owned(),
        "[[detector]]\nid = \"itk_private\"\npattern = 'x'\n".to_owned(),
        format!("{detector}{detector}"),
        format!("[[suppress]]\nid = \"{id}\"\nreason = \" \"\n"),
        "[[suppress]]\nid = \"not_evaluated:x\"\nreason = \"fixture\"\n".to_owned(),
        "[[ignored]]\nid = \"x\"\n".to_owned(),
    ] {
        fixture.write("rules.toml", &invalid);
        let report = fixture.scan(&args, 2);
        assert_eq!(reasons(&report), ["invalid_rules"], "{invalid}");
        assert!(!report.to_string().contains("itk_"));
    }
}

#[test]
fn file_bounds_make_the_result_incomplete() {
    let fixture = Fixture::new();
    fixture.write("large.txt", vec![b'a'; 1024 * 1024 + 1]);
    fixture.write("binary.bin", b"text\0text");
    fixture.write("inner/ok.txt", "text");
    let report = fixture.scan(&["large.txt", "binary.bin", "missing.txt"], 2);
    assert_eq!(reasons(&report), ["too_large", "not_text", "unreadable"]);
    fixture.scan(&["--max-file-mib", "2", "large.txt"], 0);
    let inner = fixture.root().join("inner");
    let report = fixture.scan_in(&inner, &["../large.txt", "ok.txt"], 2);
    assert_eq!(reasons(&report), ["unreadable"]);
    let absolute = inner.join("ok.txt");
    fixture.scan(&[absolute.to_str().unwrap()], 2);

    fixture.write("many.txt", format!("{}\n", canary()).repeat(10_001));
    let capped = fixture.0.command(&["risk", "scan", "many.txt"], b"");
    assert_eq!(capped.status.code(), Some(2));
    assert!(capped.stdout.is_empty());
    let error = String::from_utf8(capped.stderr).unwrap();
    assert!(error.contains("--full-output"));
    assert_eq!(error.matches("Recovery:").count(), 1);

    let report = fixture.scan(&["--full-output", "many.txt"], 2);
    assert_eq!(findings(&report).len(), 10_001);
    assert_eq!(reasons(&report), ["finding_limit"]);
}

#[cfg(unix)]
#[test]
fn linked_parents_and_special_files_are_rejected() {
    let fixture = Fixture::new();
    fixture.write("outside/leak.txt", canary());
    fixture.write("root/ok.txt", "text");
    let root = fixture.root().join("root");
    std::os::unix::fs::symlink("../outside", root.join("linked")).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(root.join("pipe"))
            .status()
            .unwrap()
            .success()
    );
    let report = fixture.scan_in(&root, &["linked/leak.txt", "pipe", "ok.txt"], 2);
    assert_eq!(report["report"]["evaluated"], 1);
    assert_eq!(reasons(&report), ["unreadable", "unreadable"]);
}

#[test]
fn staged_scan_reads_the_index_and_matches_the_file_finding() {
    let fixture = Fixture::repository();
    fixture.write("app/config.txt", format!("first\n{}\n", canary()));
    fixture.git(&["add", "app/config.txt"]);
    let file = fixture.scan(&["./app/config.txt"], 1);
    fixture.write("app/config.txt", "clean worktree copy");
    // No commit exists yet, and a repository setting must not narrow the scan.
    fixture.git(&["config", "diff.relative", "true"]);
    fixture.write("other/keep.txt", "");
    let report = fixture.scan_in(&fixture.root().join("other"), &["--staged"], 1);
    assert_eq!(findings(&report).len(), 1);
    assert_eq!(findings(&report)[0]["path"], "app/config.txt");
    assert_eq!(findings(&report)[0]["line"], 2);
    assert_eq!(findings(&report)[0]["id"], findings(&file)[0]["id"]);

    fixture.git(&["add", "app/config.txt"]);
    fixture.scan(&["--staged"], 0);
    fixture.commit("clean");
    // UTF-16 text and binary content are searched too.
    let mut wide = vec![0xff, 0xfe];
    wide.extend(canary().encode_utf16().flat_map(u16::to_le_bytes));
    fixture.write("wide.txt", wide);
    let mut big_endian = vec![0xfe, 0xff];
    big_endian.extend(canary().encode_utf16().flat_map(u16::to_be_bytes));
    big_endian.push(0); // A trailing partial unit must not hide the preceding match.
    fixture.write("wide-be.txt", big_endian);
    fixture.write("data.bin", [b"\0\xff\n", canary().as_bytes()].concat());
    fixture.write("large.bin", vec![0; 1024 * 1024 + 1]);
    fixture.git(&["add", "-A"]);
    let report = fixture.scan(&["--staged"], 2);
    assert_eq!(findings(&report).len(), 4);
    assert_eq!(reasons(&report), ["too_large"]);
}

#[test]
fn staged_scan_reports_unmerged_entries_and_missing_repositories() {
    let fixture = Fixture::new();
    fixture.scan(&["--staged"], 2);
    fixture.scan(&["--history"], 2);
    fixture.git(&["init", "-q", "-b", "main"]);
    fixture.scan(&["--staged"], 0);
    fixture.write("a.txt", "base");
    fixture.commit("base");
    fixture.git(&["checkout", "-q", "-b", "side"]);
    fixture.write("a.txt", "side");
    fixture.commit("side");
    fixture.git(&["checkout", "-q", "main"]);
    fixture.write("a.txt", "main");
    fixture.commit("main");
    assert!(!fixture.try_git(&["merge", "side"]).status.success());
    let report = fixture.scan(&["--staged"], 2);
    assert!(reasons(&report).contains(&"unmerged"));
}

#[test]
fn history_scan_finds_removed_and_merge_only_leaks() {
    let fixture = Fixture::repository();
    let secret = canary();
    fixture.write("app/config.txt", format!("first\n{secret}\n"));
    let introduced = fixture.commit("add");
    fixture.write("app/config.txt", "clean");
    fixture.write(&format!("{secret}.txt"), "clean");
    let named = fixture.commit("rename");
    std::fs::remove_file(fixture.root().join(format!("{secret}.txt"))).unwrap();
    fixture.commit("remove");
    fixture.git(&["checkout", "-q", "-b", "side", &introduced]);
    fixture.write("side.txt", "side");
    fixture.commit("side");
    fixture.git(&["checkout", "-q", "main"]);
    fixture.git(&["merge", "-q", "--no-ff", "--no-commit", "side"]);
    fixture.write("merge.txt", &secret);
    let merged = fixture.commit("merge");

    let report = fixture.scan(&["--history"], 1);
    assert_eq!(report, fixture.scan(&["--history"], 1));
    let find = |commit: &str| -> Vec<&Value> {
        findings(&report)
            .iter()
            .filter(|finding| finding["commit"] == commit)
            .collect()
    };
    assert_eq!(findings(&report).len(), 3);
    assert_eq!(find(&introduced)[0]["path"], "app/config.txt");
    assert_eq!(find(&introduced)[0]["line"], 2);
    assert_eq!(find(&merged)[0]["path"], "merge.txt");
    // A matching filename is a finding, but its path is withheld.
    assert!(find(&named)[0]["path"].is_null());
    // The content digest would let a reader confirm a guessed value.
    let blob = fixture.git(&["rev-parse", "HEAD:merge.txt"]);
    assert!(!report.to_string().contains(&blob));

    let report = fixture.scan(&["--history", "--max-commits", "1"], 2);
    assert_eq!(reasons(&report), ["commit_limit"]);
    assert_eq!(report["complete"], false);
}

#[test]
fn history_scan_does_not_claim_absent_objects() {
    let fixture = Fixture::repository();
    fixture.write("first.txt", canary());
    fixture.commit("first");
    fixture.write("first.txt", "clean");
    fixture.commit("second");
    fixture.git(&["config", "uploadpack.allowFilter", "true"]);
    let parent = fixture.root().join("clones");
    // Clone from the fixture working directory. Force the transport so Git honors depth and filters.
    let clone = |name: &str, filter: &str| {
        let target = parent.join(name);
        fixture.git(&[
            "clone",
            "-q",
            "--no-checkout",
            "--no-local",
            filter,
            ".",
            target.to_str().unwrap(),
        ]);
        target
    };
    let report = fixture.scan_in(&clone("shallow", "--depth=1"), &["--history"], 2);
    assert_eq!(reasons(&report), ["shallow_history"]);
    // Git would fetch these blobs from the configured remote if it were allowed to.
    let partial = clone("partial", "--filter=blob:none");
    let report = fixture.scan_in(&partial, &["--history"], 2);
    assert_eq!(report["report"]["evaluated"], 0);
    assert_eq!(reasons(&report), ["missing_object", "missing_object"]);
}

#[test]
fn sarif_is_redacted_and_marks_incomplete_scans() {
    let fixture = Fixture::new();
    fixture.write("a b#1.txt", format!("\n{}", canary()));
    let report = fixture.scan(&["--sarif", "a b#1.txt", "missing.txt"], 2);
    assert_eq!(report["version"], "2.1.0");
    let run = &report["runs"][0];
    assert_eq!(run["invocations"][0]["executionSuccessful"], false);
    assert_eq!(
        run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"],
        "Not evaluated: unreadable"
    );
    assert_eq!(run["results"].as_array().unwrap().len(), 1);
    let result = &run["results"][0];
    assert_eq!(result["ruleId"], run["tool"]["driver"]["rules"][0]["id"]);
    assert_eq!(
        result["locations"][0]["physicalLocation"],
        json!({"artifactLocation":{"uri":"a%20b%231.txt"},"region":{"startLine":2}})
    );
}

/// `git commit -a` gives the hook a temporary index. Scanning the ordinary index would miss it.
#[cfg(unix)]
#[test]
fn pre_commit_hook_blocks_the_content_being_committed() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::repository();
    fixture.write("app.txt", "clean");
    fixture.commit("clean");
    let hook = fixture.root().join(".git/hooks/pre-commit");
    fixture.write(
        ".git/hooks/pre-commit",
        format!(
            "#!/bin/sh\nexec '{}' risk scan --staged\n",
            env!("CARGO_BIN_EXE_wispkey")
        ),
    );
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    let before = fixture.git(&["rev-parse", "HEAD"]);
    fixture.write("app.txt", canary());
    let blocked = fixture.try_git(&["commit", "-a", "-m", "leak"]);
    assert!(!blocked.status.success());
    let output = [blocked.stdout, blocked.stderr].concat();
    assert!(String::from_utf8_lossy(&output).contains("leak:"));
    assert!(!String::from_utf8_lossy(&output).contains(&canary()));
    assert_eq!(fixture.git(&["rev-parse", "HEAD"]), before);
    fixture.write("app.txt", "clean again");
    fixture.git(&["commit", "-q", "-a", "-m", "clean again"]);
    assert_ne!(fixture.git(&["rev-parse", "HEAD"]), before);
}

fn suppress(fixture: &Fixture, finding: &Value) {
    fixture.write(
        "rules.toml",
        format!(
            "[[suppress]]\nid = {}\nreason = 'reviewed fixture'\n",
            finding["id"]
        ),
    );
}

#[test]
fn history_suppression_does_not_follow_a_restored_blob() {
    let fixture = Fixture::repository();
    fixture.write("app.txt", canary());
    fixture.commit("introduce");
    let first = fixture.scan(&["--history"], 1);
    fixture.write("app.txt", "clean");
    fixture.commit("remove");
    fixture.write("app.txt", canary());
    let restored = fixture.commit("restore");
    suppress(&fixture, &findings(&first)[0]);
    let report = fixture.scan(&["--rules", "rules.toml", "--history"], 1);
    assert_eq!(report["report"]["suppressed"], 1);
    assert_eq!(findings(&report).len(), 1);
    assert_eq!(findings(&report)[0]["commit"], restored);
}

#[test]
fn withheld_paths_cannot_be_suppressed_by_position() {
    let fixture = Fixture::new();
    let a = format!("{}.txt", canary());
    let b = format!("{}.log", canary());
    fixture.write(&a, "clean");
    fixture.write(&b, "clean");
    let first = fixture.scan(&[&a], 1);
    suppress(&fixture, &findings(&first)[0]);
    let report = fixture.scan(&["--rules", "rules.toml", &b], 1);
    assert!(findings(&report)[0]["path"].is_null());
}

#[test]
fn opaque_tokens_do_not_join_surrounding_syntax() {
    let fixture = Fixture::new();
    fixture.write(
        "rules.toml",
        "[[detector]]\nid = 'internal'\npattern = 'token=\\S+'\n",
    );
    fixture.write(
        "app.txt",
        "token=wk_fixture_12345678;\ntoken=wk_fixture_12345678; token=itk_fixture",
    );
    let report = fixture.scan(&["--rules", "rules.toml", "app.txt"], 1);
    assert_eq!(findings(&report).len(), 1);
    assert_eq!(findings(&report)[0]["line"], 2);
}

#[test]
fn history_ignores_mode_changes_and_content_inherited_from_either_parent() {
    let fixture = Fixture::repository();
    fixture.write("base", "clean");
    fixture.commit("base");
    fixture.git(&["branch", "side"]);
    fixture.write("first", canary());
    let first = fixture.commit("first parent");
    fixture.git(&["config", "core.filemode", "false"]);
    fixture.git(&["update-index", "--chmod=+x", "first"]);
    fixture.git(&["commit", "-qm", "mode only"]);
    // With only the mode change in range, the original introduction is unavailable.
    let limited = fixture.scan(&["--history", "--max-commits", "1"], 2);
    assert_eq!(reasons(&limited), ["commit_limit"]);
    assert_eq!(findings(&limited).len(), 2);
    assert!(findings(&limited).iter().any(|f| f["path"] == "first"));
    fixture.git(&["checkout", "-q", "side"]);
    fixture.write("second", canary());
    let second = fixture.commit("second parent");
    fixture.git(&["checkout", "-q", "main"]);
    fixture.git(&["merge", "-q", "--no-ff", "-m", "inherit", "side"]);
    let report = fixture.scan(&["--history"], 1);
    assert_eq!(findings(&report).len(), 2);
    for source in [first, second] {
        assert!(findings(&report).iter().any(|f| f["commit"] == source));
    }
}

#[test]
fn bounded_history_compares_merges_only_to_selected_parents() {
    let fixture = Fixture::repository();
    fixture.write("base", "clean");
    fixture.commit("base");
    fixture.git(&["branch", "side"]);
    fixture.write("left", canary());
    fixture.commit("left");
    fixture.git(&["checkout", "-q", "side"]);
    fixture.write("right", canary());
    fixture.commit("right");
    fixture.git(&["checkout", "-q", "main"]);
    fixture.git(&["merge", "-q", "--no-ff", "-m", "inherit", "side"]);
    let merge = fixture.git(&["rev-parse", "HEAD"]);
    for limit in ["1", "2"] {
        let report = fixture.scan(&["--history", "--max-commits", limit], 2);
        assert_eq!(reasons(&report), ["commit_limit"]);
        let items = findings(&report);
        assert_eq!(items.len(), 3); // Two leaks and the commit limit.
        for path in ["left", "right"] {
            assert_eq!(items.iter().filter(|f| f["path"] == path).count(), 1);
        }
        assert_eq!(
            items.iter().filter(|f| f["commit"] == merge).count(),
            if limit == "1" { 2 } else { 1 }
        );
    }
}
