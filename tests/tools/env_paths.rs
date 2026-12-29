use super::{SECRET, VaultFixture};
use serde_json::{Value, json};
use std::fs;

const MANIFEST: &str = r#"
[env]
FIXTURE_API = "path:apps/web/address"
[paths]
project = "default"
environment = "dev"
[paths.imports]
base = "default/personal/base"
[paths.items]
"apps/web/address" = ["path:shared/prefix", "import:base"]
"shared/prefix" = ["text:base-"]
[paths.overrides]
"shared/prefix" = ["text:dev-"]
"#;

fn fixture() -> VaultFixture {
    let vault = VaultFixture::new();
    vault.cli(&["init"], b"");
    vault.cli(&["partition", "create", "dev"], b"");
    vault.cli(
        &[
            "add",
            "base",
            "--type",
            "api_key",
            "--ring",
            "routine",
            "--hosts",
            "api.example.test",
            "--value-file",
            "-",
        ],
        SECRET.as_bytes(),
    );
    vault
}

fn launch(vault: &VaultFixture, expected: &str, extra: &[&str]) {
    let mut args = vec!["run", "--manifest", "paths.toml"];
    args.extend_from_slice(extra);
    #[cfg(windows)]
    let check = format!("if not \"%FIXTURE_API%\"==\"{expected}\" exit /b 1");
    #[cfg(windows)]
    args.extend(["--", "cmd.exe", "/D", "/C", &check]);
    #[cfg(unix)]
    let check = format!("test \"$FIXTURE_API\" = '{expected}'");
    #[cfg(unix)]
    args.extend(["--", "sh", "-c", &check]);
    let output = vault.command(&args, b"");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn resolves_paths_against_current_values_and_inspects_only_metadata() {
    let vault = fixture();
    let file = vault.directory.path().join("paths.toml");
    fs::write(&file, MANIFEST).unwrap();
    let result = vault.cli(
        &[
            "--format",
            "json",
            "env",
            "inspect",
            "--manifest",
            "paths.toml",
        ],
        b"",
    );
    let info: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(
        info,
        json!({"dependencies":[{"variable":"FIXTURE_API","path":["apps/web/address"],"project":"default","environment":"personal","credential":"base"}]})
    );
    launch(&vault, "dev-synthetic-api-value", &[]);
    vault.cli(
        &[
            "replace-value",
            "base",
            "--project",
            "default",
            "--partition",
            "personal",
            "--stdin",
        ],
        b"next",
    );
    launch(&vault, "dev-next", &[]);
    assert_eq!(fs::read_to_string(&file).unwrap(), MANIFEST);
    fs::write(&file, "[env]\nFIXTURE_API='path:literal'").unwrap();
    launch(&vault, "path:literal", &[]);
}

#[test]
fn fails_before_launch_for_unauthorized_invalid_and_unbounded_dependencies() {
    let vault = fixture();
    vault.cli(
        &[
            "add",
            "restricted",
            "--ring",
            "restricted",
            "--value-file",
            "-",
            "--hosts",
            "api.example.test",
        ],
        SECRET.as_bytes(),
    );
    let oversized = format!("text:{}", "x".repeat(16000));
    let parts = vec![format!("\"{oversized}\""); 3].join(",");
    let file = vault.directory.path().join("paths.toml");
    let deny = |body: &str| {
        fs::write(&file, body).unwrap();
        let result = vault.command(
            &["run", "--manifest", "paths.toml", "--", "git", "--version"],
            b"",
        );
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&result.stderr).contains(SECRET));
    };
    for invalid in [
        MANIFEST.replace("text:dev-", "path:apps/web/address"),
        MANIFEST.replace("text:dev-", "path:unknown"),
        MANIFEST.replace("text:dev-", "import:missing"),
        MANIFEST.replace("text:dev-", "cred:base"),
        MANIFEST.replace("apps/web", "apps/../web"),
        MANIFEST.replace("apps/web", &"x/".repeat(17)),
        MANIFEST.replace("[env]", "[env]\nfixture_api='conflicting'"),
        format!("{MANIFEST}\n[worktree]\noverrides=['FIXTURE_API']"),
        MANIFEST.replace("default/personal/base", "default/personal/restricted"),
        MANIFEST.replace("import:base", "cred:missing"),
        MANIFEST.replace("project = \"default\"", "project = \"other\""),
        MANIFEST
            .replace("\"text:dev-\"", &parts)
            .replace("\"import:base\"", "\"path:shared/prefix\""),
    ] {
        deny(&invalid)
    }
    let register = |expiry| {
        vault.cli(
            &[
                "auth",
                "register",
                "base",
                "--project",
                "default",
                "--provider",
                "example",
                "--account",
                "fixture",
                "--origin",
                "https://api.example.test",
                "--provider-expiry",
                expiry,
            ],
            b"",
        );
    };
    register("2000-01-01T00:00:00Z");
    deny(MANIFEST);
    register("non-expiring");
    vault.cli(&["auth", "revoke", "base", "--project", "default"], b"");
    deny(MANIFEST);
    assert!(
        vault
            .tool_events("cli/run")
            .iter()
            .all(|e| e["event_type"] != "ToolChildStarting")
    );
}

#[test]
fn cross_project_import_needs_an_exact_owner_grant_for_this_launch() {
    let vault = fixture();
    vault.cli(&["project", "create", "other"], b"");
    let result = vault.cli(
        &[
            "--format",
            "json",
            "add",
            "base",
            "--project",
            "other",
            "--hosts",
            "api.example.test",
            "--value-file",
            "-",
            "--ring",
            "routine",
        ],
        b"other-value",
    );
    let record: Value = serde_json::from_slice(&result.stdout).unwrap();
    let grant = format!(
        "other/personal/base@{}",
        record["credential"]["id"].as_str().unwrap()
    );
    let file = vault.directory.path().join("paths.toml");
    fs::write(
        &file,
        MANIFEST.replace("default/personal/base", "other/personal/base"),
    )
    .unwrap();
    let args = ["run", "--manifest", "paths.toml", "--", "git", "--version"];
    assert!(!vault.command(&args, b"").status.success());
    launch(&vault, "dev-other-value", &["--allow-import", &grant]);
    assert!(!vault.command(&args, b"").status.success());
    let stale = format!("{grant}-invalid");
    assert!(
        !vault
            .command(
                &[
                    "run",
                    "--manifest",
                    "paths.toml",
                    "--allow-import",
                    &stale,
                    "--",
                    "git",
                    "--version"
                ],
                b""
            )
            .status
            .success()
    );
    assert!(
        !vault
            .command(
                &[
                    "env",
                    "inspect",
                    "--manifest",
                    "paths.toml",
                    "--allow-import",
                    &grant.replace("other/", "default/")
                ],
                b""
            )
            .status
            .success()
    );
}
