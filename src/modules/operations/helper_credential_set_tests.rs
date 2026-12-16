use super::super::{Config, attempt_exists, inspect_config, parse_config, run_with};
use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const ID: &str = "5af05c13-1c0a-4394-a7a3-7f457ff74a40";
const VALUES: [&str; 3] = [
    "synthetic-owner:synthetic-password",
    "synthetic-token-one",
    "synthetic-token-two",
];
const STDIN: &str = "{\"synthetic\":\"request\"}\n";

/// Writes the received environment and input next to itself, then prints the
/// values so a leak through the helper output is visible.
const CHILD: &str = "#!/bin/sh
{ printf '%s\\n' \"$BUILD_AUTH\" \"$READ_TOKEN\" \"$SOURCE_TOKEN\" \"$1\"; /bin/cat; } > \"${0%/*}/observed\"
printf '%s' \"$BUILD_AUTH$READ_TOKEN$SOURCE_TOKEN\"
printf '%s' \"$BUILD_AUTH$READ_TOKEN$SOURCE_TOKEN\" >&2
";

struct Fixture {
    directory: tempfile::TempDir,
    raw: String,
    store: PathBuf,
}

fn fixture() -> Fixture {
    let directory = tempfile::tempdir().unwrap();
    let program = directory.path().join("fixed-child");
    let request = directory.path().join("request.json");
    std::fs::write(&program, CHILD).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(&request, STDIN).unwrap();
    let store = directory.path().join("attempts.db");
    rusqlite::Connection::open(&store).unwrap();
    let raw = format!(
        r#"version = 2
program = "{program}"
args = ["dispatch"]
[credential_set]
operation = "fixture-dispatch"
stdin_file = "{request}"
[[credential_set.pinned_file]]
path = "{program}"
sha256 = "{program_digest}"
[[credential_set.pinned_file]]
path = "{request}"
sha256 = "{request_digest}"
[[credential_set.binding]]
name = "build-login"
type = "basic_auth"
env = "BUILD_AUTH"
[[credential_set.binding]]
name = "read-token"
type = "bearer_token"
env = "READ_TOKEN"
[[credential_set.binding]]
name = "source-token"
type = "bearer_token"
env = "SOURCE_TOKEN"
"#,
        program = program.display(),
        request = request.display(),
        program_digest = sha256_hex(CHILD.as_bytes()),
        request_digest = sha256_hex(STDIN.as_bytes()),
    );
    Fixture {
        directory,
        raw,
        store,
    }
}

impl Fixture {
    fn config(&self) -> Config {
        parse_config(&self.raw).unwrap()
    }

    fn observed(&self) -> Option<String> {
        std::fs::read_to_string(self.directory.path().join("observed")).ok()
    }

    /// Returns the ready line, the remaining output and the exit status. The
    /// delivery is sent only after a ready message.
    async fn exchange(&self, hello: serde_json::Value, delivery: &str) -> (String, String, i32) {
        self.exchange_after_ready(hello, delivery, || {}).await
    }

    async fn exchange_after_ready(
        &self,
        hello: serde_json::Value,
        delivery: &str,
        ready_hook: impl FnOnce(),
    ) -> (String, String, i32) {
        let (caller, helper) = tokio::io::duplex(128 * 1024);
        let (helper_input, helper_output) = tokio::io::split(helper);
        let (config, store) = (self.config(), self.store.clone());
        let task =
            tokio::spawn(
                async move { run_with(&config, &store, helper_input, helper_output).await },
            );
        let (caller_input, mut caller_output) = tokio::io::split(caller);
        let mut caller_input = BufReader::new(caller_input);
        caller_output
            .write_all(format!("{hello}\n").as_bytes())
            .await
            .unwrap();
        let mut ready = String::new();
        caller_input.read_line(&mut ready).await.unwrap();
        if ready.contains("\"ready\"") {
            ready_hook();
            caller_output
                .write_all(format!("{delivery}\n").as_bytes())
                .await
                .unwrap();
        }
        let mut output = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut caller_input, &mut output)
            .await
            .unwrap();
        (ready, output, task.await.unwrap())
    }
}

fn hello() -> serde_json::Value {
    serde_json::json!({
        "version": 2, "attempt_id": ID, "phase": "hello", "remaining_ms": 5000,
        "deadline_unix_ms": chrono::Utc::now().timestamp_millis() + 5000,
        "operation": "fixture-dispatch"
    })
}

fn delivery() -> serde_json::Value {
    let credential = |name: &str, binding_type: &str, value: &str| {
        serde_json::json!({
            "name": name, "type": binding_type, "credential_b64": STANDARD.encode(value)
        })
    };
    serde_json::json!({
        "version": 2, "attempt_id": ID, "phase": "deliver",
        "credentials": [
            credential("build-login", "basic_auth", VALUES[0]),
            credential("read-token", "bearer_token", VALUES[1]),
            credential("source-token", "bearer_token", VALUES[2]),
        ]
    })
}

#[tokio::test]
async fn fixed_child_receives_each_credential_in_its_own_variable_once() {
    let fixture = fixture();
    let (ready, output, status) = fixture.exchange(hello(), &delivery().to_string()).await;
    let ready_message: serde_json::Value = serde_json::from_str(&ready).unwrap();
    assert_eq!(
        ready_message,
        serde_json::json!({
            "version": 2, "attempt_id": ID, "phase": "ready",
            "config_sha256": sha256_hex(fixture.raw.as_bytes())
        })
    );
    let completion: serde_json::Value = serde_json::from_str(&output).unwrap();
    assert_eq!(
        completion,
        serde_json::json!({
            "version": 2, "attempt_id": ID, "outcome": "succeeded", "count": 1, "exit_code": 0
        })
    );
    assert_eq!(status, 0);
    assert_eq!(
        fixture.observed().unwrap(),
        format!("{}\ndispatch\n{STDIN}", VALUES.join("\n"))
    );
    let store = std::fs::read(&fixture.store).unwrap();
    for value in VALUES {
        assert!(!output.contains(value) && !output.contains(&STANDARD.encode(value)));
        assert!(
            !store
                .windows(value.len())
                .any(|part| part == value.as_bytes())
        );
    }

    std::fs::remove_file(fixture.directory.path().join("observed")).unwrap();
    let (replay, _, status) = fixture.exchange(hello(), &delivery().to_string()).await;
    assert!(replay.contains("\"outcome_unknown\""));
    assert_eq!((status, fixture.observed()), (1, None));
}

#[tokio::test]
async fn changed_request_or_pinned_file_never_gets_ready() {
    for (field, value) in [
        ("operation", serde_json::json!("other-dispatch")),
        ("operation", serde_json::Value::Null),
        ("version", serde_json::json!(1)),
        ("args", serde_json::json!(["other"])),
    ] {
        let fixture = fixture();
        let mut hello = hello();
        hello[field] = value;
        let (ready, _, status) = fixture.exchange(hello, "").await;
        assert_eq!((ready.as_str(), status), ("", 1), "{field}");
        assert!(!attempt_exists(&fixture.store, ID));
    }
    for file in ["fixed-child", "request.json"] {
        let fixture = fixture();
        let path = fixture.directory.path().join(file);
        let mut content = std::fs::read(&path).unwrap();
        content.push(b'\n');
        std::fs::write(&path, content).unwrap();
        let (ready, _, status) = fixture.exchange(hello(), "").await;
        assert_eq!((ready.as_str(), status), ("", 1), "{file}");
        assert!(!attempt_exists(&fixture.store, ID));
    }
}

#[tokio::test]
async fn delivery_that_differs_from_the_bindings_never_starts_the_child() {
    let mut missing = delivery();
    missing["credentials"].as_array_mut().unwrap().pop();
    let mut reordered = delivery();
    reordered["credentials"].as_array_mut().unwrap().swap(1, 2);
    let mut other_type = delivery();
    other_type["credentials"][1]["type"] = serde_json::json!("basic_auth");
    let mut caller_variable = delivery();
    caller_variable["credentials"][1]["env"] = serde_json::json!("PATH");
    let mut other_attempt = delivery();
    other_attempt["attempt_id"] = serde_json::json!("726f3ec9-e50d-4bd4-a59c-944a76f713c6");
    let mut line_break = delivery();
    line_break["credentials"][1]["credential_b64"] =
        serde_json::json!(STANDARD.encode("synthetic\ntoken"));
    let mut no_password = delivery();
    no_password["credentials"][0]["credential_b64"] =
        serde_json::json!(STANDARD.encode("synthetic-owner:"));
    let single = serde_json::json!({
        "version": 1, "attempt_id": ID, "phase": "deliver", "credential_b64": "eA=="
    });
    for bad in [
        missing,
        reordered,
        other_type,
        caller_variable,
        other_attempt,
        line_break,
        no_password,
        single,
    ] {
        let fixture = fixture();
        let (ready, output, status) = fixture.exchange(hello(), &bad.to_string()).await;
        assert!(ready.contains("\"ready\""));
        assert_eq!((output.as_str(), status), ("", 1));
        assert_eq!(fixture.observed(), None);
    }
}

#[test]
fn configuration_requires_pinned_files_and_separate_variables() {
    let fixture = fixture();
    let program = fixture.directory.path().join("fixed-child");
    for (from, to) in [
        ("version = 2", "version = 1"),
        ("\"dispatch\"", "\"/opt/unpinned.json\""),
        ("stdin_file = \"", "stdin_file = \"/opt"),
        ("fixture-dispatch", "Fixture Dispatch"),
        ("env = \"READ_TOKEN\"", "env = \"BUILD_AUTH\""),
        ("env = \"READ_TOKEN\"", "env = \"PATH\""),
        ("env = \"READ_TOKEN\"", "env = \"LD_PRELOAD\""),
        ("env = \"READ_TOKEN\"", "env = \"read_token\""),
        ("name = \"read-token\"", "name = \"source-token\""),
        ("type = \"bearer_token\"", "type = \"basic_auth\""),
        ("type = \"bearer_token\"", "type = \"api_key\""),
        ("sha256 = \"", "sha256 = \"A"),
        (
            &format!("path = \"{}\"", program.display()),
            "path = \"/bin/sh\"",
        ),
    ] {
        assert!(fixture.raw.contains(from), "{from}");
        assert!(
            parse_config(&fixture.raw.replacen(from, to, 1)).is_err(),
            "accepted {to}"
        );
    }
    assert!(parse_config("version = 2\nprogram = \"/bin/true\"\n").is_err());
}

#[tokio::test]
async fn changed_program_after_ready_never_receives_credentials() {
    let fixture = fixture();
    let (ready, _, status) = fixture
        .exchange_after_ready(hello(), &delivery().to_string(), || {
            std::fs::write(
                fixture.directory.path().join("fixed-child"),
                format!("{CHILD}\n"),
            )
            .unwrap();
        })
        .await;
    assert!(ready.contains("\"ready\""));
    assert!(fixture.observed().is_none());
    assert_ne!(status, 0);
}

#[test]
fn configuration_check_reports_the_catalog_digest_and_names_each_refusal() {
    let fixture = fixture();
    // Temporary files are not protected from the current account, so the check
    // must refuse them before it reads this pipe, which has no writer.
    let request = fixture.directory.path().join("request.json");
    std::fs::remove_file(&request).unwrap();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&request)
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(
        inspect_config(&fixture.raw).err(),
        Some("the program or a pinned file is missing or not protected")
    );
    assert_eq!(
        inspect_config(&fixture.raw.replacen("version = 2", "version = 1", 1)).err(),
        Some("helper configuration is invalid")
    );

    let program = "/usr/bin/env";
    let bindings = fixture
        .raw
        .split_once("[[credential_set.binding]]")
        .unwrap()
        .1;
    let digest = sha256_hex(&std::fs::read(program).unwrap());
    let installed = format!(
        "version = 2\nprogram = \"{program}\"\n[credential_set]\noperation = \"fixture-dispatch\"\n\
         [[credential_set.pinned_file]]\npath = \"{program}\"\nsha256 = \"{}\"\n\
         [[credential_set.binding]]{bindings}",
        digest,
    );
    let report = inspect_config(&installed).unwrap();
    assert_eq!(
        report.helper_config_sha256,
        Some(sha256_hex(installed.as_bytes()))
    );
    assert_eq!(
        inspect_config(&installed.replace(&digest, &sha256_hex(b"changed"))).err(),
        Some("a pinned file is too large or changed")
    );
}
