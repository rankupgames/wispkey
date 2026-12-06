mod common;

use common::*;
use serde_json::Value;
use std::io::Write;
use std::process::Stdio;

#[test]
fn get_token_suggests_hyphenated_name_for_underscore_lookup() {
    let vault_dir = tempfile::tempdir().expect("temp vault dir");
    init_vault(vault_dir.path());
    run_wispkey_json(
        vault_dir.path(),
        &[
            "--format",
            "json",
            "add",
            "amp-vm-ssh-dudetru25",
            "--type",
            "api_key",
            "--value",
            "fake-test-secret",
        ],
    );

    let response = call_mcp_tool(
        vault_dir.path(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "wispkey_get_token",
                "arguments": { "name": "amp_vm_ssh_dudetru25" }
            }
        }),
    );

    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("mcp text response");
    assert!(
        text.contains("Did you mean: amp-vm-ssh-dudetru25?"),
        "expected credential suggestion, got: {text}"
    );
}

#[test]
fn set_creates_credential_and_returns_wisp_token() {
    let vault_dir = tempfile::tempdir().expect("temp vault dir");
    init_vault(vault_dir.path());

    let response = call_mcp_tool(
        vault_dir.path(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "wispkey_set",
                "arguments": {
                    "name": "test-api-key",
                    "value": "sk-secret-12345",
                    "type": "bearer_token",
                    "description": "Test key",
                    "hosts": "api.example.com"
                }
            }
        }),
    );

    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("mcp text response");
    let parsed: Value = serde_json::from_str(text).expect("parse inner json");
    assert_eq!(parsed["action"], "created");
    assert_eq!(parsed["name"], "test-api-key");
    assert_eq!(parsed["type"], "bearer_token");
    assert!(
        parsed["wisp_token"]
            .as_str()
            .expect("wisp_token")
            .starts_with("wk_"),
        "wisp token should start with wk_"
    );

    let verify = run_wispkey_json(
        vault_dir.path(),
        &["--format", "json", "get", "test-api-key", "--show-token"],
    );
    assert_eq!(verify["credential"]["name"], "test-api-key");
    assert_eq!(verify["credential"]["type"], "bearer_token");
}

#[test]
fn set_refuses_overwrite_by_default() {
    let vault_dir = tempfile::tempdir().expect("temp vault dir");
    init_vault(vault_dir.path());

    call_mcp_tool(
        vault_dir.path(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "wispkey_set",
                "arguments": { "name": "dup-key", "value": "first-value" }
            }
        }),
    );

    let response = call_mcp_tool(
        vault_dir.path(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "wispkey_set",
                "arguments": { "name": "dup-key", "value": "second-value" }
            }
        }),
    );

    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("error text");
    assert!(
        text.contains("already exists"),
        "expected duplicate error, got: {text}"
    );
    assert!(
        response["result"]["isError"].as_bool().unwrap_or(false),
        "expected isError flag"
    );
}

#[test]
fn set_overwrites_when_flag_is_true_and_preserves_wisp_token() {
    let vault_dir = tempfile::tempdir().expect("temp vault dir");
    init_vault(vault_dir.path());

    let create_resp = call_mcp_tool(
        vault_dir.path(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "wispkey_set",
                "arguments": { "name": "rotate-me", "value": "old-secret", "description": "version 1" }
            }
        }),
    );
    let create_text = create_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("create text");
    let created: Value = serde_json::from_str(create_text).expect("parse create json");
    let original_token = created["wisp_token"].as_str().expect("original token");

    let update_resp = call_mcp_tool(
        vault_dir.path(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "wispkey_set",
                "arguments": {
                    "name": "rotate-me",
                    "value": "new-secret",
                    "description": "version 2",
                    "overwrite": true
                }
            }
        }),
    );
    let update_text = update_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("update text");
    let updated: Value = serde_json::from_str(update_text).expect("parse update json");
    assert_eq!(updated["action"], "updated");
    assert_eq!(
        updated["wisp_token"].as_str().expect("updated token"),
        original_token,
        "wisp token must be preserved on overwrite"
    );
}

#[test]
fn delete_removes_credential() {
    let vault_dir = tempfile::tempdir().expect("temp vault dir");
    init_vault(vault_dir.path());

    call_mcp_tool(
        vault_dir.path(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "wispkey_set",
                "arguments": { "name": "ephemeral-key", "value": "temp-secret" }
            }
        }),
    );

    let response = call_mcp_tool(
        vault_dir.path(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "wispkey_delete",
                "arguments": { "name": "ephemeral-key" }
            }
        }),
    );

    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("delete text");
    let parsed: Value = serde_json::from_str(text).expect("parse delete json");
    assert_eq!(parsed["action"], "deleted");
    assert_eq!(parsed["name"], "ephemeral-key");

    let list = run_wispkey_json(vault_dir.path(), &["--format", "json", "list"]);
    let names = credential_names(&list);
    assert!(
        !names.contains(&"ephemeral-key".to_string()),
        "credential should be gone after delete"
    );
}

#[test]
fn delete_returns_error_for_missing_credential() {
    let vault_dir = tempfile::tempdir().expect("temp vault dir");
    init_vault(vault_dir.path());

    let response = call_mcp_tool(
        vault_dir.path(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "wispkey_delete",
                "arguments": { "name": "nonexistent" }
            }
        }),
    );

    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("error text");
    assert!(
        text.contains("not found"),
        "expected not-found error, got: {text}"
    );
    assert!(
        response["result"]["isError"].as_bool().unwrap_or(false),
        "expected isError flag"
    );
}

#[test]
fn tools_list_includes_issue_cert() {
    let vault_dir = tempfile::tempdir().expect("temp vault dir");
    init_vault(vault_dir.path());

    let response = call_mcp_tool(
        vault_dir.path(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list"
        }),
    );

    let names = response["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name").to_string())
        .collect::<Vec<_>>();
    assert!(
        names.contains(&"wispkey_issue_cert".to_string()),
        "expected wispkey_issue_cert in {names:?}"
    );
    assert!(names.iter().all(|name| !name.starts_with("wispkey_relay_")));
}

#[test]
fn issue_cert_registered_ca_requires_bounded_live_auth() {
    let vault_dir = tempfile::tempdir().expect("temp vault dir");
    init_vault(vault_dir.path());
    let (bundle, _, ca_key) = test_ca_bundle();
    add_ca_credential(vault_dir.path(), "registered-ca", &bundle);
    let issue = || {
        call_mcp_tool(
            vault_dir.path(),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                    "name": "wispkey_issue_cert", "arguments": {
                        "ca_credential": "registered-ca", "common_name": "synthetic-leaf"
                    }
                }
            }),
        )
    };
    let future = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
    let past = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
    for (provider_expiry, local_deadline, permitted) in [
        ("non-expiring", None, false),
        ("non-expiring", Some(past.as_str()), false),
        (past.as_str(), Some(future.as_str()), false),
        ("non-expiring", Some(future.as_str()), true),
    ] {
        let mut args = vec![
            "auth",
            "register",
            "registered-ca",
            "--project",
            "default",
            "--provider",
            "synthetic-ca",
            "--account",
            "synthetic-account",
            "--origin",
            "https://ca.example.com",
            "--provider-expiry",
            provider_expiry,
        ];
        if let Some(deadline) = local_deadline {
            args.extend(["--use-until", deadline]);
        }
        assert!(run_wispkey(vault_dir.path(), &args).status.success());
        let response = issue();
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        assert_eq!(
            !response["result"]["isError"].as_bool().unwrap_or(false),
            permitted,
            "{text}"
        );
        assert!(!compact_text(text).contains(&ca_private_key_body(&ca_key)));
        if permitted {
            assert!(text.contains("BEGIN CERTIFICATE"));
        } else {
            assert!(!text.contains("BEGIN CERTIFICATE"));
            assert!(!text.contains("BEGIN PRIVATE KEY"));
        }
    }
    assert!(
        run_wispkey(
            vault_dir.path(),
            &["auth", "revoke", "registered-ca", "--project", "default"]
        )
        .status
        .success()
    );
    let response = issue();
    assert_eq!(response["result"]["isError"], true);
    assert!(!response.to_string().contains("BEGIN CERTIFICATE"));
    assert!(!response.to_string().contains("BEGIN PRIVATE KEY"));
}

#[test]
fn issue_cert_returns_leaf_and_never_ca_key() {
    let vault_dir = tempfile::tempdir().expect("temp vault dir");
    init_vault(vault_dir.path());
    let (bundle, ca_cert_pem, ca_key_pem) = test_ca_bundle();
    add_ca_credential(vault_dir.path(), "lab-ca", &bundle);

    let response = call_mcp_tool(
        vault_dir.path(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "wispkey_issue_cert",
                "arguments": {
                    "ca_credential": "lab-ca",
                    "common_name": "blackbox-exporter",
                    "san": ["blackbox.internal"],
                    "validity_days": 30,
                    "key_type": "ec-p256"
                }
            }
        }),
    );

    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("mcp text response");
    assert!(
        !response["result"]["isError"].as_bool().unwrap_or(false),
        "issue_cert failed: {text}"
    );
    let parsed: Value = serde_json::from_str(text).expect("parse inner json");
    assert_eq!(parsed["action"], "issued");
    assert_eq!(parsed["common_name"], "blackbox-exporter");
    assert_eq!(parsed["source"], "generated");
    let certificate_pem = parsed["certificate_pem"].as_str().expect("certificate_pem");
    let private_key_pem = parsed["private_key_pem"].as_str().expect("private_key_pem");
    assert!(certificate_pem.contains("BEGIN CERTIFICATE"));
    assert!(private_key_pem.contains("BEGIN PRIVATE KEY"));
    assert_mcp_leaf_valid(certificate_pem, Some(private_key_pem), &ca_cert_pem);
    assert!(
        !compact_text(text).contains(&ca_private_key_body(&ca_key_pem)),
        "response leaked CA private key material"
    );

    let log = run_wispkey_json(
        vault_dir.path(),
        &[
            "--format",
            "json",
            "log",
            "--last",
            "20",
            "--credential",
            "lab-ca",
        ],
    );
    let entries = log["entries"].as_array().expect("audit entries");
    assert!(
        entries
            .iter()
            .any(|entry| entry["event_type"] == "CertificateIssued"
                && entry["credential_name"] == "lab-ca"
                && entry["target_host"] == "blackbox-exporter"),
        "expected CertificateIssued audit row, got {log}"
    );
    let serialized = serde_json::to_string(&log).expect("serialize audit");
    assert!(!compact_text(&serialized).contains(&ca_private_key_body(&ca_key_pem)));
    assert!(!serialized.contains("BEGIN PRIVATE KEY"));
}

#[test]
fn issue_cert_signs_csr_without_leaf_key() {
    let vault_dir = tempfile::tempdir().expect("temp vault dir");
    init_vault(vault_dir.path());
    let (bundle, ca_cert_pem, ca_key_pem) = test_ca_bundle();
    add_ca_credential(vault_dir.path(), "csr-ca", &bundle);

    let mut params = rcgen::CertificateParams::new(vec!["csr.internal".into()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "csr-leaf");
    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let csr = params.serialize_request(&leaf_key).unwrap().pem().unwrap();

    let response = call_mcp_tool(
        vault_dir.path(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "wispkey_issue_cert",
                "arguments": {
                    "ca_credential": "csr-ca",
                    "csr": csr
                }
            }
        }),
    );

    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("mcp text response");
    let parsed: Value = serde_json::from_str(text).expect("parse inner json");
    assert_eq!(parsed["action"], "issued");
    assert_eq!(parsed["source"], "csr");
    assert_eq!(parsed["common_name"], "csr-leaf");
    assert!(parsed.get("private_key_pem").is_none());
    let certificate_pem = parsed["certificate_pem"].as_str().expect("certificate_pem");
    assert_mcp_leaf_valid(
        certificate_pem,
        Some(&leaf_key.serialize_pem()),
        &ca_cert_pem,
    );
    assert!(!compact_text(text).contains(&ca_private_key_body(&ca_key_pem)));
}

#[test]
fn issue_cert_rejects_missing_ca_and_does_not_use_sideload() {
    let vault_dir = tempfile::tempdir().expect("temp vault dir");
    init_vault(vault_dir.path());

    let mut child = wispkey_bin()
        .args(["mcp", "serve"])
        .env("WISPKEY_VAULT_PATH", vault_dir.path())
        .env("WISPKEY_PASSWORD", "test-password")
        .env("WISPKEY_SIDELOAD_LAB_CA", "sideload-is-not-a-ca")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp server");
    {
        let stdin = child.stdin.as_mut().expect("mcp stdin");
        writeln!(
            stdin,
            "{}",
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "wispkey_issue_cert",
                    "arguments": {
                        "ca_credential": "lab-ca",
                        "common_name": "svc.internal"
                    }
                }
            })
        )
        .expect("write mcp request");
    }
    drop(child.stdin.take());
    let output = child.wait_with_output().expect("wait for mcp server");
    let response: Value = serde_json::from_slice(&output.stdout).expect("mcp response json");
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("error text");
    assert!(
        text.contains("not found"),
        "expected missing CA credential, got: {text}"
    );
    assert!(response["result"]["isError"].as_bool().unwrap_or(false));
}

#[test]
fn issue_cert_requires_common_name_or_csr() {
    let vault_dir = tempfile::tempdir().expect("temp vault dir");
    init_vault(vault_dir.path());
    let (bundle, _, _) = test_ca_bundle();
    add_ca_credential(vault_dir.path(), "lab-ca", &bundle);

    let response = call_mcp_tool(
        vault_dir.path(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "wispkey_issue_cert",
                "arguments": { "ca_credential": "lab-ca" }
            }
        }),
    );

    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("error text");
    assert!(
        text.contains("missing required argument: common_name"),
        "expected common_name requirement, got: {text}"
    );
    assert!(response["result"]["isError"].as_bool().unwrap_or(false));
}

#[test]
fn issue_cert_rejects_locked_vault() {
    let vault_dir = tempfile::tempdir().expect("temp vault dir");
    init_vault(vault_dir.path());
    let (bundle, _, _) = test_ca_bundle();
    add_ca_credential(vault_dir.path(), "lab-ca", &bundle);
    std::fs::remove_file(vault_dir.path().join("session")).expect("remove session");

    let response = call_mcp_tool_without_password(
        vault_dir.path(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "wispkey_issue_cert",
                "arguments": {
                    "ca_credential": "lab-ca",
                    "common_name": "svc.internal"
                }
            }
        }),
    );

    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("error text");
    assert!(
        text.contains("locked") || text.contains("session"),
        "expected locked vault error, got: {text}"
    );
    assert!(response["result"]["isError"].as_bool().unwrap_or(false));
}

#[test]
fn issue_cert_scopes_ca_lookup_to_requested_project() {
    let vault_dir = tempfile::tempdir().expect("temp vault dir");
    init_vault(vault_dir.path());
    run_wispkey_json(
        vault_dir.path(),
        &["--format", "json", "project", "create", "client-alpha"],
    );
    let (bundle, ca_cert_pem, _) = test_ca_bundle();
    add_ca_in_project(vault_dir.path(), "lab-ca", &bundle, Some("client-alpha"));

    let missing = call_mcp_tool(
        vault_dir.path(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "wispkey_issue_cert",
                "arguments": {
                    "ca_credential": "lab-ca",
                    "common_name": "svc.internal"
                }
            }
        }),
    );
    let missing_text = missing["result"]["content"][0]["text"]
        .as_str()
        .expect("error text");
    assert!(
        missing_text.contains("not found"),
        "CA in another project must be out of scope, got: {missing_text}"
    );
    assert!(missing["result"]["isError"].as_bool().unwrap_or(false));

    let response = call_mcp_tool(
        vault_dir.path(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "wispkey_issue_cert",
                "arguments": {
                    "ca_credential": "lab-ca",
                    "common_name": "svc.internal",
                    "project": "client-alpha"
                }
            }
        }),
    );
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("mcp text response");
    assert!(
        !response["result"]["isError"].as_bool().unwrap_or(false),
        "issue_cert in scoped project failed: {text}"
    );
    let parsed: Value = serde_json::from_str(text).expect("parse inner json");
    assert_eq!(parsed["action"], "issued");
    assert_eq!(parsed["project"], "client-alpha");
    assert_mcp_leaf_valid(
        parsed["certificate_pem"].as_str().expect("certificate_pem"),
        parsed["private_key_pem"].as_str(),
        &ca_cert_pem,
    );
}

fn add_ca_credential(vault_dir: &std::path::Path, name: &str, bundle: &str) {
    add_ca_in_project(vault_dir, name, bundle, None);
}

fn add_ca_in_project(vault_dir: &std::path::Path, name: &str, bundle: &str, project: Option<&str>) {
    let pem_path = vault_dir.join(format!("{name}.pem"));
    write_private_test_file(&pem_path, bundle);
    let pem = pem_path.to_str().expect("utf8 pem path");
    match project {
        Some(project) => {
            run_wispkey_json(
                vault_dir,
                &[
                    "--format",
                    "json",
                    "add",
                    "--ring",
                    "routine",
                    name,
                    "--type",
                    "api_key",
                    "--value-file",
                    pem,
                    "--tags",
                    "pki,ca",
                    "--project",
                    project,
                ],
            );
        }
        None => {
            run_wispkey_json(
                vault_dir,
                &[
                    "--format",
                    "json",
                    "add",
                    "--ring",
                    "routine",
                    name,
                    "--type",
                    "api_key",
                    "--value-file",
                    pem,
                    "--tags",
                    "pki,ca",
                ],
            );
        }
    }
}

fn test_ca_bundle() -> (String, String, String) {
    let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "WispKey Test CA");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .key_usages
        .push(rcgen::KeyUsagePurpose::DigitalSignature);
    params.key_usages.push(rcgen::KeyUsagePurpose::KeyCertSign);
    params.key_usages.push(rcgen::KeyUsagePurpose::CrlSign);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let key_pem = key.serialize_pem();
    let cert_pem = cert.pem();
    (format!("{cert_pem}{key_pem}"), cert_pem, key_pem)
}

fn assert_mcp_leaf_valid(leaf_pem: &str, leaf_key_pem: Option<&str>, ca_cert_pem: &str) {
    let (_, leaf_block) = x509_parser::pem::parse_x509_pem(leaf_pem.as_bytes()).expect("leaf PEM");
    let leaf = leaf_block.parse_x509().expect("parse leaf cert");
    let (_, ca_block) = x509_parser::pem::parse_x509_pem(ca_cert_pem.as_bytes()).expect("CA PEM");
    let ca = ca_block.parse_x509().expect("parse CA cert");
    leaf.verify_signature(Some(ca.public_key()))
        .expect("MCP-issued leaf must verify against the vault CA");

    if let Some(key_pem) = leaf_key_pem {
        let key = rcgen::KeyPair::from_pem(key_pem).expect("leaf key PEM");
        assert_eq!(
            leaf.public_key().subject_public_key.data.as_ref(),
            key.public_key_raw(),
            "leaf private key must match the issued certificate"
        );
    }

    if let Some(extension) = leaf.basic_constraints().unwrap() {
        assert!(!extension.value.ca, "MCP leaf must not be a CA");
    }
    let key_usage = leaf.key_usage().unwrap().expect("leaf Key Usage");
    assert!(key_usage.value.digital_signature());
    assert!(!key_usage.value.key_cert_sign());
    let eku = leaf
        .extended_key_usage()
        .unwrap()
        .expect("leaf Extended Key Usage");
    assert!(eku.value.server_auth);
    assert!(eku.value.client_auth);
}

fn ca_private_key_body(key_pem: &str) -> String {
    key_pem
        .lines()
        .filter(|line| !line.contains("-----"))
        .collect::<String>()
}

fn compact_text(value: &str) -> String {
    value.chars().filter(|ch| !ch.is_whitespace()).collect()
}

fn call_mcp_tool(vault_dir: &std::path::Path, request: Value) -> Value {
    call_mcp_tool_with_password(vault_dir, request, Some("test-password"))
}

fn call_mcp_tool_without_password(vault_dir: &std::path::Path, request: Value) -> Value {
    call_mcp_tool_with_password(vault_dir, request, None)
}

fn call_mcp_tool_with_password(
    vault_dir: &std::path::Path,
    request: Value,
    password: Option<&str>,
) -> Value {
    let mut command = wispkey_bin();
    command
        .args(["mcp", "serve"])
        .env("WISPKEY_VAULT_PATH", vault_dir)
        .env_remove("WISPKEY_PASSWORD")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(password) = password {
        command.env("WISPKEY_PASSWORD", password);
    }
    let mut child = command.spawn().expect("spawn mcp server");

    {
        let stdin = child.stdin.as_mut().expect("mcp stdin");
        writeln!(stdin, "{request}").expect("write mcp request");
    }
    drop(child.stdin.take());

    let output = child.wait_with_output().expect("wait for mcp server");
    assert!(
        output.status.success(),
        "mcp serve failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    serde_json::from_slice(&output.stdout).expect("mcp response json")
}

fn call_relay_mcp(vault_dir: &std::path::Path, request: Value) -> Value {
    call_remote_mcp(vault_dir, &["--relay"], request)
}

fn call_remote_mcp(vault_dir: &std::path::Path, flags: &[&str], request: Value) -> Value {
    let mut child = wispkey_bin()
        .args(["mcp", "serve"])
        .args(flags)
        .env("WISPKEY_VAULT_PATH", vault_dir)
        .env("WISPKEY_PASSWORD", "test-password")
        .env("WISPKEY_SIDELOAD_OPENAI", "synthetic-sideload-value")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn relay mcp server");
    {
        let stdin = child.stdin.as_mut().expect("mcp stdin");
        writeln!(stdin, "{request}").expect("write mcp request");
    }
    drop(child.stdin.take());
    let output = child.wait_with_output().expect("wait for relay mcp server");
    assert!(output.status.success(), "relay mcp serve failed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("synthetic-sideload-value"));
    serde_json::from_slice(&output.stdout).expect("mcp response json")
}

fn relay_tool_body(response: &Value) -> Value {
    assert_eq!(response["result"]["isError"], true);
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    serde_json::from_str(text).expect("relay tool json")
}

#[test]
fn initialize_guides_each_mcp_mode() {
    let dir = tempfile::tempdir().unwrap();
    let request = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "test-client", "version": "1"}
        }
    });
    let local = call_mcp_tool_without_password(dir.path(), request.clone());
    let instructions = local["result"]["instructions"].as_str().unwrap();
    assert!(instructions.contains("vault owner device"));
    assert!(instructions.contains("wispkey_proxy_status"));

    let relay = call_relay_mcp(dir.path(), request);
    let instructions = relay["result"]["instructions"].as_str().unwrap();
    for expected in [
        "wispkey cloud relay status",
        "Local vault lock state applies only to the local vault",
        "active project pairing and the exact request capability",
        "owner tray",
        "HTTP status only",
        "an outcome only",
        "scoped response-body capability",
    ] {
        assert!(instructions.contains(expected), "{instructions}");
    }
    assert!(!dir.path().join("vault.db").exists());
}

#[test]
fn relay_mode_lists_only_remote_request_tools() {
    let dir = tempfile::tempdir().unwrap();
    let response = call_relay_mcp(
        dir.path(),
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    );
    let tools = response["result"]["tools"].as_array().expect("tools");
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[0]["name"], "wispkey_relay_http_request");
    let schema = &tools[0]["inputSchema"];
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(
        schema["properties"]["method"]["enum"],
        serde_json::json!(["GET", "HEAD"])
    );
    assert_eq!(tools[1]["name"], "wispkey_relay_operation_request");
    assert_eq!(tools[1]["inputSchema"]["additionalProperties"], false);
    assert!(
        tools[0]["description"]
            .as_str()
            .unwrap()
            .contains("HTTP status only")
    );
    assert!(
        tools[1]["description"]
            .as_str()
            .unwrap()
            .contains("request ID and outcome")
    );
    assert!(!dir.path().join("vault.db").exists());
}

#[test]
fn connector_mode_exposes_only_named_health_checks_and_status() {
    let dir = tempfile::tempdir().unwrap();
    let flags = ["--relay", "--connector"];
    let response = call_remote_mcp(
        dir.path(),
        &flags,
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    );
    let tools = response["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[0]["name"], "wispkey_request_health_check");
    assert_eq!(
        tools[0]["inputSchema"]["required"],
        serde_json::json!(["action_id"])
    );
    assert_eq!(tools[1]["name"], "wispkey_health_check_status");
    assert_eq!(
        tools[1]["inputSchema"]["required"],
        serde_json::json!(["request_id"])
    );
    for (name, args, code) in [
        (
            "wispkey_relay_http_request",
            serde_json::json!({}),
            "tool_unavailable_in_connector_mode",
        ),
        (
            "wispkey_request_health_check",
            serde_json::json!({"action_id":"health","url":"https://example.test/"}),
            "argument_unsupported",
        ),
        (
            "wispkey_request_health_check",
            serde_json::json!({"action_id":"health"}),
            "relay_requester_unavailable",
        ),
    ] {
        let response = call_remote_mcp(
            dir.path(),
            &flags,
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":args}}),
        );
        assert_eq!(relay_tool_body(&response)["error"], code);
    }
    assert!(!dir.path().join("vault.db").exists());
}

#[test]
fn relay_operation_requires_the_running_relay_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let request = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "wispkey_relay_operation_request", "arguments": {
            "project": "fixture", "credential": "fixture-seed", "operation": "fixture-start"
        }}
    });
    let body = relay_tool_body(&call_relay_mcp(dir.path(), request.clone()));
    assert_eq!(body["error"], "relay_proxy_unavailable");
    assert!(
        body["hint"]
            .as_str()
            .unwrap()
            .contains("wispkey proxy status")
    );

    let _proxy = ChildGuard(
        wispkey_bin()
            .args(["serve", "--relay", "--random-port"])
            .env("WISPKEY_VAULT_PATH", dir.path())
            .env_remove("WISPKEY_PASSWORD")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn requester proxy"),
    );
    let proxy = wait_for_proxy_info(dir.path());
    assert_eq!(proxy["mode"], "relay");
    let body = relay_tool_body(&call_relay_mcp(dir.path(), request));
    assert_relay_enrollment_error(&body);
    assert!(
        !body
            .to_string()
            .contains(proxy["management_token"].as_str().unwrap())
    );
    assert!(!dir.path().join("vault.db").exists());
}

#[test]
fn relay_mode_rejects_local_tools_without_vault_fallback() {
    let dir = tempfile::tempdir().unwrap();
    init_vault(dir.path());
    for name in ["wispkey_list", "wispkey_get_token", "wispkey_proxy_status"] {
        let response = call_relay_mcp(
            dir.path(),
            serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": name, "arguments": {"name": "openai"}}}),
        );
        assert_eq!(
            relay_tool_body(&response)["error"],
            "tool_unavailable_in_relay_mode"
        );
    }
}

#[test]
fn relay_request_fails_closed_without_relay_sign_in() {
    let dir = tempfile::tempdir().unwrap();
    let response = call_relay_mcp(
        dir.path(),
        serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "wispkey_relay_http_request", "arguments": {
                "project": "default", "credential": "service-api",
                "method": "GET", "url": "https://api.example.com/status"}}}),
    );
    assert_relay_enrollment_error(&relay_tool_body(&response));
    assert!(!dir.path().join("vault.db").exists());
}

fn assert_relay_enrollment_error(body: &Value) {
    assert!(
        matches!(
            body["error"].as_str(),
            Some("relay_not_signed_in" | "relay_requester_unavailable")
        ),
        "{body}"
    );
    assert!(body.get("request_id").is_none());
    assert!(
        body["hint"]
            .as_str()
            .unwrap()
            .contains("wispkey cloud relay status")
    );
}

#[test]
fn relay_request_rejects_unsupported_input_before_network() {
    let dir = tempfile::tempdir().unwrap();
    for (method, url, code) in [
        ("POST", "https://api.example.com/", "method_unsupported"),
        ("GET", "http://api.example.com/", "url_invalid"),
        ("GET", "https://api.example.com/#x", "url_invalid"),
    ] {
        let response = call_relay_mcp(
            dir.path(),
            serde_json::json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "wispkey_relay_http_request", "arguments": {
                    "project": "default", "credential": "service-api",
                    "method": method, "url": url}}}),
        );
        assert_eq!(relay_tool_body(&response)["error"], code);
    }
}
