mod common;

use common::*;
use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

const VALID_BODY: &str = r#"{"project":"client-alpha","credential":"openai-key","method":"GET","url":"https://api.example.com/v1/models"}"#;

/// Starts `serve --relay` in a vault dir with no vault and no Cloud sign-in.
fn spawn_relay(vault_dir: &Path) -> (ChildGuard, u16, String) {
    let child = wispkey_bin()
        .args(["serve", "--relay", "--random-port"])
        .env("WISPKEY_VAULT_PATH", vault_dir)
        .env_remove("WISPKEY_PASSWORD")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn relay proxy");
    let info = wait_for_proxy_info(vault_dir);
    assert_eq!(info["mode"], "relay");
    let port = info["port"].as_u64().expect("port") as u16;
    let token = info["management_token"]
        .as_str()
        .expect("token")
        .to_string();
    (ChildGuard(child), port, token)
}

fn send(port: u16, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect relay");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).expect("write request");
    let mut raw = String::new();
    let _ = stream.read_to_string(&mut raw);
    let status = raw
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("no status line in {raw:?}"));
    let body = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

#[test]
fn relay_proxy_requires_token_and_rejects_browser_origin() {
    let vault_dir = tempfile::tempdir().expect("temp dir");
    let (_proxy, port, token) = spawn_relay(vault_dir.path());
    let auth = format!("Bearer {token}");

    let (status, body) = send(port, "GET", "/api/status", &[], "");
    assert_eq!(status, 401);
    assert_eq!(body["error"], "unauthorized");

    let (status, body) = send(
        port,
        "POST",
        "/api/relay/http",
        &[("Authorization", &auth), ("Origin", "https://evil.example")],
        VALID_BODY,
    );
    assert_eq!(status, 403);
    assert_eq!(body["error"], "origin_rejected");

    let (status, body) = send(port, "GET", "/api/status", &[("Authorization", &auth)], "");
    assert_eq!(status, 200);
    assert_eq!(body["mode"], "relay");
    assert!(
        !vault_dir.path().join("vault.db").exists(),
        "relay mode must not create a vault"
    );
}

#[test]
fn relay_proxy_rejects_invalid_input_and_other_routes() {
    let vault_dir = tempfile::tempdir().expect("temp dir");
    let (_proxy, port, token) = spawn_relay(vault_dir.path());
    let auth = format!("Bearer {token}");
    let headers = [("Authorization", auth.as_str())];

    let cases = [
        (
            r#"{"project":"p","credential":"c","method":"POST","url":"https://api.example.com/"}"#,
            "method_unsupported",
        ),
        (
            r#"{"project":"p","credential":"c","method":"GET","url":"http://api.example.com/"}"#,
            "request_invalid",
        ),
        (
            r#"{"project":"p","credential":"c","method":"GET","url":"https://127.0.0.1/"}"#,
            "request_invalid",
        ),
        (
            r#"{"project":"p","credential":"c","method":"GET","url":"https://api.example.com/","body":"x"}"#,
            "arguments_invalid",
        ),
        ("not json", "arguments_invalid"),
    ];
    for (input, code) in cases {
        let (status, body) = send(port, "POST", "/api/relay/http", &headers, input);
        assert_eq!(status, 400, "{input}");
        assert_eq!(body["error"], code, "{input}");
    }

    for (input, code) in [
        (
            r#"{"project":"p","credential":"c","operation":"a /bin/sh"}"#,
            "request_invalid",
        ),
        (
            r#"{"project":"p","credential":"c","operation":"start","command":"anything"}"#,
            "arguments_invalid",
        ),
    ] {
        let (status, body) = send(port, "POST", "/api/relay/operation", &headers, input);
        assert_eq!(status, 400);
        assert_eq!(body["error"], code);
    }

    let oversized = format!(r#"{{"project":"{}"}}"#, "a".repeat(4096));
    let (status, body) = send(port, "POST", "/api/relay/http", &headers, &oversized);
    assert_eq!(status, 413);
    assert_eq!(body["error"], "body_too_large");

    for (method, path) in [
        ("GET", "/api/credentials"),
        ("GET", "http://api.example.com/"),
        ("GET", "http://api.example.com/api/status"),
        ("POST", "http://api.example.com/api/relay/http"),
        ("POST", "/api/relay/http?via=proxy"),
        ("POST", "/api/instances/join"),
    ] {
        let (status, body) = send(port, method, path, &headers, "");
        assert_eq!(status, 404, "{method} {path}");
        assert_eq!(body["error"], "unavailable_in_relay_mode");
    }

    let holding: Vec<_> = (0..4).map(|_| {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect relay");
        stream.set_read_timeout(Some(Duration::from_secs(5))).expect("read timeout");
        write!(stream, "POST /api/relay/http HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth}\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n").expect("send headers");
        let expected = b"HTTP/1.1 100 Continue\r\n\r\n";
        let mut interim = [0; b"HTTP/1.1 100 Continue\r\n\r\n".len()];
        stream.read_exact(&mut interim).expect("relay starts reading body");
        assert_eq!(&interim, expected);
        stream
    }).collect();
    let (status, body) = send(port, "POST", "/api/relay/http", &headers, VALID_BODY);
    assert_eq!(status, 429);
    assert_eq!(body["error"], "relay_busy");
    drop(holding);
}

#[test]
fn relay_proxy_fails_closed_without_sign_in_and_stops_cleanly() {
    let vault_dir = tempfile::tempdir().expect("temp dir");
    let (mut proxy, port, token) = spawn_relay(vault_dir.path());
    let auth = format!("Bearer {token}");

    let (status, body) = send(
        port,
        "POST",
        "/api/relay/http",
        &[("Authorization", &auth)],
        VALID_BODY,
    );
    assert_eq!(status, 503);
    let code = body["error"].as_str().expect("error code");
    assert!(
        matches!(code, "relay_not_signed_in" | "relay_requester_unavailable"),
        "{body}"
    );
    assert!(body.get("request_id").is_none());
    assert!(
        !body.to_string().contains(&token),
        "token must not appear in output"
    );

    let status_output = run_wispkey(vault_dir.path(), &["proxy", "status"]);
    let stdout = String::from_utf8_lossy(&status_output.stdout);
    assert!(stdout.contains("relay"), "{stdout}");
    assert!(
        !stdout.contains(&token),
        "proxy status must not print the token"
    );

    let stop = run_wispkey(vault_dir.path(), &["proxy", "stop"]);
    assert!(
        stop.status.success(),
        "proxy stop failed: {}",
        String::from_utf8_lossy(&stop.stderr)
    );
    assert!(wait_for_child_exit(&mut proxy.0, Duration::from_secs(10)).is_some());
    assert!(!vault_dir.path().join("proxy.json").exists());
}

#[test]
fn relay_flag_conflicts_with_vault_proxy_flags() {
    let vault_dir = tempfile::tempdir().expect("temp dir");
    for extra in [["--all-projects", ""], ["--listen", "tcp://127.0.0.1:0"]] {
        let args: Vec<&str> = ["serve", "--relay"]
            .into_iter()
            .chain(extra.into_iter().filter(|arg| !arg.is_empty()))
            .collect();
        let output = run_wispkey(vault_dir.path(), &args);
        assert!(!output.status.success(), "{args:?} must be rejected");
    }
    assert!(!vault_dir.path().join("proxy.json").exists());
}
