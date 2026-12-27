use serde_json::{Value, json};

use super::*;
use crate::cloud::{CloudError, relay::RelayError};

fn args(method: &str, url: &str) -> Value {
    json!({"project": "default", "credential": "service-api", "method": method, "url": url})
}

fn body(result: &Value) -> Value {
    serde_json::from_str(result["content"][0]["text"].as_str().expect("text")).expect("json")
}

#[test]
fn parses_get_and_head_into_relay_actions() {
    let get = parse_arguments(&args("GET", "https://api.example.com/status")).expect("get");
    assert_eq!(get.action, "http.get");
    assert_eq!(get.target, "https://api.example.com/status");
    let head = parse_arguments(&args("HEAD", "https://api.example.com/")).expect("head");
    assert_eq!(head.action, "http.head");
}

#[test]
fn rejects_unsupported_methods_and_targets() {
    for method in ["POST", "get", "DELETE"] {
        assert_eq!(
            parse_arguments(&args(method, "https://api.example.com/")).err(),
            Some("method_unsupported")
        );
    }
    for url in [
        "http://api.example.com/",
        "https://api.example.com/#frag",
        "https://user:pw@api.example.com/",
        "https://API.example.com/",
        "https://api.example.com",
        "https://localhost/",
        "https://127.0.0.1/",
        " https://api.example.com/",
    ] {
        assert!(parse_arguments(&args("GET", url)).is_err(), "{url}");
    }
}

#[test]
fn rejects_extra_missing_and_unsafe_text_arguments() {
    let mut extra = args("GET", "https://api.example.com/");
    extra["headers"] = json!({"x": "y"});
    assert_eq!(parse_arguments(&extra).err(), Some("argument_unsupported"));
    let mut missing = args("GET", "https://api.example.com/");
    missing.as_object_mut().unwrap().remove("credential");
    assert_eq!(parse_arguments(&missing).err(), Some("argument_missing"));
    let mut control = args("GET", "https://api.example.com/");
    control["project"] = json!("a\nb");
    assert_eq!(parse_arguments(&control).err(), Some("argument_invalid"));
    assert_eq!(parse_arguments(&json!([])).err(), Some("arguments_invalid"));
}

#[test]
fn outcome_result_exposes_only_terminal_metadata() {
    let id = uuid::Uuid::nil();
    let released = outcome_result(id, RequesterOutcome::Released, Some(204));
    assert_eq!(released["isError"], false);
    assert_eq!(
        body(&released),
        json!({"request_id": id.to_string(), "outcome": "released", "http_status": 204})
    );
    let denied = outcome_result(id, RequesterOutcome::Denied, None);
    assert_eq!(denied["isError"], true);
    assert_eq!(body(&denied)["outcome"], "denied");
}

#[test]
fn invalid_enrollment_explains_renewal_without_naming_a_cause() {
    let rejected = RequesterError::from(RelayError::Rejected {
        status: 401,
        code: "invalid_enrollment".into(),
    });
    assert_eq!(rejected, RequesterError::EnrollmentRejected);
    assert_eq!(rejected.public_code(), "relay_rejected");
    let reply = body(&requester_error(&rejected, None));
    assert_eq!(
        reply,
        json!({"error": "relay_rejected", "hint": crate::cloud::ENROLLMENT_REJECTED_HINT})
    );
    let message = rejected.to_string();
    assert!(message.contains("--renew") && !message.contains("invalid_enrollment"));
    assert!(
        !message.contains("expired"),
        "Cloud does not report the cause"
    );

    // Other rejections keep the generic code and no hint.
    for (status, code) in [
        (403, "invalid_enrollment"),
        (401, "unauthorized"),
        (429, "relay_queue_full"),
    ] {
        let other = RequesterError::from(RelayError::Rejected {
            status,
            code: code.into(),
        });
        assert!(other.hint().is_none(), "{status} {code}");
        assert_eq!(
            body(&requester_error(&other, None)),
            json!({"error": "relay_rejected"})
        );
    }
}

#[test]
fn requester_errors_map_to_fixed_codes() {
    let unavailable = RequesterError::from(RelayError::Rejected {
        status: 503,
        code: "owner_unavailable".into(),
    });
    assert_eq!(unavailable.public_code(), "relay_owner_unavailable");
    assert!(unavailable.to_string().contains("signed out"));

    let locked = RequesterError::from(RelayError::Rejected {
        status: 423,
        code: "owner_locked".into(),
    });
    assert_eq!(
        body(&relay_error(locked.public_code(), None)),
        json!({"error":"relay_owner_locked","hint":"unlock the vault in the owner tray"})
    );

    let expired = RequesterError::from(RelayError::Rejected {
        status: 409,
        code: "owner_session_expired".into(),
    });
    assert_eq!(expired, RequesterError::OwnerSessionExpired);
    let result = relay_error(expired.public_code(), None);
    assert_eq!(
        body(&result),
        json!({"error": "relay_owner_session_expired", "hint": "sign in to Cloud Relay from the owner tray"})
    );

    let rejected = RequesterError::Transport(RelayError::Rejected {
        status: 403,
        code: "secret-bearing detail".into(),
    });
    assert_eq!(rejected.public_code(), "relay_rejected");
    assert_eq!(
        RequesterError::Transport(RelayError::Unconfirmed).public_code(),
        "relay_unconfirmed"
    );
    assert_eq!(
        RequesterError::load_code(&CloudError::ApiError(
            "relay_requester_not_initialized".into()
        )),
        "relay_requester_unavailable"
    );
    for code in [
        "relay_unconfirmed",
        "relay_proxy_unconfirmed",
        "relay_transport_failed",
        "relay_proxy_operation_unavailable",
        "relay_deadline_passed",
        "relay_result_mismatch",
    ] {
        let unconfirmed = relay_error(code, None);
        assert_eq!(unconfirmed["isError"], true);
        assert!(
            body(&unconfirmed)["hint"]
                .as_str()
                .unwrap()
                .contains("check the request with the owner or destination before retrying")
        );
    }
}

#[tokio::test]
async fn local_tool_names_are_unavailable() {
    for name in [
        "wispkey_list",
        "wispkey_get_token",
        "wispkey_set",
        "unknown",
    ] {
        let result = call_tool(name, &json!({})).await;
        assert_eq!(body(&result)["error"], "tool_unavailable_in_relay_mode");
    }
}

#[test]
fn named_operations_preserve_legacy_requests_and_explicit_transfer_consent() {
    let mut input = json!({"project":"default","credential":"identity","operation":"fixture"});
    let legacy = parse_operation_arguments(&input).unwrap();
    assert_eq!(serde_json::to_value(legacy).unwrap(), input);
    for field in ["host", "command", "args"] {
        let mut direct = input.clone();
        direct[field] = json!("unlisted");
        assert_eq!(
            parse_operation_arguments(&direct).err(),
            Some("argument_unsupported")
        );
    }
    for (action, wire) in [
        ("http", "operation.http-loopback"),
        ("upload", "operation.sftp-upload"),
        ("download", "operation.sftp-download"),
        ("upload-overwrite", "operation.sftp-upload-replace"),
        ("download-overwrite", "operation.sftp-download-replace"),
    ] {
        input["action"] = json!(action);
        let parsed = parse_operation_arguments(&input).unwrap();
        assert_eq!(parsed.action.wire(), wire);
        assert_eq!(serde_json::to_value(parsed).unwrap(), input);
    }
    for invalid in [json!("put"), json!(null), json!(true)] {
        input["action"] = invalid;
        assert!(parse_operation_arguments(&input).is_err());
    }
    let tools = tool_definitions();
    let operation = tools
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == OPERATION_TOOL)
        .unwrap();
    assert!(
        operation["inputSchema"]["properties"]["action"]["enum"]
            .as_array()
            .unwrap()
            .contains(&json!("http"))
    );
    input["action"] = json!("http");
    input["url"] = json!("http://127.0.0.1:9000");
    assert!(parse_operation_arguments(&input).is_err());
    input.as_object_mut().unwrap().remove("url");
    input["action"] = json!("upload");
    input["path"] = json!("/other/file");
    assert!(parse_operation_arguments(&input).is_err());
}

fn api_args() -> Value {
    json!({"credential":"service-api","method":"PATCH","url":"https://api.example.com/items/42"})
}

#[test]
fn api_arguments_stay_in_the_enrolled_project_and_keep_a_null_body() {
    let mut input = api_args();
    let parse = |input: &Value, enrolled| {
        parse_api_arguments(input, enrolled)
            .map(|bytes| serde_json::from_slice::<Value>(&bytes).unwrap())
    };
    assert_eq!(parse(&input, None), Err("project_required"));
    let absent = parse(&input, Some("default")).unwrap();
    assert_eq!(absent["project"], "default");
    assert!(absent["target"].get("json").is_none());
    input["json"] = Value::Null;
    let null = parse(&input, Some("default")).unwrap();
    assert_eq!(null["target"].get("json"), Some(&Value::Null));
    input["project"] = json!("other");
    assert_eq!(parse(&input, Some("default")), Err("project_not_enrolled"));
    assert_eq!(parse(&input, None).unwrap()["project"], "other");
}

#[test]
fn api_selectors_preserve_json_keys_and_reject_malformed_escapes() {
    let mut input = api_args();
    for path in ["/build.id", "/artifact~1id", "/trailing ", "/café\n", "/~0"] {
        input["select"] = json!(path);
        let bytes = parse_api_arguments(&input, Some("default")).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["target"]["select"],
            path
        );
    }
    for path in [
        "no-root",
        "/bad~2",
        "/bad~",
        &format!("/{}", "a".repeat(128)),
    ] {
        input["select"] = json!(path);
        assert_eq!(
            parse_api_arguments(&input, Some("default")).unwrap_err(),
            "argument_invalid"
        );
    }
}

#[test]
fn api_arguments_reject_extra_fields_bad_targets_and_large_requests() {
    for (key, value, error) in [
        ("headers", json!({"x":"y"}), "argument_unsupported"),
        ("file", json!("C:/private"), "argument_unsupported"),
        ("url", json!("http://api.example.com/"), "url_invalid"),
        ("select", Value::Null, "argument_missing"),
        ("json", json!("x".repeat(2048)), "request_too_large"),
    ] {
        let mut input = api_args();
        input[key] = value;
        assert_eq!(
            parse_api_arguments(&input, Some("default")).unwrap_err(),
            error,
            "{key}"
        );
    }
}

#[test]
fn api_and_upload_urls_share_the_serialized_request_budget() {
    let mut input = api_args();
    input["url"] = json!(format!("https://api.example.com/{}", "x".repeat(700)));
    assert!(parse_api_arguments(&input, Some("default")).is_ok());
    input["content_type"] = json!("application/octet-stream");
    input["body_text"] = json!("sample");
    assert!(parse_upload_arguments(&input, Some("default")).is_ok());
    input["url"] = json!(format!("https://api.example.com/{}", "x".repeat(1950)));
    assert_eq!(
        parse_upload_arguments(&input, Some("default")).unwrap_err(),
        "request_too_large"
    );
}

#[test]
fn upload_arguments_bind_one_bounded_inline_body() {
    let mut base = api_args();
    base["content_type"] = json!("application/octet-stream");
    let parse = |changes: Value| {
        let mut input = base.clone();
        input
            .as_object_mut()
            .unwrap()
            .extend(changes.as_object().unwrap().clone());
        parse_upload_arguments(&input, Some("default"))
    };
    for (changes, expected) in [
        (json!({"body_text":"caf\u{e9}"}), "caf\u{e9}".as_bytes()),
        (json!({"body_base64":"AP8="}), &[0, 255][..]),
    ] {
        let (input, body) = parse(changes).unwrap();
        assert_eq!(body, expected);
        let input: Value = serde_json::from_slice(&input).unwrap();
        let meta: UploadMeta = serde_json::from_value(input["target"]["upload"].clone()).unwrap();
        assert!(meta.matches(expected));
    }
    let largest = "x".repeat(MAX_INLINE_UPLOAD_BYTES);
    assert!(parse(json!({"body_text":largest})).is_ok());
    let encode = |body: &[u8]| base64::engine::general_purpose::STANDARD.encode(body);
    assert!(parse(json!({"body_base64":encode(largest.as_bytes())})).is_ok());
    let over = format!("{largest}x");
    for (changes, error) in [
        (json!({}), "body_required_once"),
        (
            json!({"body_text":"a","body_base64":"YQ=="}),
            "body_required_once",
        ),
        (json!({"body_text":""}), "body_invalid"),
        (json!({"body_base64":"not base64"}), "body_invalid"),
        (json!({"body_text":over}), "body_too_large"),
        (
            json!({"body_base64":encode(over.as_bytes())}),
            "body_too_large",
        ),
        (
            json!({"body_text":"a","content_type":"text"}),
            "content_type_invalid",
        ),
        (
            json!({"body_text":"a","path":"C:/private"}),
            "argument_unsupported",
        ),
    ] {
        assert_eq!(parse(changes).unwrap_err(), error);
    }
}
