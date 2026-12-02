/*
 * Author: Miguel A. Lopez
 * Company: RankUp Games LLC
 * Project: WispKey
 * Description: Remote-only MCP mode. Requests run through the signed-in, paired
 *              relay requester. It never
 *              opens the local vault, reads sideloads or calls local tools.
 * Created: 2026-11-28
 * Last Modified: 2026-11-28
 */

use std::time::Duration;

use serde_json::{Map, Value, json};

use crate::cloud::{self, RequesterError, RequesterOutcome};
use crate::core::relay::{RelayRequest, parse_relay_http_target, valid_text};
use crate::proxy::{RelayOperationInput, request_relay_operation};

pub(super) const RELAY_TOOL: &str = "wispkey_relay_http_request";
const OPERATION_TOOL: &str = "wispkey_relay_operation_request";

/// Stays below the Cloud five-minute admission limit, as in the relay CLI.
const RELAY_LIFETIME: Duration = Duration::from_secs(270);
const RELAY_POLL: Duration = Duration::from_secs(2);
const ARGUMENT_KEYS: [&str; 4] = ["project", "credential", "method", "url"];
const OPERATION_KEYS: [&str; 3] = ["project", "credential", "operation"];
const LOGIN_HINT: &str =
    "run `wispkey cloud relay login --requester`, then `wispkey cloud relay pair`";

pub(super) fn tool_definitions() -> Value {
    json!([{
        "name": RELAY_TOOL,
        "description": "Send one GET or HEAD HTTPS request through the paired WispKey relay. Owner policy determines whether tray approval is required. Returns the request ID, terminal outcome and HTTP status. Requires relay sign-in and approved pairing for the project.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": { "type": "string", "description": "Owner project paired with this requester" },
                "credential": { "type": "string", "description": "Credential name in the owner project" },
                "method": { "type": "string", "enum": ["GET", "HEAD"] },
                "url": { "type": "string", "description": "Canonical https:// URL with a domain host, no userinfo or fragment" }
            },
            "required": ARGUMENT_KEYS,
            "additionalProperties": false
        }
    }, {
        "name": OPERATION_TOOL,
        "description": "Request one named operation configured by the owner for this paired device. The relay asks the owner for one-time approval and returns status only. A relay error or unknown outcome requires checking the owner or destination before requesting again.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": { "type": "string", "description": "Project paired with this requester" },
                "credential": { "type": "string", "description": "Credential name bound to the operation by the owner" },
                "operation": { "type": "string", "description": "Operation ID from the owner's catalog" }
            },
            "required": OPERATION_KEYS,
            "additionalProperties": false
        }
    }])
}

pub(super) async fn call_tool(tool_name: &str, arguments: &Value) -> Value {
    match tool_name {
        RELAY_TOOL => match parse_arguments(arguments) {
            Ok(request) => request_http(&request).await,
            Err(code) => relay_error(code, None, None),
        },
        OPERATION_TOOL => {
            let input = match parse_operation_arguments(arguments) {
                Ok(input) => input,
                Err(code) => return relay_error(code, None, None),
            };
            match request_relay_operation(&input).await {
                Ok(body) => tool_text(&body, body["outcome"] != "released"),
                Err(code) => relay_error(
                    code,
                    None,
                    Some("check `wispkey proxy status` and the owner before retrying"),
                ),
            }
        }
        _ => relay_error("tool_unavailable_in_relay_mode", None, None),
    }
}

async fn request_http(request: &RelayRequest) -> Value {
    let flow = match cloud::RequesterFlow::load() {
        Ok(flow) => flow,
        Err(error) => {
            return relay_error(RequesterError::load_code(&error), None, Some(LOGIN_HINT));
        }
    };
    let receipt = match flow.submit(request, RELAY_LIFETIME).await {
        Ok(receipt) => receipt,
        Err(error) => return relay_error(error.public_code(), None, None),
    };
    // No reconcile here: an unconfirmed create is reported, never replayed.
    let Some(request_id) = receipt.server_id() else {
        return relay_error(RequesterError::Unconfirmed.public_code(), None, None);
    };
    match flow.wait(&receipt, RELAY_POLL).await {
        Ok(callback) => outcome_result(request_id, callback.outcome(), callback.http_status()),
        Err(error) => relay_error(error.public_code(), Some(request_id), None),
    }
}

fn argument_fields<'a>(
    arguments: &'a Value,
    allowed_keys: &[&str],
) -> Result<&'a Map<String, Value>, &'static str> {
    let fields = arguments.as_object().ok_or("arguments_invalid")?;
    if fields
        .keys()
        .any(|key| !allowed_keys.contains(&key.as_str()))
    {
        return Err("argument_unsupported");
    }
    Ok(fields)
}

fn parse_operation_arguments(arguments: &Value) -> Result<RelayOperationInput, &'static str> {
    let fields = argument_fields(arguments, &OPERATION_KEYS)?;
    let operation = text_field(fields, "operation", 64)?;
    if !crate::operations::valid_operation_id(&operation) {
        return Err("operation_invalid");
    }
    Ok(RelayOperationInput {
        project: text_field(fields, "project", 128)?,
        credential: text_field(fields, "credential", 128)?,
        operation,
    })
}

fn parse_arguments(arguments: &Value) -> Result<RelayRequest, &'static str> {
    let fields = argument_fields(arguments, &ARGUMENT_KEYS)?;
    let project = text_field(fields, "project", 128)?;
    let credential = text_field(fields, "credential", 128)?;
    let action = match fields.get("method").and_then(Value::as_str) {
        Some("GET") => "http.get",
        Some("HEAD") => "http.head",
        _ => return Err("method_unsupported"),
    };
    let target = text_field(fields, "url", 512)?;
    if parse_relay_http_target(&target).is_err() {
        return Err("url_invalid");
    }
    Ok(RelayRequest {
        project,
        credential,
        action: action.into(),
        target,
    })
}

fn text_field(fields: &Map<String, Value>, key: &str, max: usize) -> Result<String, &'static str> {
    let value = fields
        .get(key)
        .and_then(Value::as_str)
        .ok_or("argument_missing")?;
    if valid_text(value, max) {
        Ok(value.to_owned())
    } else {
        Err("argument_invalid")
    }
}

fn outcome_result(
    request_id: uuid::Uuid,
    outcome: RequesterOutcome,
    http_status: Option<u16>,
) -> Value {
    let body = json!({
        "request_id": request_id.to_string(),
        "outcome": outcome,
        "http_status": http_status,
    });
    tool_text(&body, outcome != RequesterOutcome::Released)
}

fn relay_error(code: &str, request_id: Option<uuid::Uuid>, hint: Option<&str>) -> Value {
    let mut body = json!({ "error": code });
    if let Some(id) = request_id {
        body["request_id"] = json!(id.to_string());
    }
    if code == "relay_unconfirmed" {
        body["hint"] = json!("creation may have reached Cloud; do not retry blindly");
    } else if let Some(hint) = hint {
        body["hint"] = json!(hint);
    }
    tool_text(&body, true)
}

fn tool_text(body: &Value, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": body.to_string() }],
        "isError": is_error
    })
}

#[cfg(test)]
mod tests;
