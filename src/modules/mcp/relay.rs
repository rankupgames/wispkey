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
const REFERENCES_TOOL: &str = "wispkey_relay_list";
const OPERATION_TOOL: &str = "wispkey_relay_operation_request";

pub(super) const INSTRUCTIONS: &str = concat!(
    "This server uses Cloud relay. Local vault lock state applies only to the local vault. ",
    "Use wispkey_relay_list to discover current project references. ",
    "Check requester sign-in or saved headless enrollment with `wispkey cloud relay status`. ",
    "Confirm active project pairing and the exact request capability with the owner. ",
    "Check `wispkey proxy status` for a running proxy in relay mode before using a named operation. ",
    "When approval is required, ask the owner to approve the exact request in the owner tray. ",
    "HTTPS relay returns HTTP status only. Named operations return an outcome only. ",
    "Use an approved owner-side route for response bodies unless a scoped response-body capability is available."
);

/// Stays below the Cloud five-minute admission limit, as in the relay CLI.
const RELAY_LIFETIME: Duration = Duration::from_secs(270);
const RELAY_POLL: Duration = Duration::from_secs(2);
const ARGUMENT_KEYS: [&str; 4] = ["project", "credential", "method", "url"];
const OPERATION_KEYS: [&str; 3] = ["project", "credential", "operation"];
pub(super) fn tool_definitions() -> Value {
    json!([{
        "name": REFERENCES_TOOL,
        "description": "List current HTTPS credential names and named SSH operations for a paired project. Omit project for a saved enrollment. Each use still requires owner policy checks.",
        "inputSchema": {"type":"object", "properties":{"project":{"type":"string"}}, "additionalProperties":false}
    }, {
        "name": RELAY_TOOL,
        "description": "Send one GET or HEAD HTTPS request through Cloud relay. Check requester sign-in or headless enrollment, approved project pairing, and the allowed destination with the owner. Ask for owner tray approval when required by policy. Returns the request ID, terminal outcome and HTTP status only. Use an approved response-body route to read content.",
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
        "description": "Request a fixed SSH helper operation or SFTP manifest from the owner catalog using a running requester proxy in relay mode. Confirm the operation ID and its project, credential, and requester binding with the owner. Ask the owner to approve the request once in the tray. Returns only the request ID and outcome. Check with the owner before retrying an uncertain outcome.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": { "type": "string", "description": "Project paired with this requester" },
                "credential": { "type": "string", "description": "Credential name bound to the operation by the owner" },
                "operation": { "type": "string", "description": "Operation ID from the owner's catalog" },
                "action": {"type":"string","enum":["exec","upload","download","upload-overwrite","download-overwrite"],"default":"exec"}
            },
            "required": OPERATION_KEYS,
            "additionalProperties": false
        }
    }])
}

pub(super) async fn call_tool(tool_name: &str, arguments: &Value) -> Value {
    match tool_name {
        REFERENCES_TOOL => {
            let fields = match argument_fields(arguments, &["project"]) {
                Ok(fields) => fields,
                Err(code) => return relay_error(code, None),
            };
            let project = if fields.contains_key("project") {
                match text_field(fields, "project", 128) {
                    Ok(project) => project,
                    Err(code) => return relay_error(code, None),
                }
            } else {
                match cloud::enrollment_summary() {
                    Ok(Some(project)) => project,
                    Ok(None) => return relay_error("project_required", None),
                    Err(_) => return relay_error("relay_requester_unavailable", None),
                }
            };
            request_owner(&RelayRequest::references(project, None)).await
        }
        RELAY_TOOL => match parse_arguments(arguments) {
            Ok(request) => request_owner(&request).await,
            Err(code) => relay_error(code, None),
        },
        OPERATION_TOOL => {
            let input = match parse_operation_arguments(arguments) {
                Ok(input) => input,
                Err(code) => return relay_error(code, None),
            };
            match request_relay_operation(&input, |event| crate::audit::tools::step(event, None))
                .await
            {
                Ok(body) => {
                    let is_error = body["outcome"] != "released";
                    tool_text(body, is_error)
                }
                Err(code) => relay_error(code, None),
            }
        }
        _ => relay_error("tool_unavailable_in_relay_mode", None),
    }
}

/// Refresh once at startup, then leave room for delivery in the shared
/// one-hour Cloud retention window (1024 rows for up to 32 enrollments).
pub(super) async fn refresh_enrolled_references() {
    while let Ok(Some(project)) = cloud::enrollment_summary() {
        let result = request_owner(&RelayRequest::references(project, None)).await;
        if result["isError"] != false {
            tracing::warn!(
                "relay references unavailable, use wispkey_relay_list for the current owner state"
            );
        }
        tokio::time::sleep(Duration::from_secs(180)).await;
    }
}

async fn request_owner(request: &RelayRequest) -> Value {
    let flow = match cloud::RequesterFlow::load() {
        Ok(flow) => flow,
        Err(error) => {
            return relay_error(RequesterError::load_code(&error), None);
        }
    };
    crate::audit::tools::step("ToolRelaySubmitting", None);
    let receipt = match flow.submit(request, RELAY_LIFETIME).await {
        Ok(receipt) => receipt,
        Err(error) => return requester_error(&error, None),
    };
    // No reconcile here: an unconfirmed create is reported, never replayed.
    let Some(request_id) = receipt.server_id() else {
        return relay_error(RequesterError::Unconfirmed.public_code(), None);
    };
    crate::audit::tools::step("ToolRelayWaiting", None);
    match flow.wait(&receipt, RELAY_POLL).await {
        Ok(callback) if callback.references.is_some() => {
            crate::audit::tools::remote(callback.outcome(), callback.http_status());
            tool_text(json!(callback.references), false)
        }
        Ok(callback) => outcome_result(request_id, callback.outcome(), callback.http_status()),
        Err(error) => requester_error(&error, Some(request_id)),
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
    let fields = argument_fields(arguments, &["project", "credential", "operation", "action"])?;
    let operation = text_field(fields, "operation", 64)?;
    if !crate::core::relay::valid_operation_id(&operation) {
        return Err("operation_invalid");
    }
    Ok(RelayOperationInput {
        action: fields
            .get("action")
            .map(|value| serde_json::from_value(value.clone()))
            .transpose()
            .map_err(|_| "action_invalid")?
            .unwrap_or_default(),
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
    crate::audit::tools::remote(outcome, http_status);
    let body = json!({
        "request_id": request_id.to_string(),
        "outcome": outcome,
        "http_status": http_status,
    });
    tool_text(body, outcome != RequesterOutcome::Released)
}

fn relay_error(code: &str, request_id: Option<uuid::Uuid>) -> Value {
    tool_text(error_body(code, request_id), true)
}

fn requester_error(error: &RequesterError, request_id: Option<uuid::Uuid>) -> Value {
    let mut body = error_body(error.public_code(), request_id);
    if let Some(hint) = error.hint() {
        body["hint"] = json!(hint);
    }
    tool_text(body, true)
}

fn error_body(code: &str, request_id: Option<uuid::Uuid>) -> Value {
    let mut body = json!({ "error": code });
    if let Some(id) = request_id {
        body["request_id"] = json!(id.to_string());
    }
    body
}

fn relay_hint(code: &str) -> Option<&'static str> {
    match code {
        "relay_not_signed_in" | "relay_requester_unavailable" | "relay_binding_changed" => Some(
            "check requester sign-in or saved enrollment with `wispkey cloud relay status` and confirm active project pairing with the owner",
        ),
        "relay_owner_unavailable" => {
            Some("check whether the Cloud Relay owner tray is signed out or offline")
        }
        "relay_owner_locked" => Some("unlock the vault in the owner tray"),
        "relay_owner_session_expired" => Some("sign in to Cloud Relay from the owner tray"),
        "relay_proxy_unavailable"
        | "relay_proxy_required"
        | "relay_proxy_operation_unavailable" => Some(
            "check `wispkey proxy status` for a running relay proxy that supports named operations",
        ),
        "relay_unconfirmed"
        | "relay_proxy_unconfirmed"
        | "relay_proxy_response_invalid"
        | "relay_deadline_passed"
        | "relay_result_mismatch"
        | "outcome_unknown" => {
            Some("check the request with the owner or destination before retrying")
        }
        _ => None,
    }
}

fn tool_text(mut body: Value, is_error: bool) -> Value {
    if let Some(hint) = body["error"]
        .as_str()
        .or_else(|| body["outcome"].as_str())
        .and_then(relay_hint)
    {
        body["hint"] = json!(hint);
    }
    json!({
        "content": [{ "type": "text", "text": body.to_string() }],
        "isError": is_error
    })
}

#[cfg(test)]
mod tests;
