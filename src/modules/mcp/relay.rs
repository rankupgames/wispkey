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

use base64::Engine;
use serde_json::{Map, Value, json};

use crate::cloud::{self, OwnerPresence, RequesterError, RequesterOutcome};
use crate::core::relay::{
    ApiTarget, RelayRequest, UploadMeta, parse_relay_http_target, valid_text,
};
use crate::proxy::{
    RELAY_MODE, RelayOperationInput, lifecycle, relay_api_succeeded, request_api,
    request_relay_operation, request_upload,
};

pub(super) const RELAY_TOOL: &str = "wispkey_relay_http_request";
const REFERENCES_TOOL: &str = "wispkey_relay_list";
const OPERATION_TOOL: &str = "wispkey_relay_operation_request";
const STATUS_TOOL: &str = "wispkey_relay_status";
pub(super) const API_TOOL: &str = "wispkey_relay_api_request";
const UPLOAD_TOOL: &str = "wispkey_relay_upload_request";

pub(super) const INSTRUCTIONS: &str = concat!(
    "This server uses Cloud relay. Local vault lock state applies only to the local vault. ",
    "Use wispkey_relay_status to check the requester, owner and relay proxy. ",
    "Use wispkey_relay_list to discover current project references. ",
    "Confirm active project pairing and the exact request capability with the owner. ",
    "API calls, uploads and named operations need a running proxy in relay mode. ",
    "Each one needs its own owner approval. Never send secret values in their arguments. ",
    "If a request is denied, stop. If its outcome is uncertain, check with the owner or destination before retrying. ",
    "When approval is required, ask the owner to approve the exact request in the owner tray. ",
    "HTTPS relay returns HTTP status only. API calls and uploads can also return one selected boolean, integer or UUID. ",
    "Named operations return an outcome only. ",
    "Use an approved owner-side route for response bodies unless a scoped response-body capability is available."
);

/// Stays below the Cloud five-minute admission limit, as in the relay CLI.
const RELAY_LIFETIME: Duration = Duration::from_secs(270);
const RELAY_POLL: Duration = Duration::from_secs(2);
const ARGUMENT_KEYS: [&str; 4] = ["project", "credential", "method", "url"];
const OPERATION_KEYS: [&str; 3] = ["project", "credential", "operation"];
/// Matches the relay CLI and loopback proxy input limit.
const MAX_API_INPUT_BYTES: usize = 2048;
/// Tool arguments pass through the model context. Larger files use the relay CLI.
const MAX_INLINE_UPLOAD_BYTES: usize = 64 * 1024;
const MAX_INLINE_UPLOAD_BASE64: usize = MAX_INLINE_UPLOAD_BYTES.div_ceil(3) * 4;
const OWNER_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) fn tool_definitions() -> Value {
    json!([{
        "name": REFERENCES_TOOL,
        "description": "List current HTTPS credential names and named SSH, SFTP and loopback HTTP operations for a paired project. Omit project for a saved enrollment. Each use still requires owner policy checks.",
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
        "description": "Request a fixed SSH helper, SFTP transfer or loopback HTTP operation from the owner catalog using a running requester proxy in relay mode. Confirm the operation ID and its project, credential, and requester binding with the owner. Ask the owner to approve the request once in the tray. Returns only the request ID and outcome. Check with the owner before retrying an uncertain outcome.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": { "type": "string", "description": "Project paired with this requester" },
                "credential": { "type": "string", "description": "Credential name bound to the operation by the owner" },
                "operation": { "type": "string", "description": "Operation ID from the owner's catalog" },
                "action": {"type":"string","enum":["exec","upload","download","upload-overwrite","download-overwrite","http"],"default":"exec"}
            },
            "required": OPERATION_KEYS,
            "additionalProperties": false
        }
    }, {
        "name": STATUS_TOOL,
        "description": "Check this requester's saved sign-in, enrolled project, owner availability and relay proxy state. It does not prove that the owner allows a request.",
        "inputSchema": {"type":"object", "properties":{}, "additionalProperties":false}
    }, {
        "name": API_TOOL,
        "description": "Send one HTTPS API call through a running relay proxy. The owner reviews the method, URL, JSON body and selector, then approves each call in the tray. The owner vault adds the credential. Never include secret values. Returns the request ID, outcome, HTTP status and an optional selected boolean, integer or UUID, never the response body. If denied, stop. Check with the owner or destination before retrying a write or an uncertain outcome.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": { "type": "string", "description": "Paired project. Omit for a saved enrollment" },
                "credential": { "type": "string", "description": "Credential name in the owner project" },
                "method": { "type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"] },
                "url": { "type": "string", "description": "Canonical https:// URL with a domain host, no userinfo or fragment" },
                "json": { "description": "Optional public JSON body, not for GET. The whole request must fit in 2048 bytes" },
                "select": { "type": "string", "maxLength": 128, "description": "Optional path to one response field, such as /result/id" }
            },
            "required": ["credential", "method", "url"],
            "additionalProperties": false
        }
    }, {
        "name": UPLOAD_TOOL,
        "description": "Send one inline HTTPS upload of at most 64 KiB through a running relay proxy. It accepts no file paths. The owner reviews the method, URL, content type, size and SHA-256, never the body, then approves each upload in the tray. Never include secret values. For a larger file, the requester's operator can run `wispkey cloud relay upload`. Returns the same result as wispkey_relay_api_request.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": { "type": "string", "description": "Paired project. Omit for a saved enrollment" },
                "credential": { "type": "string", "description": "Credential name in the owner project" },
                "method": { "type": "string", "enum": ["POST", "PUT", "PATCH"] },
                "url": { "type": "string", "description": "Canonical https:// URL with a domain host, no userinfo or fragment" },
                "content_type": { "type": "string", "maxLength": 200, "description": "Full media type, including any multipart boundary" },
                "body_text": { "type": "string", "maxLength": MAX_INLINE_UPLOAD_BYTES, "description": "UTF-8 body. Set exactly one of body_text and body_base64" },
                "body_base64": { "type": "string", "maxLength": MAX_INLINE_UPLOAD_BASE64, "description": "Standard padded Base64 body" },
                "select": { "type": "string", "maxLength": 128, "description": "Optional path to one response field, such as /id" }
            },
            "required": ["credential", "method", "url", "content_type"],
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
        STATUS_TOOL => match argument_fields(arguments, &[]) {
            Ok(_) => requester_status().await,
            Err(code) => relay_error(code, None),
        },
        API_TOOL => {
            let input = enrolled_project()
                .and_then(|enrolled| parse_api_arguments(arguments, enrolled.as_deref()));
            match input {
                Ok(input) => api_result(request_api(&input).await),
                Err(code) => relay_error(code, None),
            }
        }
        UPLOAD_TOOL => {
            let input = enrolled_project()
                .and_then(|enrolled| parse_upload_arguments(arguments, enrolled.as_deref()));
            match input {
                Ok((input, body)) => api_result(request_upload(&input, body).await),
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

/// Local state plus one owner lookup. Omits account IDs, keys and proxy tokens.
async fn requester_status() -> Value {
    let Ok(requester) = cloud::requester_settings() else {
        return relay_error("relay_requester_unavailable", None);
    };
    let Ok(sign_in) = cloud::relay_status() else {
        return relay_error("relay_requester_unavailable", None);
    };
    let proxy = lifecycle::read_status().await;
    let relay_proxy = proxy.healthy
        && proxy
            .metadata
            .is_some_and(|metadata| metadata.mode == RELAY_MODE);
    let (state, project, owner) = match requester {
        Some((key, project)) if project.is_some() || sign_in.authenticated => {
            let state = if project.is_some() {
                "enrolled"
            } else {
                "signed_in"
            };
            (state, project, owner_state(key).await)
        }
        _ => ("not_signed_in", None, "not_checked"),
    };
    tool_text(
        json!({
            "requester": state,
            "project": project,
            "owner": owner,
            "relay_proxy": if relay_proxy { "running" } else { "not_running" },
        }),
        false,
    )
}

async fn owner_state(requester: [u8; 32]) -> &'static str {
    let lookup = async {
        let flow =
            cloud::RequesterFlow::load().map_err(|error| RequesterError::load_code(&error))?;
        flow.owner_presence(requester)
            .await
            .map_err(|error| error.public_code())
    };
    match tokio::time::timeout(OWNER_LOOKUP_TIMEOUT, lookup).await {
        Ok(Ok(OwnerPresence::Unlocked)) => "ready",
        Ok(Ok(OwnerPresence::Locked)) => "relay_owner_locked",
        Ok(Ok(OwnerPresence::SessionExpired)) => "relay_owner_session_expired",
        Ok(Ok(OwnerPresence::Unavailable)) => "relay_owner_unavailable",
        Ok(Ok(OwnerPresence::Unknown)) => "unknown",
        Ok(Err(code)) => code,
        Err(_) => "relay_transport_failed",
    }
}

fn enrolled_project() -> Result<Option<String>, &'static str> {
    cloud::enrollment_summary().map_err(|_| "relay_requester_unavailable")
}

/// A saved enrollment covers one project. The owner still checks every pairing.
fn scoped_project(
    fields: &Map<String, Value>,
    enrolled: Option<&str>,
) -> Result<String, &'static str> {
    if !fields.contains_key("project") {
        return enrolled.map(str::to_owned).ok_or("project_required");
    }
    let project = text_field(fields, "project", 128)?;
    if enrolled.is_some_and(|enrolled| enrolled != project) {
        return Err("project_not_enrolled");
    }
    Ok(project)
}

/// Inspect only the outbound body. MCP metadata is never sent upstream.
pub(super) fn exact_api_body(line: &str) -> bool {
    #[derive(serde::Deserialize)]
    struct Call<'a> {
        #[serde(borrow)]
        params: Params<'a>,
    }
    #[derive(serde::Deserialize)]
    struct Params<'a> {
        #[serde(borrow)]
        arguments: Arguments<'a>,
    }
    #[derive(serde::Deserialize)]
    struct Arguments<'a> {
        #[serde(borrow)]
        json: &'a serde_json::value::RawValue,
    }
    serde_json::from_str::<Call<'_>>(line).is_ok_and(|call| {
        crate::core::relay::numbers_are_exact(call.params.arguments.json.get().as_bytes())
    })
}

fn parse_api_arguments(arguments: &Value, enrolled: Option<&str>) -> Result<Vec<u8>, &'static str> {
    let fields = argument_fields(
        arguments,
        &["project", "credential", "method", "url", "json", "select"],
    )?;
    api_input(fields, enrolled, fields.get("json").cloned(), None)
}

fn parse_upload_arguments(
    arguments: &Value,
    enrolled: Option<&str>,
) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    let fields = argument_fields(
        arguments,
        &[
            "project",
            "credential",
            "method",
            "url",
            "content_type",
            "body_text",
            "body_base64",
            "select",
        ],
    )?;
    let (text, encoded, limit) = match (fields.get("body_text"), fields.get("body_base64")) {
        (Some(text), None) => (text, false, MAX_INLINE_UPLOAD_BYTES),
        (None, Some(text)) => (text, true, MAX_INLINE_UPLOAD_BASE64),
        _ => return Err("body_required_once"),
    };
    let text = text.as_str().ok_or("argument_invalid")?;
    if text.len() > limit {
        return Err("body_too_large");
    }
    let body = if encoded {
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .map_err(|_| "body_invalid")?
    } else {
        text.as_bytes().to_vec()
    };
    if body.is_empty() {
        return Err("body_invalid");
    }
    if body.len() > MAX_INLINE_UPLOAD_BYTES {
        return Err("body_too_large");
    }
    let meta = UploadMeta::for_body(&text_field(fields, "content_type", 200)?, &body);
    if !meta.valid() {
        return Err("content_type_invalid");
    }
    Ok((api_input(fields, enrolled, None, Some(meta))?, body))
}

/// Builds the relay CLI input. The proxy client validates it before sending.
fn api_input(
    fields: &Map<String, Value>,
    enrolled: Option<&str>,
    json: Option<Value>,
    upload: Option<UploadMeta>,
) -> Result<Vec<u8>, &'static str> {
    let url = text_field(fields, "url", MAX_API_INPUT_BYTES)?;
    if parse_relay_http_target(&url).is_err() {
        return Err("url_invalid");
    }
    let select = fields
        .get("select")
        .map(|value| {
            let path = value.as_str().ok_or("argument_missing")?;
            if !crate::core::relay::valid_pointer(path) {
                return Err("argument_invalid");
            }
            Ok(path.to_owned())
        })
        .transpose()?;
    let input = json!({
        "project": scoped_project(fields, enrolled)?,
        "credential": text_field(fields, "credential", 128)?,
        "method": text_field(fields, "method", 6).map_err(|_| "method_unsupported")?,
        "target": ApiTarget { url, json, upload, select },
    });
    let input = serde_json::to_vec(&input).map_err(|_| "arguments_invalid")?;
    if input.len() > MAX_API_INPUT_BYTES {
        return Err("request_too_large");
    }
    Ok(input)
}

fn api_result(result: Result<Value, &'static str>) -> Value {
    match result {
        Ok(body) => {
            let is_error = !relay_api_succeeded(&body);
            tool_text(body, is_error)
        }
        Err(code) => relay_error(code, None),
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

pub(super) fn relay_error(code: &str, request_id: Option<uuid::Uuid>) -> Value {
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
            "check `wispkey proxy status` for a running relay proxy that supports this request",
        ),
        "relay_paused" => Some("the operator paused relay requests on this device"),
        "selection_unavailable" => Some(
            "the destination accepted the request but the selected field was missing or blocked; do not repeat a write",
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
