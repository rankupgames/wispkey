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

use crate::cloud::{self, RequesterError, RequesterOutcome, RequesterPoll, RequesterReceipt};
use crate::core::relay::{
    HEALTH_CHECK_ACTION, HEALTH_CHECK_CREDENTIAL, RelayRequest, parse_relay_http_target, valid_text,
};
use crate::proxy::{RelayOperationInput, request_relay_operation};

pub(super) const RELAY_TOOL: &str = "wispkey_relay_http_request";
const OPERATION_TOOL: &str = "wispkey_relay_operation_request";
const HEALTH_CHECK_TOOL: &str = "wispkey_request_health_check";
const HEALTH_CHECK_STATUS_TOOL: &str = "wispkey_health_check_status";

pub(super) const INSTRUCTIONS: &str = concat!(
    "This server uses Cloud relay. Local vault lock state applies only to the local vault. ",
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

#[derive(Default)]
pub(super) struct Connector {
    requests: Vec<HealthCheckReceipt>,
}

struct HealthCheckReceipt {
    action: String,
    receipt: RequesterReceipt,
    outcome: Option<RequesterOutcome>,
}

pub(super) fn connector_tools() -> Value {
    json!([{
        "name": HEALTH_CHECK_TOOL,
        "description": "Request one owner-defined HTTPS health check. The owner must approve each use. Returns a pending request ID.",
        "inputSchema": {
            "type": "object",
            "properties": { "action_id": { "type": "string" } },
            "required": ["action_id"],
            "additionalProperties": false
        }
    }, {
        "name": HEALTH_CHECK_STATUS_TOOL,
        "description": "Check the outcome of an existing health check. An unknown outcome needs owner confirmation before making another request.",
        "inputSchema": {
            "type": "object",
            "properties": { "request_id": { "type": "string" } },
            "required": ["request_id"],
            "additionalProperties": false
        }
    }])
}

impl Connector {
    pub(super) async fn call(&mut self, tool_name: &str, arguments: &Value) -> Value {
        let result = match tool_name {
            HEALTH_CHECK_TOOL => self.request(arguments).await,
            HEALTH_CHECK_STATUS_TOOL => self.status(arguments).await,
            _ => Err("tool_unavailable_in_connector_mode"),
        };
        result.unwrap_or_else(|code| relay_error(code, None))
    }

    async fn request(&mut self, arguments: &Value) -> Result<Value, &'static str> {
        let fields = argument_fields(arguments, &["action_id"])?;
        let action = text_field(fields, "action_id", 64)?;
        if !crate::operations::valid_operation_id(&action) {
            return Err("operation_invalid");
        }
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(u64::MAX);
        self.requests
            .retain(|item| item.receipt.expires_at_ms().saturating_add(3_600_000) > now);
        if let Some(prior) = self.requests.iter().find(|item| {
            item.action == action
                && (item.outcome == Some(RequesterOutcome::OutcomeUnknown)
                    || (item.outcome.is_none()
                        && (item.receipt.server_id().is_some()
                            || item.receipt.expires_at_ms() > now)))
        }) {
            if prior.outcome == Some(RequesterOutcome::OutcomeUnknown) {
                return Ok(relay_error(
                    "relay_outcome_unknown",
                    prior.receipt.server_id(),
                ));
            }
            return pending_result(&prior.receipt);
        }
        if self.requests.len() >= 64 {
            return Err("relay_receipts_full");
        }
        let (flow, project) = cloud::RequesterFlow::load_connector()
            .map_err(|error| RequesterError::load_code(&error))?;
        let receipt = flow
            .submit(
                &RelayRequest {
                    project,
                    credential: HEALTH_CHECK_CREDENTIAL.into(),
                    action: HEALTH_CHECK_ACTION.into(),
                    target: action.clone(),
                },
                RELAY_LIFETIME,
            )
            .await
            .map_err(|error| error.public_code())?;
        let result = pending_result(&receipt);
        self.requests.push(HealthCheckReceipt {
            action,
            receipt,
            outcome: None,
        });
        result
    }

    async fn status(&mut self, arguments: &Value) -> Result<Value, &'static str> {
        let fields = argument_fields(arguments, &["request_id"])?;
        let id = text_field(fields, "request_id", 36)?;
        let id = uuid::Uuid::parse_str(&id).map_err(|_| "request_id_invalid")?;
        let item = self
            .requests
            .iter_mut()
            .find(|item| item.receipt.server_id() == Some(id))
            .ok_or("request_unavailable")?;
        let (flow, _) = cloud::RequesterFlow::load_connector()
            .map_err(|error| RequesterError::load_code(&error))?;
        match flow
            .poll(&item.receipt)
            .await
            .map_err(|error| error.public_code())?
        {
            RequesterPoll::Waiting => pending_result(&item.receipt),
            RequesterPoll::Terminal(callback) => {
                item.outcome = Some(callback.outcome());
                Ok(outcome_result(
                    id,
                    callback.outcome(),
                    callback.http_status(),
                ))
            }
        }
    }
}

fn pending_result(receipt: &RequesterReceipt) -> Result<Value, &'static str> {
    let id = receipt.server_id().ok_or("relay_unconfirmed")?;
    Ok(tool_text(
        json!({ "request_id": id.to_string(), "outcome": "pending" }),
        false,
    ))
}

pub(super) fn tool_definitions() -> Value {
    json!([{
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
        "description": "Request one SSH helper operation from the owner catalog using a running requester proxy in relay mode. Confirm the operation ID and its project, credential, and requester binding with the owner. Ask the owner to approve the request once in the tray. Returns only the request ID and outcome. Check with the owner before retrying an uncertain outcome.",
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
            Err(code) => relay_error(code, None),
        },
        OPERATION_TOOL => {
            let input = match parse_operation_arguments(arguments) {
                Ok(input) => input,
                Err(code) => return relay_error(code, None),
            };
            match request_relay_operation(&input).await {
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

async fn request_http(request: &RelayRequest) -> Value {
    let flow = match cloud::RequesterFlow::load() {
        Ok(flow) => flow,
        Err(error) => {
            return relay_error(RequesterError::load_code(&error), None);
        }
    };
    let receipt = match flow.submit(request, RELAY_LIFETIME).await {
        Ok(receipt) => receipt,
        Err(error) => return relay_error(error.public_code(), None),
    };
    // No reconcile here: an unconfirmed create is reported, never replayed.
    let Some(request_id) = receipt.server_id() else {
        return relay_error(RequesterError::Unconfirmed.public_code(), None);
    };
    match flow.wait(&receipt, RELAY_POLL).await {
        Ok(callback) => outcome_result(request_id, callback.outcome(), callback.http_status()),
        Err(error) => relay_error(error.public_code(), Some(request_id)),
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
    tool_text(body, outcome != RequesterOutcome::Released)
}

fn relay_error(code: &str, request_id: Option<uuid::Uuid>) -> Value {
    let mut body = json!({ "error": code });
    if let Some(id) = request_id {
        body["request_id"] = json!(id.to_string());
    }
    tool_text(body, true)
}

fn relay_hint(code: &str) -> Option<&'static str> {
    match code {
        "relay_not_signed_in" | "relay_requester_unavailable" | "relay_binding_changed" => Some(
            "check requester sign-in or saved enrollment with `wispkey cloud relay status` and confirm active project pairing with the owner",
        ),
        "relay_owner_unavailable" => {
            Some("ask the owner to unlock the vault and reconnect Cloud Relay")
        }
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
        | "relay_outcome_unknown"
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
