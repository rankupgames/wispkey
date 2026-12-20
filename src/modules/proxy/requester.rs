/*
 * Author: Miguel A. Lopez
 * Company: RankUp Games LLC
 * Project: WispKey
 * Description: Remote-only local request proxy for `wispkey serve --relay`.
 *              Loopback TCP with the management token only. Requests run
 *              through the signed-in, paired relay requester. It never opens
 *              the vault, reads sideloads or forwards
 *              general HTTP traffic.
 * Created: 2026-11-28
 * Last Modified: 2026-11-28
 */

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, broadcast};

use super::lifecycle::{self, ProxyMetadata, ProxyState, StartDecision};
use super::management::json_response;
use super::transport::ListenerMetadata;
use super::{StartProxyOutcome, management_request_authorized};
use crate::cloud::{self, RequesterError, RequesterOutcome};
use crate::core::relay::{RelayRequest, SshAction};

pub const RELAY_MODE: &str = "relay";
pub const RELAY_HTTP_PATH: &str = "/api/relay/http";
pub const RELAY_OPERATION_PATH: &str = "/api/relay/operation";

/// Stays below the Cloud five-minute admission limit, as in the relay CLI and MCP.
const RELAY_LIFETIME: Duration = Duration::from_secs(270);
const RELAY_POLL: Duration = Duration::from_secs(2);
/// Outer bound on one relay call, so a stalled transport cannot hold a permit.
const RELAY_DEADLINE: Duration = Duration::from_secs(300);
const MAX_RELAY_BODY_BYTES: usize = 2048;
const MAX_CONCURRENT_RELAY_REQUESTS: usize = 4;
const LOGIN_HINT: &str =
    "run `wispkey cloud relay login --requester`, then `wispkey cloud relay pair`";

type StartResult = Result<StartProxyOutcome, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Clone)]
struct RelayRuntime {
    management_token: Arc<String>,
    permits: Arc<Semaphore>,
    shutdown_tx: broadcast::Sender<String>,
    metadata: Arc<ProxyMetadata>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayHttpInput {
    project: String,
    credential: String,
    method: String,
    url: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RelayOperationInput {
    pub project: String,
    pub credential: String,
    pub operation: String,
    #[serde(default, skip_serializing_if = "SshAction::is_exec")]
    pub action: SshAction,
}

pub(crate) async fn request_operation(
    input: &RelayOperationInput,
    record: fn(&'static str),
) -> Result<Value, &'static str> {
    if !crate::core::relay::valid_operation_id(&input.operation) {
        return Err("operation_invalid");
    }
    if !crate::core::relay::valid_text(&input.project, 128)
        || !crate::core::relay::valid_text(&input.credential, 128)
    {
        return Err("argument_invalid");
    }
    let metadata = lifecycle::read_private_metadata().ok_or("relay_proxy_unavailable")?;
    if metadata.mode != RELAY_MODE || metadata.port == 0 || metadata.management_token.is_empty() {
        return Err("relay_proxy_required");
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(RELAY_DEADLINE)
        .build()
        .map_err(|_| "relay_proxy_unavailable")?;
    record("ToolProxyRequested");
    let mut response = client
        .post(format!(
            "http://127.0.0.1:{}{RELAY_OPERATION_PATH}",
            metadata.port
        ))
        .header(
            lifecycle::MANAGEMENT_TOKEN_HEADER,
            metadata.management_token,
        )
        .json(input)
        .send()
        .await
        .map_err(|_| "relay_proxy_unconfirmed")?;
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "relay_proxy_unconfirmed")?
    {
        if body.len() + chunk.len() > MAX_RELAY_BODY_BYTES {
            return Err("relay_proxy_response_invalid");
        }
        body.extend_from_slice(&chunk);
    }
    operation_response(response.status(), &body, record)
}

fn operation_response(
    status: StatusCode,
    body: &[u8],
    record: impl FnOnce(&'static str),
) -> Result<Value, &'static str> {
    let body: Value = serde_json::from_slice(body).map_err(|_| "relay_proxy_response_invalid")?;
    let request_id = body["request_id"].as_str().and_then(|id| {
        uuid::Uuid::parse_str(id)
            .ok()
            .filter(|parsed| !parsed.is_nil() && parsed.to_string() == id)
    });
    if status.is_success() {
        if status != StatusCode::OK
            || body.get("error").is_some()
            || body.get("http_status").is_some()
        {
            return Err("relay_proxy_response_invalid");
        }
        let id = request_id.ok_or("relay_proxy_response_invalid")?;
        let outcome = match body["outcome"].as_str() {
            Some("released") => RequesterOutcome::Released,
            Some("denied") => RequesterOutcome::Denied,
            Some("failed") => RequesterOutcome::Failed,
            Some("cancelled") => RequesterOutcome::Cancelled,
            Some("expired") => RequesterOutcome::Expired,
            Some("outcome_unknown") => RequesterOutcome::OutcomeUnknown,
            _ => return Err("relay_proxy_response_invalid"),
        };
        record(crate::audit::tools::remote_event(outcome));
        return Ok(json!({ "request_id": id.to_string(), "outcome": outcome }));
    }
    let error = body["error"]
        .as_str()
        .filter(|error| {
            matches!(
                *error,
                "relay_not_signed_in"
                    | "relay_requester_unavailable"
                    | "relay_owner_unclaimed"
                    | "relay_owner_locked"
                    | "relay_owner_unavailable"
                    | "relay_owner_session_expired"
                    | "relay_binding_changed"
                    | "relay_busy"
                    | "relay_unconfirmed"
                    | "relay_deadline_passed"
                    | "relay_result_mismatch"
                    | "relay_rejected"
                    | "relay_transport_failed"
            )
        })
        .unwrap_or("relay_proxy_operation_unavailable");
    let mut result = json!({ "error": error });
    if let Some(id) = request_id {
        result["request_id"] = json!(id.to_string());
    }
    // Pass through only the fixed guidance this proxy writes, never other text.
    let hint = crate::cloud::ENROLLMENT_REJECTED_HINT;
    if error == "relay_rejected" && body["hint"] == hint {
        result["hint"] = json!(hint);
    }
    Ok(result)
}

/// Starts the remote-only relay proxy on loopback TCP. Pass `0` for a random port.
/// Reuses `proxy.json` discovery and `proxy status/stop/cleanup` with mode `relay`.
pub async fn start_relay_proxy(port: u16) -> StartResult {
    match lifecycle::prepare_for_start(port).await {
        Ok(StartDecision::Start) => {}
        Ok(StartDecision::AlreadyRunning(metadata)) => {
            return Ok(StartProxyOutcome::AlreadyRunning(metadata));
        }
        Err(e) => return Err(e.into()),
    }

    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).await?;
    let local = listener.local_addr()?;
    let management_token = Arc::new(crate::random::alphanumeric(48, false)?);
    let mut metadata = ProxyMetadata::new(
        local.port(),
        format!("http://{local}"),
        None,
        management_token.as_ref().clone(),
        vec![ListenerMetadata {
            transport: "tcp".into(),
            address: format!("tcp://{local}"),
            require_identity: false,
        }],
    );
    metadata.mode = RELAY_MODE.into();
    let metadata = Arc::new(metadata);
    lifecycle::write_metadata(&metadata)?;
    tracing::info!("WispKey relay proxy listening on {local}");

    let (shutdown_tx, mut shutdown_rx) = broadcast::channel::<String>(4);
    let runtime = RelayRuntime {
        management_token,
        permits: Arc::new(Semaphore::new(MAX_CONCURRENT_RELAY_REQUESTS)),
        shutdown_tx,
        metadata: metadata.clone(),
    };
    tokio::task::spawn(serve_relay_listener(listener, runtime));

    let reason = tokio::select! {
        _ = tokio::signal::ctrl_c() => "ctrl-c signal".to_string(),
        reason = shutdown_rx.recv() => reason.unwrap_or_else(|_| "shutdown requested".into()),
    };
    lifecycle::cleanup_metadata(&metadata.instance_id, &reason)?;
    Ok(StartProxyOutcome::Stopped { port: local.port() })
}

async fn serve_relay_listener(listener: TcpListener, runtime: RelayRuntime) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                tracing::error!("Relay listener error: {e}");
                break;
            }
        };
        if !peer.ip().is_loopback() {
            continue;
        }
        let runtime = runtime.clone();
        tokio::task::spawn(async move {
            let service = service_fn(move |req: Request<Incoming>| {
                let route = match req.uri().path() {
                    RELAY_HTTP_PATH => "relay-http",
                    RELAY_OPERATION_PATH => "relay-operation",
                    _ => "relay-management",
                };
                super::audited_response(route, handle_relay_request(req, runtime.clone()))
            });
            if let Err(e) = http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                .await
            {
                tracing::debug!("Relay connection error from {peer}: {e}");
            }
        });
    }
}

async fn handle_relay_request(
    req: Request<Incoming>,
    runtime: RelayRuntime,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    // Browsers must not reach the requester, even with a leaked token.
    if req.headers().contains_key(hyper::header::ORIGIN) {
        return Ok(relay_error(StatusCode::FORBIDDEN, "origin_rejected", None));
    }
    if !management_request_authorized(req.headers(), &runtime.management_token) {
        return Ok(relay_error(StatusCode::UNAUTHORIZED, "unauthorized", None));
    }
    let uri = req.uri();
    if uri.scheme().is_some() || uri.authority().is_some() || uri.query().is_some() {
        return Ok(relay_error(
            StatusCode::NOT_FOUND,
            "unavailable_in_relay_mode",
            None,
        ));
    }
    let response = match (req.method(), req.uri().path()) {
        (&Method::GET, "/api/status" | "/api/version") => json_response(
            StatusCode::OK,
            &json!({
                "name": "wispkey",
                "version": env!("CARGO_PKG_VERSION"),
                "pid": std::process::id(),
                "mode": RELAY_MODE,
            }),
        ),
        (&Method::POST, "/api/shutdown") => {
            lifecycle::record_event(
                "shutdown_requested",
                "management API requested shutdown",
                Some(&runtime.metadata),
                ProxyState::Running,
            );
            let _ = runtime.shutdown_tx.send("management API shutdown".into());
            json_response(StatusCode::OK, &json!({ "stopping": true }))
        }
        (&Method::POST, RELAY_HTTP_PATH) => {
            relay_request(req.into_body(), &runtime, parse_relay_input).await
        }
        (&Method::POST, RELAY_OPERATION_PATH) => {
            relay_request(req.into_body(), &runtime, parse_operation_input).await
        }
        _ => relay_error(StatusCode::NOT_FOUND, "unavailable_in_relay_mode", None),
    };
    Ok(response)
}

async fn relay_request(
    body: Incoming,
    runtime: &RelayRuntime,
    parse: fn(&[u8]) -> Result<RelayRequest, &'static str>,
) -> Response<Full<Bytes>> {
    let Ok(_permit) = runtime.permits.clone().try_acquire_owned() else {
        return relay_error(StatusCode::TOO_MANY_REQUESTS, "relay_busy", None);
    };
    match tokio::time::timeout(RELAY_DEADLINE, relay_within_deadline(body, parse)).await {
        Ok(response) => response,
        Err(_) => relay_error(StatusCode::GATEWAY_TIMEOUT, "relay_deadline_passed", None),
    }
}

async fn relay_within_deadline(
    body: Incoming,
    parse: fn(&[u8]) -> Result<RelayRequest, &'static str>,
) -> Response<Full<Bytes>> {
    let Ok(collected) = Limited::new(body, MAX_RELAY_BODY_BYTES).collect().await else {
        return relay_error(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large", None);
    };
    let request = match parse(&collected.to_bytes()) {
        Ok(request) => request,
        Err(code) => return relay_error(StatusCode::BAD_REQUEST, code, None),
    };
    send_once(&request).await
}

fn parse_operation_input(body: &[u8]) -> Result<RelayRequest, &'static str> {
    let input: RelayOperationInput =
        serde_json::from_slice(body).map_err(|_| "arguments_invalid")?;
    let request = RelayRequest {
        project: input.project,
        credential: input.credential,
        action: input.action.wire().into(),
        target: input.operation,
    };
    request
        .validate_delivery_input()
        .map_err(|_| "request_invalid")?;
    Ok(request)
}

fn parse_relay_input(body: &[u8]) -> Result<RelayRequest, &'static str> {
    let input: RelayHttpInput = serde_json::from_slice(body).map_err(|_| "arguments_invalid")?;
    let action = match input.method.as_str() {
        "GET" => "http.get",
        "HEAD" => "http.head",
        _ => return Err("method_unsupported"),
    };
    let request = RelayRequest {
        project: input.project,
        credential: input.credential,
        action: action.into(),
        target: input.url,
    };
    request
        .validate_http_input()
        .map_err(|_| "request_invalid")?;
    Ok(request)
}

/// The requester flow owns idempotent SSH reconciliation. Never start a second request.
async fn send_once(request: &RelayRequest) -> Response<Full<Bytes>> {
    let flow = match cloud::RequesterFlow::load() {
        Ok(flow) => flow,
        Err(error) => {
            return relay_error(
                StatusCode::SERVICE_UNAVAILABLE,
                RequesterError::load_code(&error),
                None,
            );
        }
    };
    crate::audit::tools::step("ToolRelaySubmitting", None);
    let receipt = match flow.submit(request, RELAY_LIFETIME).await {
        Ok(receipt) => receipt,
        Err(error) => return requester_failure(&error, None),
    };
    let Some(request_id) = receipt.server_id() else {
        return requester_failure(&RequesterError::Unconfirmed, None);
    };
    crate::audit::tools::step("ToolRelayWaiting", None);
    let reply = flow.wait(&receipt, RELAY_POLL).await;
    if let Ok(callback) = &reply {
        crate::audit::tools::remote(callback.outcome(), callback.http_status());
    }
    match reply {
        Ok(callback) if request.is_ssh_operation() => json_response(
            StatusCode::OK,
            &json!({ "request_id": request_id.to_string(), "outcome": callback.outcome() }),
        ),
        Ok(callback) => json_response(
            StatusCode::OK,
            &json!({
                "request_id": request_id.to_string(),
                "outcome": callback.outcome(),
                "http_status": callback.http_status(),
            }),
        ),
        Err(error) => requester_failure(&error, Some(request_id)),
    }
}

fn requester_failure(
    error: &RequesterError,
    request_id: Option<uuid::Uuid>,
) -> Response<Full<Bytes>> {
    let status = match error {
        RequesterError::InvalidLifetime
        | RequesterError::InvalidPollInterval
        | RequesterError::InvalidRequest => StatusCode::BAD_REQUEST,
        RequesterError::DeadlinePassed => StatusCode::GATEWAY_TIMEOUT,
        RequesterError::OwnerLocked => StatusCode::LOCKED,
        RequesterError::OwnerSessionExpired => StatusCode::CONFLICT,
        _ => StatusCode::BAD_GATEWAY,
    };
    let mut body = relay_error_body(error.public_code(), request_id);
    if let Some(hint) = error.hint() {
        body["hint"] = json!(hint);
    }
    json_response(status, &body)
}

fn relay_error(
    status: StatusCode,
    code: &str,
    request_id: Option<uuid::Uuid>,
) -> Response<Full<Bytes>> {
    json_response(status, &relay_error_body(code, request_id))
}

fn relay_error_body(code: &str, request_id: Option<uuid::Uuid>) -> Value {
    let mut body = json!({ "error": code });
    if let Some(id) = request_id {
        body["request_id"] = json!(id.to_string());
    }
    match code {
        "relay_unconfirmed" => {
            body["hint"] = json!("creation may have reached Cloud; do not retry blindly");
        }
        "relay_not_signed_in" | "relay_requester_unavailable" => {
            body["hint"] = json!(LOGIN_HINT);
        }
        "relay_owner_unavailable" => {
            body["hint"] =
                json!("check whether the Cloud Relay owner tray is signed out or offline");
        }
        "relay_owner_locked" => body["hint"] = json!("unlock the vault in the owner tray"),
        "relay_owner_session_expired" => {
            body["hint"] = json!("sign in to Cloud Relay from the owner tray");
        }
        _ => {}
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_outcomes_expose_only_a_valid_request_id_and_terminal_state() {
        let id = "5af05c13-1c0a-4394-a7a3-7f457ff74a40";
        for (outcome, expected) in [
            ("released", "ToolRemoteReleased"),
            ("denied", "ToolDenied"),
            ("expired", "ToolRemoteExpired"),
            ("failed", "ToolRemoteFailed"),
            ("cancelled", "ToolRemoteCancelled"),
            ("outcome_unknown", "ToolRemoteUnknown"),
        ] {
            let mut event = None;
            let body = json!({"request_id":id, "outcome":outcome, "output":"private canary"});
            assert_eq!(
                operation_response(StatusCode::OK, body.to_string().as_bytes(), |code| event =
                    Some(code))
                .unwrap(),
                json!({"request_id":id, "outcome":outcome})
            );
            assert_eq!(event, Some(expected));
        }
        for body in [
            json!({"outcome":"released"}),
            json!({"request_id":id, "outcome":"unexpected"}),
            json!({"request_id":id, "outcome":"released", "error":"relay_unconfirmed"}),
            json!({"request_id":id, "outcome":"released", "http_status":200}),
        ] {
            assert_eq!(
                operation_response(StatusCode::OK, body.to_string().as_bytes(), |_| panic!(
                    "invalid response recorded"
                )),
                Err("relay_proxy_response_invalid")
            );
        }
        let failed = json!({"request_id":id, "outcome":"released", "error":"private canary"});
        assert_eq!(
            operation_response(
                StatusCode::BAD_GATEWAY,
                failed.to_string().as_bytes(),
                |_| panic!("gateway error recorded as remote result")
            )
            .unwrap(),
            json!({"request_id":id, "error":"relay_proxy_operation_unavailable"})
        );
    }

    #[test]
    fn enrollment_rejection_keeps_its_code_and_passes_only_the_fixed_hint() {
        use crate::cloud::relay::RelayError;
        let rejected = RequesterError::from(RelayError::Rejected {
            status: 401,
            code: "invalid_enrollment".into(),
        });
        let response = requester_failure(&rejected, None);
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let reply =
            json!({"error": "relay_rejected", "hint": crate::cloud::ENROLLMENT_REJECTED_HINT});
        let parsed = |reply: Value| {
            operation_response(
                StatusCode::BAD_GATEWAY,
                reply.to_string().as_bytes(),
                |_| panic!("rejection recorded as remote result"),
            )
            .unwrap()
        };
        assert_eq!(parsed(reply.clone()), reply);
        for other in [
            json!({"error": "relay_rejected", "hint": "private canary"}),
            json!({"error": "relay_owner_locked", "hint": crate::cloud::ENROLLMENT_REJECTED_HINT}),
        ] {
            assert!(parsed(other).get("hint").is_none());
        }
    }
}
