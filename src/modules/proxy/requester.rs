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
use crate::core::relay::{OperationAction, RelayRequest};

pub const RELAY_MODE: &str = "relay";
const RELAY_API_PATH: &str = "/api/relay/api";
const RELAY_UPLOAD_PATH: &str = "/api/relay/upload";
/// Base64url API input for an upload; the request body is the raw upload.
const UPLOAD_INPUT_HEADER: &str = "x-wispkey-relay-upload";
pub const RELAY_HTTP_PATH: &str = "/api/relay/http";
pub const RELAY_OPERATION_PATH: &str = "/api/relay/operation";

/// Stays below the Cloud five-minute admission limit, as in the relay CLI and MCP.
const RELAY_LIFETIME: Duration = Duration::from_secs(270);
const RELAY_POLL: Duration = Duration::from_secs(2);
/// Bounds the submission and wait, so a stalled transport cannot hold a permit.
const RELAY_DEADLINE: Duration = Duration::from_secs(300);
/// Bounds the loopback body read that comes before the submission.
const RELAY_BODY_TIMEOUT: Duration = Duration::from_secs(30);
/// Outlives both proxy bounds, so the caller always receives the request ID.
const PROXY_CLIENT_TIMEOUT: Duration =
    Duration::from_secs(RELAY_BODY_TIMEOUT.as_secs() + RELAY_DEADLINE.as_secs() + 10);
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
    #[serde(default, skip_serializing_if = "OperationAction::is_exec")]
    pub action: OperationAction,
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
    let (status, body) =
        proxy_send(RELAY_OPERATION_PATH, |builder| builder.json(input), record).await?;
    operation_response(status, &body, record)
}

pub(crate) async fn request_api(input: &[u8]) -> Result<Value, &'static str> {
    let request = parse_api_input(input)?;
    let input: Value = serde_json::from_slice(input).map_err(|_| "arguments_invalid")?;
    send_api(RELAY_API_PATH, &request, |builder| builder.json(&input)).await
}

/// Sends a reviewed upload. `input` is the API input whose target names the
/// body's type, size and SHA-256; the proxy checks the body against it.
pub(crate) async fn request_upload(input: &[u8], body: Vec<u8>) -> Result<Value, &'static str> {
    use base64::Engine;
    let request = parse_upload_input(input)?;
    let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(input);
    send_api(RELAY_UPLOAD_PATH, &request, |builder| {
        builder
            .header(UPLOAD_INPUT_HEADER, header)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(body)
    })
    .await
}

/// Fixed guidance for the CLI and MCP. Never echo upstream error text.
pub(crate) fn relay_hint(code: &str) -> Option<&'static str> {
    match code {
        "relay_not_signed_in" | "relay_requester_unavailable" | "relay_binding_changed" => Some(
            "check requester sign-in or saved enrollment with `wispkey cloud relay status` and confirm active project pairing with the owner",
        ),
        "relay_owner_unavailable" => {
            Some("check whether the Cloud Relay owner tray is signed out or offline")
        }
        "relay_owner_locked" => Some("unlock the vault in the owner tray"),
        "relay_owner_session_expired" => Some("sign in to Cloud Relay from the owner tray"),
        "relay_proxy_unavailable" | "relay_proxy_required" => Some(
            "check `wispkey proxy status` on the paired requester. Named relay operations require `wispkey serve --relay`",
        ),
        "relay_proxy_operation_unavailable" => Some(
            "check the request with the owner or destination before retrying. Check `wispkey proxy status` for relay support",
        ),
        "relay_paused" => Some("the operator paused relay requests on this device"),
        "selection_unavailable" => Some(
            "the destination accepted the request but the selected field was missing or blocked; do not repeat a write",
        ),
        "relay_unconfirmed"
        | "relay_transport_failed"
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

/// Only a released 2xx call with its reviewed value succeeds.
pub(crate) fn api_succeeded(result: &Value) -> bool {
    result.get("error").is_none()
        && result["outcome"] == "released"
        && result["http_status"]
            .as_u64()
            .is_some_and(|status| (200..300).contains(&status))
}

async fn send_api(
    path: &str,
    request: &RelayRequest,
    body: impl FnOnce(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
) -> Result<Value, &'static str> {
    let selected = request
        .api_target()
        .map_err(|_| "request_invalid")?
        .select
        .is_some();
    let (status, reply) =
        proxy_send(path, body, |event| crate::audit::tools::step(event, None)).await?;
    if !status.is_success() {
        return operation_response(status, &reply, |_| {});
    }
    api_response(&reply, selected)
}

fn parse_upload_input(input: &[u8]) -> Result<RelayRequest, &'static str> {
    let request = parse_api_input(input)?;
    match request.api_target() {
        Ok(target) if target.upload.is_some() => Ok(request),
        _ => Err("upload_invalid"),
    }
}

fn api_response(bytes: &[u8], selected: bool) -> Result<Value, &'static str> {
    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct Reply {
        request_id: String,
        outcome: RequesterOutcome,
        http_status: Option<u16>,
        selected: Option<Value>,
    }
    let invalid = "relay_proxy_response_invalid";
    let reply: Reply = serde_json::from_slice(bytes).map_err(|_| invalid)?;
    if !uuid::Uuid::parse_str(&reply.request_id)
        .is_ok_and(|id| !id.is_nil() && id.to_string() == reply.request_id)
        || (reply.outcome == RequesterOutcome::Released) != reply.http_status.is_some()
        || reply.http_status.is_some_and(|s| !(100..=599).contains(&s))
        || reply.selected.as_ref().is_some_and(|v| {
            !selected
                || !reply.http_status.is_some_and(|s| (200..300).contains(&s))
                || !super::relay::public_scalar(v)
        })
    {
        return Err(invalid);
    }
    crate::audit::tools::remote(reply.outcome, reply.http_status);
    let mut result = json!(reply);
    if selected
        && reply.selected.is_none()
        && reply.http_status.is_some_and(|s| (200..300).contains(&s))
    {
        result["error"] = json!("selection_unavailable");
    }
    Ok(result)
}

async fn proxy_send(
    path: &str,
    body: impl FnOnce(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
    record: fn(&'static str),
) -> Result<(StatusCode, Vec<u8>), &'static str> {
    let metadata = lifecycle::read_private_metadata().ok_or("relay_proxy_unavailable")?;
    if metadata.mode != RELAY_MODE || metadata.port == 0 || metadata.management_token.is_empty() {
        return Err("relay_proxy_required");
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(PROXY_CLIENT_TIMEOUT)
        .build()
        .map_err(|_| "relay_proxy_unavailable")?;
    record("ToolProxyRequested");
    let mut response = body(
        client
            .post(format!("http://127.0.0.1:{}{path}", metadata.port))
            .header(
                lifecycle::MANAGEMENT_TOKEN_HEADER,
                metadata.management_token,
            ),
    )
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
    Ok((response.status(), body))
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
                    | "relay_paused"
                    | "relay_preferences_unavailable"
                    | "relay_request_invalid"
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
    cloud::machine::record_requester_event("proxy_started", "done");
    tokio::task::spawn(cloud::machine::run_requester_reports());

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
                    RELAY_API_PATH => "relay-api",
                    RELAY_UPLOAD_PATH => "relay-upload",
                    RELAY_HTTP_PATH => "relay-http",
                    RELAY_OPERATION_PATH => "relay-operation",
                    _ => "relay-management",
                };
                super::audited_response(
                    route,
                    handle_relay_request(req, runtime.clone()),
                    crate::modules::limits::REQUEST_TIMEOUT,
                )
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
    let preview = super::management::preview_requested(req.method(), uri);
    if uri.scheme().is_some() || uri.authority().is_some() || (uri.query().is_some() && !preview) {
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
                "version": crate::BUILD_VERSION,
                "pid": std::process::id(),
                "mode": RELAY_MODE,
            }),
        ),
        (&Method::POST, "/api/shutdown") if !hyper::body::Body::is_end_stream(req.body()) => {
            super::management::invalid_options()
        }
        (&Method::POST, "/api/shutdown") if preview => super::management::preview(),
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
        (&Method::POST, RELAY_API_PATH) => {
            relay_request(req.into_body(), &runtime, preview, parse_api_input).await
        }
        (&Method::POST, RELAY_UPLOAD_PATH) => relay_upload(req, &runtime, preview).await,
        (&Method::POST, RELAY_HTTP_PATH) => {
            relay_request(req.into_body(), &runtime, preview, parse_relay_input).await
        }
        (&Method::POST, RELAY_OPERATION_PATH) => {
            relay_request(req.into_body(), &runtime, preview, parse_operation_input).await
        }
        _ => relay_error(StatusCode::NOT_FOUND, "unavailable_in_relay_mode", None),
    };
    Ok(response)
}

async fn relay_request(
    body: Incoming,
    runtime: &RelayRuntime,
    preview: bool,
    parse: fn(&[u8]) -> Result<RelayRequest, &'static str>,
) -> Response<Full<Bytes>> {
    let Ok(_permit) = runtime.permits.clone().try_acquire_owned() else {
        return relay_error(StatusCode::TOO_MANY_REQUESTS, "relay_busy", None);
    };
    let body = match read_body(body, MAX_RELAY_BODY_BYTES).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let request = match parse(&body) {
        Ok(request) => request,
        Err(code) => return relay_error(StatusCode::BAD_REQUEST, code, None),
    };
    if preview {
        return super::management::preview();
    }
    send_once(&request, None).await
}

/// Reads the whole loopback body before any relay submission.
async fn read_body(body: Incoming, limit: usize) -> Result<Bytes, Box<Response<Full<Bytes>>>> {
    let (status, code) =
        match tokio::time::timeout(RELAY_BODY_TIMEOUT, Limited::new(body, limit).collect()).await {
            Ok(Ok(collected)) => return Ok(collected.to_bytes()),
            Ok(Err(_)) => (StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"),
            Err(_) => (StatusCode::GATEWAY_TIMEOUT, "relay_deadline_passed"),
        };
    Err(Box::new(relay_error(status, code, None)))
}

async fn relay_upload(
    req: Request<Incoming>,
    runtime: &RelayRuntime,
    preview: bool,
) -> Response<Full<Bytes>> {
    use base64::Engine;
    let request = match req
        .headers()
        .get(UPLOAD_INPUT_HEADER)
        .and_then(|value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(value.as_bytes())
                .ok()
        })
        .ok_or("arguments_invalid")
        .and_then(|input| parse_upload_input(&input))
    {
        Ok(request) => request,
        Err(code) => return relay_error(StatusCode::BAD_REQUEST, code, None),
    };
    let Ok(_permit) = runtime.permits.clone().try_acquire_owned() else {
        return relay_error(StatusCode::TOO_MANY_REQUESTS, "relay_busy", None);
    };
    let limit = crate::core::relay::MAX_UPLOAD_BYTES as usize;
    match read_body(req.into_body(), limit).await {
        Ok(_) if preview => super::management::preview(),
        Ok(body) => send_once(&request, Some(&body)).await,
        Err(response) => *response,
    }
}

fn parse_api_input(body: &[u8]) -> Result<RelayRequest, &'static str> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        project: String,
        credential: String,
        method: String,
        target: crate::core::relay::ApiTarget,
    }
    let input: Input = serde_json::from_slice(body).map_err(|_| "arguments_invalid")?;
    if !matches!(
        input.method.as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
    ) {
        return Err("method_unsupported");
    }
    // The parsed target has already lost a rounded number, so check the raw text.
    if !crate::core::relay::numbers_are_exact(body) {
        return Err("arguments_invalid");
    }
    let request = RelayRequest {
        project: input.project,
        credential: input.credential,
        action: format!("api.{}", input.method.to_ascii_lowercase()),
        target: input.target.canonical().map_err(|_| "arguments_invalid")?,
    };
    request
        .validate_http_input()
        .map_err(|_| "request_invalid")?;
    Ok(request)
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

/// The requester flow owns idempotent reconciliation. Never start a second request.
/// Once Cloud confirms the request, every reply carries its ID, also at the deadline.
async fn send_once(request: &RelayRequest, upload: Option<&[u8]>) -> Response<Full<Bytes>> {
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
    let deadline = tokio::time::Instant::now() + RELAY_DEADLINE;
    let submit = async {
        match upload {
            Some(body) => flow.submit_upload(request, body, RELAY_LIFETIME).await,
            None => flow.submit(request, RELAY_LIFETIME).await,
        }
    };
    let receipt = match tokio::time::timeout_at(deadline, submit).await {
        Ok(Ok(receipt)) => receipt,
        Ok(Err(error)) => return requester_failure(&error, None),
        Err(_) => return requester_failure(&RequesterError::Unconfirmed, None),
    };
    let Some(request_id) = receipt.server_id() else {
        return requester_failure(&RequesterError::Unconfirmed, None);
    };
    crate::audit::tools::step("ToolRelayWaiting", None);
    let reply = tokio::time::timeout_at(deadline, flow.wait(&receipt, RELAY_POLL))
        .await
        .unwrap_or(Err(RequesterError::DeadlinePassed));
    if let Ok(callback) = &reply {
        crate::audit::tools::remote(callback.outcome(), callback.http_status());
        match callback.outcome() {
            RequesterOutcome::Released => {
                cloud::machine::record_requester_event("credential_used", "allowed");
            }
            RequesterOutcome::Denied => {
                cloud::machine::record_requester_event("credential_used", "denied");
            }
            _ => {}
        }
    }
    match reply {
        Ok(callback) if request.is_api() => json_response(
            StatusCode::OK,
            &json!({
                "request_id":request_id.to_string(),"outcome":callback.outcome(),"http_status":callback.http_status(),"selected":callback.selected
            }),
        ),
        Ok(callback) if request.is_named_operation() => json_response(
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
    fn api_success_needs_a_released_2xx_with_its_selection() {
        assert!(api_succeeded(
            &json!({"outcome":"released","http_status":204})
        ));
        for failed in [
            json!({"outcome":"released","http_status":500}),
            json!({"outcome":"released","http_status":200,"error":"selection_unavailable"}),
            json!({"outcome":"denied","http_status":null}),
            json!({"error":"relay_unconfirmed"}),
        ] {
            assert!(!api_succeeded(&failed), "{failed}");
        }
    }

    #[test]
    fn api_output_rejects_unapproved_data() {
        let mut reply = json!({"request_id":uuid::Uuid::new_v4().to_string(),"outcome":"released","http_status":200,"selected":true});
        let verify = |v: &Value, selected| api_response(v.to_string().as_bytes(), selected);
        assert!(verify(&reply, false).is_err());
        for blocked in [json!("synthetic-private"), json!({"foo":1}), json!([1])] {
            reply["selected"] = blocked;
            assert!(verify(&reply, true).is_err());
        }
        reply["selected"] = Value::Null;
        reply["extra"] = json!("unapproved");
        assert!(verify(&reply, true).is_err());
    }

    #[test]
    fn uploads_need_reviewed_body_facts_and_a_body_method() {
        let meta = json!({"type":"application/zip","size":3,"sha256":"a".repeat(64)});
        let mut input = json!({"project":"default","credential":"test","method":"PUT",
            "target":{"url":"https://api.example/artifacts","upload":meta}});
        let parse = |v: &Value| parse_upload_input(v.to_string().as_bytes());
        assert!(parse(&input).is_ok());
        for method in ["GET", "DELETE"] {
            input["method"] = json!(method);
            assert!(parse(&input).is_err());
        }
        input["method"] = json!("POST");
        input["target"]["json"] = json!({"a":1});
        assert!(parse(&input).is_err());
        input["target"] = json!({"url":"https://api.example/artifacts"});
        assert_eq!(parse(&input).unwrap_err(), "upload_invalid");
        input["target"] = json!({"url":"https://api.example/","upload":{"type":"a/b\r\nx: y","size":3,"sha256":"a".repeat(64)}});
        assert!(parse(&input).is_err());
    }

    #[test]
    fn api_is_separate_from_status_reads() {
        let mut input = json!({"project":"default","credential":"test","method":"POST","target":{"url":"https://api.example/items","json":{"active":true},"select":"/ok"}});
        let parse = |v: &Value| parse_api_input(v.to_string().as_bytes());
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            input["method"] = json!(method);
            assert!(parse(&input).is_ok());
        }
        for method in ["GET", "CONNECT", "HEAD", "TRACE"] {
            input["method"] = json!(method);
            assert!(parse(&input).is_err());
        }
        input["method"] = json!("POST");
        for target in [
            json!({"url":"http://api.example/"}),
            json!({"url":"https://api.example/","headers":{"Authorization":"test"}}),
            json!({"url":"https://api.example/","select":""}),
        ] {
            input["target"] = target;
            assert!(parse(&input).is_err());
        }
        for (select, valid) in [
            ("/build.id", true),
            ("/artifact~1id", true),
            ("/a~0b/0/two words", true),
            ("/~01", true),
            ("/caf\u{e9}\n", true),
            ("/", true),
            ("build.id", false),
            ("/a~", false),
            ("/a~2b", false),
            ("/a~~1", false),
            ("/a~/b", false),
        ] {
            input["target"] = json!({"url":"https://api.example/","select":select});
            let request = parse(&input);
            assert_eq!(request.is_ok(), valid, "{select}");
            if let Ok(request) = request {
                assert!(request.target.bytes().all(|b| matches!(b, b' '..=b'~')));
                let target = request.api_target().unwrap();
                assert_eq!(target.select.as_deref(), Some(select));
            }
        }
        for (length, valid) in [(127, true), (128, false)] {
            input["target"]["select"] = json!(format!("/{}", "a".repeat(length)));
            assert_eq!(parse(&input).is_ok(), valid);
        }
        input["target"] =
            json!({"url":"https://api.example/","json":{"name":"Jos\u{e9} \u{1f511}"}});
        let request = parse(&input).unwrap();
        assert!(request.target.contains(r"Jos\u00e9 \ud83d\udd11"));
        assert_eq!(
            request.api_target().unwrap().json.unwrap(),
            input["target"]["json"]
        );
        input["target"]["json"] = Value::Null;
        let null_body = parse(&input).unwrap().api_target().unwrap().json;
        assert_eq!(null_body, Some(Value::Null));
        input["method"] = json!("GET");
        assert!(parse(&input).is_err());
        assert!(parse_relay_input(br#"{"project":"default","credential":"test","method":"POST","url":"https://api.example/items"}"#).is_err());
    }

    #[test]
    fn api_numbers_are_signed_exactly_or_rejected() {
        let input = |json: &str| {
            format!(
                r#"{{"project":"default","credential":"test","method":"POST","target":{{"url":"https://api.example/items","json":{json}}}}}"#
            )
        };
        for (sent, signed) in [
            ("18446744073709551615", "18446744073709551615"),
            ("-9223372036854775808", "-9223372036854775808"),
            ("[9007199254740993,0.1]", "[9007199254740993,0.1]"),
            (r#"{"a":[{"b":-1.25E-7}]}"#, r#"{"a":[{"b":-1.25e-7}]}"#),
            ("[1.50,1e2,0e9,0.0]", "[1.5,100.0,0.0,0.0]"),
            // Text that looks like a number or a parser marker stays data.
            (
                r#"{"\"18446744073709551617":"0.10000000000000000001\\"}"#,
                r#"{"\"18446744073709551617":"0.10000000000000000001\\"}"#,
            ),
            (
                r#"{"$serde_json::private::Number":"1e999"}"#,
                r#"{"$serde_json::private::Number":"1e999"}"#,
            ),
        ] {
            let request = parse_api_input(input(sent).as_bytes()).unwrap();
            assert!(
                request.target.contains(&format!(r#""json":{signed}"#)),
                "{sent}: {}",
                request.target
            );
            // The owner sends what it parses from the signed target.
            let delivered = request.api_target().unwrap().json.unwrap().to_string();
            assert_eq!(delivered, signed);
        }
        for number in [
            "18446744073709551616",
            "18446744073709551617",
            "-9223372036854775809",
            "0.10000000000000000001",
            "1234567890.12345678901",
            "1.8446744073709551617e19",
            "1e-400",
            "1e400",
            "0e99999999999999999999",
        ] {
            for json in [
                number.to_owned(),
                format!(r#"{{"a":[1,{{"b\\":{number}}}]}}"#),
            ] {
                assert_eq!(
                    parse_api_input(input(&json).as_bytes()).unwrap_err(),
                    "arguments_invalid",
                    "{json}"
                );
            }
        }
    }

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
