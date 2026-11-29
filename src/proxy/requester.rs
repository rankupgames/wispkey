/*
 * Author: Miguel A. Lopez
 * Company: RankUp Games LLC
 * Project: WispKey
 * Description: Remote-only local request proxy for `wispkey serve --relay`.
 *              Loopback TCP with the management token only. One request-only
 *              GET/HEAD HTTPS operation through the signed-in, paired relay
 *              requester. It never opens the vault, reads sideloads or forwards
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
use serde::Deserialize;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, broadcast};

use super::lifecycle::{self, ProxyMetadata, ProxyState, StartDecision};
use super::management::json_response;
use super::transport::ListenerMetadata;
use super::{StartProxyOutcome, management_request_authorized};
use crate::cloud::{self, RequesterError};
use crate::core::relay::RelayRequest;

pub const RELAY_MODE: &str = "relay";
pub const RELAY_HTTP_PATH: &str = "/api/relay/http";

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
            let service = service_fn(move |req| handle_relay_request(req, runtime.clone()));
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
        (&Method::POST, RELAY_HTTP_PATH) => relay_http(req.into_body(), &runtime).await,
        _ => relay_error(StatusCode::NOT_FOUND, "unavailable_in_relay_mode", None),
    };
    Ok(response)
}

async fn relay_http(body: Incoming, runtime: &RelayRuntime) -> Response<Full<Bytes>> {
    let Ok(_permit) = runtime.permits.clone().try_acquire_owned() else {
        return relay_error(StatusCode::TOO_MANY_REQUESTS, "relay_busy", None);
    };
    match tokio::time::timeout(RELAY_DEADLINE, relay_http_within_deadline(body)).await {
        Ok(response) => response,
        Err(_) => relay_error(StatusCode::GATEWAY_TIMEOUT, "relay_deadline_passed", None),
    }
}

async fn relay_http_within_deadline(body: Incoming) -> Response<Full<Bytes>> {
    let Ok(collected) = Limited::new(body, MAX_RELAY_BODY_BYTES).collect().await else {
        return relay_error(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large", None);
    };
    let request = match parse_relay_input(&collected.to_bytes()) {
        Ok(request) => request,
        Err(code) => return relay_error(StatusCode::BAD_REQUEST, code, None),
    };
    send_once(&request).await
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

/// Creates the request once and waits for its terminal state. An unconfirmed
/// create is reported, never replayed or reconciled.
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
    let receipt = match flow.submit(request, RELAY_LIFETIME).await {
        Ok(receipt) => receipt,
        Err(error) => return requester_failure(&error, None),
    };
    let Some(request_id) = receipt.server_id() else {
        return requester_failure(&RequesterError::Unconfirmed, None);
    };
    match flow.wait(&receipt, RELAY_POLL).await {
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
        _ => StatusCode::BAD_GATEWAY,
    };
    relay_error(status, error.public_code(), request_id)
}

fn relay_error(
    status: StatusCode,
    code: &str,
    request_id: Option<uuid::Uuid>,
) -> Response<Full<Bytes>> {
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
        _ => {}
    }
    json_response(status, &body)
}
