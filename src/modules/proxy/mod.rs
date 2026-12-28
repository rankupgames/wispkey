/*
 * Author: Miguel A. Lopez
 * Company: RankUp Games LLC
 * Project: WispKey
 * Description: HTTP/HTTPS forward proxy -- listener, request routing, and forwarding.
 * Created: 2026-04-07
 * Last Modified: 2026-04-13
 */

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{HeaderMap, Method, Request, Response, StatusCode, Uri, upgrade};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use regex::Regex;
use tokio::sync::broadcast;

use crate::audit;
use crate::core::{self, Vault};
use crate::policy::PolicyEngine;

pub mod lifecycle;
mod management;
pub(crate) mod relay;
mod requester;
mod target;
#[cfg(test)]
mod tests;
mod tokens;
pub mod transport;
mod upstream;

use lifecycle::{ProxyMetadata, ProxyState, StartDecision};
use management::{handle_instance_join_api, handle_management_api, json_response};
use target::{authority_points_to_proxy, target_points_to_proxy};
use tokens::{
    TokenRequestContext, UsedCredential, inject_tokens_in_value, release_run_credentials,
    replace_tokens_in_uri, revalidate_tokens_before_forward,
};

pub use requester::{RELAY_HTTP_PATH, RELAY_MODE, RELAY_OPERATION_PATH, start_relay_proxy};
pub(crate) use requester::{
    RelayOperationInput, api_succeeded as relay_api_succeeded, relay_hint, request_api,
    request_operation as request_relay_operation, request_upload,
};
pub(crate) use tokens::prove_synthetic_token_substitution;
use transport::{BoundTransport, IdentityRequirement, ListenConfig, ListenSpec, ListenerMetadata};
use upstream::HttpsClient;

type HttpClient = Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>;
type HttpsBuilderWithSchemes =
    hyper_rustls::HttpsConnectorBuilder<hyper_rustls::builderstates::WantsSchemes>;
type NativeRootsResult = std::io::Result<HttpsBuilderWithSchemes>;
type NativeRootsLoader = fn() -> NativeRootsResult;
type ProxyActionResult<T> = Result<T, Box<Response<Full<Bytes>>>>;

const MAX_PROXY_BODY_BYTES: usize = 10 * 1024 * 1024;
const RUN_HEADER: &str = "x-wispkey-run";
pub(crate) const INSTANCE_ID_HEADER: &str = "x-wispkey-instance-id";
pub(crate) const INSTANCE_SECRET_HEADER: &str = "x-wispkey-instance-secret";

#[derive(Debug, Clone)]
pub enum StartProxyOutcome {
    AlreadyRunning(ProxyMetadata),
    Stopped { port: u16 },
}

#[derive(Debug, thiserror::Error)]
enum ProxyStartupError {
    #[error(
        "native TLS roots unavailable; proxy startup requires the configured OS trust store: {source}"
    )]
    NativeTlsRootsUnavailable {
        #[source]
        source: std::io::Error,
    },
}

#[derive(Clone)]
struct ProxyRuntime {
    wisp_pattern: Arc<Regex>,
    project_scope: Arc<Option<String>>,
    http_client: Arc<HttpClient>,
    https_client: Arc<HttpsClient>,
    policy_engine: Arc<PolicyEngine>,
    management_token: Arc<String>,
    shutdown_tx: broadcast::Sender<String>,
    proxy_port: u16,
    metadata: Arc<ProxyMetadata>,
}

#[derive(Debug, Clone)]
pub(super) struct InstanceIdentity {
    run: Option<crate::core::agent_session::AgentSession>,
    pub(super) id: String,
    pub(super) name: String,
}

#[derive(Debug, Clone)]
struct ListenerRuntime {
    label: Arc<String>,
    address: Arc<String>,
    require_identity: bool,
}

/// Starts the HTTP proxy on the given port. Pass `0` for an OS-assigned random port.
/// Returns the actual port the proxy bound to (useful when `port == 0`).
/// Writes `proxy.json` to the vault directory for agent/tool discovery.
pub async fn start_proxy(
    port: u16,
    all_projects: bool,
) -> Result<StartProxyOutcome, Box<dyn std::error::Error + Send + Sync>> {
    let listeners = vec![ListenConfig::new(
        ListenSpec::default_tcp(port),
        IdentityRequirement::Default,
    )];
    start_proxy_with_listeners(listeners, all_projects).await
}

pub async fn start_proxy_with_listeners(
    listener_configs: Vec<ListenConfig>,
    all_projects: bool,
) -> Result<StartProxyOutcome, Box<dyn std::error::Error + Send + Sync>> {
    let requested_port = requested_primary_port(&listener_configs);
    match lifecycle::prepare_for_start(requested_port).await {
        Ok(StartDecision::Start) => {}
        Ok(StartDecision::AlreadyRunning(metadata)) => {
            return Ok(StartProxyOutcome::AlreadyRunning(metadata));
        }
        Err(e) => return Err(e.into()),
    }

    if listener_configs.is_empty() {
        return Err("at least one proxy listener is required".into());
    }

    let mut bound_listeners = Vec::with_capacity(listener_configs.len());
    for config in listener_configs {
        bound_listeners.push(BoundTransport::bind(config).await?);
    }
    let listener_metadata = bound_listeners
        .iter()
        .map(|listener| listener.metadata().clone())
        .collect::<Vec<_>>();
    let primary_port = primary_tcp_port(&listener_metadata).unwrap_or(0);
    let primary_address = primary_http_address(&listener_metadata)
        .unwrap_or_else(|| format!("http://127.0.0.1:{primary_port}"));

    for listener in &listener_metadata {
        tracing::info!(
            "WispKey proxy listening on {} (transport={}, require_identity={})",
            listener.address,
            listener.transport,
            listener.require_identity
        );
    }

    let wisp_pattern = Arc::new(Regex::new(r"wk_[a-z0-9_]+").expect("static regex must compile"));
    let project_scope: Arc<Option<String>> = if all_projects {
        Arc::new(None)
    } else {
        Arc::new(Some(core::resolve_active_project()))
    };
    let management_token = Arc::new(crate::random::alphanumeric(48, false)?);
    let policy_engine = Arc::new(PolicyEngine::load());
    let policy_count = policy_engine.policies().len();
    if policy_count > 0 {
        tracing::info!(
            "{} policies loaded from {}",
            policy_count,
            crate::policy::policies_path().display()
        );
    }

    let shared_http: Arc<HttpClient> = Arc::new(Client::builder(TokioExecutor::new()).build_http());
    let shared_https: Arc<HttpsClient> = Arc::new(build_https_client()?);
    let (shutdown_tx, mut shutdown_rx) = broadcast::channel::<String>(4);
    let metadata = Arc::new(ProxyMetadata::new(
        primary_port,
        primary_address,
        project_scope.as_ref().clone(),
        management_token.as_ref().clone(),
        listener_metadata.clone(),
    ));
    lifecycle::write_metadata(&metadata)?;

    let runtime = ProxyRuntime {
        wisp_pattern,
        project_scope,
        http_client: shared_http,
        https_client: shared_https,
        policy_engine,
        management_token,
        shutdown_tx,
        proxy_port: primary_port,
        metadata: metadata.clone(),
    };

    let cleanup_paths = bound_listeners
        .iter()
        .filter_map(BoundTransport::cleanup_path)
        .collect::<Vec<_>>();
    for listener in bound_listeners {
        let runtime = runtime.clone();
        tokio::task::spawn(serve_listener(listener, runtime));
    }

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            for path in &cleanup_paths {
                transport::cleanup_socket(path);
            }
            lifecycle::cleanup_metadata(&metadata.instance_id, "ctrl-c signal")?;
            Ok(StartProxyOutcome::Stopped { port: primary_port })
        }
        reason = shutdown_rx.recv() => {
            let reason = reason.unwrap_or_else(|_| "shutdown requested".to_string());
            for path in &cleanup_paths {
                transport::cleanup_socket(path);
            }
            lifecycle::cleanup_metadata(&metadata.instance_id, &reason)?;
            Ok(StartProxyOutcome::Stopped { port: primary_port })
        }
    }
}

fn load_native_roots() -> NativeRootsResult {
    hyper_rustls::HttpsConnectorBuilder::new().with_native_roots()
}

fn build_https_client() -> Result<HttpsClient, ProxyStartupError> {
    build_https_client_with_native_roots(load_native_roots)
}

fn build_https_client_with_native_roots(
    native_roots: NativeRootsLoader,
) -> Result<HttpsClient, ProxyStartupError> {
    let tls_builder =
        native_roots().map_err(|source| ProxyStartupError::NativeTlsRootsUnavailable { source })?;
    let https_connector = tls_builder
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .build();
    Ok(HttpsClient::new(https_connector))
}

async fn serve_listener(listener: BoundTransport, runtime: ProxyRuntime) {
    let metadata = listener.metadata().clone();
    let listener_runtime = ListenerRuntime {
        label: Arc::new(metadata.transport.clone()),
        address: Arc::new(metadata.address.clone()),
        require_identity: metadata.require_identity,
    };

    loop {
        let accepted = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                tracing::error!("Listener error on {}: {}", metadata.address, e);
                break;
            }
        };

        let runtime = runtime.clone();
        let listener_runtime = listener_runtime.clone();
        let remote_label = accepted.peer_label;
        let io = hyper_util::rt::TokioIo::new(accepted.stream);

        tokio::task::spawn(async move {
            let connection_label = remote_label.clone();
            let service = service_fn(move |req| {
                let runtime = runtime.clone();
                let listener_runtime = listener_runtime.clone();
                let remote_label = remote_label.clone();
                let route = request_route(&req);
                audited_response(
                    route,
                    handle_request(req, remote_label, listener_runtime, runtime),
                )
            });

            if let Err(e) = http1::Builder::new()
                .serve_connection(io, service)
                .with_upgrades()
                .await
            {
                tracing::error!("Connection error from {}: {}", connection_label, e);
            }
        });
    }
}

fn requested_primary_port(configs: &[ListenConfig]) -> u16 {
    configs
        .iter()
        .find_map(|config| match config.spec {
            ListenSpec::Tcp(addr) => Some(addr.port()),
            _ => None,
        })
        .unwrap_or(0)
}

fn primary_tcp_port(listeners: &[ListenerMetadata]) -> Option<u16> {
    listeners
        .iter()
        .find(|listener| listener.transport == "tcp")
        .and_then(|listener| listener.address.strip_prefix("tcp://"))
        .and_then(|address| address.parse::<std::net::SocketAddr>().ok())
        .map(|address| address.port())
}

fn primary_http_address(listeners: &[ListenerMetadata]) -> Option<String> {
    listeners
        .iter()
        .find(|listener| listener.transport == "tcp")
        .and_then(|listener| listener.address.strip_prefix("tcp://"))
        .map(|address| format!("http://{address}"))
}

fn request_route(req: &Request<Incoming>) -> &'static str {
    match req.uri().path() {
        path if path.starts_with("/api/operations/") => "operation",
        crate::webhooks::VERIFY_PATH => "webhook",
        path if path.starts_with("/api/") => "management",
        _ if req.method() == Method::CONNECT => "connect",
        _ if req.headers().contains_key("x-target-url") => "reverse",
        _ => "forward",
    }
}

async fn audited_response(
    route: &'static str,
    response: impl Future<Output = Result<Response<Full<Bytes>>, hyper::Error>>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    use crate::audit::tools::{CURRENT, Call, step};
    CURRENT
        .scope(Call::start("proxy", route), async {
            let result = response.await;
            match &result {
                Ok(reply) => step("ToolResponseReady", Some(reply.status().as_u16())),
                Err(_) => step("ToolFailed", None),
            }
            result
        })
        .await
}

async fn handle_request(
    req: Request<Incoming>,
    _remote_addr: String,
    listener: ListenerRuntime,
    runtime: ProxyRuntime,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();

    if uri.path().starts_with("/api/") {
        if uri.path().starts_with("/api/operations/") {
            // This is a requester API, never authenticated by the management token.
            // Cross-node use requires a trusted local/VM transport or external TLS tunnel.
            if uri.query().is_some()
                || headers.contains_key("origin")
                || headers.get_all(INSTANCE_ID_HEADER).iter().count() != 1
                || headers.get_all(INSTANCE_SECRET_HEADER).iter().count() != 1
            {
                crate::operations::runtime::audit_identity_denial();
                return Ok(json_response(
                    StatusCode::UNAUTHORIZED,
                    &serde_json::json!({"error":"requester authentication failed"}),
                ));
            }
            let id = headers
                .get(INSTANCE_ID_HEADER)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let secret = headers
                .get(INSTANCE_SECRET_HEADER)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let (status, body) = Box::pin(crate::operations::runtime::handle_api(
                method.as_str(),
                uri.path(),
                id,
                secret,
            ))
            .await;
            return Ok(json_response(
                StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                &body,
            ));
        }
        if uri.path() == crate::webhooks::VERIFY_PATH {
            // Instance-authenticated requester API: no management token, no CORS.
            return Ok(Box::pin(crate::webhooks::handle_verify_request(
                req,
                runtime.project_scope.as_ref().clone(),
            ))
            .await);
        }
        if method == Method::OPTIONS {
            return Ok(cors_preflight());
        }
        if method == Method::POST && uri.path() == "/api/instances/join" {
            let body_bytes = match collect_limited_body(req.into_body()).await {
                Ok(bytes) => bytes,
                Err(response) => return Ok(*response),
            };
            return Ok(handle_instance_join_api(&body_bytes).await);
        }
        if !management_request_authorized(&headers, runtime.management_token.as_ref()) {
            return Ok(json_response(
                StatusCode::UNAUTHORIZED,
                &serde_json::json!({"error": "missing or invalid management token"}),
            ));
        }
        if method == Method::POST && uri.path() == "/api/shutdown" {
            lifecycle::record_event(
                "shutdown_requested",
                "management API requested shutdown",
                Some(&runtime.metadata),
                ProxyState::Running,
            );
            let _ = runtime
                .shutdown_tx
                .send("management API shutdown".to_string());
            return Ok(json_response(
                StatusCode::OK,
                &serde_json::json!({"stopping": true}),
            ));
        }
        return Ok(handle_management_api(&method, &uri, &headers).await);
    }

    let instance = match authenticate_instance(&headers, &listener) {
        Ok(instance) => instance,
        Err(response) => return Ok(*response),
    };

    if let Some(run) = instance.as_ref().and_then(|i| i.run.as_ref()) {
        let target = headers
            .get("x-target-url")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<Uri>().ok());
        if headers.get_all("x-target-url").iter().count() != 1
            || method.as_str() != run.scope.method
            || !target.is_some_and(|u| {
                u.scheme_str() == Some("https")
                    && u.authority()
                        .is_some_and(|a| format!("https://{a}") == run.scope.origin)
            })
        {
            if let Ok(vault) = Vault::open_with_session() {
                let _ = run.audit(&vault, "AgentRunDenied", true);
            }
            return Ok(error_response(
                StatusCode::FORBIDDEN,
                "agent session denied",
            ));
        }
    }
    if method == Method::CONNECT {
        return handle_connect(req, runtime.proxy_port, &runtime).await;
    }

    if let Some(target_url) = headers.get("x-target-url").and_then(|v| v.to_str().ok()) {
        if target_points_to_proxy(target_url, runtime.proxy_port) {
            return Ok(reject_self_target(
                "reverse proxy target",
                target_url,
                &runtime,
            ));
        }
        return Ok(handle_reverse_proxy(
            req,
            target_url,
            runtime.wisp_pattern,
            runtime.project_scope,
            runtime.policy_engine,
            runtime.https_client,
            instance,
        )
        .await);
    }

    let target_host = extract_target_host(&uri, &headers);

    let (parts, body) = req.into_parts();
    let body_bytes = match collect_limited_body(body).await {
        Ok(bytes) => bytes,
        Err(response) => return Ok(*response),
    };
    // Upload can outlive the session that admitted the request.
    let vault = Vault::open_with_session().ok();

    let mut new_headers = parts.headers.clone();
    let mut new_body = body_bytes.to_vec();
    let mut used_credentials: Vec<UsedCredential> = Vec::new();
    let target_origin = url::Url::parse(&parts.uri.to_string())
        .map(|url| url.origin().ascii_serialization())
        .unwrap_or_default();
    let context = TokenRequestContext {
        target_origin: &target_origin,
        target_host: &target_host,
        target_path: parts.uri.path(),
        http_method: parts.method.as_str(),
        project_scope: runtime.project_scope.as_ref(),
        policy_engine: runtime.policy_engine.as_ref(),
        instance: instance.as_ref(),
    };

    for (header_name, header_value) in parts.headers.iter() {
        if is_instance_auth_header(header_name) {
            continue;
        }
        if let Ok(value_str) = header_value.to_str()
            && runtime.wisp_pattern.is_match(value_str)
        {
            let injected = match inject_tokens_in_value(
                value_str,
                vault.as_ref(),
                &runtime.wisp_pattern,
                &context,
                &mut used_credentials,
            ) {
                Ok(value) => value,
                Err(response) => return Ok(*response),
            };
            if let Ok(new_value) = hyper::header::HeaderValue::from_str(&injected) {
                new_headers.insert(header_name.clone(), new_value);
            }
        }
    }

    let content_type = parts
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let is_text_body = content_type.is_empty()
        || content_type.contains("json")
        || content_type.contains("text")
        || content_type.contains("form-urlencoded")
        || content_type.contains("xml");

    if is_text_body
        && let Ok(body_str) = std::str::from_utf8(&new_body)
        && runtime.wisp_pattern.is_match(body_str)
    {
        let replaced = match inject_tokens_in_value(
            body_str,
            vault.as_ref(),
            &runtime.wisp_pattern,
            &context,
            &mut used_credentials,
        ) {
            Ok(value) => value,
            Err(response) => return Ok(*response),
        };
        new_body = replaced.into_bytes();
    }
    set_content_length(&mut new_headers, new_body.len());

    let mut target_uri = build_target_uri(&parts.uri, &headers);
    if target_points_to_proxy(&target_uri, runtime.proxy_port) {
        return Ok(reject_self_target(
            "forward proxy target",
            &target_uri,
            &runtime,
        ));
    }
    target_uri = match replace_tokens_in_uri(
        &target_uri,
        vault.as_ref(),
        &runtime.wisp_pattern,
        &context,
        &mut used_credentials,
    ) {
        Ok(uri) => uri,
        Err(response) => return Ok(*response),
    };
    let mut forward_req = Request::builder()
        .method(parts.method.clone())
        .uri(&target_uri);

    for (name, value) in new_headers.iter() {
        if name != "host" && !is_instance_auth_header(name) {
            forward_req = forward_req.header(name, value);
        }
    }

    let forward_req = match forward_req.body(Full::new(Bytes::from(new_body))) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("Failed to build forward request: {}", e);
            return Ok(error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to build request",
            ));
        }
    };

    if let Err(response) =
        revalidate_tokens_before_forward(vault.as_ref(), &context, &used_credentials)
    {
        return Ok(*response);
    }

    crate::audit::tools::step("ToolForwarding", None);
    let response = if target_uri.starts_with("https://") {
        runtime.https_client.request(forward_req).await
    } else {
        runtime
            .http_client
            .request(forward_req)
            .await
            .map_err(Into::into)
    };

    match response {
        Ok(resp) => {
            let response_status = resp.status().as_u16();
            crate::audit::tools::step("ToolUpstreamReplied", Some(response_status));
            let (resp_parts, resp_body) = resp.into_parts();

            let resp_bytes = match resp_body.collect().await {
                Ok(collected) => {
                    if resp_parts.status.is_success()
                        && used_credentials.iter().any(|c| c.vault_id.is_some())
                    {
                        tokio::spawn(crate::usage::record(crate::usage::Event::CredentialUsed));
                    }
                    collected.to_bytes()
                }
                Err(_) => {
                    crate::audit::tools::step("ToolBodyReadFailed", None);
                    Bytes::new()
                }
            };

            for UsedCredential {
                name: cred_name,
                token,
                ..
            } in &used_credentials
            {
                if let Some(vault) = &vault {
                    audit::log_event(
                        vault.db(),
                        "CredentialUsed",
                        Some(cred_name),
                        Some(token),
                        Some(&target_host),
                        Some(parts.uri.path()),
                        Some(parts.method.as_str()),
                        Some(response_status),
                        false,
                        instance
                            .as_ref()
                            .map(|instance| format!("instance={}", instance.name))
                            .as_deref(),
                        None,
                    );
                }
            }

            let mut response = Response::builder().status(resp_parts.status);
            for (name, value) in resp_parts.headers.iter() {
                response = response.header(name, value);
            }

            Ok(response
                .body(Full::new(resp_bytes))
                .expect("response builder with valid parts"))
        }
        Err(e) => {
            for UsedCredential {
                name: cred_name,
                token,
                ..
            } in &used_credentials
            {
                if let Some(vault) = &vault {
                    audit::log_event(
                        vault.db(),
                        "CredentialUsed",
                        Some(cred_name),
                        Some(token),
                        Some(&target_host),
                        Some(parts.uri.path()),
                        Some(parts.method.as_str()),
                        None,
                        false,
                        Some(
                            &instance
                                .as_ref()
                                .map(|instance| {
                                    format!("instance={} upstream error: {}", instance.name, e)
                                })
                                .unwrap_or_else(|| e.to_string()),
                        ),
                        None,
                    );
                }
            }

            Ok(error_response(
                StatusCode::BAD_GATEWAY,
                &format!("Upstream error: {}", e),
            ))
        }
    }
}

/// Reverse proxy mode for HTTPS targets. Agent sends to the proxy with `X-Target-Url` header
/// pointing to the real HTTPS endpoint. The proxy swaps wisp tokens and forwards over TLS.
async fn handle_reverse_proxy(
    req: Request<Incoming>,
    target_url: &str,
    wisp_pattern: Arc<Regex>,
    project_scope: Arc<Option<String>>,
    policy_engine: Arc<PolicyEngine>,
    https_client: Arc<HttpsClient>,
    instance: Option<InstanceIdentity>,
) -> Response<Full<Bytes>> {
    let target_uri: Uri = match target_url.parse() {
        Ok(u) => u,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "invalid X-Target-Url"),
    };

    let target_host = target_uri.host().unwrap_or("unknown").to_string();

    let (parts, body) = req.into_parts();
    let body_bytes = match collect_limited_body(body).await {
        Ok(bytes) => bytes,
        Err(response) => return *response,
    };
    let vault = Vault::open_with_session().ok();

    let mut new_headers = parts.headers.clone();
    new_headers.remove("x-target-url");
    let mut new_body = body_bytes.to_vec();
    let mut used_credentials: Vec<UsedCredential> = Vec::new();
    let target_origin = url::Url::parse(target_url)
        .map(|url| url.origin().ascii_serialization())
        .unwrap_or_default();
    let context = TokenRequestContext {
        target_origin: &target_origin,
        target_host: &target_host,
        target_path: target_uri.path(),
        http_method: parts.method.as_str(),
        project_scope: project_scope.as_ref(),
        policy_engine: policy_engine.as_ref(),
        instance: instance.as_ref(),
    };

    for (header_name, header_value) in parts.headers.iter() {
        if header_name == "x-target-url"
            || header_name == "host"
            || is_instance_auth_header(header_name)
        {
            continue;
        }
        if let Ok(value_str) = header_value.to_str()
            && wisp_pattern.is_match(value_str)
        {
            let injected = match inject_tokens_in_value(
                value_str,
                vault.as_ref(),
                &wisp_pattern,
                &context,
                &mut used_credentials,
            ) {
                Ok(value) => value,
                Err(response) => return *response,
            };
            if let Ok(new_value) = hyper::header::HeaderValue::from_str(&injected) {
                new_headers.insert(header_name.clone(), new_value);
            }
        }
    }

    let content_type = parts
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let is_text_body = content_type.is_empty()
        || content_type.contains("json")
        || content_type.contains("text")
        || content_type.contains("form-urlencoded")
        || content_type.contains("xml");

    if is_text_body
        && let Ok(body_str) = std::str::from_utf8(&new_body)
        && wisp_pattern.is_match(body_str)
    {
        let replaced = match inject_tokens_in_value(
            body_str,
            vault.as_ref(),
            &wisp_pattern,
            &context,
            &mut used_credentials,
        ) {
            Ok(value) => value,
            Err(response) => return *response,
        };
        new_body = replaced.into_bytes();
    }
    set_content_length(&mut new_headers, new_body.len());

    let target_url = match replace_tokens_in_uri(
        target_url,
        vault.as_ref(),
        &wisp_pattern,
        &context,
        &mut used_credentials,
    ) {
        Ok(uri) => uri,
        Err(response) => return *response,
    };

    if let Some(run) = instance.as_ref().and_then(|i| i.run.as_ref())
        && !target_url.parse::<Uri>().is_ok_and(|u| {
            u.authority() == target_uri.authority() && u.scheme() == target_uri.scheme()
        })
    {
        if let Some(v) = &vault {
            let _ = run.audit(v, "AgentRunDenied", true);
        }
        return error_response(StatusCode::FORBIDDEN, "agent session denied");
    }
    let mut forward_req = Request::builder()
        .method(parts.method.clone())
        .uri(&target_url);
    for (name, value) in new_headers.iter() {
        if name != "host" && name != "x-target-url" && !is_instance_auth_header(name) {
            forward_req = forward_req.header(name, value);
        }
    }

    let forward_req = match forward_req.body(Full::new(Bytes::from(new_body))) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("Failed to build HTTPS forward request: {}", e);
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "Failed to build request");
        }
    };

    if let Err(response) =
        revalidate_tokens_before_forward(vault.as_ref(), &context, &used_credentials)
    {
        return *response;
    }

    let response = if let Some(run) = instance.as_ref().and_then(|i| i.run.as_ref()) {
        match https_client.connect(forward_req.uri()).await {
            Ok(connection) => {
                if let Err(response) = release_run_credentials(run, &context, &used_credentials) {
                    return *response;
                }
                crate::audit::tools::step("ToolForwarding", None);
                connection.send(forward_req).await
            }
            Err(error) => Err(error),
        }
    } else {
        crate::audit::tools::step("ToolForwarding", None);
        https_client.request(forward_req).await
    };
    match response {
        Ok(resp) => {
            let response_status = resp.status().as_u16();
            crate::audit::tools::step("ToolUpstreamReplied", Some(response_status));
            let (resp_parts, resp_body) = resp.into_parts();
            let resp_bytes = match resp_body.collect().await {
                Ok(collected) => {
                    if resp_parts.status.is_success()
                        && used_credentials.iter().any(|c| c.vault_id.is_some())
                    {
                        tokio::spawn(crate::usage::record(crate::usage::Event::CredentialUsed));
                    }
                    collected.to_bytes()
                }
                Err(_) => {
                    crate::audit::tools::step("ToolBodyReadFailed", None);
                    Bytes::new()
                }
            };

            for UsedCredential {
                name: cred_name,
                token,
                ..
            } in &used_credentials
            {
                if let Some(vault) = &vault {
                    audit::log_event(
                        vault.db(),
                        "CredentialUsed",
                        Some(cred_name),
                        Some(token),
                        Some(&target_host),
                        Some(target_uri.path()),
                        Some(parts.method.as_str()),
                        Some(response_status),
                        false,
                        instance
                            .as_ref()
                            .map(|instance| format!("instance={}", instance.name))
                            .as_deref(),
                        None,
                    );
                }
            }

            let mut response = Response::builder().status(resp_parts.status);
            for (name, value) in resp_parts.headers.iter() {
                response = response.header(name, value);
            }
            response
                .body(Full::new(resp_bytes))
                .expect("response builder with valid parts")
        }
        Err(e) => {
            for UsedCredential {
                name: cred_name,
                token,
                ..
            } in &used_credentials
            {
                if let Some(vault) = &vault {
                    audit::log_event(
                        vault.db(),
                        "CredentialUsed",
                        Some(cred_name),
                        Some(token),
                        Some(&target_host),
                        Some(target_uri.path()),
                        Some(parts.method.as_str()),
                        None,
                        false,
                        Some(
                            &instance
                                .as_ref()
                                .map(|instance| {
                                    format!("instance={} upstream error: {}", instance.name, e)
                                })
                                .unwrap_or_else(|| e.to_string()),
                        ),
                        None,
                    );
                }
            }
            error_response(
                StatusCode::BAD_GATEWAY,
                &format!("HTTPS upstream error: {}", e),
            )
        }
    }
}

/// Handles CONNECT tunneling for HTTPS forward proxy. Establishes a TCP connection
/// to the upstream host and bidirectionally copies bytes between client and upstream.
/// This is a blind tunnel -- wisp token replacement is not possible inside the encrypted
/// stream. For wisp token support over HTTPS, use the reverse proxy mode (X-Target-Url)
/// or configure the agent to send requests as plain HTTP to the proxy which forwards via HTTPS.
async fn handle_connect(
    req: Request<Incoming>,
    proxy_port: u16,
    runtime: &ProxyRuntime,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let authority = req
        .uri()
        .authority()
        .map(|a| a.to_string())
        .unwrap_or_else(|| {
            req.uri()
                .host()
                .map(|h| {
                    let port = req.uri().port_u16().unwrap_or(443);
                    format!("{h}:{port}")
                })
                .unwrap_or_default()
        });

    if authority.is_empty() {
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "CONNECT: missing target authority",
        ));
    }

    if authority_points_to_proxy(&authority, Some(443), proxy_port) {
        return Ok(reject_self_target("CONNECT target", &authority, runtime));
    }

    let host_port = if authority.contains(':') {
        authority.clone()
    } else {
        format!("{authority}:443")
    };

    tracing::debug!("CONNECT tunnel to {}", host_port);

    let audit = crate::audit::tools::CURRENT.try_with(Clone::clone).ok();
    tokio::task::spawn(async move {
        let record = |event| {
            if let Some(call) = &audit {
                call.event(event, None);
            }
        };
        match upgrade::on(req).await {
            Ok(upgraded) => match tokio::net::TcpStream::connect(&host_port).await {
                Ok(upstream) => {
                    record("ToolTunnelOpened");
                    let (mut client_read, mut client_write) =
                        tokio::io::split(hyper_util::rt::TokioIo::new(upgraded));
                    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);

                    let client_to_upstream = tokio::io::copy(&mut client_read, &mut upstream_write);
                    let upstream_to_client = tokio::io::copy(&mut upstream_read, &mut client_write);

                    record(
                        if tokio::try_join!(client_to_upstream, upstream_to_client).is_ok() {
                            "ToolTunnelClosed"
                        } else {
                            "ToolTunnelFailed"
                        },
                    );
                }
                Err(e) => {
                    record("ToolTunnelConnectFailed");
                    tracing::error!("CONNECT: failed to reach {}: {}", host_port, e);
                }
            },
            Err(e) => {
                record("ToolTunnelUpgradeFailed");
                tracing::error!("CONNECT: upgrade failed: {}", e);
            }
        }
    });

    Ok(Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::new()))
        .expect("static response"))
}

fn extract_target_host(uri: &Uri, headers: &hyper::HeaderMap) -> String {
    if let Some(host) = uri.host() {
        return host.to_string();
    }
    if let Some(host_header) = headers.get("host")
        && let Ok(host_str) = host_header.to_str()
    {
        return host_str.split(':').next().unwrap_or(host_str).to_string();
    }
    "unknown".to_string()
}

fn authenticate_instance(
    headers: &HeaderMap,
    listener: &ListenerRuntime,
) -> Result<Option<InstanceIdentity>, Box<Response<Full<Bytes>>>> {
    let instance_id = headers
        .get(INSTANCE_ID_HEADER)
        .and_then(|value| value.to_str().ok());
    let instance_secret = headers
        .get(INSTANCE_SECRET_HEADER)
        .and_then(|value| value.to_str().ok());

    if !listener.require_identity
        && !headers.contains_key(INSTANCE_ID_HEADER)
        && !headers.contains_key(INSTANCE_SECRET_HEADER)
        && !headers.contains_key(RUN_HEADER)
    {
        return Ok(None);
    }

    if headers.get_all(INSTANCE_ID_HEADER).iter().count() > 1
        || headers.get_all(INSTANCE_SECRET_HEADER).iter().count() > 1
        || headers.get_all(RUN_HEADER).iter().count() > 1
    {
        return Err(instance_auth_failed_response());
    }
    let Some(instance_id) = instance_id else {
        tracing::warn!(
            "instance authentication failed on {} listener {}: missing instance id",
            listener.label,
            listener.address
        );
        return Err(instance_auth_failed_response());
    };
    let Some(instance_secret) = instance_secret else {
        tracing::warn!(
            "instance authentication failed on {} listener {}: missing instance secret",
            listener.label,
            listener.address
        );
        return Err(instance_auth_failed_response());
    };

    let Ok(vault) = Vault::open_with_session() else {
        return Err(instance_auth_failed_response());
    };
    let Ok(instance) = vault.get_instance(instance_id) else {
        return Err(instance_auth_failed_response());
    };
    let run = if instance.session_only {
        let capability = headers
            .get(RUN_HEADER)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        match vault.authenticate_session_runner(&instance.id, instance_secret, capability) {
            Ok(Some(run)) => Some(run),
            Ok(None) => return Err(instance_auth_failed_response()),
            Err(_) => {
                let id = capability
                    .split_once('.')
                    .and_then(|(id, _)| uuid::Uuid::parse_str(id).ok())
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| "unknown".into());
                audit::log_event(
                    vault.db(),
                    "AgentRunDenied",
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    true,
                    Some(&format!("runner={} run={}", instance.id, id)),
                    None,
                );
                return Err(instance_auth_failed_response());
            }
        }
    } else {
        // Reject a stray capability before verification can end rotation grace.
        if headers.contains_key(RUN_HEADER)
            || !vault
                .verify_instance_secret(&instance.id, instance_secret)
                .unwrap_or(false)
        {
            return Err(instance_auth_failed_response());
        }
        None
    };
    Ok(Some(InstanceIdentity {
        run,
        id: instance.id,
        name: instance.name,
    }))
}

fn instance_auth_failed_response() -> Box<Response<Full<Bytes>>> {
    Box::new(json_response(
        StatusCode::UNAUTHORIZED,
        &serde_json::json!({"error": "instance authentication failed"}),
    ))
}

fn is_instance_auth_header(name: &hyper::header::HeaderName) -> bool {
    name == INSTANCE_ID_HEADER || name == INSTANCE_SECRET_HEADER || name == RUN_HEADER
}

fn build_target_uri(uri: &Uri, headers: &hyper::HeaderMap) -> String {
    if uri.scheme().is_some() {
        return uri.to_string();
    }
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    format!("http://{}{}", host, uri)
}

fn cors_preflight() -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::NO_CONTENT)
        .header("access-control-allow-origin", "http://localhost")
        .header(
            "access-control-allow-methods",
            "GET, POST, PUT, DELETE, OPTIONS",
        )
        .header(
            "access-control-allow-headers",
            "content-type, authorization, x-wispkey-management-token, x-wispkey-instance-id, x-wispkey-instance-secret",
        )
        .header("access-control-max-age", "86400")
        .body(Full::new(Bytes::new()))
        .expect("empty cors response must build")
}

fn management_request_authorized(headers: &hyper::HeaderMap, expected_token: &str) -> bool {
    let header_token = headers
        .get(lifecycle::MANAGEMENT_TOKEN_HEADER)
        .and_then(|value| value.to_str().ok());
    if token_matches(header_token, expected_token) {
        return true;
    }

    let bearer_token = headers
        .get(hyper::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    token_matches(bearer_token, expected_token)
}

#[allow(deprecated)]
fn token_matches(actual: Option<&str>, expected: &str) -> bool {
    actual
        .map(|token| {
            ring::constant_time::verify_slices_are_equal(token.as_bytes(), expected.as_bytes())
                .is_ok()
        })
        .unwrap_or(false)
}

fn reject_self_target(kind: &str, target: &str, runtime: &ProxyRuntime) -> Response<Full<Bytes>> {
    let reason = format!("blocked self-targeted proxy request ({kind}: {target})");
    lifecycle::record_event(
        "self_target_blocked",
        &reason,
        Some(&runtime.metadata),
        ProxyState::Running,
    );
    error_response(
        StatusCode::from_u16(508).expect("508 is a valid status"),
        &reason,
    )
}

fn error_response(status: StatusCode, message: &str) -> Response<Full<Bytes>> {
    let body = serde_json::json!({ "error": message });
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .expect("error response must build")
}

async fn collect_limited_body(body: Incoming) -> ProxyActionResult<Bytes> {
    match Limited::new(body, MAX_PROXY_BODY_BYTES).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(_) => Err(Box::new(error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Request body exceeds WispKey proxy size limit",
        ))),
    }
}

fn set_content_length(headers: &mut hyper::HeaderMap, body_len: usize) {
    headers.remove(hyper::header::CONTENT_LENGTH);
    headers.remove(hyper::header::TRANSFER_ENCODING);
    if body_len == 0 {
        return;
    }
    let value = hyper::header::HeaderValue::from_str(&body_len.to_string())
        .expect("usize content length must be a valid header value");
    headers.insert(hyper::header::CONTENT_LENGTH, value);
}
