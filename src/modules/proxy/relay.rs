//! Owner-side send step for an allowed relay HTTP exchange.
//!
//! Call order for the root (owner IPC or tray) on one opened request:
//! 1. [`prepare_relay_http`]: all vault checks, the destination checks, the
//!    once claim and the decryption. A refusal is already a typed report.
//! 2. Release the vault borrow, then [`send_relay_http`] with a client from
//!    [`relay_http_client_builder`]. It sends one request and limits response reads to selected JSON calls.
//! 3. `vault.relay_seal_result(opened, RelayOutcome::Allowed,
//!    Some(&report.to_body()), now_ms)`. Sealing checks the active pairing
//!    again, so a revocation during the send stops the reply.
//!
//! The requester reads the report from `OpenedRelayResult::body()`. The
//! report includes a scalar only for an explicitly reviewed selector.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;

use super::tokens::check_host_restriction;
use crate::core::relay::{
    OpenedRelayRequest, PreparedRelayHttp, RelayDeliveryLedger, RelayDestination,
};
use crate::core::{Vault, VaultError};
use crate::policy::PolicyEngine;

const RELAY_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// No connection was made, so nothing was sent.
pub(crate) const UPSTREAM_UNREACHABLE: &str = "upstream unreachable";
/// Time kept to seal and submit a reply before the request deadline.
pub(crate) const REPLY_RESERVE_MS: u64 = 5_000;
/// Bounded time for one reviewed upload of at most 32 MiB.
const RELAY_UPLOAD_TIMEOUT: Duration = Duration::from_secs(120);

/// The only data an owner returns for a relay HTTP exchange.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub(crate) enum RelayHttpReport {
    /// The upstream answered. Redirects are not followed.
    Delivered { status: u16 },
    Selected {
        status: u16,
        value: Option<serde_json::Value>,
    },
    /// The owner refused before any send.
    Refused { reason: &'static str },
    /// The send started and did not complete. It is never retried.
    Failed { reason: &'static str },
}

impl RelayHttpReport {
    pub(crate) fn to_body(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("relay report serializes")
    }

    pub(crate) fn delivered(
        body: &[u8],
        selected: bool,
    ) -> Option<(u16, Option<serde_json::Value>)> {
        #[derive(serde::Deserialize)]
        #[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
        enum Report {
            Delivered {
                status: u16,
            },
            Selected {
                status: u16,
                value: Option<serde_json::Value>,
            },
        }
        let (status, value) = match serde_json::from_slice(body).ok()? {
            Report::Delivered { status } if !selected => (status, None),
            Report::Selected { status, value }
                if selected && value.as_ref().is_none_or(public_scalar) =>
            {
                (status, value)
            }
            _ => return None,
        };
        (100..=599).contains(&status).then_some((status, value))
    }
}

/// Destination check: the credential host restriction must be present and
/// match, and the configured policy must pass. The relay has no trusted agent
/// identity, so agent-scoped policies apply as restrictions.
pub(crate) fn check_relay_destination(
    policy: &PolicyEngine,
    destination: &RelayDestination<'_>,
) -> Result<(), &'static str> {
    if destination.credential_hosts.is_empty()
        || destination
            .credential_hosts
            .iter()
            .any(|pattern| !pattern.chars().any(char::is_alphanumeric))
        || !check_host_restriction(destination.credential_hosts, destination.host)
    {
        return Err("relay target host not allowed");
    }
    if policy
        .evaluate(
            destination.credential_name,
            None,
            destination.host,
            destination.path,
            destination.method.as_str(),
        )
        .is_some()
    {
        return Err("relay policy denied");
    }
    Ok(())
}

/// `body` is the opened upload body, present only for a reviewed upload.
pub(crate) fn prepare_relay_http(
    vault: &Vault,
    ledger: &RelayDeliveryLedger,
    policy: &PolicyEngine,
    opened: &OpenedRelayRequest,
    now: DateTime<Utc>,
    body: Option<zeroize::Zeroizing<Vec<u8>>>,
) -> Result<PreparedRelayHttp, RelayHttpReport> {
    vault
        .relay_prepare_http_with_body(
            opened,
            ledger,
            |destination| check_relay_destination(policy, destination),
            now,
            body,
        )
        .map_err(|error| RelayHttpReport::Refused {
            reason: match error {
                VaultError::AuthRejected(reason) => reason,
                VaultError::Locked | VaultError::SessionInvalid => "vault locked",
                _ => "owner unavailable",
            },
        })
}

/// No redirects, no environment proxy, HTTPS only, bounded time.
pub(crate) fn relay_http_client_builder() -> reqwest::ClientBuilder {
    once_client_builder().https_only(true)
}

/// As [`relay_http_client_builder`], for a cataloged loopback address. The URL
/// host is always an IP literal, so no name is resolved.
pub(crate) fn loopback_http_client(connect_timeout: Duration) -> reqwest::Result<reqwest::Client> {
    once_client_builder()
        .connect_timeout(connect_timeout)
        .build()
}

/// Some upstreams reject requests without a User-Agent, so it names the
/// product and version only.
fn once_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .user_agent(concat!("WispKey/", env!("CARGO_PKG_VERSION")))
        .no_proxy()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(RELAY_HTTP_TIMEOUT)
}

// Only non-text metadata or canonical UUIDs may cross the return boundary.
pub(super) fn public_scalar(value: &serde_json::Value) -> bool {
    value.is_boolean()
        || value.is_i64()
        || value.is_u64()
        || value
            .as_str()
            .is_some_and(|s| uuid::Uuid::parse_str(s).is_ok_and(|id| id.to_string() == s))
}

async fn selected_value(
    mut response: reqwest::Response,
    path: &str,
    header: &str,
) -> Option<serde_json::Value> {
    if !response.status().is_success() {
        return None;
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len() + chunk.len() > 65536 {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    let mut json: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let value = json.pointer_mut(path)?.take();
    let text = value
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| value.to_string());
    if !public_scalar(&value)
        || header == text
        || header.strip_prefix("Bearer ") == Some(text.as_str())
    {
        return None;
    }
    Some(value)
}

// Only owner-cataloged loopback operations use HTTP. Their limit already
// includes both the configured runtime and the time reserved for the reply.
fn relay_timeout(url: &url::Url, limit: Duration) -> Duration {
    if url.scheme() == "http" {
        limit
    } else {
        RELAY_HTTP_TIMEOUT.min(limit)
    }
}

#[test]
fn loopback_timeout_honors_catalog_and_reply_budget() {
    let local = url::Url::parse("http://127.0.0.1:8000/").unwrap();
    let remote = url::Url::parse("https://api.example.test/").unwrap();
    for seconds in [3, 25] {
        let limit = Duration::from_secs(seconds);
        assert_eq!(relay_timeout(&local, limit), limit);
        assert_eq!(relay_timeout(&remote, limit), RELAY_HTTP_TIMEOUT.min(limit));
    }
}

/// Sends once, within `limit`. Only a reviewed selector permits a bounded JSON read.
pub(crate) async fn send_relay_http(
    mut prepared: PreparedRelayHttp,
    client: &reqwest::Client,
    limit: Duration,
) -> RelayHttpReport {
    let Ok(mut value) = reqwest::header::HeaderValue::from_str(&prepared.header_value) else {
        return RelayHttpReport::Refused {
            reason: "relay credential type unsupported",
        };
    };
    value.set_sensitive(true);
    let method =
        reqwest::Method::from_bytes(prepared.method.as_str().as_bytes()).expect("static method");
    let mut request = client
        .request(method, prepared.url.clone())
        .header(prepared.header_name.as_str(), value);
    let mut select = None;
    let mut timeout = relay_timeout(&prepared.url, limit);
    if let Some(api) = prepared.api {
        if let Some(json) = api.json {
            request = request.json(&json);
        }
        if let (Some(upload), Some(mut body)) = (api.upload, prepared.body.take()) {
            request = request
                .header(reqwest::header::CONTENT_TYPE, upload.content_type)
                .body(std::mem::take(&mut *body));
            timeout = RELAY_UPLOAD_TIMEOUT;
        }
        select = api.select;
    }
    match request.timeout(timeout.min(limit)).send().await {
        Ok(response) => {
            let status = response.status().as_u16();
            match select {
                Some(path) => RelayHttpReport::Selected {
                    status,
                    value: selected_value(response, &path, &prepared.header_value).await,
                },
                None => RelayHttpReport::Delivered { status },
            }
        }
        // A connect timeout is also a connect error: nothing was sent.
        Err(error) if error.is_connect() => RelayHttpReport::Failed {
            reason: UPSTREAM_UNREACHABLE,
        },
        Err(error) if error.is_timeout() => RelayHttpReport::Failed {
            reason: "upstream timeout",
        },
        Err(_) => RelayHttpReport::Failed {
            reason: "upstream failed",
        },
    }
}
