//! Owner-side send step for an allowed relay HTTP read.
//!
//! Call order for the root (owner IPC or tray) on one opened request:
//! 1. [`prepare_relay_http`]: all vault checks, the destination checks, the
//!    once claim and the decryption. A refusal is already a typed report.
//! 2. Release the vault borrow, then [`send_relay_http`] with a client from
//!    [`relay_http_client_builder`]. It sends one request and reads no body.
//! 3. `vault.relay_seal_result(opened, RelayOutcome::Allowed,
//!    Some(&report.to_body()), now_ms)`. Sealing checks the active pairing
//!    again, so a revocation during the send stops the reply.
//!
//! The requester reads the report from `OpenedRelayResult::body()`. The
//! report holds only a static reason or the upstream status code.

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

/// The only data an owner returns for a relay HTTP read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub(crate) enum RelayHttpReport {
    /// The upstream answered. Redirects are not followed.
    Delivered { status: u16 },
    /// The owner refused before any send.
    Refused { reason: &'static str },
    /// The send started and did not complete. It is never retried.
    Failed { reason: &'static str },
}

impl RelayHttpReport {
    pub(crate) fn to_body(self) -> Vec<u8> {
        serde_json::to_vec(&self).expect("relay report serializes")
    }

    pub(crate) fn delivered_status(body: &[u8]) -> Option<u16> {
        #[derive(serde::Deserialize)]
        #[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
        enum Report {
            Delivered { status: u16 },
        }

        let Report::Delivered { status } = serde_json::from_slice(body).ok()?;
        (100..=599).contains(&status).then_some(status)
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

pub(crate) fn prepare_relay_http(
    vault: &Vault,
    ledger: &RelayDeliveryLedger,
    policy: &PolicyEngine,
    opened: &OpenedRelayRequest,
    now: DateTime<Utc>,
    day: Option<&crate::core::relay::RelayApprovalDay>,
) -> Result<PreparedRelayHttp, RelayHttpReport> {
    vault
        .relay_prepare_http_with_day(
            opened,
            ledger,
            |destination| check_relay_destination(policy, destination),
            now,
            day,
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
    reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(RELAY_HTTP_TIMEOUT)
}

/// Sends the prepared request once and drops the response body unread.
pub(crate) async fn send_relay_http(
    prepared: PreparedRelayHttp,
    client: &reqwest::Client,
) -> RelayHttpReport {
    let Ok(mut value) = reqwest::header::HeaderValue::from_str(&prepared.header_value) else {
        return RelayHttpReport::Refused {
            reason: "relay credential type unsupported",
        };
    };
    value.set_sensitive(true);
    let method = match prepared.method {
        crate::core::relay::RelayHttpMethod::Get => reqwest::Method::GET,
        crate::core::relay::RelayHttpMethod::Head => reqwest::Method::HEAD,
    };
    let mut request = client
        .request(method, prepared.url.clone())
        .header(prepared.header_name.as_str(), value);
    if let Some(expires_at) = prepared.expires_at {
        let remaining = (expires_at - Utc::now()).to_std().unwrap_or_default();
        if remaining.is_zero() {
            return RelayHttpReport::Refused {
                reason: "relay request expired",
            };
        }
        request = request.timeout(
            prepared
                .timeout
                .unwrap_or(RELAY_HTTP_TIMEOUT)
                .min(remaining)
                .min(RELAY_HTTP_TIMEOUT),
        );
    }
    drop(prepared);
    match request.send().await {
        Ok(response) => RelayHttpReport::Delivered {
            status: response.status().as_u16(),
        },
        Err(error) if error.is_timeout() => RelayHttpReport::Failed {
            reason: "upstream timeout",
        },
        Err(error) if error.is_connect() => RelayHttpReport::Failed {
            reason: "upstream unreachable",
        },
        Err(_) => RelayHttpReport::Failed {
            reason: "upstream failed",
        },
    }
}
