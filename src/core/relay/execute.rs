//! Owner-side credential release for paired relay requests.
//!
//! [`Vault::relay_prepare_http`] returns a [`PreparedRelayHttp`] for one
//! proxy delivery. Named operations receive zeroizing bytes for their fixed
//! helper after the same decision, ledger and session checks.
//!
//! HTTP release checks, in order:
//! 1. Before any database read: the action is `http.get` or `http.head`, and
//!    the target is a canonical `https` URL with a domain host and no user
//!    info or fragment.
//! 2. In one immediate transaction with the session pinned: the request is
//!    unexpired, the pairing is active for the account, owner generation,
//!    requester key and reply key, and a recorded `allowed` decision exists
//!    for the exact request digest. A daily decision also requires its
//!    original live owner grant.
//! 3. The signed project and credential resolve inside the pairing project,
//!    to the decision's credential id and revision, with a usable registry
//!    lifecycle. Critical credentials need a passphrase-approved decision
//!    bound to the Critical revision.
//! 4. Before decryption: the credential type has a defined header scheme,
//!    the credential has a non-empty host restriction, and the caller's
//!    destination check (host restriction and policy) passes.
//! 5. The delivery ledger claims the request. A claimed request never
//!    prepares again, also after a later failure.
//! 6. Decrypt, release check again, write the audit row, validate the pinned
//!    session, commit.
//!
//! Lock, password change, pairing revocation and a new owner generation all
//! fail step 2 or 6 when they come first. After commit the prepared value is
//! already in memory, so the root must send it at once and then seal the
//! result. `relay_seal_result` checks the active pairing again.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use zeroize::Zeroizing;

use super::approval::{DAILY_REVISION_PREFIX, RelayApprovalDay, expired, request_digest};
use super::envelope::{OpenedRelayRequest, RelayOutcome, RelayRequest};
use super::rejected;
use crate::core::access_ring::AccessRing;
use crate::core::rows::credential_from_row;
use crate::core::{Credential, CredentialType, Result, Vault};

/// The HTTP read actions a relay request can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RelayHttpMethod {
    Get,
    Head,
}

impl RelayHttpMethod {
    fn from_action(action: &str) -> Option<Self> {
        match action {
            "http.get" => Some(Self::Get),
            "http.head" => Some(Self::Head),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
        }
    }
}

/// Facts the destination check receives before decryption.
pub struct RelayDestination<'a> {
    pub credential_name: &'a str,
    pub credential_hosts: &'a [String],
    pub host: &'a str,
    pub path: &'a str,
    pub method: RelayHttpMethod,
}

/// One allowed request, ready to send once. It has no `Clone`, and `Debug`
/// shows no secret. The header value is zeroed on drop.
pub struct PreparedRelayHttp {
    pub(crate) method: RelayHttpMethod,
    pub(crate) url: url::Url,
    pub(crate) header_name: String,
    pub(crate) header_value: Zeroizing<String>,
    pub(crate) timeout: Option<std::time::Duration>,
    pub(crate) expires_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for PreparedRelayHttp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedRelayHttp")
            .field("method", &self.method)
            .field("url", &self.url.as_str())
            .field("header_name", &self.header_name)
            .finish_non_exhaustive()
    }
}

/// In-process at-most-once marker for relay deliveries.
///
/// It refuses decisions recorded before the ledger started, so a restarted
/// owner process cannot deliver a request that an earlier process may have
/// sent. Use one ledger per vault for the life of the owner process.
pub struct RelayDeliveryLedger {
    started_at: DateTime<Utc>,
    claimed: Mutex<HashMap<(String, String), u64>>,
}

impl RelayDeliveryLedger {
    pub fn new(started_at: DateTime<Utc>) -> Self {
        Self {
            started_at,
            claimed: Mutex::new(HashMap::new()),
        }
    }

    fn claim(
        &self,
        pairing_id: &str,
        client_request_id: &str,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<()> {
        let mut claimed = self
            .claimed
            .lock()
            .map_err(|_| rejected("relay delivery ledger unavailable"))?;
        claimed.retain(|_, expires| *expires > now_ms);
        let key = (pairing_id.to_owned(), client_request_id.to_owned());
        if claimed.contains_key(&key) {
            return Err(rejected("relay request already delivered"));
        }
        claimed.insert(key, expires_at_ms);
        Ok(())
    }
}

/// Canonical HTTPS target with a domain host. The signed text must equal the
/// parsed form, so the approved text is the sent URL.
pub(crate) fn parse_relay_http_target(target: &str) -> Result<url::Url> {
    let url = url::Url::parse(target).map_err(|_| rejected("relay target invalid"))?;
    let canonical = url.as_str() == target
        && url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && matches!(url.host(), Some(url::Host::Domain(domain)) if domain.contains('.'));
    if !canonical {
        return Err(rejected("relay target invalid"));
    }
    Ok(url)
}

impl RelayRequest {
    pub(crate) fn is_ssh_operation(&self) -> bool {
        self.action == super::SSH_OPERATION_ACTION
    }

    pub(crate) fn is_health_check(&self) -> bool {
        self.action == super::HEALTH_CHECK_ACTION
    }

    pub(crate) fn validate_delivery_input(&self) -> Result<()> {
        if self.is_ssh_operation() || self.is_health_check() {
            self.validate()?;
            if !crate::operations::valid_operation_id(&self.target)
                || (self.is_health_check() && self.credential != super::HEALTH_CHECK_CREDENTIAL)
            {
                return Err(rejected("relay operation name invalid"));
            }
            return Ok(());
        }
        self.validate_http_input()
    }

    pub(crate) fn validate_http_input(&self) -> Result<()> {
        self.validate()?;
        RelayHttpMethod::from_action(&self.action).ok_or(rejected("relay action unsupported"))?;
        parse_relay_http_target(&self.target)?;
        Ok(())
    }
}

/// Header names a credential may not set: framing, routing and hop-by-hop.
fn header_name_allowed(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && ![
            "host",
            "connection",
            "content-length",
            "transfer-encoding",
            "te",
            "trailer",
            "upgrade",
            "keep-alive",
            "proxy-authorization",
            "proxy-connection",
        ]
        .contains(&name.to_ascii_lowercase().as_str())
}

/// The header that carries the credential. `ApiKey` has no defined scheme and
/// `QueryParam` would change the approved URL, so both are unsupported.
fn credential_header(credential_type: &CredentialType) -> Result<String> {
    match credential_type {
        CredentialType::BearerToken | CredentialType::BasicAuth => Ok("authorization".into()),
        CredentialType::CustomHeader { header_name } if header_name_allowed(header_name) => {
            Ok(header_name.to_ascii_lowercase())
        }
        _ => Err(rejected("relay credential type unsupported")),
    }
}

fn header_value(credential_type: &CredentialType, secret: &str) -> Zeroizing<String> {
    use base64::Engine;
    Zeroizing::new(match credential_type {
        CredentialType::BearerToken => format!("Bearer {secret}"),
        CredentialType::BasicAuth => format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(secret.as_bytes())
        ),
        _ => secret.to_owned(),
    })
}

impl Vault {
    /// Prepares the one delivery of an allowed relay HTTP read. See the
    /// module docs for the enforcement order. `check_destination` returns a
    /// static denial reason; the proxy layer supplies host and policy checks.
    pub fn relay_prepare_http(
        &self,
        opened: &OpenedRelayRequest,
        ledger: &RelayDeliveryLedger,
        check_destination: impl FnOnce(&RelayDestination<'_>) -> std::result::Result<(), &'static str>,
        now: DateTime<Utc>,
    ) -> Result<PreparedRelayHttp> {
        self.relay_prepare_http_with_day(opened, ledger, check_destination, now, None)
    }

    pub(crate) fn relay_prepare_http_with_day(
        &self,
        opened: &OpenedRelayRequest,
        ledger: &RelayDeliveryLedger,
        check_destination: impl FnOnce(&RelayDestination<'_>) -> std::result::Result<(), &'static str>,
        now: DateTime<Utc>,
        day: Option<&RelayApprovalDay>,
    ) -> Result<PreparedRelayHttp> {
        let request = opened.request();
        let health_check;
        let (method, url, approval_age, scope_revision, expires_at, timeout) =
            if request.is_health_check() {
                let pairing = self
                    .relay_active_pairing(opened)?
                    .ok_or(rejected("requester not paired"))?;
                health_check = self
                    .relay_credential_scope(opened, &pairing, now)?
                    .map_err(rejected)?;
                let entry = health_check
                    .health_check
                    .as_ref()
                    .ok_or(rejected("relay health check unavailable"))?;
                let crate::operations::OperationKind::HttpsHealthCheck(target) = &entry.kind else {
                    return Err(rejected("relay health check unavailable"));
                };
                let request_expiry = i64::try_from(opened.context().expires_at_ms)
                    .ok()
                    .and_then(DateTime::from_timestamp_millis)
                    .ok_or(rejected("relay request expired"))?;
                (
                    target.method,
                    parse_relay_http_target(&target.url)?,
                    Some(chrono::Duration::seconds(entry.max_grant_seconds.into())),
                    Some(health_check.revision.as_str()),
                    Some(entry.expires_at.min(request_expiry)),
                    Some(std::time::Duration::from_secs(
                        entry
                            .max_runtime_seconds
                            .min(entry.connect_timeout_seconds)
                            .into(),
                    )),
                )
            } else {
                (
                    RelayHttpMethod::from_action(&request.action)
                        .ok_or(rejected("relay action unsupported"))?,
                    parse_relay_http_target(&request.target)?,
                    None,
                    None,
                    None,
                    None,
                )
            };
        let origin = url.origin().ascii_serialization();
        let host = url.host_str().ok_or(rejected("relay target invalid"))?;
        let (header_name, header_value) = self.relay_prepare_delivery(
            opened,
            ledger,
            now,
            day,
            RelayDeliveryTarget {
                origin: Some(&origin),
                host,
                path: url.path(),
                action: method.as_str(),
                max_approval_age: approval_age,
                scope_revision,
            },
            |credential| {
                let name = credential_header(&credential.credential_type)?;
                if credential.hosts.is_empty() {
                    return Err(rejected("relay credential host restriction missing"));
                }
                check_destination(&RelayDestination {
                    credential_name: &credential.name,
                    credential_hosts: &credential.hosts,
                    host,
                    path: url.path(),
                    method,
                })
                .map_err(rejected)?;
                let credential_type = credential.credential_type.clone();
                Ok(move |plaintext: Zeroizing<Vec<u8>>| {
                    let secret = std::str::from_utf8(&plaintext)
                        .map_err(|_| rejected("relay credential type unsupported"))?;
                    Ok((name, header_value(&credential_type, secret)))
                })
            },
        )?;
        Ok(PreparedRelayHttp {
            method,
            url,
            header_name,
            header_value,
            timeout,
            expires_at,
        })
    }

    pub(crate) fn relay_prepare_ssh_operation(
        &self,
        opened: &OpenedRelayRequest,
        ledger: &RelayDeliveryLedger,
        operation: &crate::operations::relay::ApprovedTarget,
        now: DateTime<Utc>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let request = opened.request();
        if !request.is_ssh_operation() {
            return Err(rejected("relay action unsupported"));
        }
        self.relay_prepare_delivery(
            opened,
            ledger,
            now,
            None,
            RelayDeliveryTarget {
                origin: None,
                host: &operation.ssh.address.to_string(),
                path: &request.target,
                action: super::SSH_OPERATION_ACTION,
                max_approval_age: Some(chrono::Duration::seconds(
                    operation.max_grant_seconds.into(),
                )),
                scope_revision: None,
            },
            |credential| {
                if credential.id != operation.credential_id
                    || credential.credential_type != CredentialType::ApiKey
                    || self.auth_metadata_for_id(&credential.id)?.is_some()
                {
                    return Err(rejected("relay operation credential unavailable"));
                }
                Ok(Ok)
            },
        )
    }

    fn relay_prepare_delivery<T, Prepare, Convert>(
        &self,
        opened: &OpenedRelayRequest,
        ledger: &RelayDeliveryLedger,
        now: DateTime<Utc>,
        day: Option<&RelayApprovalDay>,
        target: RelayDeliveryTarget<'_>,
        prepare: Prepare,
    ) -> Result<T>
    where
        Prepare: FnOnce(&Credential) -> Result<Convert>,
        Convert: FnOnce(Zeroizing<Vec<u8>>) -> Result<T>,
    {
        let request = opened.request();
        let _ = self.ensure_unlocked()?;
        if expired(opened, now) {
            return Err(rejected("relay request expired"));
        }
        let context = opened.context();
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let session = self.pin_current_session()?;
        if self.relay_release_paused_for_transfer(&context.account, context.owner_generation)? {
            return Err(rejected("relay releases paused for owner transfer"));
        }
        let pairing = self
            .relay_active_pairing(opened)?
            .ok_or(rejected("requester not paired"))?;
        let decision = self
            .relay_stored_decision(&pairing.id, &context.client_request_id)?
            .ok_or(rejected("relay decision unavailable"))?;
        if decision.outcome != RelayOutcome::Allowed.as_str()
            || decision.digest != request_digest(opened)
        {
            return Err(rejected("relay decision unavailable"));
        }
        let decided_at = DateTime::parse_from_rfc3339(&decision.decided_at)
            .map_err(|_| rejected("relay decision unavailable"))?;
        if decided_at < ledger.started_at {
            return Err(rejected("relay request already delivered"));
        }
        if target
            .max_approval_age
            .is_some_and(|age| now >= decided_at + age)
        {
            return Err(rejected("relay operation approval expired"));
        }
        let scope = self
            .relay_credential_scope(opened, &pairing, now)?
            .map_err(rejected)?;
        if target
            .scope_revision
            .is_some_and(|current| current != scope.revision)
        {
            return Err(rejected("relay health check changed"));
        }
        let revision = decision.revision.as_deref();
        let bound_day =
            if revision.is_some_and(|revision| revision.starts_with(DAILY_REVISION_PREFIX)) {
                let day = day.ok_or(rejected("daily relay approval ended"))?;
                if !day.active_for(
                    self,
                    &context.account,
                    context.owner_generation,
                    session.issued_at(),
                    now.max(Utc::now()),
                )? {
                    return Err(rejected("daily relay approval ended"));
                }
                Some(day)
            } else {
                None
            };
        let expected_revision = bound_day.map(|day| day.bind_revision(&scope.revision));
        if decision.credential_id.as_deref() != Some(scope.id.as_str())
            || revision != Some(expected_revision.as_deref().unwrap_or(&scope.revision))
        {
            return Err(rejected("relay credential changed"));
        }
        let release = || match scope.ring {
            AccessRing::Routine | AccessRing::Restricted => {
                self.ensure_auth_usable(&scope.id, true, target.origin)
            }
            // Only the passphrase path can write Allowed for this Critical revision.
            AccessRing::Critical if target.origin.is_some() => {
                self.ensure_auth_lifecycle(&scope.id, true, target.origin)
            }
            AccessRing::Critical => {
                Err(rejected("relay operation requires noncritical credential"))
            }
        };
        release()?;
        let credential = self.relay_credential_metadata(&pairing.project_id, &scope.id)?;
        let convert = prepare(&credential)?;
        if bound_day.is_some_and(|day| day.expired(now.max(Utc::now()))) {
            return Err(rejected("daily relay approval ended"));
        }
        let now_ms = u64::try_from(now.timestamp_millis()).unwrap_or(u64::MAX);
        ledger.claim(
            &pairing.id,
            &context.client_request_id,
            context.expires_at_ms,
            now_ms,
        )?;
        let encoded: String = self
            .db
            .query_row(
                "SELECT c.encrypted_value FROM credentials c JOIN partitions p ON p.id=c.partition_id
                 WHERE c.id=?1 AND p.project_id=?2",
                params![scope.id, pairing.project_id],
                |row| row.get(0),
            )
            .map_err(|_| rejected("relay credential unavailable"))?;
        let ciphertext = self.decode_auth_ciphertext(&scope.id, &encoded)?;
        let key = self.ensure_unlocked()?;
        let plaintext = Zeroizing::new(self.decrypt_bytes(key, &ciphertext)?);
        release()?;
        let prepared = convert(plaintext)?;
        crate::audit::try_log_event(
            &self.db,
            "RelayCredentialReleased",
            Some(&credential.name),
            Some(&credential.wisp_token),
            Some(target.host),
            Some(target.path),
            Some(target.action),
            None,
            false,
            Some(&format!("pairing={}", pairing.id)),
            Some(&request.project),
        )?;
        session.validate(self)?;
        if bound_day.is_some_and(|day| day.expired(now.max(Utc::now()))) {
            return Err(rejected("daily relay approval ended"));
        }
        tx.commit()?;
        Ok(prepared)
    }

    pub(super) fn relay_credential_metadata(
        &self,
        project_id: &str,
        credential_id: &str,
    ) -> Result<Credential> {
        self.db
            .query_row(
                "SELECT c.id, c.name, c.description, c.credential_type, c.wisp_token, c.hosts, c.tags,
                        c.created_at, c.updated_at, c.last_used_at, c.partition_id, c.origin,
                        c.lifecycle_state, c.review_at
                 FROM credentials c JOIN partitions p ON c.partition_id = p.id
                 WHERE p.project_id = ?1 AND c.id = ?2",
                params![project_id, credential_id],
                credential_from_row,
            )
            .optional()?
            .ok_or(rejected("relay credential unavailable"))
    }
}

struct RelayDeliveryTarget<'a> {
    origin: Option<&'a str>,
    host: &'a str,
    path: &'a str,
    action: &'a str,
    max_approval_age: Option<chrono::Duration>,
    scope_revision: Option<&'a str>,
}
