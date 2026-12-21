//! Owner-side credential release for paired relay requests.
//!
//! [`Vault::relay_prepare_http`] returns a [`PreparedRelayHttp`] for one
//! proxy delivery. [`Vault::relay_prepare_loopback_http`] does the same for one
//! owner-cataloged loopback request. SSH operations receive zeroizing bytes for
//! their fixed helper after the same decision, ledger and session checks.
//!
//! HTTP release checks, in order:
//! 1. Before any database read: the action is a read or reviewed API exchange, and
//!    the target is a canonical `https` URL with a domain host and no user
//!    info or fragment.
//! 2. In one immediate transaction with the session pinned: the request is
//!    unexpired, the pairing is active for the account, owner generation,
//!    requester key and reply key, and a recorded `allowed` decision exists
//!    for the exact request digest. Only an owner decision writes one.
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

use super::approval::{ActivePairing, StoredDecision, expired, request_digest};
use super::envelope::{OpenedRelayRequest, RelayOutcome, RelayRequest};
use super::rejected;
use crate::core::access_ring::AccessRing;
use crate::core::operation_grants::credential_revision_at;
use crate::core::rows::credential_from_row;
use crate::core::{Credential, CredentialType, Result, Vault};

/// The HTTP actions a relay request can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayHttpMethod {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
}

impl RelayHttpMethod {
    fn from_action(action: &str) -> Option<Self> {
        match action {
            "http.get" | "api.get" => Some(Self::Get),
            "api.post" => Some(Self::Post),
            "api.put" => Some(Self::Put),
            "api.patch" => Some(Self::Patch),
            "api.delete" => Some(Self::Delete),
            "http.head" => Some(Self::Head),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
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
    pub(crate) api: Option<super::ApiTarget>,
    pub(crate) url: url::Url,
    pub(crate) header_name: String,
    pub(crate) header_value: Zeroizing<String>,
    /// The verified upload body, if the reviewed target names one.
    pub(crate) body: Option<Zeroizing<Vec<u8>>>,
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

    fn delivered(&self, pairing_id: &str, client_request_id: &str) -> Result<bool> {
        let key = (pairing_id.to_owned(), client_request_id.to_owned());
        self.claimed
            .lock()
            .map(|claimed| claimed.contains_key(&key))
            .map_err(|_| rejected("relay delivery ledger unavailable"))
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
    pub(crate) fn is_named_operation(&self) -> bool {
        super::OperationAction::recognizes(&self.action)
    }

    pub(crate) fn validate_delivery_input(&self) -> Result<()> {
        if self.is_references() {
            return self.validate();
        }
        if self.is_named_operation() {
            self.validate()?;
            if !super::valid_operation_id(&self.target) {
                return Err(rejected("relay operation name invalid"));
            }
            return Ok(());
        }
        self.validate_http_input()
    }

    pub(crate) fn validate_http_input(&self) -> Result<()> {
        self.validate()?;
        RelayHttpMethod::from_action(&self.action).ok_or(rejected("relay action unsupported"))?;
        if self.is_api() {
            self.api_target()?;
        } else {
            parse_relay_http_target(&self.target)?;
        }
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
pub(super) fn credential_header(credential_type: &CredentialType) -> Result<String> {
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

/// The header name and value that carry one released credential.
type CredentialHeader = (String, Zeroizing<String>);

/// Checks one HTTP destination before decryption and returns the step that
/// turns the plaintext into its header.
fn header_for_destination<C>(
    credential: &Credential,
    host: &str,
    path: &str,
    method: RelayHttpMethod,
    check_destination: C,
) -> Result<impl FnOnce(Zeroizing<Vec<u8>>) -> Result<CredentialHeader> + use<C>>
where
    C: FnOnce(&RelayDestination<'_>) -> std::result::Result<(), &'static str>,
{
    let name = credential_header(&credential.credential_type)?;
    if credential.hosts.is_empty() {
        return Err(rejected("relay credential host restriction missing"));
    }
    check_destination(&RelayDestination {
        credential_name: &credential.name,
        credential_hosts: &credential.hosts,
        host,
        path,
        method,
    })
    .map_err(rejected)?;
    let credential_type = credential.credential_type.clone();
    Ok(move |plaintext: Zeroizing<Vec<u8>>| {
        let secret = std::str::from_utf8(&plaintext)
            .map_err(|_| rejected("relay credential type unsupported"))?;
        Ok((name, header_value(&credential_type, secret)))
    })
}

/// One loopback request from an owner-approved catalog entry.
pub(crate) struct RelayLoopbackHttp<'a> {
    pub(crate) credential_id: &'a str,
    pub(crate) method: RelayHttpMethod,
    pub(crate) url: &'a url::Url,
    pub(crate) max_grant_seconds: u32,
}

/// Delivery constraints from an owner-approved catalog entry.
pub(crate) trait RelaySshTarget {
    /// The pinned SSH host. Any other endpoint has none and is refused.
    fn address(&self) -> Option<std::net::IpAddr>;
    fn identity_only(&self) -> bool {
        false
    }
    fn max_grant_seconds(&self) -> u32;
    fn credential_id(&self) -> &str;
    fn identity(&self) -> Option<RelaySshIdentity<'_>>;
    /// The owner entered the approval passphrase for this one request.
    fn passphrase_confirmed(&self) -> bool;
}

fn ssh_host(operation: &impl RelaySshTarget) -> Result<String> {
    operation
        .address()
        .map(|address| address.to_string())
        .ok_or(rejected("relay action unsupported"))
}

/// The vault-held SSH key that the owner approved for one request.
pub(crate) struct RelaySshIdentity<'a> {
    pub(crate) credential_id: &'a str,
    pub(crate) revision: &'a str,
    pub(crate) valid_until: DateTime<Utc>,
}

/// One member of a fixed credential set, as the owner reviewed it.
#[derive(Clone, PartialEq)]
pub(crate) struct RelayCredentialBinding {
    pub(crate) credential_id: String,
    pub(crate) credential_name: String,
    pub(crate) credential_type: CredentialType,
    pub(crate) ring: AccessRing,
    revision: String,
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
        self.relay_prepare_http_with_body(opened, ledger, check_destination, now, None)
    }

    /// As [`Self::relay_prepare_http`], with the body of a reviewed upload. The
    /// body must match the signed size and SHA-256 before the once claim, and is
    /// refused for any other request.
    pub(crate) fn relay_prepare_http_with_body(
        &self,
        opened: &OpenedRelayRequest,
        ledger: &RelayDeliveryLedger,
        check_destination: impl FnOnce(&RelayDestination<'_>) -> std::result::Result<(), &'static str>,
        now: DateTime<Utc>,
        body: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<PreparedRelayHttp> {
        let request = opened.request();
        let method = RelayHttpMethod::from_action(&request.action)
            .ok_or(rejected("relay action unsupported"))?;
        let api = request.is_api().then(|| request.api_target()).transpose()?;
        let upload = api.as_ref().and_then(|api| api.upload.as_ref());
        let body_matches = match (upload, &body) {
            (None, None) => true,
            (Some(meta), Some(body)) => meta.matches(body),
            _ => false,
        };
        if !body_matches {
            return Err(rejected("relay upload invalid"));
        }
        let url = parse_relay_http_target(api.as_ref().map_or(&request.target, |a| &a.url))?;
        let origin = url.origin().ascii_serialization();
        let host = url.host_str().ok_or(rejected("relay target invalid"))?;
        let (header_name, header_value) = self.relay_prepare_delivery(
            opened,
            ledger,
            now,
            RelayDeliveryTarget {
                origin: Some(&origin),
                host,
                path: url.path(),
                action: method.as_str(),
                max_approval_age: None,
            },
            |credential| {
                if api.is_some()
                    && credential_header(&credential.credential_type)? == "content-type"
                {
                    return Err(rejected("relay credential type unsupported"));
                }
                header_for_destination(credential, host, url.path(), method, check_destination)
            },
        )?;
        Ok(PreparedRelayHttp {
            api,
            method,
            url,
            header_name,
            header_value,
            body,
        })
    }

    /// Prepares the one delivery of an approved loopback operation. The target
    /// comes only from the owner catalog; the requester signs just its name.
    /// The credential must list this exact loopback address as a host.
    pub(crate) fn relay_prepare_loopback_http(
        &self,
        opened: &OpenedRelayRequest,
        ledger: &RelayDeliveryLedger,
        target: &RelayLoopbackHttp<'_>,
        check_destination: impl FnOnce(&RelayDestination<'_>) -> std::result::Result<(), &'static str>,
        now: DateTime<Utc>,
    ) -> Result<PreparedRelayHttp> {
        if opened.request().action != super::HTTP_OPERATION_ACTION {
            return Err(rejected("relay action unsupported"));
        }
        let host = match target.url.host() {
            Some(url::Host::Ipv4(address)) if address.is_loopback() => address.to_string(),
            Some(url::Host::Ipv6(address)) if address.is_loopback() => address.to_string(),
            _ => return Err(rejected("relay operation target not loopback")),
        };
        let path = target.url.path();
        let (header_name, header_value) = self.relay_prepare_delivery(
            opened,
            ledger,
            now,
            RelayDeliveryTarget {
                origin: None,
                host: &host,
                path,
                action: target.method.as_str(),
                max_approval_age: Some(chrono::Duration::seconds(target.max_grant_seconds.into())),
            },
            |credential| {
                if credential.id != target.credential_id
                    || self.auth_metadata_for_id(&credential.id)?.is_some()
                {
                    return Err(rejected("relay operation credential unavailable"));
                }
                // A glob is not consent to send this credential to a local port.
                if !credential.hosts.contains(&host) {
                    return Err(rejected("relay target host not allowed"));
                }
                header_for_destination(credential, &host, path, target.method, check_destination)
            },
        )?;
        Ok(PreparedRelayHttp {
            api: None,
            method: target.method,
            url: target.url.clone(),
            header_name,
            header_value,
            body: None,
        })
    }

    pub(crate) fn relay_prepare_ssh_operation(
        &self,
        opened: &OpenedRelayRequest,
        ledger: &RelayDeliveryLedger,
        operation: &impl RelaySshTarget,
        now: DateTime<Utc>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let request = opened.request();
        if request.action != super::SSH_OPERATION_ACTION || operation.identity_only() {
            return Err(rejected("relay action unsupported"));
        }
        let host = ssh_host(operation)?;
        self.relay_prepare_delivery(
            opened,
            ledger,
            now,
            RelayDeliveryTarget {
                origin: None,
                host: &host,
                path: &request.target,
                action: super::SSH_OPERATION_ACTION,
                max_approval_age: Some(chrono::Duration::seconds(
                    operation.max_grant_seconds().into(),
                )),
            },
            |credential| {
                if credential.id != operation.credential_id()
                    || credential.credential_type != CredentialType::ApiKey
                    || self.auth_metadata_for_id(&credential.id)?.is_some()
                {
                    return Err(rejected("relay operation credential unavailable"));
                }
                Ok(Ok)
            },
        )
    }

    /// Reads the current release facts of one credential-set member. It refuses
    /// a foreign project, another type, an unusable lifecycle and registry
    /// policy that a fixed helper cannot enforce.
    pub(crate) fn relay_credential_binding(
        &self,
        project_id: &str,
        credential_id: &str,
        credential_type: CredentialType,
        now: DateTime<Utc>,
    ) -> Result<RelayCredentialBinding> {
        let (ring, revision) = self.relay_scope_revision(project_id, credential_id, now)?;
        let credential = self.relay_credential_metadata(project_id, credential_id)?;
        if credential.credential_type != credential_type
            || self.auth_metadata_for_id(credential_id)?.is_some()
        {
            return Err(rejected("relay operation credential unavailable"));
        }
        self.ensure_auth_lifecycle(credential_id, true, None)?;
        Ok(RelayCredentialBinding {
            credential_id: credential.id,
            credential_name: credential.name,
            credential_type,
            ring,
            revision,
        })
    }

    /// Releases every approved binding, in order, or none. All bindings are
    /// checked before the ledger claim and the first decryption, and again
    /// after the last one, inside the transaction that pins the session.
    pub(crate) fn relay_prepare_ssh_credential_set(
        &self,
        opened: &OpenedRelayRequest,
        ledger: &RelayDeliveryLedger,
        operation: &impl RelaySshTarget,
        approved: &[RelayCredentialBinding],
        now: DateTime<Utc>,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>> {
        let request = opened.request();
        if request.action != super::SSH_OPERATION_ACTION || operation.identity_only() {
            return Err(rejected("relay action unsupported"));
        }
        let (primary, others) = approved
            .split_first()
            .ok_or(rejected("relay operation credential unavailable"))?;
        if !operation.passphrase_confirmed()
            && approved
                .iter()
                .any(|binding| binding.ring == AccessRing::Critical)
        {
            return Err(rejected("relay critical credential needs passphrase"));
        }
        let host = ssh_host(operation)?;
        let project_id = self.resolve_project_id(&request.project)?;
        let check_all = || -> Result<()> {
            for binding in approved {
                let current = self.relay_credential_binding(
                    &project_id,
                    &binding.credential_id,
                    binding.credential_type.clone(),
                    now,
                )?;
                if current != *binding {
                    return Err(rejected("relay credential changed"));
                }
            }
            Ok(())
        };
        self.relay_prepare_delivery(
            opened,
            ledger,
            now,
            RelayDeliveryTarget {
                origin: None,
                host: &host,
                path: &request.target,
                action: super::SSH_OPERATION_ACTION,
                max_approval_age: Some(chrono::Duration::seconds(
                    operation.max_grant_seconds().into(),
                )),
            },
            |credential| {
                if credential.id != operation.credential_id()
                    || credential.id != primary.credential_id
                {
                    return Err(rejected("relay operation credential unavailable"));
                }
                check_all()?;
                Ok(|first: Zeroizing<Vec<u8>>| {
                    let mut values = vec![first];
                    for binding in others {
                        values.push(
                            self.relay_decrypt_credential(&project_id, &binding.credential_id)?,
                        );
                        crate::core::audit::try_log_event(
                            &self.db,
                            "RelayCredentialReleased",
                            Some(&binding.credential_name),
                            None,
                            Some(&host),
                            Some(&request.target),
                            Some(super::SSH_OPERATION_ACTION),
                            None,
                            false,
                            Some("credential set member"),
                            Some(&request.project),
                        )?;
                    }
                    check_all()?;
                    Ok(values)
                })
            },
        )
    }

    /// Decrypts a credential whose release rules were checked in the caller's
    /// transaction.
    fn relay_decrypt_credential(
        &self,
        project_id: &str,
        credential_id: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let encoded: String = self
            .db
            .query_row(
                "SELECT c.encrypted_value FROM credentials c JOIN partitions p ON p.id=c.partition_id
                 WHERE c.id=?1 AND p.project_id=?2",
                params![credential_id, project_id],
                |row| row.get(0),
            )
            .map_err(|_| rejected("relay credential unavailable"))?;
        let ciphertext = self.decode_auth_ciphertext(credential_id, &encoded)?;
        let key = self.ensure_unlocked()?;
        Ok(Zeroizing::new(self.decrypt_bytes(key, &ciphertext)?))
    }

    /// Decrypts the operation's vault-held SSH key for in-process use, after
    /// the caller has verified the pinned host key. The key never goes to the
    /// helper, so its ring is not lowered. A critical key needs the owner's
    /// passphrase confirmation on this decision. The later credential delivery
    /// claims the request, and a claimed request cannot load the key again.
    pub(crate) fn relay_load_ssh_identity(
        &self,
        opened: &OpenedRelayRequest,
        ledger: &RelayDeliveryLedger,
        operation: &impl RelaySshTarget,
        now: DateTime<Utc>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let request = opened.request();
        let identity = operation
            .identity()
            .ok_or(rejected("relay operation identity unavailable"))?;
        if !request.is_named_operation()
            || operation.identity_only() != (request.action != super::SSH_OPERATION_ACTION)
        {
            return Err(rejected("relay action unsupported"));
        }
        let host = ssh_host(operation)?;
        let _ = self.ensure_unlocked()?;
        let context = opened.context();
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let session = self.pin_current_session()?;
        // The wait for the writer and session locks can cross a deadline.
        let now = now.max(Utc::now());
        if expired(opened, now) {
            return Err(rejected("relay request expired"));
        }
        if now >= identity.valid_until {
            return Err(rejected("relay operation approval expired"));
        }
        let max_age = chrono::Duration::seconds(operation.max_grant_seconds().into());
        let (pairing, decision) =
            self.relay_allowed_decision(opened, ledger, Some(max_age), now)?;
        let scope = self
            .relay_credential_scope(opened, &pairing, now)?
            .map_err(rejected)?;
        if scope.id != operation.credential_id()
            || decision.credential_id.as_deref() != Some(scope.id.as_str())
            || decision.revision.as_deref() != Some(scope.revision.as_str())
        {
            return Err(rejected("relay credential changed"));
        }
        if ledger.delivered(&pairing.id, &context.client_request_id)? {
            return Err(rejected("relay request already delivered"));
        }
        // Compare in this transaction: a replaced key or a raised ring is not
        // the key that the owner approved.
        let current =
            credential_revision_at(&self.db, &pairing.project_id, identity.credential_id, now)
                .map_err(rejected)?;
        if current != identity.revision {
            return Err(rejected("relay operation identity changed"));
        }
        let (name, ring) = self.operation_identity(&pairing.project_id, identity.credential_id)?;
        if ring == AccessRing::Critical && !operation.passphrase_confirmed() {
            return Err(rejected("relay critical identity needs passphrase"));
        }
        // Transfers have no subsequent credential delivery. Consume approval
        // before the only identity use, even if authentication later fails.
        if operation.identity_only() {
            if scope.id != identity.credential_id || self.auth_metadata_for_id(&scope.id)?.is_some()
            {
                return Err(rejected("transfer identity unavailable"));
            }
            ledger.claim(
                &pairing.id,
                &context.client_request_id,
                context.expires_at_ms,
                u64::try_from(now.timestamp_millis()).unwrap_or(u64::MAX),
            )?;
        }
        let ciphertext =
            self.operation_identity_ciphertext(&pairing.project_id, identity.credential_id)?;
        let key = self.ensure_unlocked()?;
        let plaintext = Zeroizing::new(self.decrypt_bytes(key, &ciphertext)?);
        crate::core::audit::try_log_event(
            &self.db,
            "RelayOperationIdentityUsed",
            Some(&name),
            None,
            Some(&host),
            Some(&request.target),
            Some(&request.action),
            None,
            false,
            Some(&format!("pairing={}", pairing.id)),
            Some(&request.project),
        )?;
        session.validate(self)?;
        tx.commit()?;
        Ok(plaintext)
    }

    /// Owner confirmation of an operation that uses a critical credential. The
    /// ring stays critical; this only checks the owner's confirmation.
    pub(crate) fn relay_confirm_critical_operation(
        &self,
        opened: &OpenedRelayRequest,
        confirmation: super::CriticalConfirmation<'_>,
    ) -> Result<()> {
        self.relay_verify_confirmation(opened, confirmation)
            .map(|_| ())
    }

    /// The active pairing and its stored Allowed decision for exactly this
    /// request, inside the caller's transaction.
    fn relay_allowed_decision(
        &self,
        opened: &OpenedRelayRequest,
        ledger: &RelayDeliveryLedger,
        max_age: Option<chrono::Duration>,
        now: DateTime<Utc>,
    ) -> Result<(ActivePairing, StoredDecision)> {
        let context = opened.context();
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
        if max_age.is_some_and(|age| now >= decided_at + age) {
            return Err(rejected("relay operation approval expired"));
        }
        Ok((pairing, decision))
    }

    fn relay_prepare_delivery<T, Prepare, Convert>(
        &self,
        opened: &OpenedRelayRequest,
        ledger: &RelayDeliveryLedger,
        now: DateTime<Utc>,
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
        let (pairing, decision) =
            self.relay_allowed_decision(opened, ledger, target.max_approval_age, now)?;
        let scope = self
            .relay_credential_scope(opened, &pairing, now)?
            .map_err(rejected)?;
        if decision.credential_id.as_deref() != Some(scope.id.as_str())
            || decision.revision.as_deref() != Some(scope.revision.as_str())
        {
            return Err(rejected("relay credential changed"));
        }
        let release = || match scope.ring {
            AccessRing::Routine | AccessRing::Restricted => {
                self.ensure_auth_usable(&scope.id, true, target.origin)
            }
            // Only the passphrase path can write Allowed for this Critical revision.
            AccessRing::Critical => self.ensure_auth_lifecycle(&scope.id, true, target.origin),
        };
        release()?;
        let credential = self.relay_credential_metadata(&pairing.project_id, &scope.id)?;
        let convert = prepare(&credential)?;
        let now_ms = u64::try_from(now.timestamp_millis()).unwrap_or(u64::MAX);
        ledger.claim(
            &pairing.id,
            &context.client_request_id,
            context.expires_at_ms,
            now_ms,
        )?;
        let plaintext = self.relay_decrypt_credential(&pairing.project_id, &scope.id)?;
        release()?;
        let prepared = convert(plaintext)?;
        crate::core::audit::try_log_event(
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
        tx.commit()?;
        Ok(prepared)
    }

    fn relay_credential_metadata(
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
}
