//! Named SSH and loopback HTTP operations requested by a paired Cloud relay device.

use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::sync::watch;
use tokio::time::{Instant, interval};

use super::relay_audit::{self, Trace, failed, step};
use super::{catalog, identity, loopback_http, runtime, ssh};
use crate::core::access_ring::AccessRing;
use crate::core::relay::{
    BoundOperation, OpenedRelayRequest, OperationAction, RelayApprovalView, RelayCredentialBinding,
    RelayDeliveryLedger, RelayLoopbackHttp, RelaySshIdentity,
};
use crate::core::{CredentialType, Vault, VaultError};
use crate::policy::PolicyEngine;
use crate::proxy::relay::{
    REPLY_RESERVE_MS, RelayHttpReport, UPSTREAM_UNREACHABLE, check_relay_destination,
    loopback_http_client, send_relay_http,
};

pub(crate) const SUCCESS_BODY: &[u8] = br#"{"operation_status":"succeeded"}"#;

/// Current operations that the owner bound to this requester.
pub(crate) fn references(
    project_id: &str,
    requester: &str,
    now: DateTime<Utc>,
) -> Result<Vec<BoundOperation>, &'static str> {
    let path = runtime::catalog_path();
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(_) => return Err("operation catalog unavailable"),
        Ok(_) => {}
    }
    let catalog = catalog::parse_catalog(&identity::read_private_catalog(&path)?)?;
    let mut references = Vec::new();
    for entry in catalog.operations {
        if catalog.version != 2
            || entry.project_id != project_id
            || entry.expires_at <= now
            || entry.requester_principal.strip_prefix("relay:") != Some(requester)
        {
            continue;
        }
        let required = match &entry.kind {
            catalog::OperationKind::SshHelper(_) | catalog::OperationKind::SshCommand(..) => {
                Some(CredentialType::ApiKey)
            }
            catalog::OperationKind::Sftp(..) => {
                super::ssh_profile::bind_transfer(&entry)?;
                Some(CredentialType::ApiKey)
            }
            catalog::OperationKind::SshCredentialSet(set) => {
                super::ssh_profile::bind_command(&entry)?;
                let primary = set.bindings.first().ok_or("missing SSH binding")?;
                Some(primary.binding_type.credential_type())
            }
            catalog::OperationKind::HttpLoopback(_) => None,
            _ => continue,
        };
        references.push((entry.credential_id, entry.id, required));
    }
    Ok(references)
}

pub(crate) struct ApprovedTarget {
    revision: ring::digest::Digest,
    operation_id: String,
    action: OperationAction,
    endpoint: Endpoint,
    credential_set: Option<ApprovedCredentialSet>,
    transfer: Option<super::transfer::Manifest>,
    credential_id: String,
    identity: Option<ReviewedIdentity>,
    /// The operation uses a critical credential or SSH key.
    critical: bool,
    passphrase_confirmed: bool,
    target_id: String,
    expires_at: DateTime<Utc>,
    max_grant_seconds: u32,
    approved_until: Option<DateTime<Utc>>,
    runtime: Duration,
    connect_timeout: Duration,
}

enum Endpoint {
    Ssh(catalog::SshTarget),
    Command(catalog::SshTarget, catalog::FixedCommand),
    Http(loopback_http::HttpTarget),
}

/// The vault-held SSH key as the owner reviewed it.
struct ReviewedIdentity {
    credential_id: String,
    name: String,
    revision: String,
}

/// The helper pin and the binding facts that the owner reviews and approves.
struct ApprovedCredentialSet {
    helper_version: u8,
    command: Option<super::ssh_profile::ReviewedCommand>,
    helper_config_sha256: String,
    bindings: Vec<catalog::CredentialBinding>,
    reviewed: Vec<RelayCredentialBinding>,
}

impl crate::core::relay::RelaySshTarget for ApprovedTarget {
    fn action(&self) -> OperationAction {
        self.action
    }
    fn identity_only(&self) -> bool {
        self.transfer.is_some() || matches!(self.endpoint, Endpoint::Command(..))
    }
    fn address(&self) -> Option<std::net::IpAddr> {
        match &self.endpoint {
            Endpoint::Ssh(ssh) | Endpoint::Command(ssh, _) => Some(ssh.address),
            Endpoint::Http(_) => None,
        }
    }
    fn max_grant_seconds(&self) -> u32 {
        self.max_grant_seconds
    }
    fn credential_id(&self) -> &str {
        &self.credential_id
    }
    fn identity(&self) -> Option<RelaySshIdentity<'_>> {
        let identity = self.identity.as_ref()?;
        Some(RelaySshIdentity {
            credential_id: &identity.credential_id,
            revision: &identity.revision,
            valid_until: self.expires_at.min(self.approved_until?),
        })
    }
    fn passphrase_confirmed(&self) -> bool {
        self.passphrase_confirmed
    }
}

impl ApprovedTarget {
    pub(crate) fn load(vault: &Vault, view: &RelayApprovalView) -> Result<Self, &'static str> {
        let raw = identity::read_operation_catalog(&runtime::catalog_path())?;
        let catalog = catalog::parse_catalog(&raw)?;
        if catalog.version != 2 {
            return Err("relay operation requires a version 2 catalog");
        }
        let project_id = vault
            .resolve_project_id(&view.project)
            .map_err(|_| "project unavailable")?;
        let entry = catalog
            .operations
            .into_iter()
            .find(|entry| {
                entry.id == view.target
                    && entry.project_id == project_id
                    && entry.credential_id == view.credential_id
                    && entry.requester_principal.strip_prefix("relay:")
                        == Some(&view.requester_signing_key)
            })
            .ok_or("relay operation unavailable")?;
        let expected = match &entry.kind {
            catalog::OperationKind::Sftp(_, plan) => match (plan.upload(), plan.overwrite) {
                (true, false) => OperationAction::Upload,
                (true, true) => OperationAction::UploadOverwrite,
                (false, false) => OperationAction::Download,
                (false, true) => OperationAction::DownloadOverwrite,
            },
            catalog::OperationKind::HttpLoopback(_) => OperationAction::Http,
            _ => OperationAction::Exec,
        };
        if view.action != expected.wire() {
            return Err("relay request does not match operation");
        }
        let transfer_revision = super::ssh_profile::bind_transfer(&entry)?;
        let mut transfer = None;
        let command = super::ssh_profile::bind_command(&entry)?;
        let encoded = serde_json::to_vec(&entry).map_err(|_| "relay operation unavailable")?;
        let (endpoint, credential_set) = match entry.kind {
            catalog::OperationKind::SshHelper(ssh) => (Endpoint::Ssh(ssh), None),
            catalog::OperationKind::SshCommand(ssh, fixed) => (Endpoint::Command(ssh, fixed), None),
            catalog::OperationKind::HttpLoopback(target) => (Endpoint::Http(target), None),
            catalog::OperationKind::Sftp(ssh, manifest) => {
                transfer = Some(manifest);
                (Endpoint::Ssh(ssh), None)
            }
            catalog::OperationKind::SshCredentialSet(set) => {
                let now = Utc::now();
                let reviewed = set
                    .bindings
                    .iter()
                    .map(|binding| {
                        vault.relay_credential_binding(
                            &project_id,
                            &binding.credential_id,
                            binding.binding_type.credential_type(),
                            now,
                        )
                    })
                    .collect::<Result<_, _>>()
                    .map_err(|_| "relay operation credential unavailable")?;
                let approved = ApprovedCredentialSet {
                    command,
                    helper_version: set
                        .helper_version
                        .unwrap_or(super::credential_set::LOGIN_PROTOCOL),
                    helper_config_sha256: set.helper_config_sha256,
                    bindings: set.bindings,
                    reviewed,
                };
                (Endpoint::Ssh(set.ssh), Some(approved))
            }
            _ => return Err("relay operation unavailable"),
        };
        let mut critical = view.ring == AccessRing::Critical
            || credential_set.as_ref().is_some_and(|set| {
                set.reviewed
                    .iter()
                    .any(|binding| binding.ring == AccessRing::Critical)
            });
        // The approval binds the entry and the current identity key, so a
        // later change to either needs a new approval.
        let mut revision = ring::digest::Context::new(&ring::digest::SHA256);
        revision.update(&encoded);
        if let Some(digest) = transfer_revision {
            revision.update(digest.as_bytes());
        }
        if let Some(cmd) = credential_set.as_ref().and_then(|set| set.command.as_ref()) {
            revision.update(b"\0profile\0");
            revision.update(cmd.revision.as_bytes());
        }
        let mut identity = None;
        if let Endpoint::Ssh(ssh) | Endpoint::Command(ssh, _) = &endpoint
            && let Some(id) = &ssh.identity_credential_id
        {
            let current = crate::core::operation_grants::credential_revision_at(
                vault.db(),
                &project_id,
                id,
                Utc::now(),
            )
            .map_err(|_| "relay operation identity unavailable")?;
            revision.update(b"\0identity\0");
            revision.update(current.as_bytes());
            let (name, ring) = vault
                .operation_identity(&project_id, id)
                .map_err(|_| "relay operation identity unavailable")?;
            critical |= ring == AccessRing::Critical;
            identity = Some(ReviewedIdentity {
                credential_id: id.clone(),
                name,
                revision: current,
            });
        }
        Ok(Self {
            revision: revision.finish(),
            operation_id: entry.id,
            action: expected,
            endpoint,
            credential_set,
            transfer,
            credential_id: entry.credential_id,
            identity,
            critical,
            passphrase_confirmed: false,
            target_id: entry.target_id,
            expires_at: entry.expires_at,
            max_grant_seconds: entry.max_grant_seconds,
            approved_until: None,
            runtime: Duration::from_secs(entry.max_runtime_seconds.into()),
            connect_timeout: Duration::from_secs(entry.connect_timeout_seconds.into()),
        })
    }

    pub(crate) fn destination(&self) -> String {
        let ssh = match &self.endpoint {
            Endpoint::Ssh(ssh) => ssh,
            Endpoint::Command(ssh, command) => {
                return format!("{} ({})", self.target_id, command.review(ssh));
            }
            Endpoint::Http(target) => return format!("{} ({})", self.target_id, target.display()),
        };
        let mut target = format!(
            "{} ({}@{})",
            self.target_id,
            ssh.account,
            std::net::SocketAddr::new(ssh.address, ssh.port)
        );
        if let Some(identity) = &self.identity {
            target.push_str(&format!(", SSH key: {}", identity.name));
        }
        if let Some(plan) = &self.transfer {
            return format!("{target}, {}", plan.description(&self.operation_id));
        }
        let Some(set) = &self.credential_set else {
            return target;
        };
        if let Some(command) = &set.command {
            target.push_str(&format!(", command: {}", command.display));
        }
        let names: Vec<_> = set
            .reviewed
            .iter()
            .map(|binding| binding.credential_name.as_str())
            .collect();
        format!("{target}, credentials: {}", names.join(", "))
    }

    pub(crate) fn is_fixed_command(&self) -> bool {
        matches!(self.endpoint, Endpoint::Command(..))
    }

    /// The owner must confirm each request with Touch ID or the approval passphrase.
    pub(crate) fn needs_passphrase(&self) -> bool {
        self.critical
    }

    pub(crate) fn approve_once(&mut self, now: DateTime<Utc>, passphrase_confirmed: bool) {
        self.approved_until = Some(now + chrono::Duration::seconds(self.max_grant_seconds.into()));
        self.passphrase_confirmed = passphrase_confirmed;
    }

    pub(crate) fn recheck(
        &self,
        vault: &Vault,
        opened: &OpenedRelayRequest,
    ) -> Result<(), &'static str> {
        let view = vault
            .relay_inspect(opened, Utc::now())
            .map_err(|_| "relay operation unavailable")?;
        let current = Self::load(vault, &view)?;
        fn reviewed(target: &ApprovedTarget) -> Option<&[RelayCredentialBinding]> {
            target
                .credential_set
                .as_ref()
                .map(|set| set.reviewed.as_slice())
        }
        if current.revision.as_ref() != self.revision.as_ref()
            || reviewed(&current) != reviewed(self)
        {
            return Err("relay operation configuration changed");
        }
        Ok(())
    }

    pub(crate) fn audit(&self, vault: &Vault, id: uuid::Uuid, event: &'static str) {
        relay_audit::record(vault, id, &self.operation_id, self.is_http(), event, None);
    }

    /// Records why the owner never saw this request. The caller has already
    /// validated the operation name, so no other requester text enters the log.
    pub(crate) fn audit_refusal(
        vault: &Vault,
        id: uuid::Uuid,
        view: &RelayApprovalView,
        reason: &'static str,
    ) {
        let http = view.action == crate::core::relay::HTTP_OPERATION_ACTION;
        relay_audit::record(
            vault,
            id,
            &view.target,
            http,
            "RelaySshFailed",
            Some(reason),
        );
    }

    fn is_http(&self) -> bool {
        matches!(self.endpoint, Endpoint::Http(_))
    }

    pub(crate) async fn execute(
        &self,
        opened: &OpenedRelayRequest,
        attempt: &uuid::Uuid,
        ledger: &RelayDeliveryLedger,
        policy: &PolicyEngine,
        session_current: impl Fn() -> Result<(), &'static str>,
    ) -> ssh::SshOutcome {
        Trace::scope(*attempt, &self.operation_id, self.is_http(), async {
            step("RelaySshStarted");
            let outcome = self
                .deliver(opened, attempt, ledger, policy, session_current)
                .await;
            step(match outcome {
                ssh::SshOutcome::Succeeded => "RelaySshSucceeded",
                ssh::SshOutcome::FailedChild => "RelaySshExecutionFailed",
                ssh::SshOutcome::TimedOut => "RelaySshTimedOut",
                ssh::SshOutcome::Canceled => "RelaySshCanceled",
                ssh::SshOutcome::OutcomeUnknown => "RelaySshOutcomeUnknown",
            });
            outcome
        })
        .await
    }

    async fn deliver(
        &self,
        opened: &OpenedRelayRequest,
        attempt: &uuid::Uuid,
        ledger: &RelayDeliveryLedger,
        policy: &PolicyEngine,
        session_current: impl Fn() -> Result<(), &'static str>,
    ) -> ssh::SshOutcome {
        let Some(approved_until) = self.approved_until else {
            failed("missing_approval");
            return ssh::SshOutcome::FailedChild;
        };
        let started = Instant::now();
        let now = Utc::now();
        let request_expiry = i64::try_from(opened.context().expires_at_ms)
            .ok()
            .and_then(DateTime::from_timestamp_millis)
            .unwrap_or(now);
        let remaining = (self.expires_at.min(request_expiry).min(approved_until) - now)
            .to_std()
            .unwrap_or_default();
        let deadline = started + self.runtime.min(remaining);
        let (cancel, cancelled) = watch::channel(false);
        let recheck = || -> Result<Vault, &'static str> {
            session_current().map_err(|_| "session_unavailable")?;
            let vault = Vault::open_with_session().map_err(|_| "session_unavailable")?;
            self.recheck(&vault, opened)
                .map_err(|_| "approval_recheck_failed")?;
            Ok(vault)
        };
        if let Err(code) = recheck() {
            failed(code);
            return ssh::SshOutcome::FailedChild;
        }
        step("RelaySshRevalidated");
        let ssh = match &self.endpoint {
            Endpoint::Ssh(ssh) | Endpoint::Command(ssh, _) => ssh,
            Endpoint::Http(target) => {
                // Cloud refuses a late reply, so keep time to report the result.
                let reply_by =
                    request_expiry - chrono::Duration::milliseconds(REPLY_RESERVE_MS as i64);
                let limit = (reply_by - now).to_std().unwrap_or_default();
                return self
                    .deliver_http(
                        target,
                        opened,
                        ledger,
                        policy,
                        deadline.min(started + limit),
                        recheck,
                    )
                    .await;
            }
        };
        let attempt_id = attempt.to_string();
        let load_identity = || {
            recheck()?
                .relay_load_ssh_identity(opened, ledger, self, Utc::now())
                .map_err(release_error)
        };
        let delivery = async {
            if let Endpoint::Command(_, command) = &self.endpoint {
                return ssh::execute_command(
                    ssh,
                    command,
                    deadline,
                    self.connect_timeout,
                    cancelled,
                    load_identity,
                    || recheck().map(|_| ()),
                )
                .await;
            }
            if let Some(plan) = &self.transfer {
                return ssh::transfer(
                    ssh,
                    plan,
                    &self.operation_id,
                    deadline,
                    self.connect_timeout,
                    cancelled,
                    load_identity,
                )
                .await;
            }
            let Some(set) = &self.credential_set else {
                let release = || {
                    let mut secret = recheck()?
                        .relay_prepare_ssh_operation(opened, ledger, self, Utc::now())
                        .map_err(release_error)?;
                    Ok(std::mem::take(&mut *secret))
                };
                return ssh::execute(
                    ssh,
                    &attempt_id,
                    deadline,
                    self.connect_timeout,
                    cancelled,
                    load_identity,
                    release,
                )
                .await;
            };
            let release = || {
                let values = recheck()?
                    .relay_prepare_ssh_credential_set(
                        opened,
                        ledger,
                        self,
                        &set.reviewed,
                        Utc::now(),
                    )
                    .map_err(release_error)?;
                Ok(set
                    .bindings
                    .iter()
                    .zip(values)
                    .map(|(binding, value)| ssh::ReleasedCredential {
                        name: &binding.name,
                        binding_type: binding.binding_type,
                        value,
                    })
                    .collect())
            };
            ssh::execute_credential_set(
                ssh,
                &ssh::PinnedHelper {
                    version: set.helper_version,
                    command_sha256: set.command.as_ref().map(|cmd| cmd.digest.as_str()),
                    operation: &self.operation_id,
                    config_sha256: &set.helper_config_sha256,
                },
                &attempt_id,
                deadline,
                self.connect_timeout,
                cancelled,
                load_identity,
                release,
            )
            .await
        };
        tokio::pin!(delivery);
        let mut tick = interval(Duration::from_millis(250));
        loop {
            tokio::select! {
                result = &mut delivery => return result.outcome,
                _ = tick.tick() => {
                    if *cancel.borrow() { continue; }
                    if let Err(code) = recheck() {
                        failed(code);
                        let _ = cancel.send(true);
                    }
                }
            }
        }
    }

    /// Sends the cataloged request once. A reply status is all that is read,
    /// and only success or failure is reported. Redirects are not followed.
    async fn deliver_http(
        &self,
        target: &loopback_http::HttpTarget,
        opened: &OpenedRelayRequest,
        ledger: &RelayDeliveryLedger,
        policy: &PolicyEngine,
        deadline: Instant,
        recheck: impl Fn() -> Result<Vault, &'static str>,
    ) -> ssh::SshOutcome {
        if Instant::now() >= deadline {
            failed("deadline_too_close");
            return ssh::SshOutcome::FailedChild;
        }
        let prepared = (|| {
            let client =
                loopback_http_client(self.connect_timeout).map_err(|_| "client_unavailable")?;
            let url = target.url()?;
            let prepared = recheck()?
                .relay_prepare_loopback_http(
                    opened,
                    ledger,
                    &RelayLoopbackHttp {
                        credential_id: &self.credential_id,
                        method: target.method(),
                        url: &url,
                        max_grant_seconds: self.max_grant_seconds,
                    },
                    |destination| check_relay_destination(policy, destination),
                    Utc::now(),
                )
                .map_err(release_error)?;
            Ok((client, prepared))
        })();
        let (client, prepared) = match prepared {
            Ok(ready) => ready,
            Err(code) => {
                failed(code);
                return ssh::SshOutcome::FailedChild;
            }
        };
        step("RelaySshCredentialsPrepared");
        let limit = deadline.saturating_duration_since(Instant::now());
        if limit.is_zero() {
            failed("deadline_too_close");
            return ssh::SshOutcome::FailedChild;
        }
        let report = send_relay_http(prepared, &client, limit).await;
        // A late reply cannot confirm success. The service may already have acted.
        if Instant::now() >= deadline {
            failed("upstream timeout");
            return ssh::SshOutcome::OutcomeUnknown;
        }
        match report {
            RelayHttpReport::Delivered { status } if (200..300).contains(&status) => {
                ssh::SshOutcome::Succeeded
            }
            RelayHttpReport::Delivered { .. } => {
                failed("http_status_not_success");
                ssh::SshOutcome::FailedChild
            }
            RelayHttpReport::Refused { reason }
            | RelayHttpReport::Failed {
                reason: reason @ UPSTREAM_UNREACHABLE,
            } => {
                failed(reason);
                ssh::SshOutcome::FailedChild
            }
            RelayHttpReport::Failed { reason } => {
                failed(reason);
                ssh::SshOutcome::OutcomeUnknown
            }
            RelayHttpReport::Selected { .. } => ssh::SshOutcome::OutcomeUnknown,
        }
    }
}

fn release_error(error: VaultError) -> &'static str {
    match error {
        VaultError::AuthRejected(reason) => reason,
        _ => "relay operation release unavailable",
    }
}

#[cfg(all(test, unix))]
#[path = "relay_tests.rs"]
mod tests;
