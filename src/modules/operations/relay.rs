//! Named SSH operations requested by a paired Cloud relay device.

use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::sync::watch;
use tokio::time::{Instant, interval};

use super::relay_audit::{self, Trace, failed, step};
use super::{catalog, identity, runtime, ssh};
use crate::core::access_ring::AccessRing;
use crate::core::relay::{
    OpenedRelayRequest, RelayApprovalView, RelayCredentialBinding, RelayDeliveryLedger,
    RelaySshIdentity,
};
use crate::core::{CredentialType, Vault, VaultError};

pub(crate) const SUCCESS_BODY: &[u8] = br#"{"operation_status":"succeeded"}"#;

pub(crate) fn references(
    project_id: &str,
    requester: &str,
    now: DateTime<Utc>,
) -> Result<Vec<(String, String, CredentialType)>, &'static str> {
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
            catalog::OperationKind::SshHelper(_) => CredentialType::ApiKey,
            catalog::OperationKind::Sftp(..) => {
                super::ssh_profile::bind_transfer(&entry)?;
                CredentialType::ApiKey
            }
            catalog::OperationKind::SshCredentialSet(set) => {
                super::ssh_profile::bind_command(&entry)?;
                set.bindings
                    .first()
                    .ok_or("missing SSH binding")?
                    .binding_type
                    .credential_type()
            }
            _ => continue,
        };
        references.push((entry.credential_id, entry.id, required));
    }
    Ok(references)
}

pub(crate) struct ApprovedTarget {
    revision: ring::digest::Digest,
    operation_id: String,
    ssh: catalog::SshTarget,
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
    fn identity_only(&self) -> bool {
        self.transfer.is_some()
    }
    fn address(&self) -> std::net::IpAddr {
        self.ssh.address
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
        let raw = identity::read_private_catalog(&runtime::catalog_path())?;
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
        use crate::core::relay::SshAction;
        let expected = match &entry.kind {
            catalog::OperationKind::Sftp(_, plan) => match (plan.upload(), plan.overwrite) {
                (true, false) => SshAction::Upload,
                (true, true) => SshAction::UploadOverwrite,
                (false, false) => SshAction::Download,
                (false, true) => SshAction::DownloadOverwrite,
            },
            _ => SshAction::Exec,
        };
        if view.action != expected.wire() {
            return Err("SSH request does not match operation");
        }
        let transfer_revision = super::ssh_profile::bind_transfer(&entry)?;
        let mut transfer = None;
        let command = super::ssh_profile::bind_command(&entry)?;
        let encoded = serde_json::to_vec(&entry).map_err(|_| "relay operation unavailable")?;
        let (ssh, credential_set) = match entry.kind {
            catalog::OperationKind::SshHelper(ssh) => (ssh, None),
            catalog::OperationKind::Sftp(ssh, manifest) => {
                transfer = Some(manifest);
                (ssh, None)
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
                (set.ssh, Some(approved))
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
        if let Some(id) = &ssh.identity_credential_id {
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
            ssh,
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
        let mut target = format!(
            "{} ({}@{})",
            self.target_id,
            self.ssh.account,
            std::net::SocketAddr::new(self.ssh.address, self.ssh.port)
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
        relay_audit::record(vault, id, &self.operation_id, event, None);
    }

    pub(crate) async fn execute(
        &self,
        opened: &OpenedRelayRequest,
        attempt: &uuid::Uuid,
        ledger: &RelayDeliveryLedger,
        session_current: impl Fn() -> Result<(), &'static str>,
    ) -> ssh::SshOutcome {
        Trace::scope(*attempt, &self.operation_id, async {
            step("RelaySshStarted");
            let outcome = self.deliver(opened, attempt, ledger, session_current).await;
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
        session_current: impl Fn() -> Result<(), &'static str>,
    ) -> ssh::SshOutcome {
        let Some(approved_until) = self.approved_until else {
            failed("missing_approval");
            return ssh::SshOutcome::FailedChild;
        };
        let now = Utc::now();
        let request_expiry = i64::try_from(opened.context().expires_at_ms)
            .ok()
            .and_then(DateTime::from_timestamp_millis)
            .unwrap_or(now);
        let remaining = (self.expires_at.min(request_expiry).min(approved_until) - now)
            .to_std()
            .unwrap_or_default();
        let deadline = Instant::now() + self.runtime.min(remaining);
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
        let attempt_id = attempt.to_string();
        let load_identity = || {
            recheck()?
                .relay_load_ssh_identity(opened, ledger, self, Utc::now())
                .map_err(release_error)
        };
        let delivery = async {
            if let Some(plan) = &self.transfer {
                return ssh::transfer(
                    &self.ssh,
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
                    &self.ssh,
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
                &self.ssh,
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
