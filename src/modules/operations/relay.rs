//! Named SSH operations requested by a paired Cloud relay device.

use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::sync::watch;
use tokio::time::{Instant, interval};

use super::{catalog, identity, runtime, ssh};
use crate::core::relay::{OpenedRelayRequest, RelayApprovalView, RelayDeliveryLedger};
use crate::core::{Vault, VaultError};

pub(crate) const SUCCESS_BODY: &[u8] = br#"{"operation_status":"succeeded"}"#;

pub(crate) fn references(
    project_id: &str,
    requester: &str,
    now: DateTime<Utc>,
) -> Result<Vec<(String, String)>, &'static str> {
    let path = runtime::catalog_path();
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(_) => return Err("operation catalog unavailable"),
        Ok(_) => {}
    }
    let catalog = catalog::parse_catalog(&identity::read_private_catalog(&path)?)?;
    Ok(catalog
        .operations
        .into_iter()
        .filter(|entry| {
            catalog.version == 2
                && entry.project_id == project_id
                && entry.expires_at > now
                && entry.requester_principal.strip_prefix("relay:") == Some(requester)
                && matches!(entry.kind, catalog::OperationKind::SshHelper(_))
        })
        .map(|entry| (entry.credential_id, entry.id))
        .collect())
}

pub(crate) struct ApprovedTarget {
    revision: ring::digest::Digest,
    ssh: catalog::SshTarget,
    credential_id: String,
    target_id: String,
    expires_at: DateTime<Utc>,
    max_grant_seconds: u32,
    approved_until: Option<DateTime<Utc>>,
    runtime: Duration,
    connect_timeout: Duration,
}

impl crate::core::relay::RelaySshTarget for ApprovedTarget {
    fn address(&self) -> std::net::IpAddr {
        self.ssh.address
    }
    fn max_grant_seconds(&self) -> u32 {
        self.max_grant_seconds
    }
    fn credential_id(&self) -> &str {
        &self.credential_id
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
        let encoded = serde_json::to_vec(&entry).map_err(|_| "relay operation unavailable")?;
        let catalog::OperationKind::SshHelper(ssh) = entry.kind else {
            return Err("relay operation unavailable");
        };
        Ok(Self {
            revision: ring::digest::digest(&ring::digest::SHA256, &encoded),
            ssh,
            credential_id: entry.credential_id,
            target_id: entry.target_id,
            expires_at: entry.expires_at,
            max_grant_seconds: entry.max_grant_seconds,
            approved_until: None,
            runtime: Duration::from_secs(entry.max_runtime_seconds.into()),
            connect_timeout: Duration::from_secs(entry.connect_timeout_seconds.into()),
        })
    }

    pub(crate) fn destination(&self) -> String {
        format!(
            "{} ({}@{})",
            self.target_id,
            self.ssh.account,
            std::net::SocketAddr::new(self.ssh.address, self.ssh.port)
        )
    }

    pub(crate) fn approve_once(&mut self, now: DateTime<Utc>) {
        self.approved_until = Some(now + chrono::Duration::seconds(self.max_grant_seconds.into()));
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
        if current.revision.as_ref() != self.revision.as_ref() {
            return Err("relay operation configuration changed");
        }
        Ok(())
    }

    pub(crate) async fn execute(
        &self,
        opened: &OpenedRelayRequest,
        attempt: &uuid::Uuid,
        ledger: &RelayDeliveryLedger,
        session_current: impl Fn() -> Result<(), &'static str>,
    ) -> ssh::SshOutcome {
        let Some(approved_until) = self.approved_until else {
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
            session_current()?;
            let vault = Vault::open_with_session().map_err(|_| "relay session unavailable")?;
            self.recheck(&vault, opened)?;
            Ok(vault)
        };
        if recheck().is_err() {
            return ssh::SshOutcome::FailedChild;
        }
        let attempt_id = attempt.to_string();
        let release = || {
            let vault = recheck()?;
            let mut secret = vault
                .relay_prepare_ssh_operation(opened, ledger, self, Utc::now())
                .map_err(|error| match error {
                    VaultError::AuthRejected(reason) => reason,
                    _ => "relay operation release unavailable",
                })?;
            Ok(std::mem::take(&mut *secret))
        };
        let delivery = ssh::execute(
            &self.ssh,
            &attempt_id,
            deadline,
            self.connect_timeout,
            cancelled,
            release,
        );
        tokio::pin!(delivery);
        let mut tick = interval(Duration::from_millis(250));
        loop {
            tokio::select! {
                result = &mut delivery => return result.outcome,
                _ = tick.tick() => {
                    if recheck().is_err() {
                        let _ = cancel.send(true);
                    }
                }
            }
        }
    }
}
