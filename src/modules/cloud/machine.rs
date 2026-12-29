//! Opt-in machine reports and verification of owner-authorized updates.
//!
//! Reports are off by default and bound to one Cloud account. Development
//! builds never report, because Cloud must not show them as a release. This
//! module verifies an authorized update but does not install it.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};

use super::relay::{
    CheckState, CloudProject, DeliveredUpdate, MachineChecks, MachineEvent, MachineReport, now_ms,
};
use super::{CloudError, CloudResult};
use crate::core::relay::UpdateMachine;
use crate::core::{Vault, VaultError};
use crate::secure_files;

pub(crate) const REPORT_INTERVAL: Duration = Duration::from_secs(60);
const MCP_CHECK_INTERVAL: Duration = Duration::from_secs(15 * 60);
const EVENT_LIMIT: usize = 20;
/// The Cloud account limit. It also bounds what Cloud can create here.
const CREATED_PROJECT_LIMIT: i64 = 200;
const MARKER_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The release target of this build. Other targets cannot report.
const PLATFORM: Option<&str> = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
    Some("aarch64-apple-darwin")
} else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
    Some("x86_64-apple-darwin")
} else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
    Some("x86_64-unknown-linux-gnu")
} else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
    Some("aarch64-unknown-linux-gnu")
} else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
    Some("x86_64-pc-windows-msvc")
} else {
    None
};

// ---- opt-in ----

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OptIn {
    account: String,
    since_ms: u64,
    /// Separate consent to create the projects that Cloud lists.
    create_projects: bool,
}

fn failed(code: &str) -> CloudError {
    CloudError::ApiError(code.to_owned())
}

fn opt_in_path() -> PathBuf {
    Vault::vault_dir().join("cloud-machine-reports.json")
}

fn read_opt_in() -> CloudResult<Option<OptIn>> {
    let path = opt_in_path();
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(metadata) if metadata.is_file() => {}
        _ => return Err(failed("machine_reports_setting_unreadable")),
    }
    let raw = secure_files::read_private_string(&path, 1024)
        .map_err(|_| failed("machine_reports_setting_unreadable"))?;
    serde_json::from_str(&raw)
        .map(Some)
        .map_err(|_| failed("machine_reports_setting_invalid"))
}

/// The account of this device: its saved enrollment, or the relay sign-in.
fn local_account() -> CloudResult<Option<String>> {
    if let Some(account) = super::requester::enrolled_account()? {
        return Ok(Some(account));
    }
    Ok(super::relay_status()?.account_id)
}

/// The local setting for the current account of this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MachineReportSetting {
    pub machine_reports: bool,
    pub create_projects: bool,
}

pub fn machine_report_setting() -> CloudResult<MachineReportSetting> {
    let current = match read_opt_in()? {
        Some(opt_in) => {
            (local_account()?.as_ref() == Some(&opt_in.account)).then_some(opt_in.create_projects)
        }
        None => None,
    };
    Ok(MachineReportSetting {
        machine_reports: current.is_some(),
        create_projects: current == Some(true),
    })
}

pub fn set_machine_reports(enabled: bool, create_projects: bool) -> CloudResult<()> {
    if !enabled {
        return match std::fs::remove_file(opt_in_path()) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                Err(failed("machine_reports_setting_failed"))
            }
            _ => Ok(()),
        };
    }
    if create_projects && super::requester::enrolled_account()?.is_some() {
        return Err(failed(
            "a paired device cannot create projects; its access stays with one project",
        ));
    }
    if crate::IS_DEV {
        return Err(failed(
            "development builds do not send machine reports; use an installed release",
        ));
    }
    if PLATFORM.is_none() {
        return Err(failed("machine_reports_unsupported_platform"));
    }
    let account = local_account()?.ok_or(CloudError::NotAuthenticated)?;
    // Activity before the first opt-in for this account stays private.
    let since_ms = read_opt_in()?
        .filter(|opt_in| opt_in.account == account)
        .map_or_else(now_ms, |opt_in| opt_in.since_ms);
    write_opt_in(&OptIn {
        account,
        since_ms,
        create_projects,
    })
}

fn write_opt_in(opt_in: &OptIn) -> CloudResult<()> {
    let bytes = serde_json::to_vec(opt_in).map_err(|_| failed("machine_reports_setting_failed"))?;
    secure_files::replace_private(&opt_in_path(), &bytes)
        .map_err(|_| failed("machine_reports_setting_failed"))
}

// ---- collection ----

/// Keeps the state between reports of one process.
#[derive(Default)]
pub(crate) struct Reporter {
    mcp: Option<(Instant, CheckState)>,
    /// The machine that the two results below belong to.
    machine: String,
    synced_projects: Vec<CloudProject>,
    failed_update: Option<String>,
}

/// Permission to send one report: an opted-in release build.
pub(crate) struct ReportScope {
    platform: &'static str,
    since_ms: u64,
    create_projects: bool,
}

impl ReportScope {
    /// Returns nothing unless this release build may report to `account`.
    pub(crate) fn load(account: &str) -> Option<Self> {
        if crate::IS_DEV {
            return None;
        }
        Self::opted_in(account)
    }

    pub(crate) fn platform(&self) -> &'static str {
        self.platform
    }

    fn opted_in(account: &str) -> Option<Self> {
        let opt_in = read_opt_in()
            .inspect_err(|error| tracing::warn!("machine reports are off: {error}"))
            .ok()??;
        (opt_in.account == account).then_some(Self {
            platform: PLATFORM?,
            since_ms: opt_in.since_ms,
            create_projects: opt_in.create_projects,
        })
    }
}

impl Reporter {
    /// Drops results of another account, owner generation or machine.
    pub(crate) fn bind(&mut self, account: &str, generation: u64, machine_id: &str) {
        let machine = format!("{account}\n{generation}\n{machine_id}");
        if self.machine != machine {
            self.machine = machine;
            self.synced_projects.clear();
            self.failed_update = None;
        }
    }

    #[cfg(test)]
    pub(crate) fn results(&self) -> (&[CloudProject], Option<&str>) {
        (&self.synced_projects, self.failed_update.as_deref())
    }

    /// Collects the owner report from the unlocked vault.
    pub(crate) async fn owner_report(
        &mut self,
        scope: &ReportScope,
        machine_id: &str,
        account: &str,
    ) -> Option<MachineReport> {
        let proxy = crate::doctor::proxy_health(&crate::proxy::lifecycle::read_status().await);
        if self
            .mcp
            .is_none_or(|(checked, _)| checked.elapsed() >= MCP_CHECK_INTERVAL)
        {
            let state = tokio::task::spawn_blocking(crate::doctor::mcp_health)
                .await
                .unwrap_or(CheckState::Unknown);
            self.mcp = Some((Instant::now(), state));
        }
        let vault = Vault::open_with_session().ok()?;
        let checks = MachineChecks {
            vault_permissions: crate::doctor::vault_permissions_health(),
            session: CheckState::Ok,
            proxy,
            policy: crate::doctor::policy_health(),
            audit_log: audit_health(&vault),
            mcp_server: self.mcp.map_or(CheckState::Unknown, |(_, state)| state),
        };
        let events = vault_events(&vault, machine_id, scope.since_ms)
            .inspect_err(|error| tracing::warn!("could not read activity: {error}"))
            .unwrap_or_default();
        let mut report = self.report(scope, checks, events);
        report.synced_projects = self.confirmed_projects(&vault, scope, account).ok()?;
        Some(report)
    }

    fn confirmed_projects(
        &self,
        vault: &Vault,
        scope: &ReportScope,
        account: &str,
    ) -> Result<Vec<String>, VaultError> {
        let mut confirmed = Vec::new();
        if scope.create_projects {
            for project in &self.synced_projects {
                let key = format!("cloud_project_v1:{account}:{}", project.id);
                if matches_project(vault, &key, &project.name)? {
                    confirmed.push(project.id.clone());
                }
            }
        }
        Ok(confirmed)
    }

    /// Collects the report of a paired relay proxy. It never opens the local
    /// vault, so vault checks stay unknown.
    pub(crate) fn requester_report(&self, scope: &ReportScope) -> MachineReport {
        let checks = MachineChecks {
            vault_permissions: crate::doctor::vault_permissions_health(),
            session: CheckState::Unknown,
            proxy: CheckState::Ok,
            policy: CheckState::Unknown,
            audit_log: CheckState::Unknown,
            mcp_server: CheckState::Unknown,
        };
        let mut events = requester_events();
        events.retain(|event| event.at >= scope.since_ms);
        self.report(scope, checks, events)
    }

    fn report(
        &self,
        scope: &ReportScope,
        checks: MachineChecks,
        events: Vec<MachineEvent>,
    ) -> MachineReport {
        let mut report = MachineReport::new(VERSION, scope.platform, checks, events);
        report.failed_update = self.failed_update.clone();
        report
    }

    /// Creates the listed projects in the unlocked owner vault, when this device
    /// opted in. The next report confirms only projects that this vault created.
    pub(crate) fn owner_projects(
        &mut self,
        scope: &ReportScope,
        account: &str,
        projects: &[CloudProject],
    ) {
        self.synced_projects.clear();
        if !scope.create_projects || projects.is_empty() {
            return;
        }
        let Ok(vault) = Vault::open_with_session() else {
            return;
        };
        for project in projects {
            match create_cloud_project(&vault, account, project) {
                Ok(true) => self.synced_projects.push(project.clone()),
                Ok(false) => tracing::warn!("a Cloud project was not created on this device"),
                Err(error) => tracing::warn!("could not create a Cloud project: {error}"),
            }
        }
    }

    /// Handles the update in a report reply. A failed update goes in the next report.
    pub(crate) async fn delivered(
        &mut self,
        reply: Option<DeliveredUpdate>,
        machine: &UpdateMachine<'_>,
    ) {
        self.failed_update = None;
        let Some(delivered) = reply else { return };
        let update = &delivered.update;
        match accept_update(&delivered, machine, now_ms()) {
            Ok(true) => {}
            // Cloud repeats an authorized update until it ends.
            Ok(false) => return,
            Err(error) => {
                tracing::warn!("rejected a machine update: {error}");
                self.failed_update = Some(update.id.clone());
                return;
            }
        }
        match crate::release::verify_update(&update.version, &update.platform, &update.sha256).await
        {
            Ok(()) => tracing::info!(
                version = %update.version,
                "verified an authorized update; this build does not install it"
            ),
            Err(error) => {
                tracing::warn!("could not verify an authorized update: {error}");
                self.failed_update = Some(update.id.clone());
            }
        }
    }
}

// A deleted project may be replaced by an unrelated one with the same name.
fn matches_project(vault: &Vault, key: &str, name: &str) -> Result<bool, VaultError> {
    Ok(vault.db().query_row(
        "SELECT EXISTS(SELECT 1 FROM vault_meta m JOIN projects p ON p.id = m.value
         WHERE m.key = ?1 AND p.name = ?2)",
        [key, name],
        |row| row.get(0),
    )?)
}

/// Creates one Cloud project and its record in one transaction. Returns true
/// only when this vault created that exact project for this account. An
/// unrelated local project with the same name is never adopted or confirmed.
fn create_cloud_project(
    vault: &Vault,
    account: &str,
    project: &CloudProject,
) -> Result<bool, VaultError> {
    use rusqlite::{OptionalExtension, params};
    let prefix = format!("cloud_project_v1:{account}:");
    let key = format!("{prefix}{}", project.id);
    let transaction = vault.db().unchecked_transaction()?;
    let recorded: Option<String> = transaction
        .query_row(
            "SELECT value FROM vault_meta WHERE key = ?1",
            [&key],
            |row| row.get(0),
        )
        .optional()?;
    if recorded.is_some() {
        return matches_project(vault, &key, &project.name);
    }
    let created: i64 = transaction.query_row(
        "SELECT COUNT(*) FROM vault_meta WHERE substr(key, 1, length(?1)) = ?1",
        [&prefix],
        |row| row.get(0),
    )?;
    if created >= CREATED_PROJECT_LIMIT {
        return Ok(false);
    }
    let created_project = match vault.create_project(&project.name, "") {
        Ok(created) => created,
        Err(VaultError::DuplicateProject(_)) => return Ok(false),
        Err(error) => return Err(error),
    };
    transaction.execute(
        "INSERT INTO vault_meta (key, value) VALUES (?1, ?2)",
        params![key, created_project.id],
    )?;
    transaction.commit()?;
    Ok(true)
}

fn audit_health(vault: &Vault) -> CheckState {
    // The transaction rolls back, so a check leaves no row.
    let written = vault.db().unchecked_transaction().and_then(|transaction| {
        crate::audit::try_log_event(
            &transaction,
            "MachineReportCheck",
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            None,
            None,
        )
    });
    match written {
        Ok(()) => CheckState::Ok,
        Err(_) => CheckState::Failed,
    }
}

/// Maps the recorded events that Cloud accepts. Other events are not reported.
fn activity(event_type: &str, denied: bool) -> Option<(&'static str, &'static str)> {
    let decided = if denied { "denied" } else { "allowed" };
    Some(match event_type {
        "CredentialUsed" => ("credential_used", decided),
        "CredentialDenied" => ("credential_used", "denied"),
        "PolicyDenied" => ("policy_check", "denied"),
        "VaultUnlocked" => ("vault_unlocked", "done"),
        "VaultLocked" => ("vault_locked", "done"),
        "ProxyStarted" => ("proxy_started", "done"),
        "ProxyStopped" => ("proxy_stopped", "done"),
        _ => return None,
    })
}

/// Reads only the row ID, time, type and decision of the newest events.
fn vault_events(
    vault: &Vault,
    machine_id: &str,
    since_ms: u64,
) -> Result<Vec<MachineEvent>, VaultError> {
    let mut statement = vault.db().prepare(
        "SELECT id, timestamp, event_type, denied FROM audit_log
         WHERE event_type IN ('CredentialUsed', 'CredentialDenied', 'PolicyDenied',
           'VaultUnlocked', 'VaultLocked', 'ProxyStarted', 'ProxyStopped')
         ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = statement.query_map([EVENT_LIMIT as i64], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, bool>(3)?,
        ))
    })?;
    let mut events = Vec::new();
    for row in rows {
        let (id, timestamp, event_type, denied) = row?;
        let at = chrono::DateTime::parse_from_rfc3339(&timestamp)
            .ok()
            .and_then(|at| u64::try_from(at.timestamp_millis()).ok());
        if let (Some(at), Some((event, result))) = (at, activity(&event_type, denied))
            && at >= since_ms
        {
            events.push(MachineEvent {
                id: event_id(machine_id, id, &timestamp),
                at,
                event,
                result,
            });
        }
    }
    Ok(events)
}

/// A stable ID, so Cloud stores a repeated event once.
fn event_id(machine_id: &str, row: i64, timestamp: &str) -> String {
    let hash = digest(
        &SHA256,
        format!("wispkey-machine-event-v1\n{machine_id}\n{row}\n{timestamp}").as_bytes(),
    );
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hash.as_ref()[..16]);
    uuid::Builder::from_random_bytes(bytes)
        .into_uuid()
        .to_string()
}

static REQUESTER_EVENTS: Mutex<VecDeque<MachineEvent>> = Mutex::new(VecDeque::new());

/// Keeps the newest relay proxy events in memory.
pub(crate) fn record_requester_event(event: &'static str, result: &'static str) {
    if let Ok(mut events) = REQUESTER_EVENTS.lock() {
        if events.len() == EVENT_LIMIT {
            events.pop_front();
        }
        events.push_back(MachineEvent {
            id: uuid::Uuid::new_v4().to_string(),
            at: now_ms(),
            event,
            result,
        });
    }
}

fn requester_events() -> Vec<MachineEvent> {
    REQUESTER_EVENTS
        .lock()
        .map(|events| events.iter().cloned().collect())
        .unwrap_or_default()
}

/// Sends the reports of a paired relay proxy while it runs.
pub(crate) async fn run_requester_reports() {
    let mut reporter = Reporter::default();
    let mut tick = tokio::time::interval(REPORT_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if let Err(code) = super::requester::report_enrolled_machine(&mut reporter).await {
            tracing::warn!(code, "machine report was not confirmed");
        }
    }
}

// ---- updates ----

/// Accepts one exact authorization once. `false` means that it was used before.
fn accept_update(
    delivered: &DeliveredUpdate,
    machine: &UpdateMachine<'_>,
    now: u64,
) -> Result<bool, VaultError> {
    delivered
        .update
        .authorize(&delivered.authorization, machine, now)?;
    let directory = Vault::vault_dir().join("cloud-machine-updates");
    // The marker is stored before the update is used. The ID is a canonical UUID.
    let first = secure_files::create_private(&directory.join(&delivered.update.id), b"")?;
    prune_markers(&directory);
    Ok(first)
}

/// An authorization lasts minutes, so an old marker cannot allow a replay.
fn prune_markers(directory: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let old = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .is_ok_and(|at| at.elapsed().is_ok_and(|age| age > MARKER_RETENTION));
        if old {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests;
