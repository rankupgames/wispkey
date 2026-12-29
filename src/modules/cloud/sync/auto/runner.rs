//! Authenticated polling. One pending operation per vault, with no notification queue.
use super::*;

fn poll_interval() -> tokio::time::Interval {
    // Schedule from the start of a cycle. Encryption and network latency
    // should not add another full polling delay or queue missed checks.
    let mut ticks = tokio::time::interval(Duration::from_secs(4));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticks
}

fn within_budget(checked: i64, until: i64, at: i64) -> bool {
    at >= checked && at < until && at < checked.saturating_add(FRESH_MS)
}

#[test]
fn freshness_denies_at_the_exact_deadline_and_on_clock_rollback() {
    let start = 200_000;
    assert!(within_budget(start, start + FRESH_MS, start + 29_999));
    assert!(!within_budget(start, start + FRESH_MS, start + 30_000));
    assert!(!within_budget(start, i64::MAX, start + 30_000));
    assert!(!within_budget(start, start + 1_000, start + 1_000));
    assert!(!within_budget(start, start, start));
    assert!(!within_budget(start, start + FRESH_MS, start - 1));
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum State {
    Pending,
    Acknowledged,
    Offline,
    Conflict,
    ReconciliationRequired,
    StalePolicy,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Progress {
    generation: String,
    checkpoint: Checkpoint,
    state: State,
    peer_conflict: bool,
    local_session: Option<chrono::DateTime<Utc>>,
    cloud_session: Option<String>,
    checked_ms: i64,
    fresh_until: i64,
}

impl Progress {
    pub(super) fn new(permit: &Permit) -> Self {
        Self {
            generation: permit.generation.clone(),
            checkpoint: Checkpoint {
                version: 1,
                binding: permit.binding.clone(),
                cursor: None,
            },
            state: State::Pending,
            peer_conflict: false,
            local_session: None,
            cloud_session: None,
            checked_ms: 0,
            fresh_until: 0,
        }
    }

    fn load(vault: &Vault, permit: &Permit) -> CloudResult<Self> {
        let record: Self = open_record(&vault.cloud_relay_seal_key()?, &progress_path(), PROGRESS)?;
        if record.generation != permit.generation
            || record.checkpoint.binding != permit.binding
            || record.checkpoint.version != 1
            || record
                .checkpoint
                .cursor
                .as_deref()
                .is_some_and(|r| !valid_revision(r))
        {
            return Err(invalid("invalid_auto_sync_checkpoint"));
        }
        Ok(record)
    }

    fn session_matches(&self, vault: &Vault, client: &CloudClient) -> bool {
        self.local_session.is_some()
            && self.local_session == vault.session_issued_at()
            && self.cloud_session.as_ref()
                == client
                    .config
                    .oauth_session
                    .as_ref()
                    .map(|s| &s.binding_sha256)
    }

    fn fresh(&self, vault: &Vault, client: &CloudClient) -> bool {
        self.state == State::Acknowledged
            && self.session_matches(vault, client)
            && within_budget(self.checked_ms, self.fresh_until, now())
    }

    fn save(&self, vault: &Vault, permit: &Permit, client: &CloudClient) -> CloudResult<()> {
        let _auth = ConfigLock::acquire()?;
        let _session = vault.pin_loaded_session()?;
        check_cloud_session(&client.config)?;
        permit.active(vault)?;
        seal(
            &vault.cloud_relay_seal_key()?,
            &progress_path(),
            PROGRESS,
            self,
        )
    }
}

fn unchanged(vault: &Vault, journal: &PartitionState) -> CloudResult<bool> {
    let snapshot = vault
        .cloud_snapshot(&journal.project, &journal.partition)?
        .ok_or_else(|| invalid("local_partition_missing"))?;
    snapshot.require_routine()?;
    Ok(journal.local_hash.as_ref() == Some(&vault.cloud_snapshot_hash(&snapshot)?))
}

/// An offline owner keeps local access. A delegated release requires a fresh, matching
/// peer receipt, even for an otherwise ordinary credential and after a process restart.
pub(crate) fn check_fresh(
    vault: &Vault,
    partition_id: &str,
    generation: &str,
) -> crate::core::Result<()> {
    let check = || -> CloudResult<()> {
        if vault.session_issued_at().is_none() {
            return Err(stale().into());
        }
        let permit = Permit::load(vault)?;
        if permit.partition_id != partition_id || permit.generation != generation {
            return Err(stale().into());
        }
        permit.active(vault)?;
        let client = permit.client(None)?;
        let progress = Progress::load(vault, &permit)?;
        let b = &permit.binding;
        let journal = client.load_state(vault, &b.project, &b.partition)?;
        if journal.pending.is_some()
            || journal.conflict_revision.is_some()
            || journal.revision.is_none()
            || journal.revision != progress.checkpoint.cursor
            || !unchanged(vault, &journal)?
            || !progress.fresh(vault, &client)
        {
            return Err(stale().into());
        }
        Ok(())
    };
    check().map_err(|_| stale())
}

/// Fixed labels only. Check the actual journal before reporting an acknowledgement:
/// an interrupted process can leave an uncertain upload before progress was saved.
pub fn status() -> serde_json::Value {
    if matches!(permit_path().try_exists(), Ok(false)) {
        if !matches!(progress_path().try_exists(), Ok(false)) {
            return json!({"state":"stale_policy"});
        }
        return json!({"state":"disabled"});
    }
    let Ok(Some(vault)) = Vault::try_open_with_session() else {
        return json!({"state":"locked"});
    };
    current_status(&vault).unwrap_or_else(|_| json!({"state":"stale_policy"}))
}

fn current_status(vault: &Vault) -> CloudResult<serde_json::Value> {
    let StoredDevice::Selected(permit) = StoredDevice::load(vault)? else {
        return Ok(json!({"state":"disabled"}));
    };
    let b = &permit.binding;
    let label = || -> CloudResult<serde_json::Value> {
        if permit.revoked || permit.password.is_none() {
            let state = if permit.revoked {
                "revoked"
            } else if permit.generation.is_empty() {
                "prepared"
            } else {
                "disabled"
            };
            return Ok(json!({"state":state}));
        }
        permit.active(vault)?;
        let client = permit.client(None)?;
        let journal = client.load_state(vault, &b.project, &b.partition)?;
        let progress = Progress::load(vault, &permit)?;
        let pending = !unchanged(vault, &journal)?;
        let uncertain = journal.pending.is_some();
        let conflict = journal.conflict_revision.is_some() || progress.state == State::Conflict;
        let state = if conflict {
            State::Conflict
        } else if uncertain {
            State::ReconciliationRequired
        } else if progress.state != State::Acknowledged {
            progress.state
        } else if !progress.session_matches(vault, &client)
            || !within_budget(progress.checked_ms, i64::MAX, now())
        {
            State::StalePolicy
        } else if pending || journal.revision != progress.checkpoint.cursor {
            State::Pending
        } else {
            State::Acknowledged
        };
        let fresh = state == State::Acknowledged && progress.fresh(vault, &client);
        Ok(
            json!({"state":state,"acknowledged_revision":journal.revision,
            "last_acknowledged_at":journal.last_success,"conflict_revision":journal.conflict_revision,
            "peer_conflict":conflict && progress.peer_conflict,"pending":pending,
            "reconciliation_required":uncertain || state==State::ReconciliationRequired,
            "peer_fresh":fresh,"stale_policy":!fresh}),
        )
    };
    let mut view = label().unwrap_or_else(|_| json!({"state":"stale_policy"}));
    view["project"] = json!(b.project);
    view["partition"] = json!(b.partition);
    view["enabled"] = json!(permit.password.is_some());
    Ok(view)
}

struct Poller {
    epoch: Instant,
    slot: Option<(String, Coordinator)>,
}

impl Poller {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            slot: None,
        }
    }

    async fn tick(&mut self) -> CloudResult<Option<SyncManifest>> {
        if !permit_path()
            .try_exists()
            .map_err(|_| invalid("sync_device_unavailable"))?
        {
            return Ok(None);
        }
        let vault = Vault::open_with_session()?;
        let StoredDevice::Selected(permit) = StoredDevice::load(&vault)? else {
            return Ok(None);
        };
        let Some(password) = permit.password.as_deref() else {
            return Ok(None);
        };
        self.reconcile(&vault, &permit, password, None).await
    }

    async fn reconcile(
        &mut self,
        vault: &Vault,
        permit: &Permit,
        password: &str,
        choice: Option<(&str, &str)>,
    ) -> CloudResult<Option<SyncManifest>> {
        permit.active(vault)?;
        let client = permit.client(choice.map(|(side, _)| side))?;
        let b = &permit.binding;
        let mut progress = Progress::load(vault, permit)?;
        if self
            .slot
            .as_ref()
            .is_none_or(|(generation, _)| generation != &permit.generation)
        {
            let mut coordinator =
                Coordinator::restore(b.clone(), Some(progress.checkpoint.clone()))
                    .map_err(|_| invalid("invalid_auto_sync_checkpoint"))?;
            coordinator.set_admission(Admission::Ready);
            self.slot = Some((permit.generation.clone(), coordinator));
        }
        let (_, coordinator) = self
            .slot
            .as_mut()
            .ok_or_else(|| invalid("missing_sync_coordinator"))?;
        coordinator.request_reconciliation();
        let Some(attempt) = coordinator.begin(self.epoch.elapsed().as_secs()) else {
            return Ok(None);
        };
        let local = client.manual_sync_guard(vault, &b.project)?;
        let started = now();
        let elapsed = Instant::now();
        let guard = || {
            local()?;
            if !within_budget(started, i64::MAX, now())
                || elapsed.elapsed() >= Duration::from_millis(FRESH_MS as u64)
            {
                return Err(stale());
            }
            permit.active(vault)?;
            permit.check_saved_device(vault)
        };
        guard()?;
        let operation = async {
            let report = client
                .synchronize_scoped(
                    vault,
                    &b.project,
                    &b.partition,
                    password,
                    SyncMode::Sync,
                    choice,
                    &guard,
                )
                .await?;
            guard()?;
            let revision = report
                .remote_revision
                .as_deref()
                .ok_or_else(|| invalid("missing_automatic_revision"))?;
            let peer_age = if report.local_changes_pending {
                None
            } else {
                client.control("ack", Some(revision)).await?
            };
            guard()?;
            Ok::<_, CloudError>((report, peer_age))
        };
        let result = tokio::time::timeout(Duration::from_millis(FRESH_MS as u64), operation)
            .await
            .unwrap_or_else(|_| Err(CloudError::Network("request_timed_out".into())));
        // A competing sync owns the journal. Leave this attempt pending without
        // backoff or overwriting the other process's checkpoint.
        if matches!(&result, Err(CloudError::ApiError(code)) if code == SYNC_BUSY) {
            return Err(invalid(SYNC_BUSY));
        }
        let seconds = self.epoch.elapsed().as_secs();
        progress.fresh_until = 0;
        progress.peer_conflict = false;
        match result {
            Ok((report, peer_age)) => {
                if report.local_changes_pending {
                    progress.state = State::Pending;
                    attempt
                        .acknowledge(seconds, Admission::Ready, Reconciliation::Pending)
                        .map_err(|_| stale())?;
                } else {
                    let revision = report
                        .remote_revision
                        .as_deref()
                        .ok_or_else(|| invalid("missing_automatic_revision"))?;
                    progress.checkpoint = attempt
                        .acknowledge_revision(seconds, revision)
                        .map_err(|_| stale())?;
                    progress.checked_ms = started;
                    progress.fresh_until =
                        started + FRESH_MS - peer_age.unwrap_or(FRESH_MS).min(FRESH_MS);
                    progress.local_session = vault.session_issued_at();
                    progress.cloud_session = client
                        .config
                        .oauth_session
                        .as_ref()
                        .map(|s| s.binding_sha256.clone());
                    progress.state = State::Acknowledged;
                }
                guard()?;
                progress.save(vault, permit, &client)?;
                Ok(Some(report))
            }
            Err(error) => {
                // The peer can settle its conflict without a local command here. Keep
                // polling its authenticated head, never choose a winner on its behalf.
                attempt.fail(seconds, false);
                progress.peer_conflict =
                    matches!(&error,CloudError::ApiError(code) if code=="peer_conflict");
                progress.state = match &error {
                    CloudError::Network(_) => State::Offline,
                    CloudError::ApiError(code) if code == "rate_limited" => State::Offline,
                    error if error.is_sync_conflict() => State::Conflict,
                    CloudError::NotAuthenticated
                    | CloudError::TierLimit(_)
                    | CloudError::Vault(_) => State::StalePolicy,
                    _ => State::ReconciliationRequired,
                };
                progress.save(vault, permit, &client)?;
                if matches!(error, CloudError::SyncConflict(_, _)) && guard().is_ok() {
                    let state = client.load_state(vault, &b.project, &b.partition)?;
                    if let Some(revision) = state
                        .conflict_revision
                        .as_deref()
                        .filter(|s| valid_revision(s))
                    {
                        client.control("conflict", Some(revision)).await?;
                    }
                }
                Err(error)
            }
        }
    }
}

pub(in crate::modules::cloud::sync) async fn resolve(
    vault: &Vault,
    project: &str,
    partition: &str,
    choice: (&str, &str),
    password: &str,
) -> CloudResult<SyncManifest> {
    let permit = Permit::load(vault)?.for_scope(vault, project, partition)?;
    if permit.password.as_deref() != Some(password) {
        return Err(invalid("bundle_authentication_failed"));
    }
    Poller::new()
        .reconcile(vault, &permit, password, Some(choice))
        .await?
        .ok_or_else(|| invalid("automatic_sync_unavailable"))
}

pub async fn once() -> CloudResult<serde_json::Value> {
    if Poller::new().tick().await?.is_none() {
        return Err(invalid("automatic_sync_disabled"));
    }
    Ok(status())
}

/// Same bounded polling loop in the existing desktop owner service and the CLI.
pub(crate) async fn background() {
    let mut poller = Poller::new();
    let mut interval = poll_interval();
    loop {
        interval.tick().await;
        if permit_path().exists() {
            // rusqlite and the snapshot KDF stay off the IPC event loop. No unlock prompts.
            let (lifetime, stopped) = tokio::sync::oneshot::channel::<()>();
            let task = tokio::task::spawn_blocking(move || {
                tokio::runtime::Handle::current().block_on(async {
                    tokio::select! {
                        biased;
                        _ = stopped => {},
                        _ = poller.tick() => {},
                    }
                });
                poller
            });
            poller = task.await.unwrap_or_else(|_| Poller::new());
            drop(lifetime);
        }
    }
}

pub async fn run(seconds: u64) -> CloudResult<serde_json::Value> {
    if !(1..=3600).contains(&seconds) {
        return Err(invalid("invalid_poll_duration"));
    }
    if status()["enabled"] != true {
        return Err(invalid("automatic_sync_unavailable"));
    }
    let mut poller = Poller::new();
    let mut interval = poll_interval();
    let end = tokio::time::Instant::now() + Duration::from_secs(seconds);
    let _ = tokio::time::timeout_at(end, async {
        loop {
            interval.tick().await;
            if matches!(poller.tick().await, Ok(None))
                && matches!(
                    status()["state"].as_str(),
                    Some("disabled" | "revoked" | "prepared")
                )
            {
                break;
            }
        }
    })
    .await;
    Ok(status())
}
