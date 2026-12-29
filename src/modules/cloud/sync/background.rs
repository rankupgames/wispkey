//! Scheduled reconciliation is for explicitly enrolled, manually paired
//! owners. Scoped replica messages never enter the owner partition API.
use super::*;
#[cfg(test)]
mod tests;
use crate::cloud::coordinator::{Admission, Binding, Checkpoint, Coordinator, Reconciliation};
use crate::core::relay::access::{Phase, Signed, SyncTicket};
use std::time::{Duration, Instant};

const POLL: u64 = 15;
const TICK: Duration = Duration::from_secs(2);
const LEASE: u64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Health {
    Disabled,
    Pending,
    Offline,
    Locked,
    Conflict,
    StalePolicy,
    ReconciliationRequired,
    Acknowledged,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Schedule {
    version: u8,
    generation: String,
    project_id: String,
    partition_id: String,
    ticket: SyncTicket,
    checkpoint: Checkpoint,
    health: Health,
    observed: i64,
    failed: u8,
    retry_at: i64,
}

#[derive(Serialize)]
pub struct Status {
    pub partition: String,
    pub state: Health,
    pub acknowledged_revision: Option<String>,
    pub checked_at: Option<i64>,
}

struct Lease {
    issued: Instant,
    wall: i64,
    expires: i64,
    query: Signed,
    permit: Signed,
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}
fn stopped() -> VaultError {
    VaultError::AuthRejected("automatic sync paused")
}
fn require(ok: bool) -> crate::core::Result<()> {
    if ok { Ok(()) } else { Err(stopped()) }
}

impl Schedule {
    fn encode(&self) -> CloudResult<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| invalid("invalid_background_state"))
    }

    fn decode(data: &[u8]) -> CloudResult<Self> {
        let s: Self =
            serde_json::from_slice(data).map_err(|_| invalid("invalid_background_state"))?;
        if s.version != 1
            || s.checkpoint.version != 1
            || uuid::Uuid::parse_str(&s.generation).is_err()
        {
            return Err(invalid("unknown_background_version"));
        }
        Ok(s)
    }

    fn binding(&self) -> &Binding {
        &self.checkpoint.binding
    }

    fn check(&self, client: &CloudClient, vault: &Vault, id: &str) -> crate::core::Result<String> {
        let c = client.config();
        let oauth = c.oauth_session.as_ref().ok_or_else(stopped)?;
        let scope = &self.ticket.scope;
        let b = self.binding();
        check_cloud_session(c)?;
        require(
            scope.issuer == oauth.issuer
                && scope.resource == oauth.resource
                && scope.client == oauth.client_id
                && scope.account == oauth.account_id
                && b.account == scope.account
                && b.endpoint == c.api_url
                && c.user_id.as_deref() == Some(&b.account)
                && c.org_id.is_none()
                && resolve_active_project() == b.project
                && vault.get_project(&b.project)?.id == self.project_id
                && vault.get_partition_in_project(&b.project, &b.partition)?.id
                    == self.partition_id
                && client
                    .remote_partition_id(&b.project, &b.partition)
                    .map_err(|_| stopped())?
                    == id
                && self.ticket.device()? == b.device
                && self.observed <= now(),
        )?;
        vault.check_scheduled_policy(&self.project_id, &self.partition_id)?;
        self.ticket.check(vault, &b.project, &b.partition, id)
    }
}

impl Lease {
    fn current(&self) -> crate::core::Result<()> {
        let at = now();
        require(
            at >= self.wall
                && at < self.expires
                && self.issued.elapsed() < Duration::from_secs(LEASE),
        )
    }
}

#[derive(Clone, Copy)]
pub(super) struct Automatic<'a> {
    vault: &'a Vault,
    schedule: &'a Schedule,
    id: &'a str,
}

struct Decision {
    response: reqwest::Response,
    query: Signed,
    permit: Signed,
    expires: i64,
}

impl<'a> Automatic<'a> {
    pub(super) fn generation(self) -> &'a str {
        &self.schedule.generation
    }

    fn transfer(self, guard: &'a dyn Fn() -> crate::core::Result<()>) -> Transfer<'a> {
        Transfer {
            guard,
            automatic: Some(self),
        }
    }

    async fn decision(
        self,
        client: &CloudClient,
        phase: Phase,
        revision: Option<&str>,
        body: Vec<u8>,
        guard: &dyn Fn() -> crate::core::Result<()>,
    ) -> CloudResult<Decision> {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as URL;
        let ticket = &self.schedule.ticket;
        guard()?;
        let device = self.schedule.check(client, self.vault, self.id)?;
        let query = ticket.query(self.vault, phase, revision, &body)?;
        let request = client
            .request(
                reqwest::Method::POST,
                &format!("/api/v1/trusted-devices/{device}/synchronize"),
            )?
            .header("x-wispkey-consent", URL.encode(ticket.consent.as_bytes()))
            .header("x-wispkey-query", URL.encode(query.as_bytes()))
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(body);
        guard()?;
        let response = request
            .send()
            .await
            .map_err(|e| network_error(e, "device_authority_offline"))?;
        guard()?;
        CloudClient::check_response(&response)?;
        let mut fields = response.headers().get_all("x-wispkey-permit").iter();
        let encoded = fields.next().ok_or_else(stopped)?.as_bytes();
        require(fields.next().is_none() && encoded.len() <= 5462)?;
        let permit = Signed::from_bytes(&URL.decode(encoded).map_err(|_| stopped())?)?;
        let expires = ticket.verify(&query, &permit)?;
        guard()?;
        Ok(Decision {
            response,
            query,
            permit,
            expires,
        })
    }

    pub(super) async fn send(
        self,
        client: &CloudClient,
        operation: PartitionRequest<'_>,
        guard: &dyn Fn() -> crate::core::Result<()>,
    ) -> CloudResult<reqwest::Response> {
        let (id, action, revision, body) = match operation {
            PartitionRequest::Metadata(id) => (id, Phase::Metadata, None, Vec::new()),
            PartitionRequest::Payload(remote) => (
                remote.id.as_str(),
                Phase::Payload,
                Some(remote.revision.as_str()),
                Vec::new(),
            ),
            PartitionRequest::Upload(id, p) => {
                let current = self.schedule.binding();
                let snapshot = self
                    .vault
                    .cloud_snapshot(&current.project, &current.partition)?
                    .ok_or_else(stopped)?;
                snapshot.validate_background()?;
                require(self.vault.cloud_snapshot_hash(&snapshot)? == p.local_hash)?;
                (
                    id,
                    Phase::Upload,
                    p.expected_revision.as_deref(),
                    serde_json::to_vec(p.body.upload()).map_err(|_| stopped())?,
                )
            }
        };
        require(id == self.id)?;
        Ok(self
            .decision(client, action, revision, body, guard)
            .await?
            .response)
    }

    pub(super) async fn confirm(
        self,
        client: &CloudClient,
        guard: &dyn Fn() -> crate::core::Result<()>,
    ) -> CloudResult<()> {
        let signed = self
            .decision(client, Phase::Commit, None, Vec::new(), guard)
            .await?;
        CloudClient::response_bytes(signed.response, 0).await?;
        self.schedule.ticket.verify(&signed.query, &signed.permit)?;
        guard()?;
        Ok(())
    }
}

impl CloudClient {
    /// An owner can sign this commitment only for an already confirmed
    /// partition. It contains no passphrase or decrypted snapshot.
    pub fn approve_background(
        &self,
        vault: &Vault,
        session: &crate::core::relay::access::Session,
        request: &Signed,
        partition: &str,
        confirmation: &str,
    ) -> CloudResult<SyncTicket> {
        let project = resolve_active_project();
        let id = self.remote_partition_id(&project, partition)?;
        check_cloud_session(&self.config)?;
        if !self.watch_has_acknowledgement(vault, &project, partition)? {
            return Err(invalid("manual_pairing_required"));
        }
        let intent = session.inspect(request)?;
        let oauth = self
            .config
            .oauth_session
            .as_ref()
            .ok_or(CloudError::NotAuthenticated)?;
        require(
            intent.scope.account == oauth.account_id
                && intent.scope.issuer == oauth.issuer
                && intent.scope.client == oauth.client_id
                && intent.scope.resource == oauth.resource,
        )?;
        let snapshot = vault
            .cloud_snapshot(&project, partition)?
            .ok_or_else(stopped)?;
        snapshot.validate_background()?;
        Ok(session.allow_owner_sync(vault, request, &project, partition, &id, confirmation)?)
    }

    async fn lease(
        &mut self,
        vault: &Vault,
        s: &Schedule,
        id: &str,
        expected: Option<&[u8]>,
    ) -> CloudResult<Lease> {
        let issued = Instant::now();
        let wall = now();
        let active = vault.operation_session_binding()?;
        // Opt-in starts with no schedule. A delayed worker must still own the
        // exact saved generation before it can even ask for a fresh permit.
        let current = || {
            require(
                issued.elapsed() < Duration::from_secs(LEASE)
                    && now() >= wall
                    && vault.operation_session_binding()? == active
                    && vault.sync_preferences(id)?.as_deref().map(Vec::as_slice) == expected,
            )
        };
        current()?;
        s.check(self, vault, id)?;
        self.refresh_account().await?;
        self.check_tier_limit("sync")?;
        let guard = || {
            current()?;
            s.check(self, vault, id).map(|_| ())
        };
        let a = Automatic {
            vault,
            schedule: s,
            id,
        };
        let Decision {
            response,
            query,
            permit,
            expires,
        } = a
            .decision(self, Phase::Open, None, Vec::new(), &guard)
            .await?;
        Self::response_bytes(response, 0).await?;
        let current = Lease {
            issued,
            wall,
            expires,
            query,
            permit,
        };
        current.current()?;
        s.check(self, vault, id)?;
        Ok(current)
    }

    /// Opt in only when the typed local passphrase opens the same previously
    /// acknowledged partition. Never read it from a process environment.
    pub async fn enable_background(
        &mut self,
        vault: &Vault,
        partition: &str,
        ticket: SyncTicket,
        passphrase: &str,
    ) -> CloudResult<()> {
        let project = resolve_active_project();
        let id = self.remote_partition_id(&project, partition)?;
        let _lock = SyncLock::acquire()?;
        if vault.sync_preferences(&id)?.is_some() {
            return Err(invalid("already_enabled"));
        }
        if !self.watch_has_acknowledgement(vault, &project, partition)? {
            return Err(invalid("manual_pairing_required"));
        }
        let previous = self.load_state(vault, &project, partition)?;
        let session = vault.operation_session_binding()?;
        let binding = Binding {
            endpoint: self.config.api_url.clone(),
            account: ticket.scope.account.clone(),
            device: ticket.device()?,
            project: project.clone(),
            partition: partition.into(),
        };
        let s = Schedule {
            version: 1,
            generation: uuid::Uuid::new_v4().to_string(),
            project_id: vault.get_project(&project)?.id,
            partition_id: vault.get_partition_in_project(&project, partition)?.id,
            ticket,
            checkpoint: Checkpoint {
                version: 1,
                binding,
                cursor: previous.revision.clone(),
            },
            health: Health::Pending,
            observed: now(),
            failed: 0,
            retry_at: 0,
        };
        let lease = self.lease(vault, &s, &id, None).await?;
        let guard = || {
            lease.current()?;
            require(vault.operation_session_binding()? == session)?;
            s.check(self, vault, &id).map(|_| ())
        };
        guard()?;
        let transfer = Automatic {
            vault,
            schedule: &s,
            id: &id,
        }
        .transfer(&guard);
        let remote = self
            .remote(&id, transfer)
            .await?
            .ok_or_else(|| invalid("manual_pairing_required"))?;
        if Some(&remote.revision) != previous.revision.as_ref() {
            return Err(invalid("manual_reconciliation_required"));
        }
        let (base, _) = self
            .download(&remote, passphrase, &project, partition, transfer)
            .await?;
        base.validate_background()?;
        let current = vault
            .cloud_snapshot(&project, partition)?
            .ok_or_else(stopped)?;
        current.validate_background()?;
        let hash = vault.cloud_snapshot_hash(&current)?;
        require(
            previous.local_hash.as_ref() == Some(&hash)
                && vault.cloud_snapshot_hash(&base)? == hash,
        )?;
        transfer.confirm(self).await?;
        guard()?;
        vault.save_sync_preferences(&id, None, &s.encode()?, Some(passphrase))?;
        Ok(())
    }

    pub fn disable_background(&self, vault: &Vault, partition: &str) -> CloudResult<()> {
        let id = self.remote_partition_id(&resolve_active_project(), partition)?;
        if !vault.sync_opt_ins()?.contains(&id) {
            return Err(invalid("not_enabled"));
        }
        vault.forget_sync_preferences(&id)?;
        Ok(())
    }

    pub fn background_status(&self, vault: &Vault) -> CloudResult<Vec<Status>> {
        let mut list = Vec::new();
        for remote in vault.sync_opt_ins()? {
            let id = &remote;
            let Some(data) = vault.sync_preferences(id)? else {
                continue;
            };
            let saved = Schedule::decode(&data)?;
            let b = saved.binding();
            if b.project != resolve_active_project()
                || self.remote_partition_id(&b.project, &b.partition)? != *id
            {
                continue;
            }
            let state = self.load_state(vault, &b.project, &b.partition)?;
            if !state.revision.as_deref().is_some_and(valid_revision) {
                return Err(invalid("missing_confirmed_revision"));
            }
            let age = now().saturating_sub(saved.observed);
            let health = if state.conflict_revision.is_some() {
                Health::Conflict
            } else if state.pending.is_some() {
                Health::ReconciliationRequired
            } else if saved.health == Health::StalePolicy
                || !self.config.has_active_session()
                || saved.check(self, vault, id).is_err()
            {
                Health::StalePolicy
            } else if matches!(
                saved.health,
                Health::Conflict | Health::ReconciliationRequired
            ) {
                Health::Pending
            } else if age > 2 * POLL as i64 {
                Health::Offline
            } else if saved.health == Health::Acknowledged
                && (saved.checkpoint.cursor != state.revision
                    || self.has_local_changes(vault, &state)?)
            {
                Health::Pending
            } else {
                saved.health
            };
            list.push(Status {
                partition: state.partition,
                state: health,
                acknowledged_revision: state.revision,
                checked_at: Some(saved.observed),
            });
        }
        Ok(list)
    }

    fn has_local_changes(&self, vault: &Vault, state: &PartitionState) -> CloudResult<bool> {
        let snapshot = vault
            .cloud_snapshot(&state.project, &state.partition)?
            .ok_or_else(stopped)?;
        Ok(Some(vault.cloud_snapshot_hash(&snapshot)?) != state.local_hash)
    }

    // A receipt can be lost after a successful conditional write. Read back
    // the authoritative mutation first and never substitute a new payload.
    pub(super) async fn reconcile_automatic(
        &self,
        vault: &Vault,
        state: &mut PartitionState,
        password: &str,
        local_hash: Option<&str>,
        transfer: Transfer<'_>,
    ) -> CloudResult<()> {
        let p = state.pending.as_ref().ok_or_else(stopped)?;
        let upload = p.body.upload();
        let remote = self
            .remote(&state.remote_id, transfer)
            .await?
            .ok_or_else(|| invalid("revision_conflict"))?;
        (transfer.guard)()?;
        require(
            p.expected_revision.is_some()
                && p.expected_revision == state.revision
                && uuid::Uuid::parse_str(&upload.mutation_id).is_ok()
                && upload.encrypted_metadata.is_empty()
                && upload.encrypted_payload_base64.len() <= MAX_BYTES * 4 / 3,
        )?;
        let bytes = BASE64
            .decode(&upload.encrypted_payload_base64)
            .map_err(|_| stopped())?;
        require(digest(&bytes) == upload.content_hash)?;
        let payload: Snapshot =
            crate::bundle::decrypt_payload_bytes(MAGIC, &bytes, password, MAX_BYTES as u64)
                .map_err(|_| invalid("invalid_pending_envelope"))?;
        require(
            payload.project == state.project
                && payload.partition == state.partition
                && vault.cloud_snapshot_hash(&payload)? == p.local_hash,
        )?;
        transfer.review(&payload)?;
        if remote.last_mutation_id.as_ref() == Some(&upload.mutation_id) {
            require(
                remote.size_bytes == bytes.len()
                    && Some(&remote.revision) != state.revision.as_ref(),
            )?;
            return self
                .acknowledge_upload(vault, state, remote, transfer, "invalid_upload_receipt")
                .await;
        }
        if Some(&remote.revision) != state.revision.as_ref()
            || Some(p.local_hash.as_str()) != local_hash
        {
            return Err(invalid("revision_conflict"));
        }
        (transfer.guard)()?;
        Ok(())
    }

    async fn reconcile_schedule(
        &mut self,
        vault: &Vault,
        s: &Schedule,
        id: &str,
        encoded: &[u8],
    ) -> CloudResult<(Checkpoint, Health)> {
        let session = vault.operation_session_binding()?;
        let lease = self.lease(vault, s, id, Some(encoded)).await?;
        let guard = || {
            lease.current()?;
            require(
                vault.operation_session_binding()? == session
                    && *vault.sync_preferences(id)?.ok_or_else(stopped)? == encoded,
            )?;
            s.check(self, vault, id).map(|_| ())
        };
        guard()?;
        let mut coordinator = Coordinator::restore(s.binding().clone(), Some(s.checkpoint.clone()))
            .map_err(|_| invalid("invalid_background_checkpoint"))?;
        coordinator.set_admission(Admission::Ready);
        let attempt = coordinator.begin(0).ok_or_else(stopped)?;
        let key = s
            .ticket
            .partition_key(vault, id, &lease.query, &lease.permit, encoded)?;
        let transfer = Automatic {
            vault,
            schedule: s,
            id,
        }
        .transfer(&guard);
        let b = s.binding();
        let result = Box::pin(self.synchronize_checked(
            vault,
            &b.project,
            &b.partition,
            std::str::from_utf8(&key).map_err(|_| stopped())?,
            SyncMode::Sync,
            None,
            transfer,
        ))
        .await;
        drop(key);
        let result = match result {
            Ok(r) => r,
            Err(e) => {
                attempt.fail(
                    lease.issued.elapsed().as_secs(),
                    matches!(e, CloudError::SyncConflict(_, _)),
                );
                return Err(e);
            }
        };
        guard()?;
        let revision = result
            .remote_revision
            .filter(|v| valid_revision(v))
            .ok_or_else(stopped)?;
        let journal = self.load_state(vault, &b.project, &b.partition)?;
        let pending = result.local_changes_pending
            || journal.pending.is_some()
            || journal.conflict_revision.is_some()
            || journal.revision.as_ref() != Some(&revision);
        let mut checkpoint = attempt
            .acknowledge(
                lease.issued.elapsed().as_secs(),
                Admission::Ready,
                if pending {
                    Reconciliation::Pending
                } else {
                    Reconciliation::Complete
                },
            )
            .map_err(|_| stopped())?;
        if pending {
            return Ok((checkpoint, Health::Pending));
        }
        // Polling has no delivery queue. Only the verified journal can
        // advance this cursor, even after a reboot or missing notification.
        checkpoint.cursor = Some(revision);
        Ok((checkpoint, Health::Acknowledged))
    }

    async fn tick(&mut self, vault: &Vault, id: &str, previous: &[u8]) -> CloudResult<()> {
        let mut s = Schedule::decode(previous)?;
        let b = s.binding();
        if b.project != resolve_active_project()
            || self.remote_partition_id(&b.project, &b.partition)? != id
        {
            return Ok(());
        }
        if s.observed > now() || now() < s.retry_at {
            return Ok(());
        }
        let journal = self.load_state(vault, &b.project, &b.partition)?;
        if journal.conflict_revision.is_some() {
            return Ok(());
        }
        let result = tokio::time::timeout(
            Duration::from_secs(LEASE),
            Box::pin(self.reconcile_schedule(vault, &s, id, previous)),
        )
        .await
        .unwrap_or_else(|_| Err(CloudError::Network("request_timed_out".into())));
        let at = now();
        if at < s.observed {
            return Err(stopped().into());
        }
        match result {
            Ok((checkpoint, health)) => {
                s.checkpoint = checkpoint;
                s.health = health;
                s.failed = 0;
                s.retry_at = at
                    + if health == Health::Pending {
                        1
                    } else {
                        POLL as i64
                    };
            }
            Err(e) => {
                let current = self.load_state(vault, &b.project, &b.partition)?;
                s.health = match e {
                    CloudError::SyncConflict(_, _) => Health::Conflict,
                    _ if current.pending.is_some() => Health::ReconciliationRequired,
                    CloudError::Network(_) => Health::Offline,
                    CloudError::ApiError(ref code) if code == "rate_limited" => Health::Offline,
                    _ => Health::StalePolicy,
                };
                s.failed = s.failed.saturating_add(1).min(9);
                s.retry_at = at + (1_i64 << s.failed).min(300);
            }
        }
        s.observed = at;
        vault.save_sync_preferences(id, Some(previous), &s.encode()?, None)?;
        Ok(())
    }

    /// Run the bounded due set once. No enrollment means no network calls.
    /// The next tick always loads a new session and checks the saved scope.
    pub async fn background_cycle(&mut self, vault: &Vault) -> CloudResult<()> {
        let mut paused = false;
        for id in vault.sync_opt_ins()? {
            let Some(previous) = vault.sync_preferences(&id)? else {
                continue;
            };
            if self.tick(vault, &id, &previous).await.is_err() {
                paused = true;
            }
        }
        if paused {
            return Err(invalid("background_worker_paused"));
        }
        Ok(())
    }
}

pub async fn cycle() -> CloudResult<()> {
    // Never prompt, consume an environment variable or renew remembered
    // unlock. Release the in-memory keys between scheduled attempts.
    let vault = Vault::open_with_session()?;
    if vault.sync_opt_ins()?.is_empty() {
        return Ok(());
    }
    let mut client = CloudClient::new(load_config()?);
    client.background_cycle(&vault).await
}

/// Metadata only. A locked vault does not reveal partition names or cursors.
pub fn summary(config: &CloudConfig) -> CloudResult<serde_json::Value> {
    if !Vault::has_background_schedule()? {
        return Ok(json!({"state":Health::Disabled}));
    }
    let vault = match Vault::try_open_with_session() {
        Ok(Some(vault)) => vault,
        Ok(None) | Err(VaultError::Locked | VaultError::SessionExpired) => {
            return Ok(json!({"state":Health::Locked}));
        }
        Err(other) => return Err(other.into()),
    };
    if vault.sync_opt_ins()?.is_empty() {
        return Ok(json!({"state":Health::Disabled}));
    }
    if !config.has_active_session() {
        return Ok(json!({"state":Health::StalePolicy}));
    }
    let entries = CloudClient::new(config.clone()).background_status(&vault)?;
    if entries.is_empty() {
        return Ok(json!({"state":Health::Disabled}));
    }
    Ok(json!({"state":"enabled","partitions":entries}))
}

pub(crate) async fn run_worker() {
    // Avoid blocking the IPC listener on a key derivation or a database lock.
    // Drop the cancellation sender on shutdown, including while waiting on I/O.
    let mut tick = tokio::time::interval(TICK);
    let mut paused = false;
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        if !Vault::exists() {
            continue;
        }
        let (alive, mut shutdown) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::task::spawn_blocking(move || {
            if !Vault::background_due_check()? {
                return Ok::<_, CloudError>(());
            }
            tokio::runtime::Handle::current().block_on(async {
                tokio::select! {
                    biased;
                    _=&mut shutdown=>Ok(()),
                    result=cycle()=>result,
                }
            })
        });
        let result = task.await;
        drop(alive);
        let failed = !matches!(result, Ok(Ok(())));
        if failed && !paused {
            tracing::warn!("automatic sync paused. Check the local vault and sync status");
        }
        paused = failed;
    }
}
