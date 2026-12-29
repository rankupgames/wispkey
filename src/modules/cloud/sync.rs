//! Conditional, client-encrypted partition synchronization.
use super::*;
use crate::core::{SessionPin, cloud_sync::Snapshot, resolve_active_project};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use rusqlite::{OptionalExtension, params};
use serde_json::json;

#[cfg(feature = "experimental-sync")]
pub mod auto;
#[cfg(feature = "experimental-background-sync")]
pub mod background;
#[cfg(feature = "trusted-devices")]
pub(crate) mod devices;

#[derive(Clone, Copy)]
struct Transfer<'a> {
    guard: &'a dyn Fn() -> crate::core::Result<()>,
    #[cfg(feature = "experimental-background-sync")]
    automatic: Option<background::Automatic<'a>>,
}

impl<'a> Transfer<'a> {
    fn manual(guard: &'a dyn Fn() -> crate::core::Result<()>) -> Self {
        Self {
            guard,
            #[cfg(feature = "experimental-background-sync")]
            automatic: None,
        }
    }
    fn generation(self) -> Option<&'a str> {
        #[cfg(feature = "experimental-background-sync")]
        if let Some(automatic) = self.automatic {
            return Some(automatic.generation());
        }
        None
    }
    fn review(self, _snapshot: &Snapshot) -> CloudResult<()> {
        #[cfg(feature = "experimental-background-sync")]
        if self.automatic.is_some() {
            _snapshot
                .validate_background()
                .map_err(|_| invalid("policy_review_required"))?;
        }
        Ok(())
    }
    async fn confirm(self, _client: &CloudClient) -> CloudResult<()> {
        #[cfg(feature = "experimental-background-sync")]
        if let Some(a) = self.automatic {
            (self.guard)()?;
            a.confirm(_client, self.guard).await?;
        }
        (self.guard)()?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum PartitionRequest<'a> {
    Metadata(&'a str),
    Payload(&'a RemotePartition),
    Upload(&'a str, &'a PendingUpload),
}

impl CloudClient {
    async fn partition_request(
        &self,
        operation: PartitionRequest<'_>,
        transfer: Transfer<'_>,
    ) -> CloudResult<reqwest::Response> {
        (transfer.guard)()?;
        if let PartitionRequest::Upload(_, p) = operation
            && !p.body.eligible(transfer)
        {
            return Err(invalid("upload_authority_changed"));
        }
        #[cfg(feature = "experimental-background-sync")]
        if let Some(a) = transfer.automatic {
            return a.send(self, operation, transfer.guard).await;
        }
        let request = match operation {
            PartitionRequest::Metadata(id) => {
                self.request(reqwest::Method::GET, &format!("/api/v1/partitions/{id}"))?
            }
            PartitionRequest::Payload(r) => self
                .request(
                    reqwest::Method::GET,
                    &format!("/api/v1/partitions/{}/payload", r.id),
                )?
                .header(reqwest::header::IF_MATCH, format!("\"{}\"", r.revision)),
            PartitionRequest::Upload(id, pending) => {
                let put = self
                    .request(reqwest::Method::PUT, &format!("/api/v1/partitions/{id}"))?
                    .json(pending.body.upload());
                match &pending.expected_revision {
                    Some(revision) => {
                        put.header(reqwest::header::IF_MATCH, format!("\"{revision}\""))
                    }
                    None => put.header(reqwest::header::IF_NONE_MATCH, "*"),
                }
            }
        };
        (transfer.guard)()?;
        let interrupted = match operation {
            PartitionRequest::Upload(..) => "upload_interrupted; retry the same command",
            _ => "request_failed",
        };
        #[cfg(feature = "experimental-sync")]
        if let Some(device) = &self.device {
            return device.send(self, request, interrupted).await;
        }
        request
            .send()
            .await
            .map_err(|e| network_error(e, interrupted))
    }
}

const MAGIC: &[u8; 4] = b"WKCS";
const MAX_BYTES: usize = 6 * 1024 * 1024;
const SYNC_BUSY: &str = "sync_already_running";

#[derive(Clone, Copy)]
pub enum SyncMode {
    Push,
    Pull,
    Sync,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PartitionState {
    pub project: String,
    pub partition: String,
    pub remote_id: String,
    pub revision: Option<String>,
    pub local_hash: Option<String>,
    pub last_success: Option<String>,
    pub last_error: Option<String>,
    pub conflict_revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pending: Option<PendingUpload>,
    // An interrupted choice must retain the original encrypted recovery copy.
    #[serde(skip_serializing_if = "Option::is_none")]
    resolution_copy: Option<ResolutionCopy>,
}

#[derive(Clone, Serialize, Deserialize)]
struct ResolutionCopy {
    id: String,
    sha256: String,
}

impl PartitionState {
    /// A pending first upload needs a retry. An error alone never enables sync.
    pub(super) fn is_tracked(&self) -> bool {
        self.revision.is_some() || self.pending.is_some()
    }

    /// Only a complete manual acknowledgement can start a watcher or a new pair.
    #[cfg(feature = "experimental-sync")]
    fn acknowledged_revision(&self) -> Option<&str> {
        let revision = self.revision.as_deref()?;
        (valid_revision(revision)
            && self.pending.is_none()
            && self.conflict_revision.is_none()
            && BASE64
                .decode(self.local_hash.as_deref()?)
                .is_ok_and(|bytes| bytes.len() == 32)
            && chrono::DateTime::parse_from_rfc3339(self.last_success.as_deref()?).is_ok())
        .then_some(revision)
    }

    #[cfg(feature = "experimental-sync")]
    fn interrupted_choice(
        &self,
        keep: &str,
        expected: &str,
        current_hash: Option<&str>,
    ) -> CloudResult<Option<PathBuf>> {
        use std::io::Read;
        let Some(copy) = &self.resolution_copy else {
            return Ok(None);
        };
        let same_choice = match (&self.pending, keep) {
            (Some(upload), "local") => {
                upload.expected_revision.as_deref() == Some(expected)
                    && Some(upload.local_hash.as_str()) == current_hash
            }
            (None, "remote") => {
                self.revision.as_deref() == Some(expected)
                    && self.local_hash.as_deref() == current_hash
            }
            _ => false,
        };
        if !same_choice || self.conflict_revision.as_deref() != Some(expected) {
            return Ok(None);
        }
        let id = uuid::Uuid::parse_str(&copy.id).map_err(|_| invalid("invalid_sync_state"))?;
        let path = Vault::vault_dir().join(format!("cloud-recovery-{id}.wkcs"));
        let file =
            std::fs::symlink_metadata(&path).map_err(|_| invalid("recovery_file_unavailable"))?;
        if !file.is_file() || file.len() == 0 || file.len() > MAX_BYTES as u64 {
            return Err(invalid("invalid_recovery_file"));
        }
        let mut bytes = Vec::new();
        std::fs::File::open(&path)
            .and_then(|f| f.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes))
            .map_err(|_| invalid("recovery_file_unavailable"))?;
        if bytes.len() > MAX_BYTES || digest(&bytes) != copy.sha256 {
            return Err(invalid("invalid_recovery_file"));
        }
        Ok(Some(path))
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct PendingUpload {
    expected_revision: Option<String>,
    local_hash: String,
    body: PendingBody,
}

// Preserve the manual journal exactly. A private upload has a different
// required shape, so an older or manual-only reader cannot replay it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum PendingBody {
    Scheduled {
        owner_sync_v1: String,
        upload: Upload,
    },
    Manual(Upload),
}

impl PendingBody {
    fn new(transfer: Transfer<'_>, upload: Upload) -> Self {
        if let Some(generation) = transfer.generation() {
            Self::Scheduled {
                owner_sync_v1: generation.into(),
                upload,
            }
        } else {
            Self::Manual(upload)
        }
    }
    fn upload(&self) -> &Upload {
        match self {
            Self::Manual(u) | Self::Scheduled { upload: u, .. } => u,
        }
    }
    fn eligible(&self, transfer: Transfer<'_>) -> bool {
        match (self, transfer.generation()) {
            (Self::Scheduled { owner_sync_v1, .. }, Some(generation)) => {
                owner_sync_v1 == generation
            }
            (Self::Manual(_), None) => true,
            _ => false,
        }
    }
}

#[cfg(feature = "experimental-sync")]
impl PendingUpload {
    /// Authenticate a persisted upload before signing it as a paired device.
    /// New requests were just encrypted in this process and need no extra KDF.
    fn verify_retry(
        &self,
        vault: &Vault,
        state: &PartitionState,
        password: &str,
    ) -> CloudResult<()> {
        let rejected = || invalid("invalid_pending_upload");
        let PendingBody::Manual(body) = &self.body else {
            return Err(rejected());
        };
        if !self
            .expected_revision
            .as_deref()
            .is_some_and(valid_revision)
            || !body.encrypted_metadata.is_empty()
            || uuid::Uuid::parse_str(&body.mutation_id).is_err()
            || body.encrypted_payload_base64.len() > MAX_BYTES.div_ceil(3) * 4
        {
            return Err(rejected());
        }
        let bytes = BASE64
            .decode(&body.encrypted_payload_base64)
            .map_err(|_| rejected())?;
        if digest(&bytes) != body.content_hash {
            return Err(rejected());
        }
        let snapshot: Snapshot =
            crate::bundle::decrypt_payload_bytes(MAGIC, &bytes, password, MAX_BYTES as u64)
                .map_err(|_| rejected())?;
        snapshot.require_routine()?;
        if snapshot.project != state.project
            || snapshot.partition != state.partition
            || vault.cloud_snapshot_hash(&snapshot)? != self.local_hash
        {
            return Err(rejected());
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Upload {
    partition_name: String,
    encrypted_metadata: String,
    encrypted_payload_base64: String,
    content_hash: String,
    mutation_id: String,
}

#[test]
fn scheduled_journal_cannot_be_replayed_as_a_manual_upload() {
    let manual = json!({"partitionName":"personal","encryptedMetadata":"","encryptedPayloadBase64":"AQ==","contentHash":"test","mutationId":"test"});
    let guarded = json!({"owner_sync_v1":uuid::Uuid::new_v4().to_string(),"upload":manual});
    let transfer = Transfer::manual(&|| Ok(()));
    let parsed: PendingBody = serde_json::from_value(manual.clone()).unwrap();
    assert!(parsed.eligible(transfer));
    assert_eq!(serde_json::to_value(parsed).unwrap(), manual);
    let private: PendingBody = serde_json::from_value(guarded.clone()).unwrap();
    assert!(!private.eligible(transfer));
    assert!(serde_json::from_value::<Upload>(guarded.clone()).is_err());
    let mut mixed = manual;
    mixed
        .as_object_mut()
        .unwrap()
        .extend(guarded.as_object().unwrap().clone());
    assert!(serde_json::from_value::<PendingBody>(mixed).is_err());
}

#[derive(Deserialize)]
struct Envelope<T> {
    data: T,
}

#[derive(Clone, Deserialize)]
struct RemotePartition {
    id: String,
    revision: String,
    content_hash: Option<String>,
    size_bytes: usize,
    last_mutation_id: Option<String>,
}

fn digest(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn valid_revision(value: &str) -> bool {
    (value.len() == 32 || value.len() == 36)
        && value.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

fn invalid(code: &str) -> CloudError {
    CloudError::ApiError(code.to_owned())
}

impl CloudError {
    fn is_sync_conflict(&self) -> bool {
        matches!(self, Self::SyncConflict(_, _))
            || matches!(self, Self::ApiError(code) if matches!(code.as_str(), "peer_conflict" | "device_conflict"))
    }
}

fn network_error(error: reqwest::Error, interrupted: &str) -> CloudError {
    CloudError::Network(
        if error.is_timeout() {
            "request_timed_out"
        } else {
            interrupted
        }
        .into(),
    )
}

struct SyncLock {
    file: std::fs::File,
    _lifecycle_lease: std::fs::File,
}
impl SyncLock {
    fn acquire() -> CloudResult<Self> {
        let lifecycle = crate::core::shared_lifecycle_lease(&Vault::vault_dir())?;
        let path = Vault::vault_dir().join("cloud-sync.lock");
        secure_files::create_private(&path, b"")?;
        let metadata = std::fs::symlink_metadata(&path).map_err(|_| invalid("unsafe_sync_lock"))?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(invalid("unsafe_sync_lock"));
        }
        secure_files::harden_existing_file(&path)?;
        if secure_files::private_metadata_inspection_supported() {
            secure_files::inspect_private_file(&path).map_err(|_| invalid("unsafe_sync_lock"))?;
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|_| invalid("sync_lock_unavailable"))?;
        fs2::FileExt::try_lock_exclusive(&file).map_err(|_| invalid(SYNC_BUSY))?;
        Ok(Self {
            file,
            _lifecycle_lease: lifecycle,
        })
    }
}
impl Drop for SyncLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

fn check_cloud_session(start: &CloudConfig) -> crate::core::Result<()> {
    if !start.has_active_session() || load_config().ok().as_ref() != Some(start) {
        return Err(VaultError::AuthRejected(
            "Cloud sign-in changed or expired during sync",
        ));
    }
    Ok(())
}

fn local_scope<'a>(
    vault: &'a Vault,
    project: &'a str,
) -> CloudResult<impl Fn() -> crate::core::Result<SessionPin> + 'a> {
    let project_id = vault.get_project(project)?.id;
    Ok(move || {
        if resolve_active_project() != project || vault.get_project(project)?.id != project_id {
            return Err(VaultError::AuthRejected(
                "active project changed during sync",
            ));
        }
        vault.pin_loaded_session()
    })
}

// The database writer must come first. Hold both pins only through the local
// commit so a lock or logout can still interrupt an in-flight network request.
fn pin_sync_commit(
    vault: &Vault,
    guard: &dyn Fn() -> crate::core::Result<()>,
) -> crate::core::Result<(ConfigLock, SessionPin)> {
    let auth = ConfigLock::acquire()
        .map_err(|_| VaultError::AuthRejected("Cloud sign-in unavailable during sync"))?;
    guard()?;
    Ok((auth, vault.pin_loaded_session()?))
}

/// Restore an authenticated recovery snapshot locally, without claiming a sync
/// acknowledgement or requiring a live Cloud session.
pub fn recover_partition(
    vault: &Vault,
    path: &std::path::Path,
    password: &str,
) -> CloudResult<serde_json::Value> {
    let project = resolve_active_project();
    let guard = local_scope(vault, &project)?;
    guard()?;
    let _lock = SyncLock::acquire()?;
    let metadata = std::fs::metadata(path).map_err(|_| invalid("recovery_file_unavailable"))?;
    if !metadata.is_file() || metadata.len() > MAX_BYTES as u64 {
        return Err(invalid("invalid_recovery_file"));
    }
    let bytes = std::fs::read(path).map_err(|_| invalid("recovery_file_unavailable"))?;
    let snapshot: Snapshot =
        crate::bundle::decrypt_payload_bytes(MAGIC, &bytes, password, MAX_BYTES as u64)
            .map_err(|_| invalid("bundle_authentication_failed"))?;
    if snapshot.project != project {
        return Err(invalid("recovery_project_mismatch"));
    }
    // An uncertain upload must be reconciled before changing its source. Otherwise
    // the next sync could resend the older journaled snapshot after this recovery.
    let mut statement = vault
        .db()
        .prepare("SELECT value FROM vault_meta WHERE key LIKE 'cloud_sync_v1:%'")
        .map_err(|_| invalid("sync_state_unavailable"))?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|_| invalid("sync_state_unavailable"))?;
    for row in rows {
        let state: PartitionState =
            serde_json::from_str(&row.map_err(|_| invalid("sync_state_unavailable"))?)
                .map_err(|_| invalid("invalid_sync_state"))?;
        if state.project == snapshot.project
            && state.partition == snapshot.partition
            && state.pending.is_some()
        {
            return Err(invalid("pending_upload; reconcile it before recovery"));
        }
    }
    drop(statement);
    let current = vault.cloud_snapshot(&snapshot.project, &snapshot.partition)?;
    let hash = current
        .as_ref()
        .map(|snapshot| vault.cloud_snapshot_hash(snapshot))
        .transpose()?;
    let mut recovery_path = None;
    if let Some(current) = current {
        let bytes = crate::bundle::encrypted_payload_bytes(
            MAGIC,
            &current,
            password,
            (MAX_BYTES - 65) as u64,
        )
        .map_err(|_| invalid("recovery_encryption_failed"))?;
        let backup =
            Vault::vault_dir().join(format!("cloud-recovery-{}.wkcs", uuid::Uuid::new_v4()));
        let _pin = guard()?;
        if !secure_files::create_private(&backup, &bytes)? {
            return Err(invalid("recovery_file_exists"));
        }
        recovery_path = Some(backup.to_string_lossy().into_owned());
    }
    vault
        .cloud_apply_guarded(&snapshot, hash.as_deref(), None, &guard)
        .map_err(|_| invalid("atomic_recovery_failed; local partition unchanged"))?;
    Ok(
        json!({"ok":true,"project":snapshot.project,"partition":snapshot.partition,"recovery_path":recovery_path,"remote_modified":false}),
    )
}

impl CloudClient {
    /// Recheck the saved account and OAuth bindings against the Cloud API.
    pub async fn refresh_account(&mut self) -> CloudResult<()> {
        self.verified_account().await.map(|_| ())
    }

    /// Display name of the verified account. Never use it for authorization.
    pub(crate) async fn verified_username(&mut self) -> CloudResult<Option<String>> {
        let account = self.verified_account().await?;
        Ok(account["username"]
            .as_str()
            .filter(|name| {
                !name.trim().is_empty() && name.len() <= 256 && !name.chars().any(char::is_control)
            })
            .map(str::to_owned))
    }

    async fn verified_account(&mut self) -> CloudResult<serde_json::Value> {
        let response = self
            .request(reqwest::Method::GET, "/api/v1/billing/status")?
            .send()
            .await
            .map_err(|error| network_error(error, "account_verification_failed"))?;
        Self::check_response(&response)?;
        let mut envelope: serde_json::Value =
            serde_json::from_slice(&Self::response_bytes(response, 65536).await?)
                .map_err(|_| invalid("invalid_account_response"))?;
        if envelope["success"] != true {
            return Err(invalid("invalid_account_response"));
        }
        let account = envelope["data"].take();
        self.apply_verified_account(&account)?;
        Ok(account)
    }

    pub(super) fn apply_verified_account(&mut self, data: &serde_json::Value) -> CloudResult<()> {
        let id = data["clerkUserId"]
            .as_str()
            .filter(|id| !id.is_empty())
            .ok_or_else(|| invalid("invalid_account_response"))?;
        if let Some(session) = &self.config.oauth_session {
            let binding = &data["oauth"];
            if id != session.account_id
                || binding["issuer"].as_str() != Some(session.issuer.as_str())
                || binding["clientId"].as_str() != Some(session.client_id.as_str())
                || binding["resource"].as_str() != Some(session.resource.as_str())
                || binding["expiresAt"].as_i64() != Some(session.expires_at)
                || binding["issuedAt"].as_i64() != Some(session.issued_at)
                || binding["tokenFormat"].as_str() != Some("opaque")
            {
                return Err(invalid("cloud_account_binding_mismatch; log in again"));
            }
        }
        let claims = &data["sessionClaims"];
        if claims["sub"].as_str() != Some(id) || !claims["org_id"].is_null() {
            return Err(invalid("cloud_account_binding_mismatch; log in again"));
        }
        let metadata = &claims["public_metadata"];
        let plans = [claims["plan"].as_str(), metadata["plan"].as_str()];
        let has_feature = [claims, metadata].iter().any(|value| {
            value["features"]
                .as_array()
                .is_some_and(|items| items.iter().any(|item| item == "cloud_sync"))
        });
        self.config.tier = if plans.contains(&Some("enterprise")) {
            CloudTier::Enterprise
        } else if plans.contains(&Some("cloud")) || has_feature {
            CloudTier::Cloud
        } else {
            CloudTier::Personal
        };
        self.config.user_id = Some(id.to_owned());
        Ok(())
    }
    fn base_url(&self) -> CloudResult<String> {
        let url =
            reqwest::Url::parse(&self.config.api_url).map_err(|_| invalid("invalid_api_url"))?;
        let loopback = url
            .host_str()
            .and_then(|host| {
                host.trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .ok()
            })
            .is_some_and(|ip| ip.is_loopback());
        if !(url.scheme() == "https" || url.scheme() == "http" && loopback)
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(invalid(
                "API requires HTTPS or literal loopback HTTP without userinfo, query or fragment",
            ));
        }
        Ok(url.as_str().trim_end_matches('/').to_owned())
    }

    fn scope_prefix(&self) -> CloudResult<String> {
        let account = self
            .config
            .user_id
            .as_deref()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| invalid("missing_account_identity; log in again"))?;
        Ok(format!(
            "cloud_sync_v1:{}:",
            digest(format!("{}\0{}", self.base_url()?, account).as_bytes())
        ))
    }

    fn remote_partition_id(&self, project: &str, partition: &str) -> CloudResult<String> {
        let scope = self.scope_prefix()?;
        Ok(digest(
            format!("wispkey-partition-v1\0{scope}\0{project}\0{partition}").as_bytes(),
        ))
    }

    fn state_key(&self, id: &str) -> CloudResult<String> {
        Ok(format!("{}{id}", self.scope_prefix()?))
    }

    fn decode_state(&self, key: &str, value: &str) -> CloudResult<PartitionState> {
        let state: PartitionState =
            serde_json::from_str(value).map_err(|_| invalid("invalid_sync_state"))?;
        if state.remote_id != self.remote_partition_id(&state.project, &state.partition)?
            || key != self.state_key(&state.remote_id)?
            || state
                .pending
                .as_ref()
                .is_some_and(|p| p.body.upload().partition_name != state.partition)
        {
            return Err(invalid("invalid_sync_state"));
        }
        Ok(state)
    }

    pub fn partition_states(&self, vault: &Vault) -> CloudResult<Vec<PartitionState>> {
        let prefix = self.scope_prefix()?;
        let mut statement = vault
            .db()
            .prepare("SELECT key,value FROM vault_meta WHERE key GLOB ?1 ORDER BY key")
            .map_err(|_| invalid("sync_state_unavailable"))?;
        let rows = statement
            .query_map([format!("{prefix}*")], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|_| invalid("sync_state_unavailable"))?;
        rows.map(|row| {
            let (key, value) = row.map_err(|_| invalid("sync_state_unavailable"))?;
            self.decode_state(&key, &value)
        })
        .collect()
    }

    fn load_state(
        &self,
        vault: &Vault,
        project: &str,
        partition: &str,
    ) -> CloudResult<PartitionState> {
        let id = self.remote_partition_id(project, partition)?;
        let key = self.state_key(&id)?;
        let value: Option<String> = vault
            .db()
            .query_row("SELECT value FROM vault_meta WHERE key=?1", [&key], |row| {
                row.get(0)
            })
            .optional()
            .map_err(|_| invalid("sync_state_unavailable"))?;
        match value {
            Some(value) => self.decode_state(&key, &value),
            None => Ok(PartitionState {
                project: project.to_owned(),
                partition: partition.to_owned(),
                remote_id: id,
                revision: None,
                local_hash: None,
                last_success: None,
                last_error: None,
                conflict_revision: None,
                pending: None,
                resolution_copy: None,
            }),
        }
    }

    #[cfg(feature = "experimental-sync")]
    pub(super) fn watch_has_acknowledgement(
        &self,
        vault: &Vault,
        project: &str,
        partition: &str,
    ) -> CloudResult<bool> {
        Ok(self
            .load_state(vault, project, partition)?
            .acknowledged_revision()
            .is_some())
    }

    fn save_state(
        &self,
        vault: &Vault,
        state: &PartitionState,
        guard: &dyn Fn() -> crate::core::Result<()>,
    ) -> CloudResult<()> {
        let value = serde_json::to_string(state).map_err(|_| invalid("invalid_sync_state"))?;
        let tx = rusqlite::Transaction::new_unchecked(
            vault.db(),
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(VaultError::from)?;
        tx.execute("INSERT INTO vault_meta(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![self.state_key(&state.remote_id)?, value]).map_err(|_| invalid("sync_state_write_failed"))?;
        let _pins = pin_sync_commit(vault, guard)?;
        tx.commit().map_err(VaultError::from)?;
        Ok(())
    }

    fn request(&self, method: reqwest::Method, path: &str) -> CloudResult<reqwest::RequestBuilder> {
        self.ensure_authenticated()?;
        Ok(self
            .http_client
            .request(method, format!("{}{path}", self.base_url()?))
            .bearer_auth(
                self.config
                    .clerk_session_token
                    .as_deref()
                    .unwrap_or_default(),
            ))
    }

    pub(super) async fn response_bytes(
        mut response: reqwest::Response,
        max: usize,
    ) -> CloudResult<Vec<u8>> {
        if response
            .content_length()
            .is_some_and(|size| size > max as u64)
        {
            return Err(invalid("response_too_large"));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| network_error(error, "response_interrupted"))?
        {
            if bytes.len().saturating_add(chunk.len()) > max {
                return Err(invalid("response_too_large"));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }

    fn check_response(response: &reqwest::Response) -> CloudResult<()> {
        match response.status().as_u16() {
            200 | 201 => Ok(()),
            401 => Err(CloudError::NotAuthenticated),
            403 => Err(CloudError::TierLimit(
                "remote plan or permission denied".into(),
            )),
            408 => Err(CloudError::Network("request_timed_out".into())),
            409 | 412 => Err(invalid("revision_conflict")),
            428 => Err(invalid("backend_missing_revision_contract")),
            429 => Err(invalid("rate_limited")),
            500 | 502 | 503 | 504 => Err(CloudError::Network("service_unavailable".into())),
            _ => Err(invalid("remote_request_failed")),
        }
    }

    async fn remote(
        &self,
        id: &str,
        transfer: Transfer<'_>,
    ) -> CloudResult<Option<RemotePartition>> {
        let response = self
            .partition_request(PartitionRequest::Metadata(id), transfer)
            .await?;
        if response.status() == 404 {
            return Ok(None);
        }
        Self::check_response(&response)?;
        let remote: Envelope<RemotePartition> =
            serde_json::from_slice(&Self::response_bytes(response, 32768).await?)
                .map_err(|_| invalid("invalid_remote_metadata"))?;
        if remote.data.id != id
            || !valid_revision(&remote.data.revision)
            || remote.data.size_bytes > MAX_BYTES
        {
            return Err(invalid("invalid_remote_metadata"));
        }
        Ok(Some(remote.data))
    }

    async fn download(
        &self,
        remote: &RemotePartition,
        password: &str,
        project: &str,
        partition: &str,
        transfer: Transfer<'_>,
    ) -> CloudResult<(Snapshot, Vec<u8>)> {
        let guard = transfer.guard;
        guard()?;
        let bytes = self.fetch_ciphertext(remote, transfer).await?;
        guard()?;
        let snapshot: Snapshot =
            crate::bundle::decrypt_payload_bytes(MAGIC, &bytes, password, MAX_BYTES as u64)
                .map_err(|_| invalid("bundle_authentication_failed"))?;
        if !matches!(snapshot.version, 1..=4)
            || snapshot.project != project
            || snapshot.partition != partition
        {
            return Err(invalid("bundle_scope_mismatch"));
        }
        #[cfg(feature = "experimental-sync")]
        if self.device.is_some() {
            snapshot.require_routine()?;
            // The fetch, KDF and decryption can outlive a revocation. Re-read
            // the guarded head before making this snapshot eligible for commit.
            guard()?;
            let current = self
                .remote(&remote.id, transfer)
                .await?
                .ok_or_else(|| invalid("remote_partition_missing"))?;
            if current.revision != remote.revision || current.content_hash != remote.content_hash {
                return Err(invalid("revision_conflict"));
            }
            guard()?;
        }
        Ok((snapshot, bytes))
    }

    /// Conditional payload fetch bound to the metadata revision, hash and size.
    async fn fetch_ciphertext(
        &self,
        remote: &RemotePartition,
        transfer: Transfer<'_>,
    ) -> CloudResult<Vec<u8>> {
        let response = self
            .partition_request(PartitionRequest::Payload(remote), transfer)
            .await?;
        Self::check_response(&response)?;
        if response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|value| value.to_str().ok())
            != Some(format!("\"{}\"", remote.revision).as_str())
        {
            return Err(invalid("invalid_remote_revision"));
        }
        let bytes = Self::response_bytes(response, MAX_BYTES).await?;
        if remote.content_hash.as_deref() != Some(digest(&bytes).as_str())
            || bytes.len() != remote.size_bytes
        {
            return Err(invalid("ciphertext_hash_mismatch"));
        }
        Ok(bytes)
    }

    /// Saves one verified encrypted snapshot without a vault, key or decryption.
    /// The destination must be new; an existing file is never replaced.
    pub async fn download_ciphertext(
        &mut self,
        project: &str,
        partition: &str,
        expected_revision: Option<&str>,
        destination: &std::path::Path,
    ) -> CloudResult<serde_json::Value> {
        // Verification updates the in-memory tier. Compare with the original
        // saved sign-in, even when no local vault is open.
        let start = self.config.clone();
        self.refresh_account().await?;
        check_cloud_session(&start)?;
        self.check_tier_limit("pull")?;
        let id = self.remote_partition_id(project, partition)?;
        let guard = || check_cloud_session(&start);
        let transfer = Transfer::manual(&guard);
        let remote = self
            .remote(&id, transfer)
            .await?
            .ok_or_else(|| invalid("remote_partition_missing"))?;
        if expected_revision.is_some_and(|revision| revision != remote.revision) {
            return Err(invalid("revision_mismatch"));
        }
        check_cloud_session(&start)?;
        let bytes = self.fetch_ciphertext(&remote, transfer).await?;
        crate::bundle::validate_encrypted_payload_frame(MAGIC, &bytes, MAX_BYTES as u64)
            .map_err(|_| invalid("invalid_ciphertext_frame"))?;
        let _auth = ConfigLock::acquire()?;
        check_cloud_session(&start)?;
        if !crate::secure_files::publish_private(destination, &bytes)? {
            return Err(invalid("download_destination_exists"));
        }
        Ok(json!({
            "ok": true,
            "project": project,
            "partition": partition,
            "remote_revision": remote.revision,
            "content_hash": remote.content_hash,
            "size_bytes": bytes.len(),
            "path": destination.display().to_string(),
            "decrypted": false,
            "applied": false,
        }))
    }

    async fn send_pending(
        &self,
        vault: &Vault,
        state: &mut PartitionState,
        transfer: Transfer<'_>,
        explicit_resolution: bool,
    ) -> CloudResult<()> {
        let pending = state
            .pending
            .as_ref()
            .ok_or_else(|| invalid("missing_pending_upload"))?;
        // A saved request can predate a local revocation, deletion or stricter
        // access ring. Only retry unchanged content. Otherwise recover a lost
        // receipt from authenticated metadata without resending the old bytes.
        let current_hash = vault
            .cloud_snapshot(&state.project, &state.partition)?
            .as_ref()
            .map(|snapshot| vault.cloud_snapshot_hash(snapshot))
            .transpose()?;
        // A background poll may recover a lost conflict receipt. Only the
        // owner's explicit choice may repeat a write that resolves a conflict.
        let may_send = current_hash.as_ref() == Some(&pending.local_hash)
            && (state.resolution_copy.is_none() || explicit_resolution);
        (transfer.guard)()?;
        let (receipt, mismatch) = if may_send {
            let response = self
                .partition_request(
                    PartitionRequest::Upload(&state.remote_id, pending),
                    transfer,
                )
                .await?;
            Self::check_response(&response)?;
            let receipt: Envelope<RemotePartition> =
                serde_json::from_slice(&Self::response_bytes(response, 32768).await?)
                    .map_err(|_| invalid("invalid_upload_receipt"))?;
            (receipt.data, "invalid_upload_receipt")
        } else {
            let receipt = self
                .remote(&state.remote_id, transfer)
                .await?
                .ok_or_else(|| invalid("revision_conflict"))?;
            (receipt, "revision_conflict")
        };
        self.acknowledge_upload(vault, state, receipt, transfer, mismatch)
            .await
    }

    async fn acknowledge_upload(
        &self,
        vault: &Vault,
        state: &mut PartitionState,
        receipt: RemotePartition,
        transfer: Transfer<'_>,
        mismatch: &'static str,
    ) -> CloudResult<()> {
        let pending = state
            .pending
            .as_ref()
            .ok_or_else(|| invalid("missing_pending_upload"))?;
        let body = pending.body.upload();
        if receipt.id != state.remote_id
            || receipt.content_hash.as_deref() != Some(&body.content_hash)
            || receipt.last_mutation_id.as_deref() != Some(&body.mutation_id)
            || !valid_revision(&receipt.revision)
        {
            return Err(invalid(mismatch));
        }
        transfer.confirm(self).await?;
        // Leave the original pending mutation intact until the receipt commits.
        let confirmed = PartitionState {
            project: state.project.clone(),
            partition: state.partition.clone(),
            remote_id: state.remote_id.clone(),
            local_hash: Some(pending.local_hash.clone()),
            revision: Some(receipt.revision),
            pending: None,
            resolution_copy: None,
            last_error: None,
            conflict_revision: None,
            last_success: Some(chrono::Utc::now().to_rfc3339()),
        };
        self.save_state(vault, &confirmed, transfer.guard)?;
        *state = confirmed;
        Ok(())
    }

    pub(super) fn manual_sync_guard<'a>(
        &'a self,
        vault: &'a Vault,
        project: &'a str,
    ) -> CloudResult<impl Fn() -> crate::core::Result<()> + 'a> {
        self.ensure_authenticated()?;
        let local = local_scope(vault, project)?;
        Ok(move || {
            local()?;
            check_cloud_session(&self.config)
        })
    }

    pub async fn synchronize_partition(
        &self,
        vault: &Vault,
        partition: &str,
        password: &str,
        mode: SyncMode,
        resolution: Option<(&str, &str)>,
    ) -> CloudResult<SyncManifest> {
        let project = resolve_active_project();
        #[cfg(feature = "experimental-sync")]
        if let Some(choice) = resolution
            && vault.cloud_sync_paired(&project, partition)?
        {
            return auto::resolve(vault, &project, partition, choice, password).await;
        }
        let guard = self.manual_sync_guard(vault, &project)?;
        self.synchronize_scoped(
            vault, &project, partition, password, mode, resolution, &guard,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn synchronize_scoped(
        &self,
        vault: &Vault,
        project: &str,
        partition: &str,
        password: &str,
        mode: SyncMode,
        resolution: Option<(&str, &str)>,
        guard: &dyn Fn() -> crate::core::Result<()>,
    ) -> CloudResult<SyncManifest> {
        self.synchronize_checked(
            vault,
            project,
            partition,
            password,
            mode,
            resolution,
            Transfer::manual(guard),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn synchronize_checked(
        &self,
        vault: &Vault,
        project: &str,
        partition: &str,
        password: &str,
        mode: SyncMode,
        resolution: Option<(&str, &str)>,
        transfer: Transfer<'_>,
    ) -> CloudResult<SyncManifest> {
        let guard = transfer.guard;
        guard()?;
        self.ensure_authenticated()?;
        self.check_tier_limit("sync")?;
        if password.chars().count() < 12 {
            return Err(invalid(
                "sync passphrase must contain at least 12 characters",
            ));
        }
        let _lock = SyncLock::acquire()?;
        #[cfg(feature = "experimental-sync")]
        let automatic = self.device.is_some();
        #[cfg(not(feature = "experimental-sync"))]
        let automatic = false;
        if !automatic && vault.cloud_sync_paired(project, partition)? {
            return Err(invalid("paired_partition_requires_automatic_sync"));
        }
        let mut state = self.load_state(vault, project, partition)?;
        #[cfg(feature = "experimental-background-sync")]
        if transfer.automatic.is_some()
            && (state.conflict_revision.is_some() || state.revision.is_none())
        {
            return Err(CloudError::SyncConflict(
                partition.into(),
                "manual reconciliation required".into(),
            ));
        }
        // Keep the network/import state machine off the CLI's bounded native
        // stack (Windows debug builds otherwise overflow even on other commands).
        let result =
            Box::pin(self.sync_locked(vault, &mut state, password, mode, resolution, transfer))
                .await;
        let result = match result {
            Err(CloudError::ApiError(code)) if code == "revision_conflict" => {
                // The legacy list intentionally omits device-protected heads.
                // Obtain the actual revision for an explicit conflict choice.
                state.conflict_revision = if automatic && guard().is_ok() {
                    self.remote(&state.remote_id, transfer)
                        .await?
                        .map(|r| r.revision)
                } else {
                    Some("refresh_required".into())
                };
                Err(CloudError::SyncConflict(
                    partition.to_owned(),
                    "remote revision changed during transfer; inspect status again".into(),
                ))
            }
            other => other,
        };
        // Keep the original failure. A changed session cannot update its old journal.
        if let Err(error) = &result
            && guard().is_ok()
        {
            // Fixed category only: never persist provider errors, URLs or payloads.
            state.last_error = Some(
                match error {
                    CloudError::NotAuthenticated => "authentication_expired",
                    CloudError::TierLimit(_) => "permission_denied",
                    CloudError::Network(code) if code == "request_timed_out" => "request_timed_out",
                    CloudError::Network(code) if code == "service_unavailable" => {
                        "service_unavailable"
                    }
                    CloudError::Network(_) => "network_interrupted",
                    CloudError::ApiError(code) if code == "rate_limited" => "rate_limited",
                    CloudError::ApiError(code)
                        if matches!(
                            code.as_str(),
                            "backend_missing_revision_contract"
                                | "remote_request_failed"
                                | "invalid_remote_metadata"
                                | "invalid_upload_receipt"
                        ) =>
                    {
                        "protocol_rejected"
                    }
                    error if error.is_sync_conflict() => "conflict",
                    _ => "sync_failed",
                }
                .into(),
            );
            self.save_state(vault, &state, guard)?;
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn sync_locked(
        &self,
        vault: &Vault,
        state: &mut PartitionState,
        password: &str,
        mode: SyncMode,
        resolution: Option<(&str, &str)>,
        transfer: Transfer<'_>,
    ) -> CloudResult<SyncManifest> {
        let guard = transfer.guard;
        guard()?;
        let local = vault.cloud_snapshot(&state.project, &state.partition)?;
        if let Some(snapshot) = &local {
            transfer.review(snapshot)?;
        }
        #[cfg(feature = "experimental-sync")]
        if self.device.is_some() {
            local
                .as_ref()
                .ok_or_else(|| invalid("local_partition_missing"))?
                .require_routine()?;
        }
        let local_hash = local
            .as_ref()
            .map(|value| vault.cloud_snapshot_hash(value))
            .transpose()?;
        let mut outcome = "unchanged";
        let mut recovery_path = None;
        #[cfg(feature = "experimental-sync")]
        let mut resolution_copy = None;
        if let Some(pending) = state.pending.as_ref()
            && resolution.is_none()
        {
            if !pending.body.eligible(transfer) {
                return Err(invalid(
                    "pending upload belongs to a different sync approval. Reconcile the original request or resolve the observed revision explicitly",
                ));
            }
            #[cfg(feature = "experimental-sync")]
            if self.device.is_some() && local_hash.as_ref() == Some(&pending.local_hash) {
                pending.verify_retry(vault, state, password)?;
            }
            #[cfg(feature = "experimental-background-sync")]
            if transfer.automatic.is_some() {
                self.reconcile_automatic(vault, state, password, local_hash.as_deref(), transfer)
                    .await?;
            }
            if state.pending.is_some() {
                self.send_pending(vault, state, transfer, false).await?;
            }
            outcome = "uploaded";
        } else {
            guard()?;
            let remote = self.remote(&state.remote_id, transfer).await?;
            guard()?;
            if state.revision.is_none()
                && self.config.tier == CloudTier::Cloud
                && self
                    .partition_states(vault)?
                    .iter()
                    .filter(|state| state.revision.is_some())
                    .count()
                    >= 10
            {
                return Err(CloudError::TierLimit("Cloud tier tracks at most 10 partitions; existing partitions can still synchronize".into()));
            }

            let revision = remote.as_ref().map(|remote| remote.revision.as_str());
            let local_changed = local_hash != state.local_hash;
            let remote_changed = revision != state.revision.as_deref();
            let fresh_empty = state.revision.is_none()
                && local.as_ref().is_none_or(|value| {
                    value.credentials.is_empty() && value.signup_profiles.is_none()
                });
            let mut action = match mode {
                SyncMode::Push => "push",
                SyncMode::Pull => "pull",
                SyncMode::Sync => {
                    if remote_changed {
                        "pull"
                    } else {
                        "push"
                    }
                }
            };
            let mut acknowledged = false;
            let conflict = if action == "push" {
                remote_changed
            } else {
                local_changed && !fresh_empty
            };
            if let Some((keep, expected)) = resolution {
                if expected != revision.unwrap_or("absent") || !["local", "remote"].contains(&keep)
                {
                    return Err(invalid("resolution_revision_changed; inspect status again"));
                }
                action = if keep == "local" { "push" } else { "pull" };
                #[cfg(feature = "experimental-sync")]
                if self.device.is_some()
                    && let Some(path) =
                        state.interrupted_choice(keep, expected, local_hash.as_deref())?
                {
                    recovery_path = Some(path.to_string_lossy().into_owned());
                    // The remote choice already committed locally. Retry only
                    // the authenticated confirmation for the pinned revision.
                    acknowledged = keep == "remote";
                }
                let recovery = if keep == "local" {
                    if let Some(remote) = &remote {
                        let (_prior, bytes) = self
                            .download(remote, password, &state.project, &state.partition, transfer)
                            .await?;
                        #[cfg(feature = "experimental-sync")]
                        if self.device.is_some() {
                            local
                                .as_ref()
                                .ok_or_else(|| invalid("local_partition_missing"))?
                                .preserve_authority(&_prior)?;
                        }
                        Some(bytes)
                    } else {
                        None
                    }
                } else if acknowledged {
                    None
                } else {
                    local
                        .as_ref()
                        .map(|value| {
                            crate::bundle::encrypted_payload_bytes(
                                MAGIC,
                                value,
                                password,
                                (MAX_BYTES - 65) as u64,
                            )
                        })
                        .transpose()
                        .map_err(|_| invalid("recovery_encryption_failed"))?
                };
                if let Some(bytes) = recovery
                    && recovery_path.is_none()
                {
                    let _pins = pin_sync_commit(vault, guard)?;
                    let id = uuid::Uuid::new_v4();
                    let path = Vault::vault_dir().join(format!("cloud-recovery-{id}.wkcs"));
                    if !secure_files::create_private(&path, &bytes)? {
                        return Err(invalid("recovery_file_exists"));
                    }
                    #[cfg(feature = "experimental-sync")]
                    if self.device.is_some() {
                        resolution_copy = Some(ResolutionCopy {
                            id: id.to_string(),
                            sha256: digest(&bytes),
                        });
                    }
                    recovery_path = Some(path.to_string_lossy().into_owned());
                }
                #[cfg(feature = "experimental-sync")]
                if self.device.is_some() && keep == "local" && resolution_copy.is_none() {
                    // A fresh owner choice and the checks above authorize this
                    // retry. Never mint a second mutation for the same choice.
                    state
                        .pending
                        .as_ref()
                        .ok_or_else(|| invalid("missing_pending_upload"))?
                        .verify_retry(vault, state, password)?;
                    self.send_pending(vault, state, transfer, true).await?;
                    outcome = "uploaded";
                    acknowledged = true;
                }
                // A failed explicit resolution must not erase an uncertain prior upload.
            } else if conflict {
                // Bidirectional sync may see both sides changed only by a
                // serialization upgrade. Verify the remote snapshot in-process
                // and acknowledge it only when it equals the local partition.
                if matches!(mode, SyncMode::Sync)
                    && state.revision.is_some()
                    && self
                        .acknowledge_equivalent(
                            vault,
                            state,
                            remote.as_ref(),
                            local_hash.as_deref(),
                            password,
                            transfer,
                        )
                        .await
                {
                    acknowledged = true;
                } else {
                    guard()?;
                    state.conflict_revision = Some(revision.unwrap_or("absent").to_owned());
                    return Err(CloudError::SyncConflict(
                        state.partition.clone(),
                        "inspect cloud status --remote; resolve explicitly with the observed revision"
                            .into(),
                    ));
                }
            }
            if !acknowledged && action == "push" {
                let local = local
                    .as_ref()
                    .ok_or_else(|| invalid("local_partition_missing"))?;
                if local_changed || remote.is_none() || resolution.is_some() {
                    #[cfg(feature = "experimental-sync")]
                    if self.device.is_some() && resolution.is_none() {
                        let prior = remote
                            .as_ref()
                            .ok_or_else(|| invalid("remote_partition_missing"))?;
                        let (snapshot, _) = self
                            .download(prior, password, &state.project, &state.partition, transfer)
                            .await?;
                        local.preserve_authority(&snapshot)?;
                    }
                    let bytes = crate::bundle::encrypted_payload_bytes(
                        MAGIC,
                        local,
                        password,
                        (MAX_BYTES - 65) as u64,
                    )
                    .map_err(|_| invalid("bundle_encryption_failed"))?;
                    let pending = PendingUpload {
                        expected_revision: revision.map(str::to_owned),
                        local_hash: local_hash
                            .clone()
                            .ok_or_else(|| invalid("local_partition_missing"))?,
                        body: PendingBody::new(
                            transfer,
                            Upload {
                                partition_name: state.partition.clone(),
                                encrypted_metadata: String::new(),
                                encrypted_payload_base64: BASE64.encode(&bytes),
                                content_hash: digest(&bytes),
                                mutation_id: uuid::Uuid::new_v4().to_string(),
                            },
                        ),
                    };
                    guard()?;
                    state.pending = Some(pending);
                    #[cfg(feature = "experimental-sync")]
                    if self.device.is_some() {
                        state.resolution_copy = resolution_copy;
                        state.conflict_revision = resolution.map(|(_, r)| r.to_owned());
                    }
                    self.save_state(vault, state, guard)?;
                    self.send_pending(vault, state, transfer, resolution.is_some())
                        .await?;
                    outcome = "uploaded";
                }
            } else if !acknowledged {
                let remote = remote.ok_or_else(|| invalid("remote_partition_missing"))?;
                if remote_changed || resolution.is_some() || state.last_success.is_none() {
                    let (snapshot, _) = self
                        .download(
                            &remote,
                            password,
                            &state.project,
                            &state.partition,
                            transfer,
                        )
                        .await?;
                    transfer.review(&snapshot)?;
                    transfer.confirm(self).await?;
                    let mut committed = state.clone();
                    committed.revision = Some(remote.revision);
                    committed.last_success = Some(chrono::Utc::now().to_rfc3339());
                    committed.last_error = None;
                    committed.conflict_revision = None;
                    committed.resolution_copy = None;
                    #[cfg(feature = "experimental-sync")]
                    if self.device.is_some() {
                        committed.resolution_copy = resolution_copy;
                        committed.conflict_revision = resolution.map(|(_, r)| r.to_owned());
                    }
                    committed.pending = None;
                    let hash = vault
                        .cloud_apply_guarded(
                            &snapshot,
                            local_hash.as_deref(),
                            Some((
                                &self.state_key(&state.remote_id)?,
                                serde_json::to_value(&committed)
                                    .map_err(|_| invalid("invalid_sync_state"))?,
                            )),
                            &|| pin_sync_commit(vault, guard),
                        )
                        .map_err(|error| match error {
                            VaultError::WatchDurationElapsed => CloudError::Vault(error),
                            _ => invalid("atomic_import_failed; local partition unchanged"),
                        })?;
                    committed.local_hash = Some(hash);
                    *state = committed;
                    outcome = "downloaded";
                }
            }
            #[cfg(feature = "experimental-sync")]
            if self.device.is_some()
                && let Some(("remote", expected)) = resolution
            {
                // Keep the local conflict visible across a lost request, a
                // process restart or a lost response after the atomic import.
                guard()?;
                self.control("resolve", Some(expected)).await?;
                state.conflict_revision = None;
                state.resolution_copy = None;
                state.last_error = None;
                self.save_state(vault, state, guard)?;
            }
        }
        guard()?;
        let current = vault.cloud_snapshot(&state.project, &state.partition)?;
        if outcome == "unchanged"
            && (state.last_error.is_some() || state.conflict_revision.is_some())
        {
            state.last_error = None;
            state.conflict_revision = None;
            state.resolution_copy = None;
            self.save_state(vault, state, guard)?;
        }
        let current_hash = current
            .as_ref()
            .map(|value| vault.cloud_snapshot_hash(value))
            .transpose()?;
        Ok(SyncManifest {
            partition_id: state.remote_id.clone(),
            partition_name: state.partition.clone(),
            last_synced_at: state.last_success.clone().unwrap_or_default(),
            local_hash: state.local_hash.clone().unwrap_or_default(),
            remote_hash: state.revision.clone(),
            sync_direction: match mode {
                SyncMode::Push => SyncDirection::Push,
                SyncMode::Pull => SyncDirection::Pull,
                SyncMode::Sync => SyncDirection::Bidirectional,
            },
            project: state.project.clone(),
            remote_revision: state.revision.clone(),
            outcome: outcome.into(),
            local_changes_pending: current_hash != state.local_hash,
            recovery_path,
        })
    }

    /// True only after the authenticated remote snapshot hashes equal to the
    /// local partition and the journal advanced under a local recheck. Any
    /// error or difference leaves the state untouched for conflict handling.
    async fn acknowledge_equivalent(
        &self,
        vault: &Vault,
        state: &mut PartitionState,
        remote: Option<&RemotePartition>,
        local_hash: Option<&str>,
        password: &str,
        transfer: Transfer<'_>,
    ) -> bool {
        let guard = transfer.guard;
        let (Some(remote), Some(local_hash)) = (remote, local_hash) else {
            return false;
        };
        let attempt = async {
            let (snapshot, _) = self
                .download(remote, password, &state.project, &state.partition, transfer)
                .await?;
            transfer.review(&snapshot)?;
            transfer.confirm(self).await?;
            if vault.cloud_snapshot_hash(&snapshot)? != local_hash {
                return Ok(None);
            }
            let mut committed = state.clone();
            committed.revision = Some(remote.revision.clone());
            committed.local_hash = Some(local_hash.to_owned());
            committed.last_success = Some(chrono::Utc::now().to_rfc3339());
            committed.last_error = None;
            committed.conflict_revision = None;
            committed.resolution_copy = None;
            committed.pending = None;
            vault.cloud_acknowledge_guarded(
                &state.project,
                &state.partition,
                local_hash,
                &self.state_key(&state.remote_id)?,
                serde_json::to_value(&committed).map_err(|_| invalid("invalid_sync_state"))?,
                &|| pin_sync_commit(vault, guard),
            )?;
            Ok::<_, CloudError>(Some(committed))
        };
        match attempt.await {
            Ok(Some(committed)) => {
                *state = committed;
                true
            }
            _ => false,
        }
    }

    pub async fn sync_status(&self, vault: &Vault, remote: bool) -> CloudResult<serde_json::Value> {
        let remote_rows = if remote {
            let response = self
                .request(reqwest::Method::GET, "/api/v1/partitions")?
                .send()
                .await
                .map_err(|error| network_error(error, "request_failed"))?;
            Self::check_response(&response)?;
            let rows: Envelope<Vec<RemotePartition>> =
                serde_json::from_slice(&Self::response_bytes(response, 1024 * 1024).await?)
                    .map_err(|_| invalid("invalid_remote_metadata"))?;
            rows.data
        } else {
            Vec::new()
        };
        let mut tracked = 0;
        let mut partitions = Vec::new();
        // Keep diagnostics for failed first transfers visible even when sync skips them.
        for state in self.partition_states(vault)? {
            tracked += usize::from(state.is_tracked());
            let local_changed = if vault.is_unlocked() {
                let local = vault.cloud_snapshot(&state.project, &state.partition)?;
                let hash = local
                    .as_ref()
                    .map(|value| vault.cloud_snapshot_hash(value))
                    .transpose()?;
                Some(hash != state.local_hash)
            } else {
                None
            };
            let paired = vault.cloud_sync_paired(&state.project, &state.partition)?;
            let compare_remote = remote && !paired;
            let remote_revision = if compare_remote {
                remote_rows
                    .iter()
                    .find(|row| row.id == state.remote_id)
                    .map(|row| row.revision.clone())
            } else {
                state.revision.clone()
            };
            let remote_changed = remote_revision != state.revision;
            partitions.push(json!({"project":state.project,"partition":state.partition,"last_success":state.last_success,
                "last_error":state.last_error,"local_changes_pending":local_changed,"remote_changes_pending":if compare_remote { Some(remote_changed) } else { None },
                "upload_pending":state.pending.is_some(),"conflict":state.conflict_revision.is_some() || local_changed == Some(true) && remote_changed,
                "remote_revision":if paired { None } else { Some(remote_revision.unwrap_or_else(|| "absent".into())) },
                "acknowledged_revision":state.revision}));
            if paired && let Some(row) = partitions.last_mut() {
                row["device_paired"] = json!(true);
                row["remote_verified"] = json!(false);
                row["conflict_revision"] = json!(state.conflict_revision);
            }
        }
        Ok(
            json!({"authenticated": self.ensure_authenticated().is_ok(),"source":if remote { "remote" } else { "local" },
            "remote_verified":remote,"sync_available":true,"tracked_partitions":tracked,"partitions":partitions}),
        )
    }
}
