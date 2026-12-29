//! One explicitly selected partition on two manually paired owner vaults.
use super::*;
use crate::cloud::coordinator::{Admission, Binding, Checkpoint, Coordinator, Reconciliation};
use crate::core::CloudRelaySealKey;
use chrono::Utc;
use ring::rand::{SecureRandom, SystemRandom};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

mod device;
mod runner;
pub(crate) use device::Device;
pub(super) use runner::resolve;
pub(crate) use runner::{background, check_fresh};
pub use runner::{once, run, status};

const PERMIT: &[u8] = b"wispkey-auto-consent-v1";
const PROGRESS: &[u8] = b"wispkey-auto-checkpoint-v1";
const FRESH_MS: i64 = 30_000;
fn now() -> i64 {
    Utc::now().timestamp_millis()
}
fn permit_path() -> PathBuf {
    Vault::vault_dir().join(AUTO_CONSENT_FILE)
}
fn progress_path() -> PathBuf {
    Vault::vault_dir().join(AUTO_CHECKPOINT_FILE)
}
fn stale() -> VaultError {
    VaultError::AuthRejected("automatic sync policy is stale")
}

/// Device material is outside vault.db, project exports, synced snapshots and backups.
/// A checkpoint contains neither an enrollment key nor an opt-in.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Permit {
    binding: Binding,
    project_id: String,
    partition_id: String,
    remote_id: String,
    issuer: String,
    client: String,
    seed: [u8; 32],
    generation: String,
    password: Option<String>,
    revoked: bool,
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.password.zeroize();
    }
}

// A signed request may already be with the operator. Keep the device key so
// the owner can select that partition again if approval arrives after cancel.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnselectedDevice {
    endpoint: String,
    account: String,
    issuer: String,
    client: String,
    seed: [u8; 32],
}

impl Drop for UnselectedDevice {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl From<&Permit> for UnselectedDevice {
    fn from(permit: &Permit) -> Self {
        Self {
            endpoint: permit.binding.endpoint.clone(),
            account: permit.binding.account.clone(),
            issuer: permit.issuer.clone(),
            client: permit.client.clone(),
            seed: permit.seed,
        }
    }
}

// Existing permits retain their on-disk representation.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum StoredDevice {
    Selected(Box<Permit>),
    Unselected(UnselectedDevice),
}

impl StoredDevice {
    fn load(vault: &Vault) -> CloudResult<Self> {
        let device = open_record(&vault.cloud_relay_seal_key()?, &permit_path(), PERMIT)?;
        if matches!(device, Self::Unselected(_))
            && !matches!(progress_path().try_exists(), Ok(false))
        {
            return Err(stale().into());
        }
        Ok(device)
    }
}

fn marker(partition_id: &str) -> String {
    format!("auto_sync_v1:{partition_id}")
}
fn generation(vault: &Vault, partition_id: &str) -> crate::core::Result<Option<String>> {
    Ok(vault
        .db()
        .query_row(
            "SELECT value FROM vault_meta WHERE key=?1",
            [marker(partition_id)],
            |r| r.get(0),
        )
        .optional()?)
}

fn seal<T: Serialize>(
    key: &CloudRelaySealKey,
    path: &Path,
    domain: &[u8],
    value: &T,
) -> CloudResult<()> {
    let data =
        Zeroizing::new(serde_json::to_vec(value).map_err(|_| invalid("invalid_auto_sync_record"))?);
    write_private_json(path, &BASE64.encode(key.seal(domain, &data)?))
}

fn open_record<T: serde::de::DeserializeOwned>(
    key: &CloudRelaySealKey,
    path: &Path,
    domain: &[u8],
) -> CloudResult<T> {
    let encoded: String = read_private_json(path, "auto_sync")?;
    let bytes = BASE64
        .decode(encoded)
        .map_err(|_| invalid("invalid_auto_sync_record"))?;
    let plaintext = key.open(domain, &bytes)?;
    serde_json::from_slice(&plaintext).map_err(|_| invalid("invalid_auto_sync_record"))
}

/// A password change preserves the local device, but invalidates all freshness evidence.
pub(crate) fn reseal(previous: &CloudRelaySealKey, next: &CloudRelaySealKey) -> CloudResult<()> {
    if !permit_path()
        .try_exists()
        .map_err(|_| invalid("sync_device_unavailable"))?
    {
        return Ok(());
    }
    let _lock = ConfigLock::acquire()?;
    reseal_device(&permit_path(), previous, next)
}

fn reseal_device(
    path: &Path,
    previous: &CloudRelaySealKey,
    next: &CloudRelaySealKey,
) -> CloudResult<()> {
    let mut device: StoredDevice = open_record(previous, path, PERMIT)?;
    if let StoredDevice::Selected(permit) = &mut device {
        permit.password.zeroize();
    }
    seal(next, path, PERMIT, &device)
}

impl Permit {
    fn load(vault: &Vault) -> CloudResult<Self> {
        match StoredDevice::load(vault)? {
            StoredDevice::Selected(permit) => Ok(*permit),
            StoredDevice::Unselected(_) => Err(invalid("sync_device_not_enabled")),
        }
    }

    fn check_saved_device(&self, vault: &Vault) -> crate::core::Result<()> {
        let saved = Self::load(vault).map_err(|_| stale())?;
        if saved.generation != self.generation
            || saved.binding != self.binding
            || saved.project_id != self.project_id
            || saved.partition_id != self.partition_id
            || saved.seed != self.seed
            || saved.revoked
        {
            return Err(stale());
        }
        Ok(())
    }

    fn identity(&self, vault: &Vault) -> crate::core::Result<()> {
        let b = &self.binding;
        if resolve_active_project() != b.project
            || vault.get_project(&b.project)?.id != self.project_id
            || vault.get_partition_in_project(&b.project, &b.partition)?.id != self.partition_id
        {
            return Err(stale());
        }
        Ok(())
    }

    fn for_scope(self, vault: &Vault, project: &str, partition: &str) -> CloudResult<Self> {
        if self.binding.project != project || self.binding.partition != partition {
            return Err(invalid("different_automatic_sync_scope"));
        }
        self.identity(vault)?;
        Ok(self)
    }

    fn policy(&self, vault: &Vault) -> crate::core::Result<()> {
        self.identity(vault)?;
        vault.ensure_access_ring_policy()?;
        let forbidden: bool = vault.db().query_row(
            "SELECT EXISTS(SELECT 1 FROM credentials WHERE partition_id=?1 AND access_ring IS NOT 'routine')
             OR EXISTS(SELECT 1 FROM signup_profiles WHERE partition_id=?1)
             OR EXISTS(SELECT 1 FROM vault_meta WHERE key='signup_partition_v1:'||?1)",
            [&self.partition_id], |r| r.get(0),
        )?;
        if forbidden {
            return Err(stale());
        }
        Ok(())
    }

    fn client(&self, choice: Option<&str>) -> CloudResult<CloudClient> {
        let mut client = CloudClient::new(load_config()?);
        client.ensure_authenticated()?;
        client.check_tier_limit("auto")?;
        let account = client
            .config
            .oauth_session
            .as_ref()
            .ok_or(CloudError::NotAuthenticated)?;
        let device = Device::new(self, choice)?;
        let b = &self.binding;
        if self.revoked
            || account.account_id != b.account
            || account.issuer != self.issuer
            || account.client_id != self.client
            || self.remote_id != client.remote_partition_id(&b.project, &b.partition)?
            || b.endpoint != client.base_url()?
            || b.device != device.public_key()
        {
            return Err(stale().into());
        }
        client.device = Some(device);
        Ok(client)
    }

    fn active(&self, vault: &Vault) -> crate::core::Result<()> {
        if self.revoked
            || self.password.is_none()
            || self.generation.is_empty()
            || generation(vault, &self.partition_id)?.as_deref() != Some(&self.generation)
        {
            return Err(stale());
        }
        self.policy(vault)
    }

    /// Take the SQLite writer before the config and session pins, as in partition import.
    /// A restored checkpoint or old copy of the consent file cannot enable a new run.
    fn save(&mut self, vault: &Vault, expected: Option<&CloudConfig>) -> CloudResult<()> {
        let tx = rusqlite::Transaction::new_unchecked(
            vault.db(),
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(VaultError::from)?;
        let _lock = ConfigLock::acquire()?;
        let _pin = vault.pin_loaded_session()?;
        self.check_saved_device(vault)?;
        if let Some(config) = expected {
            check_cloud_session(config)?;
            self.policy(vault)?;
        } else if self.password.is_some() {
            // A local stop is possible even if the active project or Cloud
            // account has changed. It can never grant or restore authority.
            return Err(stale().into());
        }
        if !self.generation.is_empty()
            && generation(vault, &self.partition_id)?.as_deref() != Some(&self.generation)
        {
            return Err(stale().into());
        }
        self.generation = uuid::Uuid::new_v4().to_string();
        tx.execute("INSERT INTO vault_meta(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![marker(&self.partition_id),self.generation]).map_err(VaultError::from)?;
        let key = vault.cloud_relay_seal_key()?;
        seal(
            &key,
            &progress_path(),
            PROGRESS,
            &runner::Progress::new(self),
        )?;
        seal(&key, &permit_path(), PERMIT, self)?;
        tx.commit().map_err(VaultError::from)?;
        Ok(())
    }
}

/// Return a signed, short-lived public request. It does not enable a worker or release a key.
pub fn prepare(project: &str, partition: &str) -> CloudResult<serde_json::Value> {
    let vault = Vault::open_with_session()?;
    let _sync = SyncLock::acquire()?;
    let client = CloudClient::new(load_config()?);
    client.ensure_authenticated()?;
    client.check_tier_limit("auto")?;
    let account = client
        .config
        .oauth_session
        .as_ref()
        .ok_or(CloudError::NotAuthenticated)?;
    let state = client.load_state(&vault, project, partition)?;
    let revision = state
        .acknowledged_revision()
        .ok_or_else(|| invalid("manual_pairing_required"))?;
    let saved = permit_path()
        .try_exists()
        .map_err(|_| invalid("sync_device_unavailable"))?
        .then(|| StoredDevice::load(&vault))
        .transpose()?;
    let mut permit = if let Some(StoredDevice::Selected(permit)) = saved {
        permit.for_scope(&vault, project, partition)?
    } else {
        let mut seed = Zeroizing::new([0; 32]);
        if let Some(StoredDevice::Unselected(device)) = saved {
            if device.endpoint != client.base_url()?
                || device.account != account.account_id
                || device.issuer != account.issuer
                || device.client != account.client_id
            {
                return Err(stale().into());
            }
            *seed = device.seed;
        } else {
            SystemRandom::new()
                .fill(&mut *seed)
                .map_err(|_| invalid("sync_device_key_unavailable"))?;
        }
        Permit {
            binding: Binding {
                endpoint: client.base_url()?,
                account: account.account_id.clone(),
                device: String::new(),
                project: project.to_string(),
                partition: partition.to_string(),
            },
            issuer: account.issuer.clone(),
            client: account.client_id.clone(),
            project_id: vault.get_project(project)?.id,
            partition_id: vault.get_partition_in_project(project, partition)?.id,
            remote_id: state.remote_id.clone(),
            generation: String::new(),
            seed: *seed,
            password: None,
            revoked: false,
        }
    };
    let _lock = ConfigLock::acquire()?;
    let _pin = vault.pin_loaded_session()?;
    check_cloud_session(&client.config)?;
    permit.policy(&vault)?;
    if permit.password.is_some()
        || permit.revoked
        || permit.remote_id != state.remote_id
        || !permit.generation.is_empty()
    {
        return Err(invalid("sync_device_already_paired"));
    }
    let current = vault
        .cloud_snapshot(project, partition)?
        .ok_or_else(|| invalid("local_partition_missing"))?;
    current.require_routine()?;
    if state.local_hash.as_deref() != Some(&vault.cloud_snapshot_hash(&current)?) {
        return Err(invalid("manual_sync_required"));
    }
    let device = Device::new(&permit, None)?;
    permit.binding.device = device.public_key();
    permit.client(None)?;
    seal(
        &vault.cloud_relay_seal_key()?,
        &permit_path(),
        PERMIT,
        &permit,
    )?;
    Ok(
        json!({"project":project,"partition":partition,"state":"prepared","request":device.approval_request(revision)}),
    )
}

/// Owner must prove local key access and authenticated decryption before scheduling.
pub async fn enable(
    project: &str,
    partition: &str,
    password: Zeroizing<String>,
) -> CloudResult<serde_json::Value> {
    if !(12..=16_384).contains(&password.len()) || password.chars().count() < 12 {
        return Err(invalid("invalid_bundle_passphrase"));
    }
    let vault = Vault::open_with_session()?;
    let _sync = SyncLock::acquire()?;
    let mut permit = Permit::load(&vault)?.for_scope(&vault, project, partition)?;
    if permit.password.is_some() {
        return Err(invalid("automatic_sync_already_enabled"));
    }
    let client = permit.client(None)?;
    let local = client.manual_sync_guard(&vault, project)?;
    let guard = || {
        local()?;
        permit.check_saved_device(&vault)?;
        permit.policy(&vault)
    };
    guard()?;
    let transfer = Transfer::manual(&guard);
    let remote = client
        .remote(&permit.remote_id, transfer)
        .await?
        .ok_or_else(|| invalid("remote_partition_missing"))?;
    let (snapshot, _) = client
        .download(&remote, &password, project, partition, transfer)
        .await?;
    let state = client.load_state(&vault, project, partition)?;
    // The other owner may have advanced the approved head while this
    // device was asleep. Leave that difference for normal reconciliation.
    if permit.generation.is_empty()
        && (state.acknowledged_revision().is_none()
            || (state.revision.as_ref() == Some(&remote.revision)
                && state.local_hash.as_ref() != Some(&vault.cloud_snapshot_hash(&snapshot)?)))
    {
        return Err(invalid("manual_pairing_changed"));
    }
    guard()?;
    permit.password = Some(password.to_string());
    permit.save(&vault, Some(&client.config))?;
    Ok(status())
}

pub fn disable() -> CloudResult<serde_json::Value> {
    let vault = Vault::open_with_session()?;
    let StoredDevice::Selected(mut permit) = StoredDevice::load(&vault)? else {
        return Ok(status());
    };
    if permit.generation.is_empty() {
        // Serialize setup with prepare/on. An active pair must still be able
        // to stop locally while a background transfer holds the sync lock.
        let _sync = SyncLock::acquire()?;
        let _lock = ConfigLock::acquire()?;
        let _pin = vault.pin_loaded_session()?;
        permit.check_saved_device(&vault)?;
        if permit.password.is_some()
            || generation(&vault, &permit.partition_id)?.is_some()
            || !matches!(progress_path().try_exists(), Ok(false))
        {
            return Err(stale().into());
        }
        seal(
            &vault.cloud_relay_seal_key()?,
            &permit_path(),
            PERMIT,
            &UnselectedDevice::from(permit.as_ref()),
        )?;
    } else {
        permit.password.zeroize();
        permit.save(&vault, None)?;
    }
    Ok(status())
}

pub async fn revoke() -> CloudResult<serde_json::Value> {
    let vault = Vault::open_with_session()?;
    let mut permit = Permit::load(&vault)?;
    // Always stop scheduling locally first. Never claim a remote outcome on a lost response.
    if permit.password.is_some() {
        permit.password.zeroize();
        permit.save(&vault, None)?;
    }
    permit.identity(&vault)?;
    let client = permit.client(None)?;
    client.manual_sync_guard(&vault, &permit.binding.project)?()?;
    client.control("revoke", None).await?;
    permit.revoked = true;
    permit.save(&vault, None)?;
    Ok(status())
}

#[test]
fn changing_the_vault_key_preserves_the_device_but_requires_fresh_consent() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("cloud-auto.json");
    let previous = CloudRelaySealKey::from_test_bytes(&[3; 32]);
    let next = CloudRelaySealKey::from_test_bytes(&[7; 32]);
    let permit = Permit {
        binding: Binding {
            endpoint: "https://api.example.test".into(),
            account: "synthetic-owner".into(),
            device: "device".into(),
            project: "project".into(),
            partition: "partition".into(),
        },
        project_id: "project-id".into(),
        partition_id: "partition-id".into(),
        remote_id: "remote-id".into(),
        issuer: "https://issuer.example.test".into(),
        client: "fixture".into(),
        seed: [5; 32],
        generation: "first".into(),
        password: Some("synthetic-device-consent".into()),
        revoked: false,
    };
    seal(&previous, &file, PERMIT, &permit).unwrap();
    assert!(
        !std::fs::read_to_string(&file)
            .unwrap()
            .contains("synthetic-device-consent")
    );
    assert!(open_record::<Permit>(&previous, &file, PROGRESS).is_err());
    reseal_device(&file, &previous, &next).unwrap();
    assert!(open_record::<Permit>(&previous, &file, PERMIT).is_err());
    let updated: Permit = open_record(&next, &file, PERMIT).unwrap();
    assert!(updated.password.is_none());
    assert!(permit.seed == updated.seed);
    assert_eq!(permit.binding, updated.binding);

    // A cancelled setup carries only the account-bound key through rotation.
    seal(&previous, &file, PERMIT, &UnselectedDevice::from(&permit)).unwrap();
    reseal_device(&file, &previous, &next).unwrap();
    assert!(open_record::<StoredDevice>(&previous, &file, PERMIT).is_err());
    let idle: UnselectedDevice = open_record(&next, &file, PERMIT).unwrap();
    assert!(idle.seed == permit.seed);
    assert_eq!(idle.account, permit.binding.account);
    assert_eq!(idle.endpoint, permit.binding.endpoint);
    assert_eq!(idle.issuer, permit.issuer);
    assert_eq!(idle.client, permit.client);
}
