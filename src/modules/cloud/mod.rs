/*
 * Author: Miguel A. Lopez
 * Company: RankUp Games LLC
 * Project: WispKey
 * Description: Cloud client -- local sessions and conditional encrypted partition sync.
 * Created: 2026-04-08
 * Last Modified: 2026-04-13
 */

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::core::{Vault, VaultError};
use crate::secure_files;
#[cfg(feature = "experimental-sync")]
pub mod coordinator;
pub(crate) mod machine;
mod oauth;
pub(crate) mod relay;
mod requester;
mod sync;
#[cfg(feature = "experimental-sync")]
pub use sync::auto;
#[cfg(feature = "experimental-background-sync")]
pub use sync::background;
#[cfg(feature = "trusted-devices")]
pub(crate) use sync::devices;
#[cfg(feature = "experimental-sync")]
pub mod watch;
pub use machine::{MachineReportSetting, machine_report_setting, set_machine_reports};
pub(crate) use oauth::ConfigLock;
pub(crate) use oauth::refresh::{
    refresh_owner_relay_session, renew_sync_if_due, reseal_owner_relay_refresh, reseal_sync_refresh,
};
pub use oauth::relay::{RelayStatus, relay_status};
pub(crate) use oauth::relay::{relay_diagnostics, relay_status_with_expiry};
pub use oauth::{LogoutReport, OAuthSession};
pub(crate) use relay::OwnerPresence;
pub(crate) use requester::{
    ENROLLMENT_REJECTED_HINT, RequesterCallback, RequesterError, RequesterFlow, RequesterOutcome,
    RequesterReceipt, RequesterSigner,
};
pub use requester::{RequesterIdentity, ensure_relay_requester, relay_requester_identity};
pub(crate) use requester::{
    clear_enrollment, create_enrollment_invite, enroll_requester, enrollment_summary,
    pending_device_code, requester_settings, revoke_enrollment,
};
pub use sync::{PartitionState, SyncMode, recover_partition};

// Backups and permission checks protect device-local state even in builds
// without automatic sync.
pub(crate) const AUTO_CONSENT_FILE: &str = "cloud-auto.json";
pub(crate) const AUTO_CHECKPOINT_FILE: &str = "cloud-auto-checkpoint.json";

/// Result alias for cloud operations.
pub type CloudResult<T> = std::result::Result<T, CloudError>;

/// Errors from cloud sync operations.
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum CloudError {
    #[error("not authenticated -- run `wispkey cloud login` first")]
    NotAuthenticated,
    #[error("cloud API error: {0}")]
    ApiError(String),
    #[error("tier limit reached: {0}")]
    TierLimit(String),
    #[allow(dead_code)]
    #[error("sync conflict on partition '{0}': {1}")]
    SyncConflict(String, String),
    #[allow(dead_code)]
    #[error("network error: {0}")]
    Network(String),
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
}

/// Subscription tier for WispKey Cloud.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "PascalCase")]
#[non_exhaustive]
pub enum CloudTier {
    Personal,
    Cloud,
    Enterprise,
}

/// Persisted cloud configuration (stored in `.wispkey/cloud.json`).
#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudConfig {
    pub api_url: String,
    #[serde(default, alias = "access_token")]
    pub clerk_session_token: Option<String>,
    pub user_id: Option<String>,
    pub org_id: Option<String>,
    pub tier: CloudTier,
    pub last_sync: Option<String>,
    #[serde(default)]
    pub oauth_session: Option<OAuthSession>,
    #[serde(default)]
    pub auth_generation: Option<String>,
}

impl Default for CloudConfig {
    fn default() -> Self {
        Self {
            api_url: default_api_url(),
            clerk_session_token: None,
            user_id: None,
            org_id: None,
            tier: CloudTier::Personal,
            last_sync: None,
            oauth_session: None,
            auth_generation: None,
        }
    }
}

impl CloudConfig {
    /// Check local expiry and pinned context without a network or manifest read.
    pub fn has_active_session(&self) -> bool {
        oauth::ensure_session(self).is_ok()
    }
}

/// Direction of a sync operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[non_exhaustive]
pub enum SyncDirection {
    Push,
    Pull,
    Bidirectional,
}

/// Tracks the sync state of a single partition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncManifest {
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub remote_revision: Option<String>,
    #[serde(default)]
    pub outcome: String,
    #[serde(default)]
    pub local_changes_pending: bool,
    #[serde(default)]
    pub recovery_path: Option<String>,
    pub partition_id: String,
    pub partition_name: String,
    pub last_synced_at: String,
    pub local_hash: String,
    pub remote_hash: Option<String>,
    pub sync_direction: SyncDirection,
}

/// Snapshot of cloud sync status for display.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudStatus {
    pub authenticated: bool,
    pub tier: CloudTier,
    pub email: Option<String>,
    pub org_name: Option<String>,
    pub synced_partitions: usize,
    pub storage_used_bytes: u64,
    pub storage_limit_bytes: u64,
}

/// HTTP client for WispKey Cloud API operations.
pub struct CloudClient {
    config: CloudConfig,
    #[cfg(feature = "experimental-sync")]
    device: Option<auto::Device>,
    #[allow(dead_code)]
    http_client: reqwest::Client,
}

impl CloudClient {
    /// Creates a new cloud client with the given config.
    pub fn new(config: CloudConfig) -> Self {
        let http_client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .expect("fixed cloud HTTP client configuration");
        Self::with_http(config, http_client)
    }

    fn with_http(config: CloudConfig, http_client: reqwest::Client) -> Self {
        Self {
            config,
            http_client,
            #[cfg(feature = "experimental-sync")]
            device: None,
        }
    }

    /// Returns a reference to the cloud configuration.
    #[allow(dead_code)]
    pub fn config(&self) -> &CloudConfig {
        &self.config
    }

    /// Returns a mutable reference to the cloud configuration.
    #[allow(dead_code)]
    pub fn config_mut(&mut self) -> &mut CloudConfig {
        &mut self.config
    }

    /// Pushes a client-encrypted partition with an explicit revision precondition.
    pub async fn push_partition(
        &self,
        vault: &Vault,
        partition_name: &str,
        passphrase: &str,
    ) -> CloudResult<SyncManifest> {
        self.synchronize_partition(vault, partition_name, passphrase, SyncMode::Push, None)
            .await
    }

    /// Authenticates a remote snapshot before an atomic local replacement.
    pub async fn pull_partition(
        &self,
        vault: &Vault,
        partition_name: &str,
        passphrase: &str,
    ) -> CloudResult<SyncManifest> {
        self.synchronize_partition(vault, partition_name, passphrase, SyncMode::Pull, None)
            .await
    }

    /// Syncs tracked partitions in the project selected at the start of the command.
    /// Stop on the first error, including a conflict.
    pub async fn sync_all(
        &self,
        vault: &Vault,
        passphrase: &str,
    ) -> CloudResult<Vec<SyncManifest>> {
        let project = crate::core::resolve_active_project();
        let guard = self.manual_sync_guard(vault, &project)?;
        guard()?;
        self.check_tier_limit("sync_all")?;
        let mut results = Vec::new();
        for state in self.partition_states(vault)? {
            if state.project != project
                || !state.is_tracked()
                || vault.cloud_sync_paired(&project, &state.partition)?
            {
                continue;
            }
            results.push(
                self.synchronize_scoped(
                    vault,
                    &project,
                    &state.partition,
                    passphrase,
                    SyncMode::Sync,
                    None,
                    &guard,
                )
                .await?,
            );
        }
        Ok(results)
    }

    /// Validates that the current tier allows the requested operation.
    pub fn check_tier_limit(&self, operation: &str) -> CloudResult<()> {
        if self.config.tier == CloudTier::Personal {
            return Err(CloudError::TierLimit(format!(
                "{operation}: personal tier is local-only; upgrade to Cloud ($1.99/mo) for sync"
            )));
        }
        if self.config.tier == CloudTier::Enterprise {
            return Ok(());
        }
        Ok(())
    }

    fn ensure_authenticated(&self) -> CloudResult<()> {
        oauth::ensure_session(&self.config)
    }
}

impl std::fmt::Debug for CloudConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudConfig")
            .field("api_url", &self.api_url)
            .field(
                "clerk_session_token",
                &self.clerk_session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("user_id", &self.user_id)
            .field("org_id", &self.org_id)
            .field("tier", &self.tier)
            .field("last_sync", &self.last_sync)
            .field("oauth_session", &self.oauth_session)
            .field("auth_generation", &self.auth_generation)
            .finish()
    }
}

/// Returns the default WispKey Cloud API URL.
pub fn default_api_url() -> String {
    "https://api.wispkey.com".to_string()
}

/// Path to the persisted cloud config file.
pub fn config_path() -> PathBuf {
    Vault::vault_dir().join("cloud.json")
}

/// Path to the separate owner-only relay grant. It never holds the sync token.
pub fn relay_auth_path() -> PathBuf {
    Vault::vault_dir().join("cloud-relay.json")
}

/// Path to the sync manifests file.
pub fn sync_manifests_path() -> PathBuf {
    Vault::vault_dir().join("cloud-manifests.json")
}

/// Loads cloud config from disk, returning defaults if the file doesn't exist.
pub fn load_config() -> CloudResult<CloudConfig> {
    read_private_json(&config_path(), "cloud_config")
}

fn read_private_json<T: serde::de::DeserializeOwned + Default>(
    path: &Path,
    name: &str,
) -> CloudResult<T> {
    if !path.exists() {
        return Ok(T::default());
    }
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| CloudError::ApiError("config read failed".into()))?;
    if metadata.file_type().is_symlink() {
        return Err(CloudError::ApiError(format!("unsafe_{name}")));
    }
    let raw = zeroize::Zeroizing::new(secure_files::read_private_string(path, 131072).map_err(
        |_| CloudError::ApiError("config must be a bounded owner-only regular file".into()),
    )?);
    serde_json::from_str(&raw).map_err(|_| CloudError::ApiError(format!("invalid_{name}")))
}

/// Atomically writes cloud config to disk (write-to-temp then rename).
pub fn save_config(config: &CloudConfig) -> CloudResult<()> {
    let _lock = oauth::ConfigLock::acquire()?;
    save_config_unlocked(config)
}

fn save_config_unlocked(config: &CloudConfig) -> CloudResult<()> {
    write_private_json(&config_path(), config)
}

fn write_private_json<T: Serialize>(path: &Path, value: &T) -> CloudResult<()> {
    if let Some(parent) = path.parent() {
        secure_files::ensure_private_directory(parent)
            .map_err(|error| CloudError::ApiError(format!("config directory failed: {error}")))?;
    }
    let data = zeroize::Zeroizing::new(
        serde_json::to_string_pretty(value)
            .map_err(|_| CloudError::ApiError("config serialize failed".into()))?,
    );
    let temp_path = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    if !secure_files::create_private(&temp_path, data.as_bytes())
        .map_err(|_| CloudError::ApiError("config write failed".into()))?
    {
        return Err(CloudError::ApiError("config temporary file exists".into()));
    }
    if fs::rename(&temp_path, path).is_err() {
        let _ = fs::remove_file(&temp_path);
        return Err(CloudError::ApiError("config finalize failed".into()));
    }
    Ok(())
}

/// Loads sync manifests from disk, returning an empty list if the file doesn't exist.
pub fn load_sync_manifests() -> CloudResult<Vec<SyncManifest>> {
    let path = sync_manifests_path();
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(&path)
        .map_err(|error| CloudError::ApiError(format!("manifest read failed: {error}")))?;
    let parsed: Vec<SyncManifest> = serde_json::from_str(&raw)
        .map_err(|error| CloudError::ApiError(format!("manifest parse failed: {error}")))?;
    Ok(parsed)
}

/// Returns the storage limit in bytes for the given cloud tier.
pub fn storage_limit_bytes_for_tier(tier: &CloudTier) -> u64 {
    match tier {
        CloudTier::Personal => 0,
        CloudTier::Cloud => 100 * 1024 * 1024,
        CloudTier::Enterprise => 1024 * 1024 * 1024 * 1024,
    }
}

/// Builds a `CloudStatus` from local config and manifests (no network call).
pub fn summarize_local_cloud_status(config: &CloudConfig) -> CloudResult<CloudStatus> {
    let manifests = load_sync_manifests()?;
    let authenticated = oauth::ensure_session(config).is_ok();
    Ok(CloudStatus {
        authenticated,
        tier: config.tier.clone(),
        email: None,
        org_name: None,
        synced_partitions: manifests.len(),
        storage_used_bytes: 0,
        storage_limit_bytes: storage_limit_bytes_for_tier(&config.tier),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_personal_tier() {
        let config = CloudConfig::default();
        assert_eq!(config.tier, CloudTier::Personal);
        assert!(config.clerk_session_token.is_none());
        assert_eq!(config.api_url, "https://api.wispkey.com");
    }

    #[test]
    fn storage_limits_match_tiers() {
        assert_eq!(storage_limit_bytes_for_tier(&CloudTier::Personal), 0);
        assert_eq!(
            storage_limit_bytes_for_tier(&CloudTier::Cloud),
            100 * 1024 * 1024
        );
        assert_eq!(
            storage_limit_bytes_for_tier(&CloudTier::Enterprise),
            1024 * 1024 * 1024 * 1024
        );
    }

    #[test]
    fn personal_tier_blocks_sync() {
        let client = CloudClient::new(CloudConfig::default());
        let result = client.check_tier_limit("push_partition");
        assert!(result.is_err());
        let error_msg = result.unwrap_err().to_string();
        assert!(error_msg.contains("personal tier is local-only"));
    }

    #[test]
    fn enterprise_tier_allows_all() {
        let config = CloudConfig {
            tier: CloudTier::Enterprise,
            clerk_session_token: Some("token".into()),
            ..CloudConfig::default()
        };
        let client = CloudClient::new(config);
        assert!(client.check_tier_limit("push_partition").is_ok());
        assert!(client.check_tier_limit("sync_all").is_ok());
    }

    #[test]
    fn config_roundtrip_serialization() {
        let config = CloudConfig {
            api_url: "https://custom.example.com".into(),
            clerk_session_token: Some("tok_abc".into()),
            user_id: Some("user_123".into()),
            org_id: None,
            tier: CloudTier::Cloud,
            last_sync: Some("2026-04-13T00:00:00Z".into()),
            ..CloudConfig::default()
        };
        let json = serde_json::to_string(&config).unwrap();
        let parsed: CloudConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.tier, CloudTier::Cloud);
        assert_eq!(parsed.clerk_session_token.as_deref(), Some("tok_abc"));
        assert_eq!(parsed.user_id.as_deref(), Some("user_123"));
    }

    #[test]
    fn legacy_access_token_config_migrates_to_clerk_session_token() {
        let json = r#"{
            "api_url": "https://api.wispkey.com",
            "access_token": "legacy_token",
            "refresh_token": "legacy_refresh",
            "user_id": "user_123",
            "org_id": null,
            "tier": "Cloud",
            "last_sync": null
        }"#;
        let parsed: CloudConfig = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.clerk_session_token.as_deref(), Some("legacy_token"));
        assert_eq!(parsed.user_id.as_deref(), Some("user_123"));
    }

    // Logout persistence is covered by tests/cli_contracts.rs in a child process
    // with its own WISPKEY_VAULT_PATH. Calling logout here would write the user's
    // actual Cloud configuration (and race with environment-changing unit tests).
}
