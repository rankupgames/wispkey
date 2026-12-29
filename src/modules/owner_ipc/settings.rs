//! Local desktop preferences and platform registration, available headlessly.

use super::{
    protocol::{error_body, vault_error},
    relay,
};
use crate::cloud::relay::OwnerPresence;
use crate::cloud::{self, CloudClient, CloudConfig};
use crate::core::{Vault, desktop::DesktopPreferences};
use serde_json::{Value, json};
use std::sync::Mutex;
use std::time::{Duration, Instant};
#[cfg(target_os = "macos")]
use {super::login_item::LoginItem, crate::core::VaultError};
#[cfg(target_os = "linux")]
use {crate::core::VaultError, std::path::PathBuf};

enum SyncAction {
    Idle,
    SigningIn(Option<tokio::sync::oneshot::Sender<()>>),
    SigningOut,
    Failed(&'static str),
    RevocationUnconfirmed,
}

static SYNC_ACTION: Mutex<SyncAction> = Mutex::new(SyncAction::Idle);

fn sync_state(config: &CloudConfig) -> &'static str {
    if config.has_active_session() {
        "signed_in"
    } else if config
        .oauth_session
        .as_ref()
        .is_some_and(|s| s.expires_at <= chrono::Utc::now().timestamp())
    {
        "expired"
    } else if config.clerk_session_token.is_some() || config.oauth_session.is_some() {
        "invalid"
    } else {
        "signed_out"
    }
}

fn sync_account_status() -> Value {
    let Ok(mut action) = SYNC_ACTION.lock() else {
        return json!({"state":"unavailable"});
    };
    let Ok(config) = cloud::load_config() else {
        return json!({"state":"unavailable"});
    };
    let state = sync_state(&config);
    let mut status = match *action {
        SyncAction::SigningIn(_) => json!({"state":"signing_in"}),
        SyncAction::SigningOut => json!({"state":"signing_out"}),
        SyncAction::Failed(previous) if previous == state => {
            json!({"state":state,"error":"failed"})
        }
        SyncAction::RevocationUnconfirmed if state == "signed_out" => {
            json!({"state":state,"error":"revocation_unconfirmed"})
        }
        _ => {
            *action = SyncAction::Idle;
            json!({"state":state})
        }
    };
    #[cfg(feature = "experimental-background-sync")]
    if status["state"] == "signed_in" {
        let worker =
            cloud::background::summary(&config).unwrap_or_else(|_| json!({"state":"unavailable"}));
        if worker["state"] != "disabled" {
            status["background"] = worker;
        }
    }
    if status["state"] == "signed_in" && require_unlocked_if_initialized().is_ok() {
        if let Some(username) = account_username(&config) {
            status["username"] = json!(username);
        }
    } else if let Ok(mut cache) = ACCOUNT_NAME.lock() {
        *cache = None;
    }
    status
}

fn sync_status() -> Value {
    let status = sync_account_status();
    #[cfg(feature = "experimental-sync")]
    let status = {
        let mut status = status;
        let automatic = cloud::auto::status();
        if automatic["state"] != "disabled" {
            status["automatic"] = automatic;
        }
        status
    };
    status
}

/// The verified name of one Cloud Sync session, for display only.
struct AccountName {
    session: String,
    started: Instant,
    username: Option<String>,
}

static ACCOUNT_NAME: Mutex<Option<AccountName>> = Mutex::new(None);

/// Returns the last verified name at once. At most one lookup starts per minute,
/// and its reply counts only while the same session and lookup are current.
fn account_username(config: &CloudConfig) -> Option<String> {
    let session = config.oauth_session.as_ref()?.binding_sha256.clone();
    let mut cache = ACCOUNT_NAME.lock().ok()?;
    let current = cache.take().filter(|last| last.session == session);
    if let Some(last) = &current
        && last.started.elapsed() < Duration::from_secs(60)
    {
        let username = last.username.clone();
        *cache = current;
        return username;
    }
    let username = current.and_then(|last| last.username);
    let started = Instant::now();
    *cache = Some(AccountName {
        session: session.clone(),
        started,
        username: username.clone(),
    });
    let mut client = CloudClient::new(config.clone());
    tokio::spawn(async move {
        let lookup = tokio::time::timeout(Duration::from_secs(5), client.verified_username()).await;
        if let Ok(mut cache) = ACCOUNT_NAME.lock()
            && let Some(current) = cache.as_mut()
            && current.session == session
            && current.started == started
        {
            current.username = lookup.ok().and_then(Result::ok).flatten();
        }
    });
    username
}

fn require_unlocked_if_initialized() -> Result<(), Value> {
    if Vault::exists() {
        Vault::session_metadata().map_err(vault_error)?;
    }
    Ok(())
}

pub(super) fn cancel_sign_in() -> Result<Value, Value> {
    let mut action = SYNC_ACTION
        .lock()
        .map_err(|_| error_body("unavailable", "Cloud Sync is unavailable"))?;
    if let SyncAction::SigningIn(cancel) = &mut *action
        && let Some(sender) = cancel.take()
    {
        let _ = sender.send(());
        return Ok(json!({"accepted": true}));
    }
    Err(error_body("stale", "No Cloud Sync sign-in is pending"))
}

/// Only the explicit tray action opens a browser. Keep tokens, URLs and errors
/// out of IPC and leave the separate owner inbox running during the callback.
pub(super) fn change_session(sign_in: bool) -> Result<Value, Value> {
    require_unlocked_if_initialized()?;
    let unavailable = || error_body("unavailable", "Cloud Sync is unavailable");
    let mut action = SYNC_ACTION.lock().map_err(|_| unavailable())?;
    if matches!(*action, SyncAction::SigningIn(_) | SyncAction::SigningOut) {
        return Err(error_body("busy", "Cloud Sync sign-in is changing"));
    }
    let config = cloud::load_config().map_err(|_| unavailable())?;
    if config.has_active_session() == sign_in {
        return Err(error_body("stale", "Cloud Sync status changed"));
    }
    let previous = sync_state(&config);
    let pending = if sign_in {
        let (sender, cancelled) = tokio::sync::oneshot::channel();
        *action = SyncAction::SigningIn(Some(sender));
        Some(cancelled)
    } else {
        *action = SyncAction::SigningOut;
        None
    };
    tokio::spawn(async move {
        let mut client = CloudClient::new(config);
        let result = if let Some(cancelled) = pending {
            tokio::select! {
                biased;
                _ = cancelled => Ok(SyncAction::Idle),
                result = client.tray_login() => result.map(|_| SyncAction::Idle),
            }
        } else {
            client.logout().await.map(|report| {
                if report.remote_revocation == "revoked" {
                    SyncAction::Idle
                } else {
                    SyncAction::RevocationUnconfirmed
                }
            })
        };
        if let Ok(mut action) = SYNC_ACTION.lock() {
            *action = result.unwrap_or(SyncAction::Failed(previous));
        }
    });
    Ok(json!({"accepted":true}))
}

fn has_owner_key() -> Result<bool, Value> {
    if !Vault::exists() {
        return Ok(false);
    }
    let vault = Vault::open().map_err(|_| error_body("unavailable", "Cannot check this device"))?;
    vault
        .relay_device_configured()
        .map_err(|_| error_body("unavailable", "Cannot check owner identity"))
}

// Settings refreshes every two seconds. Keep owner IPC responsive and avoid
// sending a Cloud lookup on every refresh. Never use this for authorization.
struct Presence {
    key: [u8; 32],
    started: Instant,
    state: &'static str,
}

fn owner_presence(key: [u8; 32]) -> &'static str {
    static CACHE: Mutex<Option<Presence>> = Mutex::new(None);
    let Ok(mut cache) = CACHE.lock() else {
        return "unavailable";
    };
    if let Some(last) = cache.as_ref()
        && last.key == key
        && last.started.elapsed() < Duration::from_secs(30)
    {
        return last.state;
    }
    let started = Instant::now();
    *cache = Some(Presence {
        key,
        started,
        state: "checking",
    });
    tokio::spawn(async move {
        let lookup = async {
            let flow = cloud::RequesterFlow::load().ok()?;
            flow.owner_presence(key).await.ok()
        };
        let state = match tokio::time::timeout(Duration::from_secs(5), lookup).await {
            Ok(Some(OwnerPresence::Locked)) => "locked",
            Ok(Some(OwnerPresence::Unlocked)) => "online",
            Ok(Some(OwnerPresence::SessionExpired)) => "expired",
            Ok(Some(OwnerPresence::Unavailable)) => "offline",
            _ => "unavailable",
        };
        if let Ok(mut cache) = CACHE.lock()
            && let Some(current) = cache.as_mut()
            && current.key == key
            && current.started == started
        {
            current.state = state;
        }
    });
    "checking"
}

fn routing(prefs: &DesktopPreferences, check_owner: bool) -> Result<Value, Value> {
    // A local key can belong to an abandoned transfer. Only a verified
    // owner binding overrides a saved requester enrollment.
    let state = relay::owner_state()?;
    if state == "connected" {
        return Ok(json!({"role":"owner","state":state}));
    }
    let can_check = check_owner && require_unlocked_if_initialized().is_ok();
    let pending = if can_check {
        cloud::pending_device_code()
            .map_err(|_| error_body("unavailable", "Cannot read pairing"))?
    } else {
        None
    };
    let requester = cloud::requester_settings()
        .map_err(|_| error_body("unavailable", "Cannot read relay pairing"))?;
    // Interactive sign-in alone does not grant routing during a first enrollment.
    if pending.is_some() && !matches!(requester, Some((_, Some(_)))) {
        return Ok(json!({"role":"pairing","code":pending}));
    }
    match requester {
        Some((key, project)) => {
            let enabled = prefs.paused_requester != Some(key);
            let mut result = json!({"role":"requester","enabled":enabled,"project":project});
            if let Some(code) = pending {
                result["code"] = json!(code);
            }
            if enabled && can_check {
                result["presence"] = json!(owner_presence(key));
            }
            Ok(result)
        }
        None if has_owner_key()? => Ok(json!({"role":"owner_setup","state":state})),
        None => Ok(json!({"role":"unpaired"})),
    }
}

pub(super) fn get_settings_response(check_owner: bool) -> Result<Value, Value> {
    let prefs = DesktopPreferences::read()
        .map_err(|_| error_body("unavailable", "Cannot read settings"))?;
    #[cfg(target_os = "macos")]
    let (start_at_login, supported) = LoginItem::for_default_vault()
        .map_or((false, false), |item| (item.enabled(), item.supported()));
    #[cfg(not(target_os = "macos"))]
    let (start_at_login, supported) = (prefs.start_at_login, cfg!(target_os = "linux"));
    Ok(json!({
        "platform":std::env::consts::OS,
        "start_at_login":!crate::IS_DEV && start_at_login,
        "start_at_login_supported":!crate::IS_DEV && supported,
        "cloud_sync":sync_status(),
        "trusted_devices": cfg!(feature = "trusted-devices"),
        "relay":routing(&prefs, check_owner).unwrap_or_else(|_| json!({"role":"unavailable"})),
    }))
}

pub(super) fn set_settings_response(params: &Value) -> Result<Value, Value> {
    #[cfg(feature = "experimental-sync")]
    if params == &json!({"automatic_sync":false}) {
        // Enabling requires local decryption in the CLI. Stop takes its own
        // session and config pins, so it must run before the preferences lock.
        require_unlocked_if_initialized()?;
        cloud::auto::disable()
            .map_err(|_| error_body("unavailable", "Cannot stop automatic sync"))?;
        return get_settings_response(false);
    }
    // Share the existing private Cloud lock across the whole read-modify-write.
    let _guard = cloud::ConfigLock::acquire()
        .map_err(|_| error_body("busy", "Settings are being updated. Try again."))?;
    let mut prefs = DesktopPreferences::read()
        .map_err(|_| error_body("unavailable", "Cannot read settings"))?;
    if params.as_object().is_none_or(|fields| fields.len() != 1) {
        return Err(error_body("invalid_input", "Choose one setting"));
    }
    if let Some(enabled) = params.get("relay_enabled").and_then(Value::as_bool) {
        require_unlocked_if_initialized()?;
        if !enabled && relay::owner_state()? == "connected" {
            return Err(error_body("unsupported", "This device handles approvals"));
        }
        let (key, _) = cloud::requester_settings()
            .map_err(|_| error_body("unavailable", "Cannot read pairing"))?
            .ok_or_else(|| error_body("unpaired", "Pair this device first"))?;
        prefs.paused_requester = (!enabled).then_some(key);
    } else if let Some(enabled) = params.get("start_at_login").and_then(Value::as_bool) {
        if crate::IS_DEV {
            return Err(error_body(
                "unsupported",
                "Development builds cannot change login items",
            ));
        }
        #[cfg(target_os = "macos")]
        {
            // The registration is the setting, so it cannot disagree with a copy.
            LoginItem::for_default_vault()
                .ok_or_else(|| error_body("unsupported", "Start at login needs the default vault"))?
                .set(enabled)
                .map_err(|error| match error {
                    VaultError::AuthRejected(message) => error_body("unavailable", message),
                    _ => error_body("unavailable", "Cannot change startup"),
                })?;
            return get_settings_response(false);
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = enabled;
            return Err(error_body(
                "unsupported",
                "Start at login is not supported on this platform",
            ));
        }
        #[cfg(target_os = "linux")]
        {
            write_linux_autostart(enabled)
                .map_err(|_| error_body("unavailable", "Cannot change startup"))?;
            prefs.start_at_login = enabled;
        }
    } else {
        return Err(error_body("invalid_input", "Invalid setting"));
    }
    prefs
        .save()
        .map_err(|_| error_body("unavailable", "Cannot save settings"))?;
    get_settings_response(false)
}

/// Only a GUI start installs the Spotlight launcher and sets the initial login default.
#[cfg(target_os = "macos")]
pub(crate) fn prepare_desktop() {
    let Some(item) = LoginItem::for_default_vault() else {
        return;
    };
    let result = cloud::ConfigLock::acquire()
        .map_err(|error| error.to_string())
        .and_then(|_guard| item.install_desktop().map_err(|error| error.to_string()));
    if let Err(error) = result {
        tracing::warn!(%error, "could not register WispKey for Spotlight and login");
    }
}

/// Keeps an existing login item on the installed release that is running.
#[cfg(target_os = "macos")]
pub(super) fn refresh_login_item() {
    let Some(item) = LoginItem::for_default_vault().filter(LoginItem::enabled) else {
        return;
    };
    let refreshed = cloud::ConfigLock::acquire()
        .map_err(|error| error.to_string())
        .and_then(|_guard| item.refresh().map_err(|error| error.to_string()));
    if let Err(error) = refreshed {
        tracing::warn!(%error, "could not refresh the login item");
    }
}

#[cfg(target_os = "linux")]
fn autostart_exec_line() -> String {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("wispkey"));
    let name = exe
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("wispkey");
    if name.starts_with("wispkey-tray") {
        format!("\"{}\"", exe.display())
    } else {
        format!("\"{}\" tray", exe.display())
    }
}

#[cfg(target_os = "linux")]
fn write_linux_autostart(enabled: bool) -> Result<(), VaultError> {
    let autostart_dir = dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("autostart");
    let desktop_path = autostart_dir.join("wispkey-tray.desktop");
    if enabled {
        std::fs::create_dir_all(&autostart_dir)?;
        let desktop = format!(
            "[Desktop Entry]\nType=Application\nName=WispKey Tray\nExec={}\nX-GNOME-Autostart-enabled=true\n",
            autostart_exec_line()
        );
        std::fs::write(&desktop_path, desktop)?;
    } else if desktop_path.exists() {
        std::fs::remove_file(&desktop_path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::relay::RequesterKeys;
    use crate::secure_files;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

    #[test]
    fn settings_preserve_pairing_despite_stale_owner_keys() {
        const CHILD: &str = "WISPKEY_SETTINGS_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let dir = tempfile::tempdir().unwrap();
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("modules::owner_ipc::settings::tests::settings_preserve_pairing_despite_stale_owner_keys")
                .env(CHILD, "1")
                .env("WISPKEY_VAULT_PATH", dir.path())
                .env("WISPKEY_PROTECTOR", "file")
                .output()
                .unwrap();
            assert!(
                child.status.success()
                    && String::from_utf8_lossy(&child.stdout).contains("1 passed;"),
                "{}",
                String::from_utf8_lossy(&child.stdout)
            );
            return;
        }
        let read = || get_settings_response(false).unwrap();
        let switch = |enabled: bool| set_settings_response(&json!({"relay_enabled":enabled}));
        assert_eq!(read()["relay"]["role"], "unpaired");
        assert_eq!(read()["cloud_sync"]["state"], "signed_out");
        assert!(read()["cloud_sync"].get("automatic").is_none());
        assert!(set_settings_response(&json!({"automatic_sync":true})).is_err());
        assert!(
            set_settings_response(&json!({"automatic_sync":false,"relay_enabled":true})).is_err()
        );
        assert!(set_settings_response(&json!({"automatic_sync":false})).is_err());
        assert_eq!(switch(true).unwrap_err()["code"], "unpaired");
        assert!(change_session(false).is_err());
        let (cancel, mut cancelled) = tokio::sync::oneshot::channel();
        *SYNC_ACTION.lock().unwrap() = SyncAction::SigningIn(Some(cancel));
        assert_eq!(read()["cloud_sync"]["state"], "signing_in");
        assert_eq!(change_session(true).unwrap_err()["code"], "busy");
        assert_eq!(cancel_sign_in().unwrap()["accepted"], true);
        cancelled.try_recv().unwrap();
        assert_eq!(cancel_sign_in().unwrap_err()["code"], "stale");
        *SYNC_ACTION.lock().unwrap() = SyncAction::Idle;
        let dir = Vault::vault_dir();
        secure_files::write_private(&dir.join("tray.json"), br#"{"start_at_login":true}"#).unwrap();
        let path = dir.join("cloud-relay-enrollment.json");
        let secret = URL_SAFE_NO_PAD.encode(
            RequesterKeys::generate()
                .unwrap()
                .to_secret_bytes()
                .as_slice(),
        );
        let stored = serde_json::to_vec(&json!({
          "invite":{"version":1,"id":uuid::Uuid::new_v4().to_string(),"api_origin":cloud::default_api_url(),"account":"user_fixture",
            "owner":{"generation":1,"signing_key":vec![1;32],"encryption_key":vec![2;32]},
            "project":"fixture","expires_at_ms":1},
          "device_secret":secret
        })).unwrap();
        secure_files::write_private(&path, &stored).unwrap();
        assert_eq!(
            read()["relay"],
            json!({"role":"requester","project":"fixture","enabled":true})
        );
        assert!(!read().to_string().contains(&secret));
        assert_eq!(switch(false).unwrap()["relay"]["enabled"], false);
        assert_eq!(read()["relay"]["enabled"], false);
        let pending = dir.join("cloud-relay-enrollment-pending.json");
        let mut device: Value = serde_json::from_slice(&stored).unwrap();
        device["invite"]["id"] = json!(uuid::Uuid::new_v4().to_string());
        let renewal = json!({"device":device,"attempt":{
            "client_request_id": uuid::Uuid::new_v4().to_string(),
            "expires_at_ms":u64::MAX, "sealed":"synthetic","label":"office",
            "server_id":uuid::Uuid::new_v4().to_string(),"comparison_code":"ABCD2345EFGH6789"
        }});
        secure_files::write_private(&pending, &serde_json::to_vec(&renewal).unwrap()).unwrap();
        assert_eq!(
            get_settings_response(true).unwrap()["relay"],
            json!({"role":"requester","project":"fixture","enabled":false,"code":"ABCD2345EFGH6789"})
        );
        assert_eq!(switch(true).unwrap()["relay"]["enabled"], true);
        assert_eq!(switch(false).unwrap()["relay"]["enabled"], false);
        std::fs::remove_file(pending).unwrap();
        assert!(
            get_settings_response(true).unwrap()["relay"]
                .get("presence")
                .is_none()
        );
        assert!(DesktopPreferences::read().unwrap().start_at_login);
        if crate::IS_DEV || cfg!(target_os = "macos") {
            // This synthetic vault must not reach the owner's login items.
            assert_eq!(read()["start_at_login"], false);
            assert_eq!(read()["start_at_login_supported"], false);
            let refused = set_settings_response(&json!({"start_at_login":true}));
            assert_eq!(refused.unwrap_err()["code"], "unsupported");
        } else {
            assert_eq!(read()["start_at_login"], true);
        }
        assert_eq!(switch(true).unwrap()["relay"]["enabled"], true);
        assert!(std::fs::read(path).unwrap() == stored);
        let vault = Vault::init("synthetic-test-password").unwrap();
        vault.relay_device_ensure().unwrap();
        drop(vault);
        assert_eq!(read()["relay"]["role"], "requester");
        assert_eq!(switch(false).unwrap()["relay"]["enabled"], false);
        {
            let _writer = cloud::ConfigLock::acquire().unwrap();
            assert_eq!(switch(true).unwrap_err()["code"], "busy");
        }
        assert_eq!(switch(true).unwrap()["relay"]["enabled"], true);
        assert!(cloud::clear_enrollment().unwrap());
        assert_eq!(read()["relay"]["role"], "owner_setup");
        assert_eq!(switch(false).unwrap_err()["code"], "unpaired");
        *SYNC_ACTION.lock().unwrap() = SyncAction::Failed("expired");
        assert!(read()["cloud_sync"].get("error").is_none());
        secure_files::write_private(&cloud::config_path(), b"{").unwrap();
        assert_eq!(read()["cloud_sync"]["state"], "unavailable");
    }

    /// A signed-in Cloud Sync configuration for one synthetic account and token.
    fn signed_in(origin: &str, account: &str, token: &str) -> CloudConfig {
        let now = chrono::Utc::now().timestamp();
        let mut session = cloud::OAuthSession {
            issuer: "https://issuer.example".into(),
            client_id: "fixture-client".into(),
            api_origin: origin.into(),
            resource: format!("{origin}/api/v1"),
            account_id: account.into(),
            issued_at: now,
            expires_at: now + 3600,
            token_format: "opaque".into(),
            binding_sha256: String::new(),
        };
        let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
        hash.update(b"wispkey-cloud-oauth-v1");
        for value in [
            token,
            &session.issuer,
            &session.client_id,
            &session.api_origin,
            &session.resource,
            &session.account_id,
            &session.token_format,
        ] {
            hash.update(&(value.len() as u64).to_be_bytes());
            hash.update(value.as_bytes());
        }
        hash.update(&session.issued_at.to_be_bytes());
        hash.update(&session.expires_at.to_be_bytes());
        session.binding_sha256 = URL_SAFE_NO_PAD.encode(hash.finish());
        CloudConfig {
            api_url: origin.into(),
            clerk_session_token: Some(token.into()),
            user_id: Some(account.into()),
            oauth_session: Some(session),
            ..CloudConfig::default()
        }
    }

    fn verified_reply(config: &CloudConfig, username: Value) -> Value {
        let session = config.oauth_session.as_ref().unwrap();
        json!({"success":true,"data":{
            "clerkUserId":session.account_id,"username":username,"email":"private@mail.example",
            "sessionClaims":{"sub":session.account_id,"plan":"cloud"},
            "oauth":{"issuer":session.issuer,"clientId":session.client_id,"resource":session.resource,
                "issuedAt":session.issued_at,"expiresAt":session.expires_at,"tokenFormat":"opaque"}}})
    }

    #[tokio::test]
    async fn cloud_sync_shows_only_the_current_verified_username() {
        const CHILD: &str = "WISPKEY_ACCOUNT_NAME_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let dir = tempfile::tempdir().unwrap();
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("modules::owner_ipc::settings::tests::cloud_sync_shows_only_the_current_verified_username")
                .env(CHILD, "1")
                .env("WISPKEY_VAULT_PATH", dir.path())
                .env("WISPKEY_PROTECTOR", "file")
                .output()
                .unwrap();
            assert!(
                child.status.success()
                    && String::from_utf8_lossy(&child.stdout).contains("1 passed;"),
                "{}",
                String::from_utf8_lossy(&child.stdout)
            );
            return;
        }
        use std::collections::HashMap;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let replies = Arc::new(Mutex::new(HashMap::<String, Value>::new()));
        let requests = Arc::new(AtomicUsize::new(0));
        let (server_replies, server_requests) = (replies.clone(), requests.clone());
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                while !bytes.windows(4).any(|end| end == b"\r\n\r\n") {
                    assert_ne!(stream.read_buf(&mut bytes).await.unwrap(), 0);
                }
                let head = String::from_utf8(bytes).unwrap();
                assert!(head.starts_with("GET /api/v1/billing/status "));
                let token = head
                    .lines()
                    .find_map(|line| line.strip_prefix("authorization: Bearer "))
                    .unwrap();
                server_requests.fetch_add(1, Ordering::SeqCst);
                let body = server_replies.lock().unwrap()[token].to_string();
                let reply = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let set_reply =
            |token: &str, reply| replies.lock().unwrap().insert(token.to_owned(), reply);
        let cloud_sync = || get_settings_response(false).unwrap()["cloud_sync"].clone();
        // Polls as the tray does, and fails if another account name ever appears.
        let poll_until = |expected: Value, previous: Value| async move {
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let status = cloud_sync();
                    if status == expected {
                        break;
                    }
                    assert_eq!(status, previous);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
        };
        let unnamed = json!({"state":"signed_in"});
        let named = |name: &str| json!({"state":"signed_in","username":name});

        let first = signed_in(&origin, "user_first", "oat_synthetic_first");
        set_reply(
            "oat_synthetic_first",
            verified_reply(&first, json!("first")),
        );
        cloud::save_config(&first).unwrap();
        poll_until(named("first"), unnamed.clone()).await;
        assert_eq!(cloud_sync(), named("first"));
        assert_eq!(requests.load(Ordering::SeqCst), 1, "polls reuse one lookup");

        // A later failed check removes the name.
        let expire = || {
            ACCOUNT_NAME.lock().unwrap().as_mut().unwrap().started -= Duration::from_secs(61);
        };
        set_reply("oat_synthetic_first", json!({"success":false}));
        expire();
        poll_until(unnamed.clone(), named("first")).await;
        assert_eq!(requests.load(Ordering::SeqCst), 2);

        // The first account's reply is still pending when the account changes.
        set_reply(
            "oat_synthetic_first",
            verified_reply(&first, json!("first")),
        );
        expire();
        assert_eq!(cloud_sync(), unnamed);
        let second = signed_in(&origin, "user_second", "oat_synthetic_second");
        set_reply(
            "oat_synthetic_second",
            verified_reply(&second, json!("second")),
        );
        cloud::save_config(&second).unwrap();
        assert_eq!(cloud_sync(), unnamed);
        poll_until(named("second"), unnamed.clone()).await;

        drop(Vault::init("synthetic-test-password").unwrap());
        assert_eq!(cloud_sync(), named("second"));
        Vault::lock_session().unwrap();
        assert_eq!(cloud_sync(), unnamed);
        assert!(ACCOUNT_NAME.lock().unwrap().is_none());

        for username in [json!(null), json!("  "), json!("two\nlines"), json!(7)] {
            set_reply("oat_synthetic_second", verified_reply(&second, username));
            let name = CloudClient::new(second.clone()).verified_username().await;
            assert_eq!(name.unwrap(), None);
        }
        set_reply(
            "oat_synthetic_second",
            verified_reply(&first, json!("first")),
        );
        assert!(CloudClient::new(second).verified_username().await.is_err());
        cloud::save_config(&CloudConfig::default()).unwrap();
        assert_eq!(cloud_sync(), json!({"state":"signed_out"}));
    }
}
