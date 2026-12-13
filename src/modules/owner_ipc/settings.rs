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

fn sync_status() -> Value {
    let Ok(mut action) = SYNC_ACTION.lock() else {
        return json!({"state":"unavailable"});
    };
    let Ok(config) = cloud::load_config() else {
        return json!({"state":"unavailable"});
    };
    let state = sync_state(&config);
    match *action {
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
    }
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
    if check_owner
        && require_unlocked_if_initialized().is_ok()
        && let Some(code) = cloud::pending_device_code()
            .map_err(|_| error_body("unavailable", "Cannot read pairing"))?
    {
        return Ok(json!({"role":"pairing", "code":code}));
    }
    match cloud::requester_settings()
        .map_err(|_| error_body("unavailable", "Cannot read relay pairing"))?
    {
        Some((key, project)) => {
            let enabled = prefs.paused_requester != Some(key);
            let mut result = json!({"role":"requester","enabled":enabled,"project":project});
            if enabled && check_owner && require_unlocked_if_initialized().is_ok() {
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
    Ok(json!({
        "platform":std::env::consts::OS,
        "start_at_login":prefs.start_at_login,
        "start_at_login_supported":cfg!(target_os="linux"),
        "cloud_sync":sync_status(),
        "relay":routing(&prefs, check_owner).unwrap_or_else(|_| json!({"role":"unavailable"})),
    }))
}

pub(super) fn set_settings_response(params: &Value) -> Result<Value, Value> {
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
            return Err(error_body("unsupported", "This machine handles approvals"));
        }
        let (key, _) = cloud::requester_settings()
            .map_err(|_| error_body("unavailable", "Cannot read pairing"))?
            .ok_or_else(|| error_body("unpaired", "Pair this device first"))?;
        prefs.paused_requester = (!enabled).then_some(key);
    } else if let Some(enabled) = params.get("start_at_login").and_then(Value::as_bool) {
        #[cfg(not(target_os = "linux"))]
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
        assert!(
            get_settings_response(true).unwrap()["relay"]
                .get("presence")
                .is_none()
        );
        assert_eq!(read()["start_at_login"], true);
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
}
