//! Owner command orchestration; transport and native UI stay outside.

use super::protocol::{
    PROTOCOL_VERSION, clear_request_values, error_body, optional_string,
    require_destination_confirmation, required_string, vault_error,
};
use super::{agent_runs, imports, relay, settings};
use crate::audit;
#[cfg(target_os = "macos")]
use crate::core::access_ring::{
    AccessRing, AccessRingReview, RING_PASSWORD_REQUIRED, STALE_RING_REVIEW,
};
use crate::core::{
    self, AddCredentialRequest, CredentialType, OvhApiTemplate, Vault, VaultError,
    expand_credential_template,
};
#[cfg(target_os = "macos")]
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

const TRAY_SESSION_MINUTES: i64 = 24 * 60;

/// A lock, expiry or replacement session ends every pending owner review.
fn clear_pending_work() {
    #[cfg(feature = "trusted-devices")]
    super::trusted_devices::clear();
    agent_runs::clear();
    super::signing::clear();
    imports::clear_imports();
    relay::clear_relay();
}

pub(super) fn handle_request(mut request: Value) -> Value {
    let started = std::time::Instant::now();
    let id = request
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let method = request
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let empty = json!({});
    let params = request.get("params").unwrap_or(&empty);
    // Input may contain clipboard/configuration text. Log method metadata only,
    // before any renderer, telemetry or persistent log can see request values.
    tracing::info!("owner ipc request");

    let result = match method.as_str() {
        "status" => status_response(),
        "unlock" => unlock_response(params),
        "unlock_passphrase" | "enable_passphrase_unlock" | "disable_passphrase_unlock" => {
            passphrase_unlock_response(&method, params)
        }
        #[cfg(target_os = "macos")]
        "enroll_touch_id" | "enable_touch_id" | "unlock_touch_id" | "disable_touch_id" => {
            touch_id_response(&method, params)
        }
        "lock" => {
            clear_pending_work();
            lock_response()
        }
        "change_master_password" => change_master_password_response(params),
        "list_credentials" => list_credentials_response(params),
        #[cfg(target_os = "macos")]
        "set_access_ring" => set_access_ring_response(params),
        "list_projects" => list_projects_response(),
        "list_partitions" => list_partitions_response(params),
        "add_credential" => add_credential_response(params),
        "add_template" => add_template_response(params),
        "generate_login" => generate_login_response(params),
        "initialize" => initialize(params),
        "create_project" => create_project_response(params),
        "create_partition" => create_partition_response(params),
        "history_list" | "history_trash" | "history_restore" | "history_purge" => {
            history_action(&method, params)
        }
        "get_token" | "rotate_credential" | "remove_credential" => {
            credential_action(&method, params)
        }
        "import_preview" => imports::preview(params),
        "import_review" => imports::review(params),
        "import_commit" => imports::commit(params),
        "import_cancel" => imports::cancel(params),
        "sign_request" => super::signing::request(params),
        "sign_collect" => super::signing::collect(params),
        "agent_run_request" => agent_runs::request(params),
        "agent_run_collect" => agent_runs::collect(params),
        "agent_run_list" => agent_runs::list(),
        "agent_run_decide" => agent_runs::decide(params),
        "agent_run_revoke" => agent_runs::revoke(params),
        "relay_status" => relay::status(),
        "relay_list_approvals" => relay::list_approvals(),
        "relay_set_approval_passphrase" => relay::set_approval_passphrase(params),
        "relay_owner_sign_in" => relay::owner_sign_in(),
        "relay_decide_approval" => relay::decide_approval(params),
        "relay_list_updates" => relay::list_updates(),
        "relay_decide_update" => relay::decide_update(params),
        "relay_remove_unavailable" => relay::remove_unavailable(params),
        "relay_prepare_transfer" => relay::prepare_transfer(params),
        "relay_confirm_transfer" => relay::confirm_transfer(params),
        "cloud_sync_cancel" => settings::cancel_sign_in(),
        "cloud_sync_sign_in" => settings::change_session(true),
        "cloud_sync_sign_out" => settings::change_session(false),
        #[cfg(feature = "trusted-devices")]
        "trusted_devices" => super::trusted_devices::dispatch(params),
        "get_settings" => settings::get_settings_response(params["check_owner"] == true),
        "set_settings" => settings::set_settings_response(params),
        "shutdown" => Ok(json!({ "ok": true, "shutdown": true })),
        "" => Err(error_body("invalid_input", "method is required")),
        _ => Err(error_body("invalid_input", "unknown owner action")),
    };

    tracing::info!(
        phase = "request_handling",
        elapsed_ms = started.elapsed().as_millis() as u64,
        succeeded = result.is_ok(),
        "owner ipc request completed"
    );
    clear_request_values(&mut request);
    match result {
        Ok(value) => json!({ "id": id, "ok": true, "result": value }),
        Err(error) => json!({ "id": id, "ok": false, "error": error }),
    }
}

fn status_response() -> Result<Value, Value> {
    imports::expire_imports();
    if !Vault::exists() {
        clear_pending_work();
        return Ok(json!({
            "initialized": false,
            "session_active": false,
            "session_protection": Vault::session_protection_label(),
            "vault_path": Vault::vault_dir().to_string_lossy(),
            "active_project": core::resolve_active_project(),
            "credential_count": 0,
            "owner_pid": std::process::id(),
            "protocol_version": PROTOCOL_VERSION,
            "desktop_build": super::DESKTOP_BUILD,
            "relay_pending": false,
            "relay_pairing_waiting": false,
            "relay_session_expired": false,
        }));
    }
    let vault = Vault::open().map_err(vault_error)?;
    let unlocked_vault = Vault::open_with_session().ok();
    let session_active = unlocked_vault.is_some();
    if !session_active {
        clear_pending_work();
    }
    let relay_attention_id = if session_active {
        relay::approval_attention()?
    } else {
        None
    };
    let status = json!({
        "initialized": true,
        "session_active": session_active,
        "passphrase_unlock_enabled": core::approval_unlock::enrolled(),
        "approval_passphrase_set": unlocked_vault.as_ref()
            .map(Vault::relay_critical_passphrase_set).transpose().map_err(vault_error)?,
        "session_protection": Vault::session_protection_label(),
        "vault_path": Vault::vault_dir().to_string_lossy(),
        "active_project": core::resolve_active_project(),
        "credential_count": vault.credential_count().map_err(vault_error)?,
        "created_at": vault.vault_created_at().map_err(vault_error)?,
        "owner_pid": std::process::id(),
        "protocol_version": PROTOCOL_VERSION,
        "desktop_build": super::DESKTOP_BUILD,
        "capabilities": ["relay", "agent_runs"],
        "agent_run_attention_id": unlocked_vault.as_ref().map(agent_runs::attention).transpose()?.flatten(),
        "relay_pending": relay_attention_id.is_some(),
        "relay_pairing_waiting": !session_active && relay::pairing_waiting(),
        "relay_attention_id": relay_attention_id.map(|id| id.to_string()),
        "relay_session_expired": relay::owner_session_expired(unlocked_vault.as_ref().unwrap_or(&vault)),
    });
    #[cfg(target_os = "macos")]
    let status = {
        let mut status = status;
        status["touch_id_enabled"] = json!(core::touch_id::enrolled());
        status["touch_id_supported"] = json!(core::touch_id::available());
        status["touch_id_available"] =
            json!(!session_active && status["touch_id_supported"] == true);
        status
    };
    Ok(status)
}

#[cfg(target_os = "macos")]
fn touch_id_response(method: &str, params: &Value) -> Result<Value, Value> {
    let enable = matches!(method, "enable_touch_id" | "enroll_touch_id");
    if params
        .as_object()
        .is_none_or(|fields| fields.len() != usize::from(enable))
    {
        return Err(error_body(
            "invalid_input",
            "Unexpected Touch ID parameters",
        ));
    }
    if method == "enroll_touch_id" {
        let password = Zeroizing::new(required_string(params, "password")?);
        let vault = Vault::open_with_session().map_err(vault_error)?;
        core::touch_id::enroll(&vault, &password).map_err(vault_error)?;
        return Ok(json!({"touch_id_enabled": true}));
    }
    if method == "disable_touch_id" {
        let vault = Vault::open_with_session().map_err(vault_error)?;
        core::touch_id::disable(&vault).map_err(vault_error)?;
        return Ok(json!({"touch_id_enabled": false}));
    }
    let password = if enable {
        Some(Zeroizing::new(required_string(params, "password")?))
    } else {
        None
    };
    let vault = Vault::open().map_err(vault_error)?;
    core::touch_id::unlock(
        &vault,
        password.as_ref().map(|p| p.as_str()),
        TRAY_SESSION_MINUTES,
    )
    .map_err(vault_error)?;
    Ok(unlocked_response(&vault))
}

/// The session and remembered protector end in every committed case;
/// `session_active` reports whether a new-key session replaced them.
fn change_master_password_response(params: &Value) -> Result<Value, Value> {
    let current = params
        .get("current_password")
        .and_then(Value::as_str)
        .ok_or_else(|| error_body("invalid_input", "current_password is required"))?;
    let new = zeroize::Zeroizing::new(required_string(params, "new_password")?);
    let confirm = zeroize::Zeroizing::new(required_string(params, "confirm_password")?);
    let change = Vault::change_master_password(current, &new, &confirm).map_err(vault_error)?;
    let keys = &change.relay_seal_keys;
    #[cfg(feature = "experimental-sync")]
    if crate::cloud::auto::reseal(&keys.previous, &keys.next).is_err() {
        tracing::warn!(
            "Cloud automatic sync could not preserve the device after the password change"
        );
    }
    if crate::cloud::reseal_sync_refresh(&keys.previous, &keys.next).is_err() {
        tracing::warn!("Cloud sync renewal ended after the master password change");
    }
    if let Err(error) = crate::cloud::reseal_owner_relay_refresh(&keys.previous, &keys.next) {
        tracing::warn!(%error, "Cloud Relay renewal ended after the master password change");
    }
    clear_pending_work();
    Ok(json!({ "session_active": change.session_active, "protector_cleared": true }))
}

fn passphrase_unlock_response(method: &str, params: &Value) -> Result<Value, Value> {
    let invalid = || error_body("invalid_input", "Invalid passphrase unlock request.");
    let fields = params.as_object().ok_or_else(invalid)?;
    let input = |name: &str| {
        fields
            .get(name)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(invalid)
    };
    match (method, fields.len()) {
        ("unlock_passphrase", 1) => {
            let phrase = input("approval_passphrase")?;
            let vault = Vault::open().map_err(vault_error)?;
            core::approval_unlock::unlock(&vault, phrase, TRAY_SESSION_MINUTES)
                .map_err(passphrase_error)?;
            Ok(unlocked_response(&vault))
        }
        ("enable_passphrase_unlock", 2) => {
            let master = input("master_password")?;
            let phrase = input("approval_passphrase")?;
            let vault = Vault::open_with_session().map_err(vault_error)?;
            core::approval_unlock::enable(&vault, master, phrase).map_err(passphrase_error)?;
            Ok(json!({"passphrase_unlock_enabled": true}))
        }
        ("disable_passphrase_unlock", 0) => {
            let vault = Vault::open_with_session().map_err(vault_error)?;
            core::approval_unlock::disable(&vault).map_err(vault_error)?;
            Ok(json!({"passphrase_unlock_enabled": false}))
        }
        _ => Err(invalid()),
    }
}

fn passphrase_error(error: VaultError) -> Value {
    match error {
        VaultError::AuthRejected("relay critical passphrase rejected") => {
            error_body("unauthorized", "Incorrect approval passphrase.")
        }
        _ => vault_error(error),
    }
}

fn unlock_response(params: &Value) -> Result<Value, Value> {
    if params
        .get("remember")
        .is_some_and(|value| !value.is_boolean())
    {
        return Err(error_body("invalid_input", "remember must be a boolean"));
    }
    let password = zeroize::Zeroizing::new(required_string(params, "password")?);
    let mut vault = Vault::open().map_err(vault_error)?;
    vault
        .unlock_with_timeout(&password, Some(TRAY_SESSION_MINUTES))
        .map_err(vault_error)?;
    if params.get("remember").and_then(Value::as_bool) == Some(true)
        && let Err(error) = vault.remember_protector(None)
    {
        vault.lock().map_err(vault_error)?;
        return Err(vault_error(error));
    }
    Ok(unlocked_response(&vault))
}

fn unlocked_response(vault: &Vault) -> Value {
    audit::log_event(
        vault.db(),
        "VaultUnlocked",
        None,
        None,
        None,
        None,
        None,
        None,
        false,
        None,
        None,
    );
    json!({ "session_active": true })
}

fn lock_response() -> Result<Value, Value> {
    let mut vault = Vault::open().map_err(vault_error)?;
    vault.lock().map_err(vault_error)?;
    Ok(json!({ "session_active": false }))
}

fn list_credentials_response(params: &Value) -> Result<Value, Value> {
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let all_projects = params
        .get("all_projects")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let project = params
        .get("project")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(core::resolve_active_project);
    // Keep scope labels and credentials in the same SQLite read snapshot.
    let snapshot = vault
        .db()
        .unchecked_transaction()
        .map_err(VaultError::from)
        .map_err(vault_error)?;
    let credentials = if all_projects {
        vault.list_credentials().map_err(vault_error)?
    } else {
        vault
            .list_credentials_in_project(&project)
            .map_err(vault_error)?
    };
    let partitions = vault.list_partitions().map_err(vault_error)?;
    let projects = vault.list_projects().map_err(vault_error)?;
    #[cfg(target_os = "macos")]
    let ring_policy_supported = vault.ensure_access_ring_policy().is_ok();
    let credentials = credentials
        .iter()
        .map(|credential| {
            let mut metadata = credential_metadata(credential);
            let partition = partitions
                .iter()
                .find(|partition| Some(&partition.id) == credential.partition_id.as_ref())
                .ok_or_else(|| error_body("unavailable", "credential partition is unavailable"))?;
            let project = projects
                .iter()
                .find(|project| Some(&project.id) == partition.project_id.as_ref())
                .ok_or_else(|| error_body("unavailable", "credential project is unavailable"))?;
            metadata["partition"] = json!(partition.name);
            metadata["project"] = json!(project.name);
            // Keep existing inventory controls usable if a ring cannot be edited.
            #[cfg(target_os = "macos")]
            if ring_policy_supported && let Ok(ring) = vault.explicit_access_ring(&credential.id) {
                metadata["access_ring"] = json!(ring);
                metadata["project_id"] = json!(project.id);
                #[cfg(feature = "trusted-devices")]
                if ring == Some(AccessRing::Critical)
                    && credential.lifecycle_state == core::LIFECYCLE_ACTIVE
                {
                    metadata["native_disclosure"] = json!(true);
                }
            }
            Ok(metadata)
        })
        .collect::<Result<Vec<_>, Value>>()?;
    snapshot
        .commit()
        .map_err(VaultError::from)
        .map_err(vault_error)?;
    Ok(json!({
        "project": if all_projects { "*" } else { &project },
        "credentials": credentials,
    }))
}

#[cfg(target_os = "macos")]
fn set_access_ring_response(params: &Value) -> Result<Value, Value> {
    let invalid = || {
        error_body(
            "invalid_input",
            "Invalid access ring change. Select the credential again.",
        )
    };
    if params.as_object().is_none_or(|fields| {
        fields
            .keys()
            .any(|key| !matches!(key.as_str(), "review" | "ring" | "password"))
    }) || params["review"].get("access_ring").is_none()
    {
        return Err(invalid());
    }
    let review = AccessRingReview::deserialize(&params["review"]).map_err(|_| invalid())?;
    let ring = AccessRing::deserialize(&params["ring"]).map_err(|_| invalid())?;
    let password = params
        .get("password")
        .map(|value| value.as_str().ok_or_else(invalid))
        .transpose()?;
    let sanitized_error = |error| match error {
        VaultError::CredentialNotFound(_)
        | VaultError::ProjectNotFound(_)
        | VaultError::AuthRejected(STALE_RING_REVIEW) => error_body(
            "stale_review",
            "The credential changed. Review its current access ring.",
        ),
        VaultError::AuthRejected(RING_PASSWORD_REQUIRED) => error_body(
            "password_required",
            "Enter the vault master password in the tray.",
        ),
        VaultError::AuthRejected(_) => error_body(
            "unauthorized",
            "Owner confirmation failed. Check the vault session and try again.",
        ),
        VaultError::Locked | VaultError::SessionInvalid | VaultError::SessionExpired => error_body(
            "locked",
            "The vault is locked. Unlock it and review the access ring again.",
        ),
        _ => error_body(
            "unavailable",
            "Could not change the access ring. Check the credential before retrying.",
        ),
    };
    let vault = Vault::open_with_session().map_err(sanitized_error)?;
    vault
        .set_reviewed_access_ring(&review, ring, password)
        .map_err(sanitized_error)?;
    Ok(json!({ "access_ring": ring }))
}

fn list_projects_response() -> Result<Value, Value> {
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let active = core::resolve_active_project();
    let projects = vault.list_projects().map_err(vault_error)?;
    Ok(json!({
        "projects": projects.iter().map(|project| {
            Ok(json!({
                "name": project.name,
                "description": project.description,
                "active": project.name == active,
                "partition_count": vault.project_partition_count(&project.id).map_err(vault_error)?,
            }))
        }).collect::<Result<Vec<_>, Value>>()?,
    }))
}

fn list_partitions_response(params: &Value) -> Result<Value, Value> {
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let project = params
        .get("project")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(core::resolve_active_project);
    let partitions = vault
        .list_partitions_in_project(&project)
        .map_err(vault_error)?;
    Ok(json!({
        "project": project,
        "partitions": partitions.iter().map(|partition| {
            Ok(json!({
                "name": partition.name,
                "description": partition.description,
                "credential_count": vault.partition_credential_count(&partition.id).map_err(vault_error)?,
            }))
        }).collect::<Result<Vec<_>, Value>>()?,
    }))
}

fn add_credential_response(params: &Value) -> Result<Value, Value> {
    require_destination_confirmation(params)?;
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let name = required_string(params, "name")?;
    let type_str = params
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("api_key");
    let value = required_string(params, "value")?;
    let credential_type = CredentialType::from_str_with_params(
        type_str,
        params.get("header_name").and_then(Value::as_str),
        params.get("param_name").and_then(Value::as_str),
    )
    .map_err(vault_error)?;
    if credential_type == CredentialType::WebsiteLogin {
        return Err(error_body(
            "invalid_input",
            "website_login credentials must be created with generate_login",
        ));
    }
    let description = optional_string(params, "description");
    let hosts = optional_string(params, "hosts");
    let tags = optional_string(params, "tags");
    let partition = optional_string(params, "partition");
    let project = optional_string(params, "project");
    let project_name = project
        .as_deref()
        .map(str::to_string)
        .unwrap_or_else(core::resolve_active_project);
    let created = vault
        .add_credential(AddCredentialRequest {
            name: &name,
            credential_type,
            value: &value,
            description: description.as_deref(),
            hosts: hosts.as_deref(),
            tags: tags.as_deref(),
            partition: partition.as_deref(),
            project: project.as_deref(),
            origin: None,
            lifecycle_state: None,
            review_at: None,
        })
        .map_err(vault_error)?;
    audit::log_event(
        vault.db(),
        "CredentialAdded",
        Some(&name),
        Some(&created.wisp_token),
        None,
        None,
        None,
        None,
        false,
        None,
        Some(&project_name),
    );
    Ok(json!({
        "credentials": [credential_metadata(&created)],
        "project": project_name,
    }))
}

fn add_template_response(params: &Value) -> Result<Value, Value> {
    require_destination_confirmation(params)?;
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let template = required_string(params, "template")?;
    let name_prefix = required_string(params, "name_prefix")?;
    let application_key = required_string(params, "application_key")?;
    let application_secret = required_string(params, "application_secret")?;
    let consumer_key = required_string(params, "consumer_key")?;
    let description = optional_string(params, "description");
    let hosts = optional_string(params, "hosts");
    let tags = optional_string(params, "tags");
    let partition = optional_string(params, "partition");
    let project = optional_string(params, "project");
    let owned = expand_credential_template(
        &template,
        OvhApiTemplate {
            name_prefix: &name_prefix,
            application_key: &application_key,
            application_secret: &application_secret,
            consumer_key: &consumer_key,
            description: description.as_deref(),
            hosts: hosts.as_deref(),
            tags: tags.as_deref(),
            partition: partition.as_deref(),
            project: project.as_deref(),
        },
    )
    .map_err(vault_error)?;
    let requests: Vec<_> = owned.iter().map(|item| item.as_request()).collect();
    let created = vault
        .add_credentials_atomic(&requests)
        .map_err(vault_error)?;
    let project_name = project.unwrap_or_else(core::resolve_active_project);
    for credential in &created {
        audit::log_event(
            vault.db(),
            "CredentialAdded",
            Some(&credential.name),
            Some(&credential.wisp_token),
            None,
            None,
            None,
            None,
            false,
            None,
            Some(&project_name),
        );
    }
    Ok(json!({
        "credentials": created.iter().map(credential_metadata).collect::<Vec<_>>(),
        "project": project_name,
    }))
}

fn generate_login_response(params: &Value) -> Result<Value, Value> {
    require_destination_confirmation(params)?;
    let name = required_string(params, "name")?;
    let username = required_string(params, "username")?;
    let url = required_string(params, "url")?;
    let project = optional_string(params, "project").unwrap_or_else(core::resolve_active_project);
    let partition = optional_string(params, "partition");
    let vault = Vault::open_with_session().map_err(vault_error)?;
    // The generation form explicitly confirms creating this destination when
    // needed. Validate the URL before creating any metadata containers.
    core::parse_https_origin(&url).map_err(vault_error)?;
    match vault.get_project(&project) {
        Ok(_) => {}
        Err(VaultError::ProjectNotFound(_)) => {
            vault.create_project(&project, "").map_err(vault_error)?;
        }
        Err(error) => return Err(vault_error(error)),
    }
    if let Some(partition) = partition.as_deref() {
        match vault.get_partition_in_project(&project, partition) {
            Ok(_) => {}
            Err(VaultError::PartitionNotFound(_)) => {
                vault
                    .create_partition(partition, "", Some(&project))
                    .map_err(vault_error)?;
            }
            Err(error) => return Err(vault_error(error)),
        }
    }
    let credential = vault
        .generate_website_login(core::GenerateWebsiteLoginRequest {
            name: &name,
            username: &username,
            url: &url,
            project: Some(&project),
            partition: partition.as_deref(),
            review_at: Some(chrono::Utc::now() + chrono::Duration::days(180)),
            length: None,
            symbols: true,
        })
        .map_err(vault_error)?;
    audit::log_event(
        vault.db(),
        "WebsiteLoginCreated",
        Some(&name),
        None,
        Some(&credential.origin),
        None,
        None,
        None,
        false,
        None,
        Some(&project),
    );
    Ok(
        json!({ "credential": credential_metadata(&credential), "origin": credential.origin,
        "lifecycle_state": credential.lifecycle_state, "review_at": credential.review_at }),
    )
}

fn credential_metadata(credential: &core::Credential) -> Value {
    json!({
        "id": credential.id,
        "name": credential.name,
        "description": credential.description,
        "type": credential.credential_type.display_name(),
        "hosts": credential.hosts,
        "tags": credential.tags,
        "partition_id": credential.partition_id,
        "created_at": credential.created_at.to_rfc3339(),
        "updated_at": credential.updated_at.to_rfc3339(),
        "last_used_at": credential.last_used_at.map(|date| date.to_rfc3339()),
    })
}

fn initialize(params: &Value) -> Result<Value, Value> {
    if Vault::exists() {
        return Err(error_body("already_initialized", "a vault already exists"));
    }
    let password = Zeroizing::new(required_string(params, "password")?);
    let confirmation = Zeroizing::new(required_string(params, "password_confirmation")?);
    if *password != *confirmation {
        return Err(error_body("invalid_input", "passwords do not match"));
    }
    let vault = Vault::init(&password).map_err(vault_error)?;
    audit::log_event(
        vault.db(),
        "VaultCreated",
        None,
        None,
        None,
        None,
        None,
        None,
        false,
        None,
        None,
    );
    Ok(json!({"initialized": true, "session_active": true}))
}

fn create_project_response(params: &Value) -> Result<Value, Value> {
    let vault = Vault::open_with_session().map_err(vault_error)?;
    require_destination_confirmation(params)?;
    let name = required_string(params, "name")?;
    let description = params
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("");
    let project = vault
        .create_project(&name, description)
        .map_err(vault_error)?;
    Ok(json!({"name": project.name}))
}

fn create_partition_response(params: &Value) -> Result<Value, Value> {
    let vault = Vault::open_with_session().map_err(vault_error)?;
    require_destination_confirmation(params)?;
    let name = required_string(params, "name")?;
    let project = required_string(params, "project")?;
    let description = params
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("");
    let partition = vault
        .create_partition(&name, description, Some(&project))
        .map_err(vault_error)?;
    Ok(json!({"name": partition.name, "project": project}))
}

fn history_action(method: &str, params: &Value) -> Result<Value, Value> {
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let project = required_string(params, "project")?;
    match method {
        "history_list" | "history_trash" => {
            let name = if method == "history_list" {
                Some(required_string(params, "name")?)
            } else {
                None
            };
            let rows = vault
                .item_history(&project, name.as_deref(), method == "history_trash")
                .map_err(vault_error)?;
            Ok(json!({"items": rows}))
        }
        "history_restore" | "history_purge" => {
            require_destination_confirmation(params)?;
            let item = required_string(params, "item")?;
            let review = required_string(params, "review")?;
            if method == "history_restore" {
                let revision = required_string(params, "revision")?;
                vault
                    .restore_item(&project, &item, &review, &revision)
                    .map_err(vault_error)?;
            } else {
                vault
                    .purge_item_history(&project, &item, &review)
                    .map_err(vault_error)?;
            }
            Ok(json!({"ok":true}))
        }
        _ => Err(json!({"message":"Unknown history action"})),
    }
}

fn credential_action(method: &str, params: &Value) -> Result<Value, Value> {
    let vault = Vault::open_with_session().map_err(vault_error)?;
    let name = required_string(params, "name")?;
    let project = required_string(params, "project")?;
    let credential = vault
        .get_credential_in_project(&project, &name)
        .map_err(vault_error)?;
    if method == "get_token" {
        // Only the native host consumes this capability to copy it. No value is decrypted.
        return Ok(json!({"token": credential.wisp_token}));
    }
    require_destination_confirmation(params)?;
    if method == "rotate_credential" {
        vault
            .rotate_wisp_token_in_project(&project, &name)
            .map_err(vault_error)?;
        audit::log_event(
            vault.db(),
            "CredentialRotated",
            Some(&name),
            None,
            None,
            None,
            None,
            None,
            false,
            None,
            Some(&project),
        );
    } else {
        vault
            .remove_credential_in_project(&project, &name)
            .map_err(vault_error)?;
    }
    Ok(json!({"credential": credential_metadata(&credential), "project": project}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_passphrase_unlock_requires_local_enrollment() {
        const FLAG: &str = "WISPKEY_TEST_TRAY_PASSPHRASE";
        if std::env::var_os(FLAG).is_none() {
            let dir = tempfile::tempdir().unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact","modules::owner_ipc::dispatch::tests::tray_passphrase_unlock_requires_local_enrollment"])
                .env(FLAG,"1").env("WISPKEY_VAULT_PATH",dir.path())
                .env("WISPKEY_PROTECTOR","file").env("WISPKEY_SESSION_TIMEOUT","30")
                .output().unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed")
            );
            return;
        }
        let master = "synthetic-owner-master";
        let phrase = "synthetic-owner-approval";
        let vault = Vault::init(master).unwrap();
        vault.relay_set_critical_passphrase(None, phrase).unwrap();
        let send = |method: &str, params: Value| {
            let reply = handle_request(json!({"method":method, "params":params}));
            let text = reply.to_string();
            assert!(!text.contains(master) && !text.contains(phrase));
            reply
        };
        let unlock = || send("unlock_passphrase", json!({"approval_passphrase":phrase}));
        let enable = || {
            send(
                "enable_passphrase_unlock",
                json!({"approval_passphrase":phrase, "master_password":master}),
            )
        };
        assert_eq!(
            send("status", json!({}))["result"]["approval_passphrase_set"],
            true
        );
        assert!(!core::approval_unlock::enrolled());
        for method in [
            "unlock_passphrase",
            "enable_passphrase_unlock",
            "disable_passphrase_unlock",
        ] {
            assert_eq!(
                send(method, json!({"verified":true,"key":"test"}))["error"]["code"],
                "invalid_input"
            );
        }
        assert_eq!(unlock()["ok"], false);
        let before = Vault::session_metadata().unwrap();
        assert_eq!(enable()["result"]["passphrase_unlock_enabled"], true);
        assert_eq!(Vault::session_metadata().unwrap(), before);
        assert_eq!(send("lock", json!({}))["ok"], true);
        let status = send("status", json!({}));
        assert_eq!(status["result"]["passphrase_unlock_enabled"], true);
        assert!(status["result"]["approval_passphrase_set"].is_null());
        assert_eq!(enable()["ok"], false);
        assert_eq!(
            send("unlock_passphrase", json!({"approval_passphrase":master}))["error"]["code"],
            "unauthorized"
        );
        assert!(Vault::session_metadata().is_err());
        assert_eq!(unlock()["result"]["session_active"], true);
        assert_eq!(Vault::session_metadata().unwrap().1, TRAY_SESSION_MINUTES);
        assert_eq!(
            send("disable_passphrase_unlock", json!({}))["result"]["passphrase_unlock_enabled"],
            false
        );
        assert_eq!(send("lock", json!({}))["ok"], true);
        assert_eq!(unlock()["ok"], false);
        assert_eq!(
            send("unlock", json!({"password":master}))["result"]["session_active"],
            true
        );
    }

    #[cfg(all(target_os = "macos", feature = "trusted-devices"))]
    #[test]
    fn critical_disclosure_is_not_an_owner_socket_method() {
        for action in ["reveal", "copy"] {
            let response = handle_request(json!({
                "method":"critical_secret",
                "params":{"action":action,"review":{},"touch_id_verified":true}
            }));
            assert_eq!(response["ok"], false);
            assert_eq!(response["error"]["message"], "unknown owner action");
            assert!(response.get("result").is_none());
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rejects_caller_supplied_touch_id_verification_and_keys_before_opening_vault() {
        for method in [
            "unlock_touch_id",
            "enable_touch_id",
            "enroll_touch_id",
            "disable_touch_id",
        ] {
            let response = handle_request(json!({
                "method":method, "params":{"verified":true, "key":"fixture-key"}
            }));
            assert_eq!(response["error"]["code"], "invalid_input");
            assert!(!response.to_string().contains("fixture-key"));
        }
        assert!(touch_id_response("enable_touch_id", &json!({})).is_err());
    }
}
