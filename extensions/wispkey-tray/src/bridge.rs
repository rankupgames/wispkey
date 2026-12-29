//! Renderer trust boundary. Only native token copy may request an opaque token.

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::owner_client::{OwnerClient, clear_json, failure};
use crate::popout::{Anchor, Popout};
use crate::update::Updater;
#[cfg(all(target_os = "macos", feature = "trusted-devices"))]
use wispkey::core::access_ring::TraySecretRequest;

const MAX_RENDERER_BYTES: usize = 1024 * 1024;
const ACCOUNT_URL: &str = "https://app.wispkey.com/";

#[derive(Default)]
pub(super) struct RendererBridge {
    clipboard: Option<arboard::Clipboard>,
    update: Updater,
}

// This type is private to the native bridge; it is not an owner IPC contract.
enum HostCommand {
    CloseWindow,
    UpdateStatus,
    UpdateDownload,
    UpdateInstall,
    ViewAccount,
    ResizeWindow(Option<f64>),
    ChooseImportFiles,
    ChooseImportDirectory,
    ClipboardImport(Value),
    CopyToken(Value),
    #[cfg(all(target_os = "macos", feature = "trusted-devices"))]
    CriticalSecret(TraySecretRequest),
    #[cfg(target_os = "macos")]
    ChangeAccessRing(crate::ring_prompt::RingChange),
    #[cfg(target_os = "macos")]
    RingRequestExpired,
    Owner(Value),
    Unavailable,
}

impl RendererBridge {
    pub(super) fn restarting(&self) -> bool {
        self.update.restarting()
    }

    pub(super) fn release_clipboard(&mut self) {
        #[cfg(all(target_os = "macos", feature = "trusted-devices"))]
        TraySecretRequest::clear_clipboard();
        self.clipboard.take();
    }

    /// Returns true only when the renderer requests destruction of this popout.
    pub(super) fn handle_request(
        &mut self,
        dialog: &mut Popout,
        owner: &OwnerClient,
        body: &str,
        anchor: Option<Anchor>,
    ) -> bool {
        let Some((id, command)) = decode(body) else {
            return false;
        };
        match command {
            HostCommand::CloseWindow => return true,
            HostCommand::UpdateStatus => deliver(dialog, &id, &self.update.status()),
            HostCommand::UpdateDownload => deliver(dialog, &id, &self.update.download()),
            HostCommand::UpdateInstall => deliver(dialog, &id, &self.update.install()),
            HostCommand::ViewAccount => {
                let response = match open::that_detached(ACCOUNT_URL) {
                    Ok(()) => json!({"ok":true,"result":{"opened":true}}),
                    Err(_) => failure("unavailable", "Could not open your browser"),
                };
                deliver(dialog, &id, &response);
            }
            HostCommand::ResizeWindow(height) => {
                match height.filter(|height| height.is_finite() && *height > 0.0) {
                    Some(height) => {
                        dialog.resize(height, anchor);
                        deliver(dialog, &id, &json!({"ok":true,"result":{"resized":true}}));
                    }
                    None => deliver(
                        dialog,
                        &id,
                        &failure("invalid_input", "window height is invalid"),
                    ),
                }
            }
            HostCommand::ChooseImportFiles | HostCommand::ChooseImportDirectory => {
                let paths = dialog
                    .choose_import_paths(matches!(command, HostCommand::ChooseImportDirectory));
                deliver(
                    dialog,
                    &id,
                    &json!({"ok":true,"result":{"cancelled":paths.is_none(),"paths":paths.unwrap_or_default()}}),
                );
                dialog.focus();
            }
            HostCommand::ClipboardImport(mut params) => {
                #[cfg(all(target_os = "macos", feature = "trusted-devices"))]
                if TraySecretRequest::owns_clipboard() {
                    clear_json(&mut params);
                    deliver(
                        dialog,
                        &id,
                        &failure("unavailable", "Copy other text before importing."),
                    );
                    return false;
                }
                let result = clipboard_mut(&mut self.clipboard)
                    .and_then(|clipboard| {
                        clipboard.get_text().map(Zeroizing::new).map_err(|_| {
                            failure("clipboard_unavailable", "clipboard text is unavailable")
                        })
                    })
                    .and_then(|content| clipboard_preview(&content, &params));
                clear_json(&mut params);
                match result {
                    Ok(preview) => queue(
                        dialog,
                        owner,
                        &id,
                        json!({"id":id, "method":"import_preview", "params":preview}),
                        false,
                    ),
                    Err(error) => deliver(dialog, &id, &error),
                }
            }
            HostCommand::CopyToken(request) => queue(dialog, owner, &id, request, true),
            #[cfg(all(target_os = "macos", feature = "trusted-devices"))]
            HostCommand::CriticalSecret(review) => {
                if !dialog
                    .evaluate_script(&format!(r#"window.__wispkeyProgress?.({id},"prompt");"#))
                {
                    return false;
                }
                // This branch never queues an owner IPC request or receives a value.
                use wispkey::core::VaultError;
                let response = match dialog.present_critical(review) {
                    Ok(done) => json!({"ok":true,"result":{"cancelled":!done}}),
                    Err(
                        VaultError::Locked
                        | VaultError::SessionExpired
                        | VaultError::SessionInvalid,
                    ) => failure(
                        "locked",
                        "Unlock the vault and review the credential again.",
                    ),
                    Err(VaultError::AuthRejected("relay critical passphrase rejected")) => {
                        failure("unauthorized", "Incorrect approval passphrase.")
                    }
                    Err(VaultError::AuthRejected("owner confirmation failed")) => {
                        failure("unauthorized", "Incorrect master password.")
                    }
                    Err(
                        VaultError::CredentialNotFound(_)
                        | VaultError::ProjectNotFound(_)
                        | VaultError::AuthRejected(
                            "access ring review is stale" | "credential inactive",
                        ),
                    ) => failure("stale_review", "The credential changed. Review it again."),
                    Err(_) => failure(
                        "unavailable",
                        "Could not confirm this action. Review the credential again.",
                    ),
                };
                deliver(dialog, &id, &response);
            }
            #[cfg(target_os = "macos")]
            HostCommand::ChangeAccessRing(change) => {
                if !dialog
                    .evaluate_script(&format!(r#"window.__wispkeyProgress?.({id},"prompt");"#))
                {
                    return false;
                }
                match dialog.confirm_access_ring(change, &id) {
                    Ok(Some(mut request)) => {
                        if dialog.evaluate_script(&format!(
                            r#"window.__wispkeyProgress?.({id},"dispatch");"#
                        )) {
                            queue(dialog, owner, &id, request, false);
                        } else {
                            clear_json(&mut request);
                            deliver(
                                dialog,
                                &id,
                                &failure("unavailable", "Could not send the access ring change"),
                            );
                        }
                    }
                    Ok(None) => {
                        deliver(dialog, &id, &json!({"ok":true,"result":{"cancelled":true}}))
                    }
                    Err(error) => deliver(dialog, &id, &error),
                }
            }
            #[cfg(target_os = "macos")]
            HostCommand::RingRequestExpired => deliver(
                dialog,
                &id,
                &failure(
                    "timeout",
                    "The operation timed out before the desktop could accept it.",
                ),
            ),
            HostCommand::Owner(request) => queue(dialog, owner, &id, request, false),
            HostCommand::Unavailable => deliver(
                dialog,
                &id,
                &failure("invalid_input", "desktop action is unavailable"),
            ),
        }
        false
    }

    /// Replaces native token results before any response reaches the renderer.
    pub(super) fn respond(
        &mut self,
        dialog: Option<&mut Popout>,
        id: &Value,
        mut response: Value,
        copy_token: bool,
        activity: u64,
    ) {
        if let Some(dialog) = dialog {
            if dialog.touch_id_request.is_some()
                && dialog.touch_id_request.as_deref() == id.as_str()
            {
                dialog.touch_id_request = None;
                dialog.focus();
            }
            if copy_token && response["ok"] == true {
                copy_token_response(
                    &mut response,
                    &mut self.clipboard,
                    activity == dialog.activity(),
                );
            }
            deliver(dialog, id, &response);
        }
        clear_json(&mut response);
    }
}

fn decode(body: &str) -> Option<(Value, HostCommand)> {
    if body.len() > MAX_RENDERER_BYTES {
        return None;
    }
    let mut request = serde_json::from_str::<Value>(body).ok()?;
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let command = match method {
        "close_window" => HostCommand::CloseWindow,
        "update_status" | "update_download" | "update_install" | "view_account"
            if request["params"]
                .as_object()
                .is_some_and(|params| params.is_empty()) =>
        {
            match method {
                "update_status" => HostCommand::UpdateStatus,
                "update_download" => HostCommand::UpdateDownload,
                "update_install" => HostCommand::UpdateInstall,
                _ => HostCommand::ViewAccount,
            }
        }
        "resize_window" => HostCommand::ResizeWindow(request["params"]["height"].as_f64()),
        "choose_import_files" => HostCommand::ChooseImportFiles,
        "choose_import_directory" => HostCommand::ChooseImportDirectory,
        "clipboard_import" => HostCommand::ClipboardImport(request["params"].take()),
        "copy_token" => {
            request["method"] = json!("get_token");
            return Some((id, HostCommand::CopyToken(request)));
        }
        #[cfg(target_os = "macos")]
        "change_access_ring" | "critical_secret" => {
            let now = std::time::UNIX_EPOCH.elapsed().ok()?.as_millis();
            if request["accept_by"].as_u64().is_some_and(|deadline| {
                let deadline = u128::from(deadline);
                deadline > now && (method == "change_access_ring" || deadline <= now + 30_000)
            }) {
                match method {
                    "change_access_ring" => {
                        crate::ring_prompt::RingChange::parse(&mut request["params"])
                            .map_or(HostCommand::Unavailable, HostCommand::ChangeAccessRing)
                    }
                    #[cfg(feature = "trusted-devices")]
                    "critical_secret" => serde_json::from_value(request["params"].take())
                        .map_or(HostCommand::Unavailable, HostCommand::CriticalSecret),
                    _ => HostCommand::Unavailable,
                }
            } else {
                HostCommand::RingRequestExpired
            }
        }
        method if owner_method_allowed(method) => return Some((id, HostCommand::Owner(request))),
        _ => HostCommand::Unavailable,
    };
    clear_json(&mut request);
    Some((id, command))
}

/// Requests that can show the macOS Touch ID prompt. The popout must stay open
/// while the prompt has focus.
fn may_scan(request: &Value) -> bool {
    match request["method"].as_str() {
        Some("unlock_touch_id" | "enable_touch_id" | "enroll_touch_id") => true,
        Some("relay_decide_approval" | "agent_run_decide" | "trusted_devices") => {
            let params = &request["params"];
            let approving = if request["method"] == "trusted_devices" {
                params["review_id"].is_string() && params.get("cancel").is_none()
            } else {
                params["decision"] == "allow"
            };
            cfg!(target_os = "macos")
                && approving
                && params.get("approval_passphrase").is_none()
                && params.get("master_password").is_none()
        }
        _ => false,
    }
}

fn queue(dialog: &mut Popout, owner: &OwnerClient, id: &Value, request: Value, copy_token: bool) {
    let scan = may_scan(&request);
    if !owner.queue(dialog.id(), request, copy_token, dialog.activity()) {
        deliver(dialog, id, &failure("busy", "desktop is busy; try again"));
    } else if scan {
        dialog.touch_id_request = id.as_str().map(String::from);
    }
}

fn clipboard_mut(
    clipboard: &mut Option<arboard::Clipboard>,
) -> Result<&mut arboard::Clipboard, Value> {
    if clipboard.is_none() {
        *clipboard = Some(
            arboard::Clipboard::new()
                .map_err(|_| failure("clipboard_unavailable", "clipboard is unavailable"))?,
        );
    }
    clipboard
        .as_mut()
        .ok_or_else(|| failure("clipboard_unavailable", "clipboard is unavailable"))
}

fn copy_token_response(
    response: &mut Value,
    clipboard: &mut Option<arboard::Clipboard>,
    active: bool,
) {
    let copied = if !active {
        Err(failure("cancelled", "token copy was cancelled"))
    } else {
        response["result"]["token"]
            .as_str()
            .filter(|token| token.starts_with("wk_"))
            .ok_or_else(|| failure("invalid_response", "credential token is unavailable"))
            .and_then(|token| {
                clipboard_mut(clipboard)?
                    .set_text(token.to_owned())
                    .map_err(|_| failure("clipboard_unavailable", "could not copy the token"))
            })
    };
    clear_json(response);
    *response = copied.map_or_else(
        |error| error,
        |_| json!({"ok":true,"result":{"copied":true}}),
    );
}

fn clipboard_preview(content: &str, params: &Value) -> Result<Value, Value> {
    if content.trim().is_empty() {
        return Err(failure("invalid_input", "clipboard is empty"));
    }
    if content.len() > 1024 * 1024 {
        return Err(failure(
            "limit_exceeded",
            "clipboard exceeds the import limit",
        ));
    }
    let format = if content.trim_start().starts_with('{') {
        "json"
    } else if content.lines().any(|line| {
        line.trim_start()
            .split_once('=')
            .is_some_and(|(key, value)| {
                let key = key
                    .trim()
                    .strip_prefix("export ")
                    .unwrap_or(key.trim())
                    .trim();
                !key.is_empty()
                    && !value.is_empty()
                    && !value.starts_with('=')
                    && key.bytes().enumerate().all(|(index, ch)| {
                        ch == b'_' || ch.is_ascii_alphabetic() || (index > 0 && ch.is_ascii_digit())
                    })
            })
    }) {
        "env"
    } else {
        "secret"
    };
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.trim().is_empty());
    if format == "secret" && name.is_none() {
        return Err(failure("clipboard_name_required", "Name this credential"));
    }
    Ok(
        json!({"source":{"kind":"clipboard", "content":content, "format":format, "name":name}, "project":params.get("project"), "environment":params.get("environment")}),
    )
}

fn owner_method_allowed(method: &str) -> bool {
    #[cfg(target_os = "macos")]
    if matches!(
        method,
        "enroll_touch_id" | "enable_touch_id" | "unlock_touch_id" | "disable_touch_id"
    ) {
        return true;
    }
    matches!(
        method,
        "status"
            | "initialize"
            | "unlock"
            | "unlock_passphrase"
            | "enable_passphrase_unlock"
            | "disable_passphrase_unlock"
            | "lock"
            | "list_credentials"
            | "list_projects"
            | "list_partitions"
            | "create_project"
            | "create_partition"
            | "add_credential"
            | "add_template"
            | "generate_login"
            | "rotate_credential"
            | "history_list"
            | "history_trash"
            | "history_restore"
            | "history_purge"
            | "remove_credential"
            | "import_preview"
            | "import_review"
            | "import_commit"
            | "import_cancel"
            | "cloud_sync_sign_in"
            | "cloud_sync_sign_out"
            | "cloud_sync_cancel"
            | "trusted_devices"
            | "get_settings"
            | "set_settings"
            | "change_master_password"
            | "agent_run_list"
            | "agent_run_decide"
            | "agent_run_revoke"
            | "relay_status"
            | "relay_list_approvals"
            | "relay_set_approval_passphrase"
            | "relay_owner_sign_in"
            | "relay_decide_approval"
            | "relay_remove_unavailable"
            | "relay_prepare_transfer"
            | "relay_confirm_transfer"
    )
}

fn deliver(dialog: &Popout, id: &Value, response: &Value) {
    dialog.evaluate_script(&format!("window.__wispkeyResolve?.({id},{response});"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_renderer_requests_above_the_byte_limit() {
        let envelope = r#"{"id":"test","method":"status","params":{}}"#;
        let mut body = envelope.to_owned();
        body.push_str(&" ".repeat(MAX_RENDERER_BYTES - envelope.len()));
        assert!(matches!(decode(&body), Some((_, HostCommand::Owner(_)))));
        body.push(' ');
        assert!(decode(&body).is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn access_ring_prompt_requires_a_current_acceptance_deadline() {
        let mut request = json!({
            "id": "test",
            "method": "change_access_ring",
            "params": {"review": {
                "id": "fixture-id", "name": "fixture", "project": "fixture-project",
                "project_id": "fixture-project-id", "updated_at": "fixture-date",
                "access_ring": "routine",
            }, "ring": "critical"},
        });
        assert!(matches!(
            decode(&request.to_string()),
            Some((_, HostCommand::RingRequestExpired))
        ));
        request["accept_by"] = json!(1);
        assert!(matches!(
            decode(&request.to_string()),
            Some((_, HostCommand::RingRequestExpired))
        ));
        request["accept_by"] = json!(u64::MAX);
        assert!(matches!(
            decode(&request.to_string()),
            Some((_, HostCommand::ChangeAccessRing(_)))
        ));
    }

    #[test]
    fn renderer_cannot_call_access_ring_owner_ipc_directly() {
        assert!(!owner_method_allowed("critical_secret"));
        assert!(!owner_method_allowed("set_access_ring"));
        let (_, command) =
            decode(r#"{"id":"test","method":"set_access_ring","params":{}}"#).unwrap();
        assert!(matches!(command, HostCommand::Unavailable));
    }

    #[test]
    fn touch_id_actions_are_only_routed_to_the_macos_owner() {
        for method in [
            "enable_touch_id",
            "enroll_touch_id",
            "unlock_touch_id",
            "disable_touch_id",
        ] {
            assert_eq!(owner_method_allowed(method), cfg!(target_os = "macos"));
        }
        assert!(!owner_method_allowed("approve_touch_id"));
    }

    #[test]
    fn only_an_approval_without_a_passphrase_keeps_the_popout_for_a_scan() {
        let request = |params: Value| json!({"method":"relay_decide_approval","params":params});
        assert_eq!(
            may_scan(&request(json!({"id":"synthetic","decision":"allow"}))),
            cfg!(target_os = "macos")
        );
        assert!(!may_scan(&request(
            json!({"id":"synthetic","decision":"deny"})
        )));
        assert!(!may_scan(&request(json!({
            "id":"synthetic","decision":"allow","approval_passphrase":"synthetic"
        }))));
        assert!(!may_scan(&request(
            json!({"decision":"allow","master_password":"synthetic"})
        )));
        assert_eq!(
            may_scan(&json!({"method":"trusted_devices","params":{"review_id":"test"}})),
            cfg!(target_os = "macos")
        );
        assert!(!may_scan(
            &json!({"method":"trusted_devices","params":{"review_id":"test","cancel":true}})
        ));
        assert!(!may_scan(&json!({"method":"relay_list_approvals"})));
        assert_eq!(
            may_scan(&json!({"method":"agent_run_decide","params":{"decision":"allow"}})),
            cfg!(target_os = "macos")
        );
        assert!(!may_scan(
            &json!({"method":"agent_run_decide","params":{"decision":"deny"}})
        ));
    }

    #[test]
    fn obsolete_token_copy_never_opens_the_clipboard_or_retains_the_token() {
        let mut clipboard = None;
        let mut response = json!({"ok":true,"result":{"token":"wk_synthetic_token"}});
        copy_token_response(&mut response, &mut clipboard, false);
        assert!(clipboard.is_none());
        assert_eq!(response["ok"], false);
        assert_eq!(response["error"]["code"], "cancelled");
        assert!(!response.to_string().contains("wk_synthetic_token"));
    }

    #[test]
    fn clipboard_preview_requires_a_name_for_one_value_and_never_guesses_a_secret_as_env() {
        let value = "fixture-value==";
        assert_eq!(
            clipboard_preview(value, &json!({"project":"default"})).unwrap_err()["error"]["code"],
            "clipboard_name_required"
        );
        let preview = clipboard_preview(
            value,
            &json!({"project":"default","name":"clipboard-fixture"}),
        )
        .unwrap();
        assert_eq!(preview["source"]["format"], "secret");
        assert_eq!(preview["source"]["name"], "clipboard-fixture");
        assert_eq!(
            clipboard_preview("QUJDRA==", &json!({"project":"default"})).unwrap_err()["error"]["code"],
            "clipboard_name_required"
        );
        assert_eq!(
            clipboard_preview("FIXTURE_KEY=value", &json!({"project":"default"})).unwrap()["source"]
                ["format"],
            "env"
        );
        assert_eq!(
            clipboard_preview("{\"FIXTURE_KEY\":\"value\"}", &json!({"project":"default"}))
                .unwrap()["source"]["format"],
            "json"
        );
    }

    #[test]
    fn renderer_cannot_call_raw_token_or_server_shutdown_methods() {
        assert!(!owner_method_allowed("get_token"));
        assert!(!owner_method_allowed("shutdown"));
        assert!(!owner_method_allowed("cloud_login"));
        for method in [
            "cloud_sync_sign_in",
            "cloud_sync_sign_out",
            "cloud_sync_cancel",
        ] {
            assert!(owner_method_allowed(method));
        }
        assert!(owner_method_allowed("import_commit"));
        assert!(owner_method_allowed("change_master_password"));
        assert!(owner_method_allowed("relay_decide_approval"));
        assert!(owner_method_allowed("relay_prepare_transfer"));
        assert!(owner_method_allowed("relay_confirm_transfer"));
        for method in ["agent_run_list", "agent_run_decide", "agent_run_revoke"] {
            assert!(owner_method_allowed(method));
        }
        for method in [
            "get_token",
            "shutdown",
            "cloud_login",
            "agent_run_request",
            "agent_run_collect",
        ] {
            let (_, command) = decode(&json!({"method":method}).to_string()).unwrap();
            assert!(matches!(command, HostCommand::Unavailable));
        }
        let (_, command) =
            decode(r#"{"id":7,"method":"copy_token","params":{"name":"fixture"}}"#).unwrap();
        let HostCommand::CopyToken(mut request) = command else {
            panic!("token copy must stay native");
        };
        assert_eq!(request["method"], "get_token");
        assert_eq!(request["params"]["name"], "fixture");
        clear_json(&mut request);
        let (_, command) = decode(r#"{"method":"import_commit"}"#).unwrap();
        assert!(matches!(command, HostCommand::Owner(_)));
    }

    #[test]
    fn updater_and_account_link_accept_no_renderer_urls_or_paths() {
        for method in ["update_status", "update_download", "update_install"] {
            let (_, command) = decode(&json!({"method":method,"params":{}}).to_string()).unwrap();
            assert!(matches!(
                command,
                HostCommand::UpdateStatus
                    | HostCommand::UpdateDownload
                    | HostCommand::UpdateInstall
            ));
            let (_, command) =
                decode(&json!({"method":method,"params":{"path":"synthetic"}}).to_string())
                    .unwrap();
            assert!(matches!(command, HostCommand::Unavailable));
        }
        let view = |params: Value| {
            let request = json!({"method":"view_account","params":params});
            decode(&request.to_string()).unwrap().1
        };
        assert!(matches!(view(json!({})), HostCommand::ViewAccount));
        for params in [Value::Null, json!({"url":"https://other.example/"})] {
            assert!(matches!(view(params), HostCommand::Unavailable));
        }
        assert!(!owner_method_allowed("view_account"));
    }
}
