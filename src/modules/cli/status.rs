use crate::core::{self, Vault};
use crate::proxy::lifecycle;

use super::shared::{json_output, print_json};

fn relay_summary() -> String {
    let Ok((status, expired, sealed)) = crate::cloud::relay_diagnostics() else {
        return "configuration unreadable".into();
    };
    if !expired && !status.authenticated {
        return "signed out".into();
    }
    let state = if expired { "expired" } else { "signed in" };
    let renewal = if sealed {
        "sealed renewal saved"
    } else {
        "sign in again to enable renewal"
    };
    let expiry = status
        .expires_at
        .and_then(|seconds| chrono::DateTime::from_timestamp(seconds, 0))
        .map(|time| format!(", expiry {}", time.to_rfc3339()))
        .unwrap_or_default();
    format!("{state}{expiry}, {renewal}")
}

pub async fn handle_status() {
    if crate::IS_DEV && !json_output() {
        println!("WispKey Dev {}", crate::BUILD_VERSION);
    }
    if !Vault::exists() {
        if json_output() {
            print_json(serde_json::json!({
                "initialized": false,
                "vault_path": Vault::vault_dir().to_string_lossy(),
                "session_active": false,
                "session_protection": Vault::session_protection_label(),
                "proxy_running": false,
                "active_project": core::resolve_active_project(),
                "credential_count": 0,
            }));
            return;
        }
        println!("Vault: not initialized");
        println!("Run `wispkey init` to create a vault.");
        return;
    }

    let vault = Vault::open();
    match vault {
        Ok(v) => {
            let count = v.credential_count().unwrap_or(0);
            let created = v
                .vault_created_at()
                .unwrap_or_else(|_| "unknown".to_string());
            let session_active = Vault::open_with_session().is_ok();
            let (session_expires_at, session_timeout_minutes) = if session_active {
                Vault::session_metadata()
                    .ok()
                    .map(|(issued_at, timeout)| {
                        let expires_at = if timeout > 0 {
                            issued_at
                                .checked_add_signed(chrono::Duration::minutes(timeout))
                                .map(|ts| ts.to_rfc3339())
                        } else {
                            None
                        };
                        (expires_at, Some(timeout))
                    })
                    .unwrap_or((None, None))
            } else {
                (None, None)
            };
            let protector = Vault::protector_status();
            let proxy_status = lifecycle::read_status().await;

            if json_output() {
                print_json(serde_json::json!({
                    "vault_path": Vault::vault_dir().to_string_lossy(),
                    "created_at": created,
                    "credential_count": count,
                    "session_active": session_active,
                    "session_timeout_minutes": session_timeout_minutes,
                    "session_expires_at": session_expires_at,
                    "session_protection": Vault::session_protection_label(),
                    "protector_available": protector.available,
                    "protector_backend": protector.backend.map(|backend| backend.label()),
                    "protector_preference": protector.preference,
                    "protector_timeout_minutes": protector.timeout_minutes,
                    "protector_expires_at": protector.expires_at.map(|ts| ts.to_rfc3339()),
                    "active_project": core::resolve_active_project(),
                    "proxy_running": proxy_status.running,
                    "proxy_status": proxy_status.state.as_str(),
                    "proxy": proxy_status.metadata.as_ref().map(lifecycle::ProxyMetadata::public_json),
                    "proxy_check_error": proxy_status.check_error,
                }));
                return;
            }

            println!("Vault:       {}", Vault::vault_dir().display());
            println!("Created:     {}", created);
            println!("Credentials: {}", count);
            println!(
                "Session:     {}",
                if session_active { "active" } else { "locked" }
            );
            println!("Relay login: {}", relay_summary());
            println!("Protection:  {}", Vault::session_protection_label());
            if let Some(expires_at) = session_expires_at {
                println!("Expires:     {}", expires_at);
            }
            println!(
                "Protector:   {}",
                if protector.available && protector.timeout_minutes.is_none() {
                    "os (saved, expiry not checked)"
                } else if protector.available {
                    protector
                        .backend
                        .map(|backend| backend.label())
                        .unwrap_or("available")
                } else {
                    "none"
                }
            );

            if let Some(metadata) = &proxy_status.metadata {
                let detail = proxy_status
                    .check_error
                    .as_deref()
                    .map(|e| format!(": {}", e))
                    .unwrap_or_default();
                println!(
                    "Proxy:       {} (PID {}, port {}{})",
                    proxy_status.state.as_str(),
                    metadata.pid,
                    metadata.port,
                    detail
                );
            } else {
                println!("Proxy:       stopped");
            }
        }
        Err(e) => {
            eprintln!("Error: {}", e);
        }
    }
}
