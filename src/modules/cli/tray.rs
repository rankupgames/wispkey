use std::process::Command;
use std::time::{Duration, Instant};

use crate::owner_ipc;

/// Starts the owner IPC server, optionally spawning the tray UI binary.
pub async fn handle_tray(ipc_only: bool) {
    if !ipc_only && owner_ipc::is_live().await {
        if !owner_ipc::desktop_build_matches().await {
            eprintln!(
                "Error: Restart the WispKey owner service with the installed CLI and tray from the same build"
            );
            crate::cli::exit(1);
        }
        spawn_tray_ui();
        return;
    }

    if ipc_only {
        if let Err(error) = owner_ipc::serve().await {
            eprintln!("Error: {}", error);
            crate::cli::exit(1);
        }
        return;
    }

    let server = tokio::spawn(owner_ipc::serve());
    let deadline = Instant::now() + Duration::from_secs(5);
    while !owner_ipc::is_live().await {
        if server.is_finished() || Instant::now() >= deadline {
            eprintln!("Error: owner IPC did not start");
            crate::cli::exit(1);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    spawn_tray_ui();
    if let Err(error) = server.await.expect("owner IPC task panicked") {
        eprintln!("Error: {}", error);
        crate::cli::exit(1);
    }
}

fn spawn_tray_ui() {
    #[cfg(target_os = "macos")]
    owner_ipc::prepare_desktop();
    let candidates = tray_binary_candidates();
    for path in candidates {
        let mut command = Command::new(&path);
        if crate::IS_DEV {
            command.env("WISPKEY_VAULT_PATH", crate::core::Vault::vault_dir());
        }
        match command.spawn() {
            Ok(_) => return,
            Err(error) => {
                tracing::debug!(path = %path, error = %error, "failed to spawn tray UI");
            }
        }
    }
    eprintln!(
        "Note: wispkey-tray GUI was not found. Owner IPC is running; use `wispkey-tray` or `--ipc-only`."
    );
}

fn tray_binary_candidates() -> Vec<String> {
    let mut candidates = Vec::new();
    if let Ok(current) = std::env::current_exe()
        && let Some(parent) = current.parent()
    {
        candidates.push(parent.join("wispkey-tray").to_string_lossy().into_owned());
        candidates.push(
            parent
                .join("wispkey-tray.exe")
                .to_string_lossy()
                .into_owned(),
        );
    }
    if !crate::IS_DEV {
        candidates.push("wispkey-tray".to_string());
    }
    candidates
}
