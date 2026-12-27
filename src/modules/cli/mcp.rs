use crate::core::Vault;
use crate::mcp;

pub async fn handle_relay_mcp_serve() {
    if let Err(e) = mcp::run_relay_mcp_server().await {
        eprintln!("MCP server error: {}", e);
        crate::cli::exit(1);
    }
}

pub async fn handle_mcp_serve() {
    // Without a password, do not wait here for a scan that holds the session:
    // the server must read requests at once to know that they came before it.
    if let Ok(password) = std::env::var("WISPKEY_PASSWORD")
        && Vault::open_with_session().is_err()
    {
        match Vault::open() {
            Ok(mut vault) => {
                if let Err(e) = vault.unlock(&password) {
                    eprintln!(
                        "Warning: auto-unlock via WISPKEY_PASSWORD failed: {}. Continuing with locked vault and env sideloads only.",
                        e
                    );
                }
            }
            Err(e) => {
                eprintln!(
                    "Warning: vault unavailable for auto-unlock: {}. Continuing with env sideloads only.",
                    e
                );
            }
        }
    }

    if let Err(e) = mcp::run_mcp_server().await {
        eprintln!("MCP server error: {}", e);
        crate::cli::exit(1);
    }
}
