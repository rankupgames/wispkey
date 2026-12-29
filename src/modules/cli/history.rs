use super::shared::{json_output, print_json};
use crate::core::{Result, Vault, VaultError};
use clap::{Args, Subcommand};

#[derive(Args)]
pub struct HistoryTarget {
    #[arg(long)]
    project: String,
    /// Item id from a fresh history listing.
    #[arg(long)]
    item: String,
    /// Review marker from that listing and unlock session.
    #[arg(long)]
    review: String,
}

#[derive(Subcommand)]
pub enum HistoryCommand {
    /// List local revisions without values, tokens or provider identifiers.
    List {
        #[arg(long)]
        project: String,
        #[arg(long)]
        name: Option<String>,
    },
    /// Show removed items. Restore the most recent trash revision first.
    Trash {
        #[arg(long)]
        project: String,
    },
    /// Restore a reviewed revision. Removed items receive a new identity and token.
    Restore {
        #[command(flatten)]
        target: HistoryTarget,
        #[arg(long)]
        revision: String,
    },
    /// Permanently remove this local history. External copies and backups remain.
    Purge {
        #[command(flatten)]
        target: HistoryTarget,
        /// Confirm removal of every retained revision for this item.
        #[arg(long)]
        confirm: bool,
    },
}

pub fn handle_history(command: HistoryCommand) {
    if let Err(error) = run(command) {
        eprintln!("History unavailable: {error}");
        crate::cli::exit(1);
    }
}

fn run(command: HistoryCommand) -> Result<()> {
    let vault = Vault::open_with_session()?;
    let (project, name, trash) = match command {
        HistoryCommand::List { project, name } => (project, name, false),
        HistoryCommand::Trash { project } => (project, None, true),
        HistoryCommand::Restore { target, revision } => {
            vault.restore_item(&target.project, &target.item, &target.review, &revision)?;
            success("Revision restored.");
            return Ok(());
        }
        HistoryCommand::Purge { target, confirm } => {
            if !confirm {
                return Err(VaultError::AuthRejected(
                    "purge requires --confirm. Backups and external copies remain",
                ));
            }
            vault.purge_item_history(&target.project, &target.item, &target.review)?;
            success("Local history purged. Backups and external copies remain.");
            return Ok(());
        }
    };
    let items = vault.item_history(&project, name.as_deref(), trash)?;
    if json_output() {
        print_json(serde_json::json!({"items": items}));
    } else {
        if items.is_empty() {
            println!("No matching local history.");
        }
        for item in items {
            println!(
                "{:?} in {:?} / {:?}",
                item.name, item.project, item.partition
            );
            println!("  --item {} --review {}", item.item_id, item.review);
            if !item.can_restore {
                println!("  Name or location changed. Restore unavailable.");
            }
            for row in item.revisions {
                println!(
                    "  {}  {}  {}  --revision {}",
                    row.position,
                    row.recorded_at,
                    row.action.label(),
                    row.id
                );
            }
        }
    }
    Ok(())
}

fn success(message: &str) {
    if json_output() {
        print_json(serde_json::json!({"ok":true}));
    } else {
        println!("{message}");
    }
}
