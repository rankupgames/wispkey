use tokio::process::Command;

use crate::audit;
use crate::core::Vault;

use super::exec::{exit_code, open_unlocked_vault};

pub struct RunArgs<'a> {
    pub overrides: &'a [String],
    pub credentials: &'a [String],
    pub manifest: Option<&'a str>,
    pub project: Option<&'a str>,
    pub command: &'a [String],
}

pub async fn handle_run(args: RunArgs<'_>) {
    handle_run_with_imports(args, &[]).await;
}

pub async fn handle_run_with_imports(args: RunArgs<'_>, imports: &[String]) {
    if args.command.is_empty() {
        eprintln!("Error: missing child command after --");
        crate::cli::exit(1);
    }

    // Parse manual config before opening a vault, preserving fail-closed preflight.
    let manual =
        match super::worktree::manual_manifest(args.manifest, args.overrides, args.credentials) {
            Ok(manifest) => manifest,
            Err(error) => {
                eprintln!("Error: {error}");
                crate::cli::exit(1);
            }
        };
    let vault = open_unlocked_vault();
    let transaction = match vault.db().unchecked_transaction() {
        Ok(transaction) => transaction,
        Err(_) => {
            eprintln!("Error: cannot read a consistent vault snapshot");
            crate::cli::exit(1);
        }
    };
    let selection = match super::worktree::select(&vault, manual, args.project, args.overrides) {
        Ok(selection) => selection,
        Err(error) => {
            eprintln!("Error: {error}");
            crate::cli::exit(1);
        }
    };
    let project = selection.project;
    let resolved = super::env_paths::resolve(
        &vault,
        &project,
        &selection.manifest,
        selection.partition_id.as_deref(),
        imports,
        false,
    )
    .unwrap_or_else(|error| {
        eprintln!("Error: {error}");
        crate::cli::exit(1)
    });
    let credential_names = resolved.names(selection.manifest.paths.is_some());
    let mut command = Command::new(&args.command[0]);
    command.args(&args.command[1..]);
    for (name, value) in &resolved.values {
        command.env(name, value.as_str());
    }

    // Upgrading this snapshot to a writer fails if a dependency changed.
    super::egress::require_attempt(
        &vault,
        "CredentialRunAttempted",
        &credential_names.join(","),
        Some(&args.command[0]),
        None,
        "run",
        &project,
    );
    let pin = vault.pin_loaded_session().unwrap_or_else(|_| {
        eprintln!("Error: owner session changed before launch");
        crate::cli::exit(1)
    });
    if resolved.recheck(&vault).is_err()
        || transaction.commit().is_err()
        || pin.validate(&vault).is_err()
    {
        eprintln!("Error: cannot confirm environment authority before launch");
        crate::cli::exit(1);
    }
    super::command_step("ToolChildStarting");
    let (mut child, scope) = match super::exec::ChildScope::spawn(&mut command) {
        Ok(child) => {
            super::command_step("ToolChildStarted");
            child
        }
        Err(e) => {
            eprintln!("Error: failed to spawn child command: {}", e);
            crate::cli::exit(1);
        }
    };

    drop(pin);
    drop(command);
    drop(resolved);
    let Ok(result) = tokio::time::timeout(super::remaining(), child.wait()).await else {
        scope.stop(&mut child).await;
        audit_credential_run(&vault, &credential_names, &args.command[0], None, &project);
        eprintln!("Error: child deadline exceeded");
        super::exit(124);
    };
    let status = match result {
        Ok(status) => status,
        Err(e) => {
            eprintln!("Error: failed to wait for child command: {}", e);
            crate::cli::exit(1);
        }
    };
    scope.finished();
    let code = exit_code(status);
    audit_credential_run(
        &vault,
        &credential_names,
        &args.command[0],
        Some(code),
        &project,
    );
    if code == 0 && !credential_names.is_empty() {
        crate::usage::record(crate::usage::Event::CredentialUsed).await;
    }
    crate::cli::exit(code);
}

fn audit_credential_run(
    vault: &Vault,
    credential_names: &[String],
    child_program: &str,
    exit_status: Option<i32>,
    project: &str,
) {
    let credentials = credential_names.join(",");
    audit::log_event(
        vault.db(),
        "CredentialRun",
        Some(&credentials),
        None,
        Some(child_program),
        None,
        Some("run"),
        exit_status.and_then(|code| u16::try_from(code).ok()),
        false,
        None,
        Some(project),
    );
}
