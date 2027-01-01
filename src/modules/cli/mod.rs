/*
 * Author: Miguel A. Lopez
 * Company: RankUp Games LLC
 * Project: WispKey
 * Description: CLI command handlers -- grouped by command family.
 * Created: 2026-04-07
 * Last Modified: 2026-08-26
 */

// Only bound human-readable inventories. Protocol streams, exported files,
// secret delivery and child stdout must never be cut mid-record.
macro_rules! println {
    () => { println!("") };
    ($($arg:tt)*) => { $crate::cli::write_line(format_args!($($arg)*)) };
}

fn bounded_query() -> bool {
    !FULL_OUTPUT.load(std::sync::atomic::Ordering::Relaxed)
        && PATH.get().is_some_and(|path| {
            path.ends_with("list")
                || path.starts_with("risk ")
                || matches!(
                    path.as_str(),
                    "log"
                        | "operation audit"
                        | "operation check"
                        | "operation helper-check"
                        | "operation status"
                        | "ssh check"
                        | "instance requests"
                        | "doctor"
                        | "status"
                        | "policy check"
                        | "policy test"
                        | "policy explain"
                        | "get"
                        | "env inspect"
                        | "history trash"
                        | "instance show"
                        | "backup inspect"
                        | "backup verify"
                        | "cloud status"
                        | "cloud relay status"
                )
        })
}

fn write_line(line: std::fmt::Arguments<'_>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static USED: AtomicUsize = AtomicUsize::new(0);
    static LINES: AtomicUsize = AtomicUsize::new(0);
    const MAX_LINES: usize = 200;
    if !bounded_query() {
        std::println!("{line}");
        return;
    }
    let text = line.to_string();
    let used = USED.fetch_add(text.len() + 1, Ordering::Relaxed);
    let lines = 1 + text.bytes().filter(|byte| *byte == b'\n').count();
    let previous = LINES.fetch_add(lines, Ordering::Relaxed);
    if previous + lines <= MAX_LINES && used + text.len() < crate::modules::limits::MAX_REPLY {
        std::println!("{text}");
    } else if previous <= MAX_LINES && used <= crate::modules::limits::MAX_REPLY {
        eprintln!("Output limited to 200 lines or 64 KiB. Narrow the query or pass --full-output.");
    }
}

static FULL_OUTPUT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(unix)]
mod agent;
#[cfg(unix)]
pub use agent::{AgentCommand, agent};
mod analytics;
pub use analytics::{AnalyticsAction, handle_analytics};
mod audit;
mod auth;
mod backup;
mod certificate;
pub use certificate::{CertificateCommand, handle_certificate};
mod cloud;
#[cfg(feature = "trusted-devices")]
pub(crate) mod devices;
#[cfg(feature = "trusted-devices")]
pub use devices::{DeviceCommand, handle_devices};
mod credential_sharing;
mod credentials;
mod existing_login;
pub use existing_login::handle_existing_login;
mod value_update;
pub use value_update::handle_replace_value;
mod doctor;
mod egress;
mod env;
mod env_paths;
pub use env_paths::handle_env_inspect;
mod exec;
mod guard;
mod history;
pub use history::{HistoryCommand, handle_history};
mod risk;
pub use risk::{RiskCommand, handle_risk};
mod inject;
mod instances;
mod integrate;
mod log;
mod login;
mod mcp;
mod operations;
mod partitions;
mod policy;
mod projects;
mod proxy;
mod run;
mod worktree;
pub use worktree::handle_env_bind;
mod shared;
mod signup;
pub use signup::handle_signup;
mod status;
mod tray;
mod vault;

pub use crate::core::relay::OperationAction;
pub use crate::operations::SshRequest;
pub use audit::{AuditExportFormat, handle_audit_export, handle_audit_tail};
pub use auth::{
    AuthRegisterArgs, handle_auth_bundle_list, handle_auth_bundle_resolve, handle_auth_bundle_set,
    handle_auth_list, handle_auth_register, handle_auth_revoke,
};
pub use backup::{
    handle_backup_create, handle_backup_inspect, handle_backup_restore, handle_backup_verify,
};
#[cfg(feature = "experimental-sync")]
pub use cloud::{AutoCommand, handle_cloud_auto, handle_cloud_watch};
#[cfg(feature = "experimental-background-sync")]
pub use cloud::{BackgroundCommand, handle_cloud_background};
pub use cloud::{
    RelayUploadArgs, handle_cloud_download, handle_cloud_login, handle_cloud_logout,
    handle_cloud_recover, handle_cloud_relay_api, handle_cloud_relay_enroll,
    handle_cloud_relay_import, handle_cloud_relay_invite, handle_cloud_relay_login,
    handle_cloud_relay_logout, handle_cloud_relay_pair, handle_cloud_relay_reports,
    handle_cloud_relay_request, handle_cloud_relay_revoke_enrollment, handle_cloud_relay_status,
    handle_cloud_relay_upload, handle_cloud_status, handle_cloud_transfer, handle_dot_finish,
    handle_dot_offer,
};
pub use credential_sharing::{handle_credential_export, handle_credential_import};
pub use credentials::{
    AddCredentialArgs, handle_add, handle_get, handle_import, handle_list, handle_list_page,
    handle_remove, handle_ring, handle_rotate,
};
pub use doctor::handle_doctor;
pub use env::{handle_env_attach, handle_env_list};
pub use exec::{ExecArgs, askpass_mode_enabled, handle_askpass, handle_exec};
pub use guard::handle_guard_shell;
pub use inject::{InjectArgs, handle_inject};
pub use instances::{
    SessionCommand, handle_instance_approve, handle_instance_bootstrap_create,
    handle_instance_bootstrap_list, handle_instance_bootstrap_revoke, handle_instance_deny,
    handle_instance_enroll, handle_instance_join, handle_instance_list, handle_instance_requests,
    handle_instance_revoke, handle_instance_rotate_secret, handle_instance_scope_add,
    handle_instance_scope_remove, handle_instance_show, handle_session,
};
pub use integrate::handle_integrate;
pub use log::handle_log;
pub use login::{
    GenerateLoginArgs, handle_activate, handle_archive, handle_generate,
    handle_list as handle_login_list, handle_restore,
};
pub use mcp::{handle_mcp_serve, handle_relay_mcp_serve};
pub use operations::{
    handle_operation_audit, handle_operation_authorize, handle_operation_cancel,
    handle_operation_check, handle_operation_execute, handle_operation_helper_check,
    handle_operation_identity, handle_operation_reconcile, handle_operation_request,
    handle_operation_status, handle_ssh_check,
};
pub use partitions::{
    handle_partition_assign, handle_partition_create, handle_partition_delete,
    handle_partition_export, handle_partition_import, handle_partition_list,
};
pub use policy::{
    PolicyTestArgs, handle_policy_check, handle_policy_explain, handle_policy_init,
    handle_policy_list, handle_policy_test,
};
pub use projects::{
    handle_project_create, handle_project_current, handle_project_delete, handle_project_export,
    handle_project_import, handle_project_list, handle_project_use,
};
pub use proxy::{
    handle_proxy_cleanup, handle_proxy_status, handle_proxy_stop, handle_relay_serve, handle_serve,
};
pub use run::{RunArgs, handle_run, handle_run_with_imports};
pub use shared::set_json_output;
pub use status::handle_status;
pub use tray::handle_tray;
pub use vault::{handle_init, handle_lock, handle_unlock};

// The binary dispatches exactly one parsed command. Some handlers propagate a
// child exit status directly, so Drop cannot record their terminal outcome.
static COMMAND: std::sync::OnceLock<crate::audit::tools::Call> = std::sync::OnceLock::new();

#[doc(hidden)]
pub fn command_path(matches: &clap::ArgMatches) -> String {
    let mut path = Vec::new();
    let mut current = matches;
    while let Some((name, sub)) = current.subcommand() {
        path.push(name);
        current = sub;
    }
    path.join(" ")
}

static PATH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
static DEADLINE: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

pub fn start_deadline(seconds: u64) {
    let duration = std::time::Duration::from_secs(seconds);
    DEADLINE.get_or_init(|| std::time::Instant::now() + duration);
    // A blocked terminal read cannot be interrupted by an async timer.
    std::thread::spawn(move || {
        std::thread::sleep(duration + std::time::Duration::from_secs(1));
        eprintln!(
            "Deadline exceeded. Check the outcome before retrying.\nRecovery: wispkey status"
        );
        std::process::exit(124);
    });
}

fn remaining() -> std::time::Duration {
    DEADLINE
        .get()
        .map(|at| at.saturating_duration_since(std::time::Instant::now()))
        .unwrap_or(crate::modules::limits::REQUEST_TIMEOUT)
}

pub fn begin_command(matches: &clap::ArgMatches) {
    FULL_OUTPUT.store(
        matches.get_flag("full_output"),
        std::sync::atomic::Ordering::Relaxed,
    );
    let path = PATH.get_or_init(|| command_path(matches));
    COMMAND.get_or_init(|| {
        use crate::audit::tools::Call;
        // Read the prior events before recording the inspection itself.
        if matches!(path.split_whitespace().next(), Some("log" | "audit")) {
            Call::new("cli", &path.replace(' ', "."))
        } else {
            Call::start("cli", &path.replace(' ', "."))
        }
    });
}

fn command_step(event: &'static str) {
    if let Some(call) = COMMAND.get() {
        call.event(event, None);
    }
}

fn print_recovery() {
    if let Some(path) = PATH.get()
        && path != "askpass"
    {
        eprintln!("Recovery: wispkey {path} --help");
    }
}

fn record_outcome(code: i32) {
    if let Some(call) = COMMAND.get() {
        call.event(
            if code == 0 {
                "ToolSucceeded"
            } else {
                "ToolFailed"
            },
            u16::try_from(code).ok(),
        );
    }
}

#[doc(hidden)]
pub fn finish_command(code: i32) {
    // Risk exits 1 and 2 are documented report results, not failures.
    if code != 0 && PATH.get().is_none_or(|path| !path.starts_with("risk ")) {
        print_recovery();
    }
    record_outcome(code);
}

/// Ends any command that could not deliver its result, including a risk report.
fn exit_undelivered(code: i32) -> ! {
    print_recovery();
    record_outcome(code);
    std::process::exit(code)
}

#[doc(hidden)]
pub fn exit(code: i32) -> ! {
    finish_command(code);
    std::process::exit(code)
}
