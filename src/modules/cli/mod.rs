/*
 * Author: Miguel A. Lopez
 * Company: RankUp Games LLC
 * Project: WispKey
 * Description: CLI command handlers -- grouped by command family.
 * Created: 2026-04-07
 * Last Modified: 2026-08-26
 */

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
    AddCredentialArgs, handle_add, handle_get, handle_import, handle_list, handle_remove,
    handle_ring, handle_rotate,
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
pub fn begin_command(matches: &clap::ArgMatches) {
    let mut path = Vec::new();
    let mut current = matches;
    while let Some((name, sub)) = current.subcommand() {
        path.push(name);
        current = sub;
    }
    COMMAND.get_or_init(|| {
        use crate::audit::tools::Call;
        // Read the prior events before recording the inspection itself.
        if matches!(path.first(), Some(&"log" | &"audit")) {
            Call::new("cli", &path.join("."))
        } else {
            Call::start("cli", &path.join("."))
        }
    });
}

fn command_step(event: &'static str) {
    if let Some(call) = COMMAND.get() {
        call.event(event, None);
    }
}

#[doc(hidden)]
pub fn finish_command(code: i32) {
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
pub fn exit(code: i32) -> ! {
    finish_command(code);
    std::process::exit(code)
}
