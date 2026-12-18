//! Owner-only diagnostics. No SSH errors, payloads, paths or remote text enter the log.
use crate::core::Vault;
use std::time::Duration;
use uuid::Uuid;

tokio::task_local! {
    static ATTEMPT: Trace;
}

pub(super) struct Trace {
    vault: Option<Vault>,
    id: Uuid,
    operation: String,
}

impl Trace {
    pub(super) async fn scope<T>(id: Uuid, operation: &str, work: impl Future<Output = T>) -> T {
        // Never hold an unlocked session or wait for an audit writer across SSH.
        let vault = Vault::open()
            .ok()
            .filter(|v| v.db().busy_timeout(Duration::ZERO).is_ok());
        ATTEMPT
            .scope(
                Self {
                    vault,
                    id,
                    operation: operation.to_owned(),
                },
                work,
            )
            .await
    }
}

pub(crate) fn record(
    vault: &Vault,
    id: Uuid,
    operation: &str,
    event: &'static str,
    reason: Option<&'static str>,
) {
    if crate::core::audit::try_log_event(
        vault.db(),
        event,
        None,
        None,
        None,
        Some(&format!("{operation}/{id}")),
        None,
        None,
        event == "RelaySshDenied",
        reason,
        None,
    )
    .is_err()
    {
        tracing::warn!("SSH relay audit unavailable");
    }
}

pub(super) fn step(event: &'static str) {
    emit(event, None);
}

pub(super) fn failed(reason: &'static str) {
    emit("RelaySshFailed", Some(reason));
}

fn emit(event: &'static str, reason: Option<&'static str>) {
    // Other users of the SSH transport have their own grant audit.
    let _ = ATTEMPT.try_with(|trace| {
        if let Some(vault) = &trace.vault {
            record(vault, trace.id, &trace.operation, event, reason);
        } else {
            tracing::warn!("SSH relay audit unavailable");
        }
    });
}
