//! Owner-only diagnostics. No transport errors, payloads, paths or remote text enter the log.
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
    http: bool,
}

impl Trace {
    pub(super) async fn scope<T>(
        id: Uuid,
        operation: &str,
        http: bool,
        work: impl Future<Output = T>,
    ) -> T {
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
                    http,
                },
                work,
            )
            .await
    }
}

/// Loopback HTTP operations log the same steps as `RelayHttp*` events.
pub(crate) fn record(
    vault: &Vault,
    id: Uuid,
    operation: &str,
    http: bool,
    event: &'static str,
    reason: Option<&'static str>,
) {
    let name = match event.strip_prefix("RelaySsh") {
        Some(step) if http => format!("RelayHttp{step}"),
        _ => event.to_owned(),
    };
    if crate::core::audit::try_log_event(
        vault.db(),
        &name,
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
        tracing::warn!("operation relay audit unavailable");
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
            record(vault, trace.id, &trace.operation, trace.http, event, reason);
        } else {
            tracing::warn!("operation relay audit unavailable");
        }
    });
}
