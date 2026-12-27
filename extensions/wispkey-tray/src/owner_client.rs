//! Serial desktop-to-owner IPC. Queue expiry never retries an uncertain operation.

use std::sync::mpsc::{self, SyncSender};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tao::event_loop::EventLoopProxy;
use tao::window::WindowId;
use zeroize::Zeroize;

use crate::UserEvent;

// Reject unstarted work before the renderer's 30-second response deadline.
const OWNER_QUEUE_TTL: Duration = Duration::from_secs(29);
const RELAY_STATUS_POLL: Duration = Duration::from_secs(5);
const RELAY_STATUS_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone, PartialEq, Eq)]
pub(super) enum RelayAttention {
    None,
    Approvals(String),
    UnlockForPairing,
    SessionExpired,
}

impl RelayAttention {
    fn from_status(status: &Value) -> Self {
        if status["relay_session_expired"] == true {
            Self::SessionExpired
        } else if status["relay_pairing_waiting"] == true && status["session_active"] == false {
            Self::UnlockForPairing
        } else if status["relay_pending"] == true {
            Self::Approvals(
                status["relay_attention_id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            )
        } else if let Some(id) = status["agent_run_attention_id"].as_str() {
            Self::Approvals(id.to_owned())
        } else {
            Self::None
        }
    }
}

pub(super) struct OwnerClient {
    jobs: SyncSender<OwnerJob>,
}

struct OwnerJob {
    window_id: WindowId,
    request: Value,
    copy_token: bool,
    activity: u64,
    deadline: Instant,
    destination: ResponseDestination,
}

enum ResponseDestination {
    Renderer,
    MenuLock,
}

impl OwnerClient {
    pub(super) fn start(proxy: EventLoopProxy<UserEvent>) -> Self {
        let (jobs, receiver) = mpsc::sync_channel::<OwnerJob>(16);
        std::thread::spawn(move || {
            let mut attention = RelayAttention::None;
            let mut next_poll = Instant::now() + RELAY_STATUS_POLL;
            loop {
                if Instant::now() >= next_poll {
                    let response = call_owner(json!({"method":"status"}), RELAY_STATUS_TIMEOUT);
                    let next = RelayAttention::from_status(&response["result"]);
                    if response["ok"] == true && next != attention {
                        attention = next;
                        if proxy
                            .send_event(UserEvent::RelayAttention(attention.clone()))
                            .is_err()
                        {
                            break;
                        }
                    }
                    next_poll = Instant::now() + RELAY_STATUS_POLL;
                }
                let job = match receiver
                    .recv_timeout(next_poll.saturating_duration_since(Instant::now()))
                {
                    Ok(job) => job,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                };
                let id = job.request.get("id").cloned().unwrap_or(Value::Null);
                let response = dispatch_owner(job.request, job.deadline);
                let event = match job.destination {
                    ResponseDestination::MenuLock => UserEvent::MenuLock(response),
                    ResponseDestination::Renderer => UserEvent::Response {
                        window_id: job.window_id,
                        id,
                        response,
                        copy_token: job.copy_token,
                        activity: job.activity,
                    },
                };
                if proxy.send_event(event).is_err() {
                    break;
                }
            }
        });
        Self { jobs }
    }

    pub(super) fn queue(
        &self,
        window_id: WindowId,
        request: Value,
        copy_token: bool,
        activity: u64,
    ) -> bool {
        self.enqueue(OwnerJob {
            window_id,
            request,
            copy_token,
            activity,
            deadline: Instant::now() + OWNER_QUEUE_TTL,
            destination: ResponseDestination::Renderer,
        })
    }

    pub(super) fn lock(&self, window_id: WindowId) -> bool {
        self.enqueue(OwnerJob {
            window_id,
            request: json!({"method":"lock"}),
            copy_token: false,
            activity: 0,
            deadline: Instant::now() + OWNER_QUEUE_TTL,
            destination: ResponseDestination::MenuLock,
        })
    }

    fn enqueue(&self, job: OwnerJob) -> bool {
        match self.jobs.try_send(job) {
            Ok(()) => true,
            Err(mpsc::TrySendError::Full(mut job) | mpsc::TrySendError::Disconnected(mut job)) => {
                clear_json(&mut job.request);
                false
            }
        }
    }
}

fn dispatch_owner(mut request: Value, deadline: Instant) -> Value {
    if Instant::now() >= deadline {
        clear_json(&mut request);
        return failure(
            "timeout",
            "operation expired before starting; no request was sent",
        );
    }
    call_owner(request, Duration::from_secs(30))
}

fn call_owner(request: Value, timeout: Duration) -> Value {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("owner runtime")
        .block_on(async {
            tokio::time::timeout(
                timeout,
                wispkey::owner_ipc::call(&wispkey::owner_ipc::socket_path(), request),
            )
            .await
        })
        .ok()
        .and_then(Result::ok)
        .unwrap_or_else(|| {
            failure(
                "unavailable",
                "owner IPC is unavailable; check the operation before retrying",
            )
        })
}

/// True only when the owner confirms an existing locked vault.
#[cfg(target_os = "macos")]
pub(super) fn is_locked() -> bool {
    let status = call_owner(json!({"method":"status"}), Duration::from_secs(5));
    needs_unlock(&status)
}

#[cfg(target_os = "macos")]
fn needs_unlock(status: &Value) -> bool {
    status["ok"] == true
        && status["result"]["initialized"] == true
        && status["result"]["session_active"] == false
}

pub(super) fn wait_for_owner_endpoint() -> Result<(), &'static str> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("owner runtime");
    runtime.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if wispkey::owner_ipc::is_live().await {
                return if wispkey::owner_ipc::desktop_build_matches().await {
                    Ok(())
                } else {
                    Err("Restart WispKey with the CLI and tray from the same build")
                };
            }
            if tokio::time::Instant::now() >= deadline {
                return Err("Owner IPC is unavailable. Start it with `wispkey tray`");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
}

pub(super) fn failure(code: &str, message: &str) -> Value {
    json!({"ok":false,"error":{"code":code,"message":message}})
}

pub(super) fn clear_json(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(clear_json),
        Value::Object(fields) => fields.values_mut().for_each(clear_json),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separate_requests_refresh_attention_while_approvals_remain_pending() {
        let status = |id| json!({"relay_pending": true, "relay_attention_id": id});
        let first = RelayAttention::from_status(&status("first-pairing"));
        let next = RelayAttention::from_status(&status("second-pairing"));
        assert!(matches!(first, RelayAttention::Approvals(_)));
        assert!(first == RelayAttention::from_status(&status("first-pairing")));
        assert!(first != next);
        let run = RelayAttention::from_status(&json!({"agent_run_attention_id": "run"}));
        assert!(matches!(run, RelayAttention::Approvals(_)));
        assert!(first != run);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn a_login_start_unlocks_only_an_existing_locked_vault() {
        let status = |initialized, active| json!({"ok":true,"result":{"initialized":initialized,"session_active":active}});
        assert!(needs_unlock(&status(true, false)));
        assert!(!needs_unlock(&status(true, true)));
        assert!(!needs_unlock(&status(false, false)));
        assert!(!needs_unlock(&failure("unavailable", "synthetic")));
    }

    #[test]
    fn expired_queued_request_is_rejected_before_owner_dispatch() {
        let response = dispatch_owner(
            json!({"method":"synthetic_expired", "params":{"value":"synthetic-secret"}}),
            Instant::now(),
        );
        assert_eq!(response["ok"], false);
        assert_eq!(response["error"]["code"], "timeout");
        assert!(!response.to_string().contains("synthetic-secret"));
    }
}
