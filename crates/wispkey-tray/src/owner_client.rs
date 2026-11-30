//! Serial desktop-to-owner IPC. Queue expiry never retries an uncertain operation.

use std::sync::mpsc::{self, SyncSender};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tao::event_loop::EventLoopProxy;
use tao::window::WindowId;
use zeroize::{Zeroize, Zeroizing};

use crate::UserEvent;

// Reject unstarted work before the renderer's 30-second response deadline.
const OWNER_QUEUE_TTL: Duration = Duration::from_secs(29);
const APPROVAL_POLL: Duration = Duration::from_secs(5);
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(1);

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
            let mut pending = false;
            let mut approval = None;
            loop {
                let job = match receiver.recv_timeout(APPROVAL_POLL) {
                    Ok(job) => job,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        let response = call_owner(json!({"method":"status"}), APPROVAL_TIMEOUT);
                        let result = &response["result"];
                        if response["ok"] == true && result["session_active"] != true {
                            approval = None;
                        }
                        let next = result["relay_pending"] == true
                            || result["exec_approval_pending"] == true;
                        if response["ok"] == true && next != pending {
                            pending = next;
                            if proxy
                                .send_event(UserEvent::ApprovalPending(pending))
                                .is_err()
                            {
                                break;
                            }
                        }
                        continue;
                    }
                };
                let id = job.request.get("id").cloned().unwrap_or(Value::Null);
                let response = dispatch_owner(job.request, job.deadline, &mut approval);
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

fn dispatch_owner(
    mut request: Value,
    deadline: Instant,
    approval: &mut Option<Zeroizing<String>>,
) -> Value {
    if Instant::now() >= deadline {
        clear_json(&mut request);
        return failure(
            "timeout",
            "operation expired before starting; no request was sent",
        );
    }
    let method = request["method"].as_str().unwrap_or("");
    let unlocking = method == "unlock";
    let local_decision = matches!(method, "exec_approval_list" | "exec_approval_decide");
    let reset = matches!(method, "lock" | "change_master_password");
    if unlocking || local_decision {
        let Some(params) = request["params"].as_object_mut() else {
            clear_json(&mut request);
            return failure("invalid_input", "desktop action requires an object");
        };
        if unlocking {
            params.insert("local_approvals".to_owned(), Value::Bool(true));
        } else {
            let mut caller_value = params.remove("approval").unwrap_or(Value::Null);
            clear_json(&mut caller_value);
            if let Some(capability) = approval {
                params.insert("approval".to_owned(), json!(capability.as_str()));
            }
        }
    }

    let mut response = call_owner(request, Duration::from_secs(30));
    if unlocking && response["ok"] == true {
        // The renderer supplies the password, but never receives this capability.
        *approval = match response["result"]
            .as_object_mut()
            .and_then(|result| result.remove("exec_approval_capability"))
        {
            Some(Value::String(capability)) => Some(Zeroizing::new(capability)),
            _ => None,
        };
    } else if reset && response["ok"] == true {
        *approval = None;
    }
    response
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
    fn expired_queued_request_is_rejected_before_owner_dispatch() {
        let response = dispatch_owner(
            json!({"method":"synthetic_expired", "params":{"value":"synthetic-secret"}}),
            Instant::now(),
            &mut None,
        );
        assert_eq!(response["ok"], false);
        assert_eq!(response["error"]["code"], "timeout");
        assert!(!response.to_string().contains("synthetic-secret"));
    }
}
