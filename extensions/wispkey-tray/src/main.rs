/*
 * Author: Miguel A. Lopez
 * Company: RankUp Games LLC
 * Project: WispKey
 * Description: Optional local desktop popout; the CLI owns vault operations.
 * Created: 2026-08-25
 * Last Modified: 2026-11-05
 */

mod activation;
mod bridge;
mod owner_client;
mod popout;
#[cfg(target_os = "macos")]
mod ring_prompt;
mod update;

use std::path::PathBuf;

use serde_json::Value;
use tao::event::{Event, StartCause, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::{Window, WindowBuilder, WindowId};
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem};
use tray_icon::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use zeroize::Zeroizing;

use bridge::RendererBridge;
use owner_client::{OwnerClient, RelayAttention, wait_for_owner_endpoint};
#[cfg(target_os = "macos")]
use popout::macos_application_menu;
use popout::{Anchor, Popout, dismiss, open_popout, prepare_popout, tray_anchor, tray_icon_image};

/// Shown wherever the desktop names itself, so both builds can run side by side.
const APP_NAME: &str = if wispkey::IS_DEV {
    "WispKey Dev"
} else {
    "WispKey"
};

enum UserEvent {
    Menu(MenuId),
    Tray(TrayIconEvent),
    Request {
        window_id: WindowId,
        body: String,
    },
    Response {
        window_id: WindowId,
        id: Value,
        response: Value,
        copy_token: bool,
        activity: u64,
    },
    MenuLock(Value),
    #[cfg(target_os = "macos")]
    Unlock,
    RelayAttention(RelayAttention),
    #[cfg(target_os = "macos")]
    WebviewLoaded(WindowId),
    Files {
        window_id: WindowId,
        paths: Vec<PathBuf>,
    },
    Drag {
        window_id: WindowId,
        active: bool,
    },
}

// Unlock and approval requests also open the popout. They are not counted.
fn count_open(popout: &Option<Popout>) {
    if popout.is_some() {
        wispkey::usage::count(wispkey::usage::Feature::TrayOpen);
    }
}

fn main() {
    if let Some(code) = update::run_helper() {
        std::process::exit(code);
    }
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("install rustls ring provider");
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("wispkey=info".parse().expect("static directive")),
        )
        .init();
    if let Err(error) = wait_for_owner_endpoint() {
        eprintln!("Error: {error}");
        std::process::exit(1);
    }
    #[cfg(target_os = "macos")]
    let request = std::env::var_os(wispkey::owner_ipc::UNLOCK_ENV);
    #[cfg(target_os = "macos")]
    let unlock = request.as_ref().is_some_and(|value| {
        value != wispkey::owner_ipc::LOGIN_UNLOCK || owner_client::is_locked()
    });
    // The main thread owns the lock even if the activation listener stops.
    let _instance = match activation::claim() {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            #[cfg(target_os = "macos")]
            if unlock
                && let Err(error) = activation::request_unlock(&wispkey::core::Vault::vault_dir())
            {
                eprintln!("Error: could not show the running {APP_NAME} tray: {error}");
                std::process::exit(1);
            }
            return;
        }
        Err(error) => {
            eprintln!("Error: could not claim the {APP_NAME} tray: {error}");
            std::process::exit(1);
        }
    };
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    #[cfg(target_os = "macos")]
    let event_loop = {
        use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
        let mut event_loop = event_loop;
        event_loop.set_activation_policy(ActivationPolicy::Accessory);
        event_loop.set_dock_visibility(false);
        event_loop
    };
    #[cfg(target_os = "macos")]
    let application_menu = macos_application_menu();
    let proxy = event_loop.create_proxy();
    #[cfg(target_os = "macos")]
    {
        let proxy = proxy.clone();
        std::thread::spawn(move || {
            if let Err(error) = activation::listen(&wispkey::core::Vault::vault_dir(), || {
                proxy.send_event(UserEvent::Unlock).is_ok()
            }) {
                tracing::warn!(%error, "tray cannot receive unlock requests");
            }
        });
    }
    let owner = OwnerClient::start(proxy.clone());
    let menu = Menu::new();
    let open = MenuItem::new(format!("Open {APP_NAME}"), true, None);
    let lock = MenuItem::new("Lock vault", true, None);
    let quit = MenuItem::new("Quit", true, None);
    for item in [&open, &lock, &quit] {
        menu.append(item).expect("tray menu item");
    }
    let open_id = open.id().clone();
    let lock_id = lock.id().clone();
    let quit_id = quit.id().clone();
    let menu_proxy = proxy.clone();
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        let _ = menu_proxy.send_event(UserEvent::Menu(event.id));
    }));
    let tray_proxy = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |event| {
        let _ = tray_proxy.send_event(UserEvent::Tray(event));
    }));
    let mut tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .with_tooltip(APP_NAME)
        .with_icon(tray_icon_image())
        // A template icon would lose the development color.
        .with_icon_as_template(!wispkey::IS_DEV);
    if wispkey::IS_DEV {
        tray = tray.with_title("Dev");
    }
    let tray = tray.build().expect("tray icon");
    let mut popout: Option<Popout> = None;
    let mut prepared = None;
    let mut prepare_on_idle = true;
    let mut keepalive: Option<Window> = None;
    let mut bridge = RendererBridge::default();
    let mut anchor = None;
    event_loop.run(move |event, target, control| {
        #[cfg(target_os = "macos")]
        let _application_menu = &application_menu;
        *control = ControlFlow::Wait;
        match event {
            Event::NewEvents(StartCause::Init) => {
                keepalive = Some(
                    WindowBuilder::new()
                        .with_visible(false)
                        .with_title(APP_NAME)
                        .build(target)
                        .expect("keepalive window"),
                );
                if matches!(
                    update::restart_result().as_deref(),
                    Some("installed" | "failed")
                ) {
                    let _ = proxy.send_event(UserEvent::Menu(open_id.clone()));
                }
                #[cfg(target_os = "macos")]
                if unlock {
                    let _ = proxy.send_event(UserEvent::Unlock);
                }
            }
            Event::MainEventsCleared
                if cfg!(target_os = "macos") && popout.is_none() && prepare_on_idle =>
            {
                // Load the embedded page while idle. It remains unmounted until opened.
                prepare_on_idle = false;
                prepared = prepare_popout(target, &proxy);
            }
            Event::UserEvent(UserEvent::Tray(TrayIconEvent::Click {
                rect,
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            })) => {
                anchor = Some(Anchor::from(rect));
                if popout.is_some() {
                    dismiss(&mut popout, &owner);
                } else {
                    popout = open_popout(target, &proxy, anchor, &mut prepared);
                    count_open(&popout);
                }
            }
            Event::UserEvent(UserEvent::Menu(id)) if id == open_id => {
                if popout.is_none() {
                    anchor = tray_anchor(tray.rect()).or(anchor);
                    popout = open_popout(target, &proxy, anchor, &mut prepared);
                    count_open(&popout);
                }
                if let Some(dialog) = &popout {
                    dialog.focus();
                }
            }
            #[cfg(target_os = "macos")]
            Event::UserEvent(UserEvent::Unlock) => {
                if popout.is_none() {
                    anchor = tray_anchor(tray.rect()).or(anchor);
                    popout = open_popout(target, &proxy, anchor, &mut prepared);
                }
                if let Some(dialog) = &mut popout {
                    dialog.focus();
                    dialog.request_unlock();
                }
            }
            Event::UserEvent(UserEvent::Menu(id)) if id == lock_id => {
                dismiss(&mut popout, &owner);
                if let Some(window) = &keepalive
                    && !owner.lock(window.id())
                {
                    lock.set_text("Lock failed: desktop busy; retry");
                    let _ =
                        tray.set_tooltip(Some(format!("{APP_NAME}: lock failed; desktop busy")));
                }
            }
            Event::UserEvent(UserEvent::Menu(id)) if id == quit_id => {
                dismiss(&mut popout, &owner);
                bridge.release_clipboard();
                // Closing this GUI does not terminate a shared CLI-owned server.
                *control = ControlFlow::Exit;
            }
            Event::UserEvent(UserEvent::Request { window_id, body }) => {
                let body = Zeroizing::new(body);
                let Some(dialog) = popout.as_mut().filter(|dialog| dialog.id() == window_id) else {
                    return;
                };
                if bridge.handle_request(dialog, &owner, &body, anchor) {
                    dismiss(&mut popout, &owner);
                }
                if bridge.restarting() {
                    dismiss(&mut popout, &owner);
                    bridge.release_clipboard();
                    *control = ControlFlow::Exit;
                }
            }
            Event::UserEvent(UserEvent::MenuLock(response)) => {
                let succeeded =
                    response["ok"] == true && response["result"]["session_active"] == false;
                lock.set_text(if succeeded {
                    "Lock vault"
                } else {
                    "Lock failed; retry"
                });
                let text = if succeeded {
                    "locked"
                } else {
                    "lock failed; check the vault and retry"
                };
                let _ = tray.set_tooltip(Some(format!("{APP_NAME}: {text}")));
            }
            Event::UserEvent(UserEvent::RelayAttention(attention)) => {
                open.set_text(match attention {
                    RelayAttention::None => format!("Open {APP_NAME}"),
                    RelayAttention::Approvals(_) => format!("Review {APP_NAME} approvals"),
                    RelayAttention::UnlockForPairing => format!("Unlock {APP_NAME} for pairing"),
                    RelayAttention::SessionExpired => "Sign in to WispKey Cloud Relay".to_owned(),
                });
                if attention != RelayAttention::None {
                    if let Some(dialog) = popout.as_ref() {
                        dialog.focus();
                    } else {
                        anchor = tray_anchor(tray.rect()).or(anchor);
                        popout = open_popout(target, &proxy, anchor, &mut prepared);
                    }
                }
            }
            #[cfg(target_os = "macos")]
            Event::UserEvent(UserEvent::WebviewLoaded(window_id)) => {
                if let Some(dialog) = popout.as_ref().filter(|dialog| dialog.id() == window_id) {
                    dialog.notify_opened();
                }
            }
            Event::UserEvent(UserEvent::Response {
                window_id,
                id,
                response,
                copy_token,
                activity,
            }) => {
                if response["result"]["session_active"].is_boolean() {
                    let text = if response["result"]["session_active"] == true {
                        "unlocked"
                    } else {
                        "locked"
                    };
                    let _ = tray.set_tooltip(Some(format!("{APP_NAME} — {text}")));
                }
                bridge.respond(
                    popout.as_mut().filter(|dialog| dialog.id() == window_id),
                    &id,
                    response,
                    copy_token,
                    activity,
                );
            }
            Event::UserEvent(UserEvent::Files { window_id, paths }) => {
                if let Some(dialog) = popout.as_ref().filter(|dialog| dialog.id() == window_id)
                    && let Ok(paths) = serde_json::to_string(&paths)
                {
                    dialog.evaluate_script(&format!("window.__wispkeyFiles?.({paths});"));
                }
            }
            Event::UserEvent(UserEvent::Drag { window_id, active }) => {
                if let Some(dialog) = popout.as_ref().filter(|dialog| dialog.id() == window_id) {
                    dialog.evaluate_script(&format!("window.__wispkeyDrag?.({active});"));
                }
            }
            Event::WindowEvent {
                window_id, event, ..
            } => {
                if let Some(dialog) = popout.as_mut().filter(|dialog| dialog.id() == window_id) {
                    match event {
                        WindowEvent::CloseRequested => dismiss(&mut popout, &owner),
                        WindowEvent::Focused(focused) if dialog.focus_changed(focused, &owner) => {
                            dismiss(&mut popout, &owner);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        if popout.is_some() {
            prepare_on_idle = true;
        }
    });
}
