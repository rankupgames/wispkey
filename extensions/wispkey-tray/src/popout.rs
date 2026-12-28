//! Native popout lifetime, geometry, file pickers and platform presentation.

use std::{io::Cursor, path::PathBuf};

use serde_json::json;
#[cfg(target_os = "macos")]
use tao::dpi::LogicalPosition;
use tao::dpi::LogicalSize;
#[cfg(not(target_os = "macos"))]
use tao::dpi::PhysicalPosition;
use tao::event_loop::{EventLoopProxy, EventLoopWindowTarget};
use tao::window::{Window, WindowBuilder, WindowId};
use tray_icon::Icon;
#[cfg(target_os = "macos")]
use tray_icon::menu::Menu;
use wry::{DragDropEvent, WebViewBuilder};

use crate::owner_client::OwnerClient;
use crate::{APP_NAME, UserEvent};

const UI_HTML: &str = include_str!("../ui-dist/index.html");
const WIDTH: f64 = 460.0;
const HEIGHT: f64 = 370.0;
// The full run review includes the optional Touch ID / passphrase selector.
const MAX_REVIEW_HEIGHT: f64 = 465.0;
const DEV_ICON_COLOR: [u8; 3] = [0xe0, 0x8a, 0x00];

pub(super) struct Popout {
    // Drop the webview before its native parent.
    webview: wry::WebView,
    window: Window,
    returning_from_native_dialog: bool,
    pub(super) touch_id_request: Option<String>,
    activity: u64,
    #[cfg(target_os = "macos")]
    unlock_requests: u32,
}

#[derive(Clone, Copy)]
pub(super) struct Anchor {
    pub(super) x: f64,
    pub(super) y: f64,
    pub(super) width: f64,
    pub(super) height: f64,
}

impl From<tray_icon::Rect> for Anchor {
    fn from(rect: tray_icon::Rect) -> Self {
        Self {
            x: rect.position.x,
            y: rect.position.y,
            width: f64::from(rect.size.width),
            height: f64::from(rect.size.height),
        }
    }
}

/// Reads the tray icon position once the platform has placed the icon.
/// A macOS status item that is not laid out yet reports its frame at x = 0
/// on the bottom edge, which would pin the popout to the bottom-left corner.
pub(super) fn tray_anchor(rect: Option<tray_icon::Rect>) -> Option<Anchor> {
    rect.filter(|rect| !cfg!(target_os = "macos") || rect.position.x > 0.0)
        .map(Anchor::from)
}

impl Popout {
    pub(super) fn id(&self) -> WindowId {
        self.window.id()
    }

    pub(super) fn activity(&self) -> u64 {
        self.activity
    }

    pub(super) fn focus(&self) {
        self.window.set_focus();
    }

    fn show(&self, anchor: Option<Anchor>) {
        self.resize(HEIGHT, anchor);
        self.window.set_visible(true);
        self.focus();
        #[cfg(target_os = "macos")]
        self.notify_opened();
    }

    /// Asks the page to start an enabled Touch ID unlock once.
    #[cfg(target_os = "macos")]
    pub(super) fn request_unlock(&mut self) {
        self.unlock_requests += 1;
        self.notify_unlock();
    }

    // The page ignores a number it already handled, so a repeat after the page
    // loads cannot start a second scan.
    #[cfg(target_os = "macos")]
    fn notify_unlock(&self) {
        if self.unlock_requests > 0 {
            self.evaluate_script(&format!(
                "window.__wispkeyUnlockRequest = {}; window.dispatchEvent(new Event('wispkey-unlock'));",
                self.unlock_requests
            ));
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn notify_opened(&self) {
        self.notify_unlock();
        self.evaluate_script(
            "window.__wispkeyOpened = true; window.dispatchEvent(new Event('wispkey-open'));",
        );
    }

    pub(super) fn resize(&self, height: f64, anchor: Option<Anchor>) {
        let height = height.min(MAX_REVIEW_HEIGHT);
        let height = monitor_height(&self.window).map_or(height, |limit| height.min(limit));
        self.window.set_inner_size(LogicalSize::new(WIDTH, height));
        position_popout(&self.window, anchor, height);
    }

    pub(super) fn choose_import_paths(&mut self, directory: bool) -> Option<Vec<PathBuf>> {
        self.returning_from_native_dialog = true;
        let picker = rfd::FileDialog::new()
            .set_parent(&self.window)
            .set_title(format!("Import into {APP_NAME}"));
        if directory {
            picker.pick_folder().map(|path| vec![path])
        } else {
            picker.pick_files()
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn confirm_access_ring(
        &mut self,
        change: crate::ring_prompt::RingChange,
        id: &serde_json::Value,
    ) -> Result<Option<serde_json::Value>, serde_json::Value> {
        self.returning_from_native_dialog = true;
        let result = change.confirm(id);
        self.return_from_prompt();
        result
    }

    #[cfg(all(target_os = "macos", feature = "trusted-devices"))]
    pub(super) fn present_critical(
        &mut self,
        request: wispkey::core::access_ring::TraySecretRequest,
    ) -> wispkey::core::Result<bool> {
        self.returning_from_native_dialog = true;
        let result = request.present();
        self.return_from_prompt();
        result
    }

    #[cfg(target_os = "macos")]
    fn return_from_prompt(&mut self) {
        self.focus();
        // A stale request can finish before any modal opens. In that case
        // there is no focus event to reset the flag for the next real blur.
        if self.window.is_focused() {
            self.returning_from_native_dialog = false;
        }
    }

    pub(super) fn focus_changed(&mut self, focused: bool, owner: &OwnerClient) -> bool {
        if focused {
            self.returning_from_native_dialog = false;
        } else if !self.returning_from_native_dialog {
            if cfg!(target_os = "macos") {
                // LocalAuthentication can take focus from the locked popout.
                if self.touch_id_request.is_some() {
                    return false;
                }
                // A queued blur can arrive after the popout has regained focus.
                return !self.window.is_focused();
            }
            self.activity = self.activity.wrapping_add(1);
            self.evaluate_script("window.__wispkeyBlur?.();");
            owner.queue(
                self.id(),
                json!({"id":"blur", "method":"import_cancel"}),
                false,
                self.activity,
            );
        }
        false
    }

    pub(super) fn evaluate_script(&self, script: &str) -> bool {
        let sent = self.webview.evaluate_script(script).is_ok();
        if !sent {
            tracing::error!("could not deliver desktop event");
        }
        sent
    }
}

#[cfg(target_os = "macos")]
pub(super) fn macos_application_menu() -> Menu {
    use tray_icon::menu::{PredefinedMenuItem, Submenu};
    let edit = Submenu::with_items(
        "Edit",
        true,
        &[
            &PredefinedMenuItem::cut(None),
            &PredefinedMenuItem::copy(None),
            &PredefinedMenuItem::paste(None),
            &PredefinedMenuItem::select_all(None),
        ],
    )
    .expect("native Edit menu");
    let menu = Menu::with_items(&[&edit]).expect("application menu");
    menu.init_for_nsapp();
    menu
}

pub(super) fn open_popout(
    target: &EventLoopWindowTarget<UserEvent>,
    proxy: &EventLoopProxy<UserEvent>,
    anchor: Option<Anchor>,
    prepared: &mut Option<Popout>,
) -> Option<Popout> {
    let dialog = prepared.take().or_else(|| prepare_popout(target, proxy))?;
    dialog.show(anchor);
    Some(dialog)
}

pub(super) fn prepare_popout(
    target: &EventLoopWindowTarget<UserEvent>,
    proxy: &EventLoopProxy<UserEvent>,
) -> Option<Popout> {
    let window = WindowBuilder::new()
        .with_title(APP_NAME)
        .with_decorations(false)
        .with_transparent(true)
        .with_always_on_top(true)
        .with_resizable(false)
        .with_visible(false)
        .with_inner_size(LogicalSize::new(WIDTH, HEIGHT))
        .build(target)
        .ok()?;
    #[cfg(target_os = "windows")]
    {
        use tao::platform::windows::WindowExtWindows;
        let _ = window.set_skip_taskbar(true);
    }
    #[cfg(target_os = "linux")]
    {
        use tao::platform::unix::WindowExtUnix;
        let _ = window.set_skip_taskbar(true);
    }
    let window_id = window.id();
    let ipc_proxy = proxy.clone();
    let drop_proxy = proxy.clone();
    let html = UI_HTML.replace("\"WISPKEY_INITIAL_VIEW\"", "\"intake\"");
    let version_script = format!(
        "window.__WISPKEY_DESKTOP_VERSION = {}; window.__WISPKEY_DEV = {};",
        json!(wispkey::BUILD_VERSION),
        wispkey::IS_DEV
    );
    let builder = WebViewBuilder::new().with_initialization_script(&version_script);
    #[cfg(target_os = "macos")]
    let builder = {
        let ready_proxy = proxy.clone();
        builder
            .with_initialization_script("window.__wispkeyPreload = true;")
            .with_on_page_load_handler(move |event, _| {
                if matches!(event, wry::PageLoadEvent::Finished) {
                    let _ = ready_proxy.send_event(UserEvent::WebviewLoaded(window_id));
                }
            })
    };
    let webview = builder
        .with_html(&html)
        .with_devtools(false)
        .with_transparent(true)
        .with_background_color((0, 0, 0, 0))
        .with_incognito(true)
        .with_navigation_handler(|url| url == "about:blank")
        .with_new_window_req_handler(|_, _| wry::NewWindowResponse::Deny)
        .with_download_started_handler(|_, _| false)
        .with_ipc_handler(move |message| {
            let _ = ipc_proxy.send_event(UserEvent::Request {
                window_id,
                body: message.into_body(),
            });
        })
        .with_drag_drop_handler(move |event| {
            match event {
                DragDropEvent::Drop { paths, .. } => {
                    let _ = drop_proxy.send_event(UserEvent::Drag {
                        window_id,
                        active: false,
                    });
                    let _ = drop_proxy.send_event(UserEvent::Files { window_id, paths });
                }
                DragDropEvent::Enter { .. } | DragDropEvent::Over { .. } => {
                    let _ = drop_proxy.send_event(UserEvent::Drag {
                        window_id,
                        active: true,
                    });
                }
                DragDropEvent::Leave => {
                    let _ = drop_proxy.send_event(UserEvent::Drag {
                        window_id,
                        active: false,
                    });
                }
                _ => {}
            }
            true
        })
        .build(&window)
        .ok()?;
    Some(Popout {
        webview,
        window,
        returning_from_native_dialog: false,
        touch_id_request: None,
        activity: 0,
        #[cfg(target_os = "macos")]
        unlock_requests: 0,
    })
}

fn monitor_height(window: &Window) -> Option<f64> {
    window
        .current_monitor()
        .map(|monitor| (f64::from(monitor.size().height) / window.scale_factor() - 64.0).max(1.0))
}

fn position_popout(window: &Window, anchor: Option<Anchor>, height: f64) {
    let monitor = anchor
        .and_then(|anchor| {
            window.available_monitors().find(|monitor| {
                let position = monitor.position();
                let size = monitor.size();
                anchor.x >= f64::from(position.x)
                    && anchor.x < f64::from(position.x) + f64::from(size.width)
                    && anchor.y >= f64::from(position.y)
                    && anchor.y < f64::from(position.y) + f64::from(size.height)
            })
        })
        .or_else(|| window.current_monitor());
    let Some(monitor) = monitor else {
        return;
    };
    let origin = monitor.position();
    let size = monitor.size();
    let scale = monitor.scale_factor();
    let anchor = anchor.unwrap_or(Anchor {
        x: f64::from(origin.x) + f64::from(size.width) - WIDTH * scale,
        y: f64::from(origin.y) + 32.0 * scale,
        width: WIDTH * scale,
        height: 0.0,
    });
    let (x, y) = popout_position(
        anchor,
        (
            f64::from(origin.x),
            f64::from(origin.y),
            f64::from(size.width),
            f64::from(size.height),
        ),
        (WIDTH * scale, height * scale),
        8.0 * scale,
    );
    // On macOS Tao converts physical positions using the window's current display.
    #[cfg(target_os = "macos")]
    window.set_outer_position(LogicalPosition::new(x / scale, y / scale));
    #[cfg(not(target_os = "macos"))]
    window.set_outer_position(PhysicalPosition::new(x, y));
}

fn popout_position(
    anchor: Anchor,
    monitor: (f64, f64, f64, f64),
    size: (f64, f64),
    gap: f64,
) -> (f64, f64) {
    let (left, top, width, height) = monitor;
    let x = (anchor.x + (anchor.width - size.0) / 2.0)
        .clamp(left + gap, (left + width - size.0 - gap).max(left + gap));
    let y = if anchor.y < top + height / 2.0 {
        anchor.y + anchor.height + gap
    } else {
        anchor.y - size.1 - gap
    };
    (
        x,
        y.clamp(top + gap, (top + height - size.1 - gap).max(top + gap)),
    )
}

pub(super) fn dismiss(popout: &mut Option<Popout>, owner: &OwnerClient) {
    if let Some(dialog) = popout.take() {
        owner.queue(
            dialog.id(),
            json!({"id":"dismiss", "method":"import_cancel"}),
            false,
            dialog.activity,
        );
    }
}

pub(super) fn tray_icon_image() -> Icon {
    let mut image = png::Decoder::new(Cursor::new(include_bytes!("../assets/menu-bar.png")))
        .read_info()
        .expect("bundled tray PNG header");
    let mut rgba = vec![0; image.output_buffer_size().expect("bundled tray PNG size")];
    let frame = image
        .next_frame(&mut rgba)
        .expect("bundled tray PNG pixels");
    if wispkey::IS_DEV {
        let (pixels, _) = rgba.as_chunks_mut::<4>();
        for pixel in pixels {
            pixel[..3].copy_from_slice(&DEV_ICON_COLOR);
        }
    }
    Icon::from_rgba(rgba, frame.width, frame.height).expect("bundled tray icon must be RGBA8")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_anchor_waits_for_a_placed_macos_status_item() {
        let rect = |x| tray_icon::Rect {
            position: tray_icon::dpi::PhysicalPosition::new(x, 2048.0),
            size: tray_icon::dpi::PhysicalSize::new(48, 48),
        };
        assert_eq!(
            tray_anchor(Some(rect(0.0))).is_some(),
            !cfg!(target_os = "macos")
        );
        assert!(tray_anchor(Some(rect(2600.0))).is_some());
        assert!(tray_anchor(None).is_none());
    }

    #[test]
    fn tray_placement_keeps_top_and_bottom_popouts_on_the_selected_monitor() {
        let monitor = (-1920.0, 0.0, 1920.0, 1080.0);
        let top = popout_position(
            Anchor {
                x: -550.0,
                y: 0.0,
                width: 24.0,
                height: 24.0,
            },
            monitor,
            (WIDTH, HEIGHT),
            8.0,
        );
        assert_eq!(top, (-768.0, 32.0));
        let right_edge = popout_position(
            Anchor {
                x: -24.0,
                y: 0.0,
                width: 24.0,
                height: 24.0,
            },
            monitor,
            (WIDTH, HEIGHT),
            8.0,
        );
        assert_eq!(right_edge, (-468.0, 32.0));
        let bottom = popout_position(
            Anchor {
                x: -1900.0,
                y: 1050.0,
                width: 24.0,
                height: 24.0,
            },
            monitor,
            (WIDTH, HEIGHT),
            8.0,
        );
        assert_eq!(bottom, (-1912.0, 672.0));
    }
}
