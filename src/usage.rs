//! Local development counters. No production transport or persistent client ID.
use std::{env, time::Duration};

#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Feature {
    Diagnostics = 1,
    Environment = 2,
    Integration = 3,
    Project = 4,
    TrayOpen = 5,
}

fn local_port() -> Option<u16> {
    if ["DO_NOT_TRACK", "CI", "SSH_CONNECTION"]
        .iter()
        .any(|key| env::var_os(key).is_some())
    {
        return None;
    }
    env::var("WISPKEY_LOCAL_USAGE_PORT")
        .ok()?
        .parse()
        .ok()
        .filter(|port| *port >= 1024)
}

async fn send(port: u16, feature: Feature) {
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(200))
        .build()
    else {
        return;
    };
    // Failures must never change command output, exit status or tray behavior.
    let _ = client
        .post(format!("http://127.0.0.1:{port}/api/v1/usage"))
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(vec![feature as u8])
        .send()
        .await;
}

pub async fn count(feature: Feature) {
    if let Some(port) = local_port() {
        send(port, feature).await;
    }
}

pub fn tray_opened() {
    let Some(port) = local_port() else { return };
    let _ = std::thread::Builder::new().spawn(move || {
        if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            runtime.block_on(send(port, Feature::TrayOpen));
        }
    });
}
