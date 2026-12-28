//! Development counters and separately consented distribution analytics.
mod adoption;
pub(crate) use adoption::{Event, configure, enabled_for_build, record};

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

pub(crate) const ANALYTICS_ID_FILE: &str = "analytics-id";
pub(crate) const ANALYTICS_DAY_FILE: &str = "analytics-day";

/// Fixed one-byte codes of the development Worker's `POST /api/v1/usage`.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Feature {
    CliDiagnostics = 1,
    CliEnvironment = 2,
    CliIntegration = 3,
    CliProject = 4,
    TrayOpen = 5,
}

fn suppressed() -> bool {
    std::env::var_os("CI").is_some()
        || std::env::var_os("SSH_CONNECTION").is_some()
        || std::env::var_os("DO_NOT_TRACK").is_some_and(|v| !v.is_empty() && v != "0")
}

/// Counts one use when `WISPKEY_LOCAL_USAGE_PORT` names a loopback port.
/// The CLI waits for delivery. The tray event loop never waits for network I/O.
pub fn count(feature: Feature) {
    if !crate::IS_DEV || suppressed() {
        return;
    }
    let Some(port) = std::env::var_os("WISPKEY_LOCAL_USAGE_PORT") else {
        return;
    };
    let Some(port) = port
        .to_str()
        .and_then(|v| v.parse().ok())
        .filter(|p| *p >= 1024)
    else {
        tracing::warn!("WISPKEY_LOCAL_USAGE_PORT is not a port; usage was not counted");
        return;
    };
    let deliver = move || {
        if let Err(error) = send(port, feature) {
            tracing::warn!(%error, "local usage was not counted");
        }
    };
    if matches!(feature, Feature::TrayOpen) {
        if std::thread::Builder::new().spawn(deliver).is_err() {
            tracing::warn!("could not start local usage worker");
        }
    } else {
        deliver();
    }
}

// A raw socket cannot follow a proxy setting or a redirect, or add a header.
fn send(port: u16, feature: Feature) -> io::Result<()> {
    let limit = Duration::from_secs(1);
    let mut stream =
        TcpStream::connect_timeout(&SocketAddr::from((Ipv4Addr::LOCALHOST, port)), limit)?;
    stream.set_write_timeout(Some(limit))?;
    stream.set_read_timeout(Some(limit))?;
    let mut request = format!(
        "POST /api/v1/usage HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
         Content-Type: application/octet-stream\r\nContent-Length: 1\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    request.push(feature as u8);
    stream.write_all(&request)?;
    let mut status = [0; 12];
    stream.read_exact(&mut status)?;
    if status != *b"HTTP/1.1 204" {
        return Err(io::Error::other(
            "the local usage service refused the count",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // The CLI features are covered through the real binary in tests/tools.rs.
    #[test]
    fn tray_open_sends_its_code_and_reports_a_refusal() {
        for (reply, counted) in [("204 No Content", true), ("400 Bad Request", false)] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = std::thread::spawn(move || {
                let mut stream = listener.accept().unwrap().0;
                let mut request = Vec::new();
                while !request.windows(4).any(|w| w == b"\r\n\r\n") || request.ends_with(b"\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                }
                // One write: the client closes after it reads the status.
                let reply = format!("HTTP/1.1 {reply}\r\n\r\n");
                stream.write_all(reply.as_bytes()).unwrap();
                request
            });
            assert_eq!(send(port, Feature::TrayOpen).is_ok(), counted);
            assert_eq!(server.join().unwrap().last(), Some(&5));
        }
    }
}
