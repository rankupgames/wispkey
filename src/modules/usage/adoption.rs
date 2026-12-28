use super::{ANALYTICS_DAY_FILE as DAY, ANALYTICS_ID_FILE as CONSENT};
use crate::core::{Result, Vault, VaultError};
use crate::secure_files;
use std::{env, fs, io::ErrorKind, path::Path, time::Duration};
use uuid::Uuid;

const ID_BYTES: usize = 36;
const DAY_BYTES: u64 = 10;

pub(crate) fn enabled_for_build() -> bool {
    project_token().is_some()
}

fn project_token() -> Option<&'static str> {
    if crate::IS_DEV
        || cfg!(test)
        || super::suppressed()
        || env::var_os("WISPKEY_VAULT_PATH").is_some()
        || env::var_os("WISPKEY_INTERNAL").is_some()
    {
        return None;
    }
    option_env!("PUBLIC_POSTHOG_PROJECT_TOKEN").filter(|token| valid_token(token))
}

fn valid_token(token: &str) -> bool {
    token.strip_prefix("phc_").is_some_and(|s| {
        (20..=128).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    })
}

fn identity(dir: &Path) -> Result<Option<Uuid>> {
    let value = match secure_files::read_private_string(&dir.join(CONSENT), ID_BYTES as u64) {
        Ok(value) => value,
        Err(VaultError::Io(e)) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    Uuid::parse_str(&value)
        .ok()
        .filter(|id| id.get_version_num() == 4 && id.to_string() == value)
        .map(Some)
        .ok_or(VaultError::AuthRejected("invalid analytics ID"))
}

pub(crate) fn configure(dir: &Path, change: Option<bool>) -> Result<bool> {
    match change {
        Some(true) => {
            secure_files::ensure_private_directory(dir)?;
            secure_files::publish_private(
                &dir.join(CONSENT),
                Uuid::new_v4().to_string().as_bytes(),
            )?;
        }
        Some(false) => {
            // An older CLI could write a backup at either path. Remove the
            // installation ID first so a bad day marker cannot keep sharing on.
            for (name, limit) in [(CONSENT, ID_BYTES as u64), (DAY, DAY_BYTES)] {
                let path = dir.join(name);
                match fs::symlink_metadata(&path) {
                    Ok(meta) if meta.is_file() && meta.len() <= limit => {}
                    Ok(_) => {
                        return Err(VaultError::AuthRejected(
                            "unexpected file at analytics path",
                        ));
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(e) => return Err(e.into()),
                }
                if let Err(e) = fs::remove_file(path)
                    && e.kind() != ErrorKind::NotFound
                {
                    return Err(e.into());
                }
            }
        }
        None => {}
    }
    Ok(identity(dir)?.is_some())
}

#[derive(Clone, Copy)]
pub(crate) enum Event {
    VaultCreated,
    CredentialUsed,
}

fn payload(token: &str, id: Uuid, event: Event) -> serde_json::Value {
    let name = match event {
        Event::VaultCreated => "vault_created",
        Event::CredentialUsed => "credential_used",
    };
    serde_json::json!({
        "api_key": token, "event": name, "distinct_id": id.to_string(),
        "properties": {"surface": "native", "$process_person_profile": false, "$geoip_disable": true}
    })
}

pub(crate) async fn record(event: Event) {
    let Some(token) = project_token() else {
        return;
    };
    deliver(
        &Vault::vault_dir(),
        token,
        event,
        "https://us.i.posthog.com/i/v0/e/",
    )
    .await;
}

// Never replace an unreadable file or an unrelated archive with a date.
fn daily_report_due(marker: &Path, today: &str) -> bool {
    match secure_files::read_private_string(marker, DAY_BYTES) {
        Ok(value) => value != today && value.parse::<chrono::NaiveDate>().is_ok(),
        Err(VaultError::Io(e)) => e.kind() == ErrorKind::NotFound,
        Err(_) => false,
    }
}

async fn deliver(dir: &Path, token: &str, event: Event, endpoint: &str) {
    let Ok(Some(id)) = identity(dir) else { return };
    // The lock prevents concurrent CLI and proxy sends. Never wait on another command.
    let Ok(mut file) = fs::File::open(dir.join(CONSENT)) else {
        return;
    };
    // Windows requires reading a locked file through the same handle.
    use std::io::Read;
    let mut bytes = [0; ID_BYTES];
    if file.try_lock().is_err()
        || file.read_exact(&mut bytes).is_err()
        || bytes != id.to_string().as_bytes()
        || !dir.join(CONSENT).is_file()
    {
        return;
    }
    let day = chrono::Utc::now().date_naive().to_string();
    let marker = dir.join(DAY);
    let daily = matches!(event, Event::CredentialUsed);
    if daily && !daily_report_due(&marker, &day) {
        return;
    }
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(900))
        .build()
    else {
        return;
    };
    let sent = client
        .post(endpoint)
        .json(&payload(token, id, event))
        .send()
        .await
        .is_ok_and(|r| r.status().is_success());
    if sent && daily && dir.join(CONSENT).is_file() && daily_report_due(&marker, &day) {
        let _ = secure_files::replace_private_in_existing_directory(&marker, day.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consent_is_explicit_stable_and_revocable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        assert!(!enabled_for_build());
        assert!(!configure(path, None).unwrap());
        assert!(configure(path, Some(true)).unwrap());
        let id = identity(path).unwrap().unwrap();
        assert!(configure(path, Some(true)).unwrap());
        assert_eq!(identity(path).unwrap(), Some(id));
        assert!(!configure(path, Some(false)).unwrap());
        assert!(configure(path, Some(true)).unwrap());
        assert_ne!(identity(path).unwrap(), Some(id));
        secure_files::write_private(&path.join(CONSENT), b"invalid").unwrap();
        assert!(identity(path).is_err());
        assert!(!configure(path, Some(false)).unwrap());
    }

    #[tokio::test]
    async fn daily_delivery_retries_failures_and_stops_on_withdrawal() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let receiver = tokio::spawn(async move {
            let mut count = 0;
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0; 2048];
                let mut n = 0;
                while !buf[..n].ends_with(b"}") {
                    let read = socket.read(&mut buf[n..]).await.unwrap();
                    assert!(read > 0);
                    n += read;
                }
                assert!(String::from_utf8_lossy(&buf[..n]).contains("credential_used"));
                count += 1;
                let status = if count == 1 {
                    "503 Unavailable"
                } else {
                    "200 OK"
                };
                socket
                    .write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
                if count == 3 {
                    return count;
                }
            }
        });
        let send = || {
            deliver(
                path,
                "phc_public_synthetic_fixture",
                Event::CredentialUsed,
                &url,
            )
        };
        send().await;
        configure(path, Some(true)).unwrap();
        send().await;
        assert!(!path.join(DAY).exists());
        let unrelated = b"unrelated content at the marker path";
        secure_files::write_private(&path.join(DAY), unrelated).unwrap();
        send().await;
        assert!(fs::read(path.join(DAY)).unwrap() == unrelated);
        fs::remove_file(path.join(DAY)).unwrap();
        send().await;
        assert!(path.join(DAY).exists());
        send().await;
        assert!(!receiver.is_finished());
        secure_files::write_private(&path.join(DAY), b"2000-01-01").unwrap();
        send().await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), receiver)
                .await
                .unwrap()
                .unwrap(),
            3
        );
        configure(path, Some(false)).unwrap();
        send().await;
        assert!(!path.join(DAY).exists());
    }

    #[test]
    fn only_fixed_fields_leave_the_client() {
        assert!(!valid_token("phx_private_synthetic_fixture"));
        let token = "phc_public_synthetic_fixture";
        assert!(valid_token(token));
        let id = Uuid::new_v4();
        for (event, name) in [
            (Event::VaultCreated, "vault_created"),
            (Event::CredentialUsed, "credential_used"),
        ] {
            assert_eq!(
                payload(token, id, event),
                serde_json::json!({
                    "event": name, "api_key":token, "distinct_id":id.to_string(),
                    "properties":{"surface":"native","$process_person_profile":false,"$geoip_disable":true}
                })
            );
        }
    }
}
