//! Vault audit writes and one-time redaction of legacy database rows.
use chrono::Utc;
use regex::Regex;
use ring::hmac;
use rusqlite::{Connection, OptionalExtension, params};
use std::fmt::Write as _;
use std::sync::OnceLock;

const AUDIT_REDACTION_MARKER: &str = "audit_tokens_redacted_v1";

pub(crate) fn redact_capabilities(value: Option<&str>) -> Option<String> {
    static WISP_TOKEN_PATTERN: OnceLock<Regex> = OnceLock::new();
    let pattern = WISP_TOKEN_PATTERN.get_or_init(|| {
        Regex::new(r"wk_[A-Za-z0-9_-]+").expect("static wisp token regex must compile")
    });
    value.map(|value| pattern.replace_all(value, "[wisp-token]").into_owned())
}

pub(crate) fn redact_required(value: &str) -> String {
    redact_capabilities(Some(value)).unwrap_or_default()
}

pub(crate) fn token_fingerprint(token: &str, key_material: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key_material);
    let digest = hmac::sign(&key, token.as_bytes());
    let mut fingerprint = String::with_capacity(12 + digest.as_ref().len() * 2);
    fingerprint.push_str("hmac-sha256:");
    for byte in digest.as_ref() {
        let _ = write!(&mut fingerprint, "{byte:02x}");
    }
    fingerprint
}

pub(crate) fn stored_token_fingerprint(value: Option<String>) -> Option<String> {
    value.filter(|value| {
        value.strip_prefix("hmac-sha256:").is_some_and(|digest| {
            digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    })
}

fn database_fingerprint_key(db: &Connection) -> Option<String> {
    db.query_row(
        "SELECT value FROM vault_meta WHERE key = 'password_hash'",
        [],
        |row| row.get(0),
    )
    .ok()
}

pub(crate) fn redact_legacy_audit_tokens(db: &Connection) -> rusqlite::Result<()> {
    let already_redacted = db
        .query_row(
            "SELECT value FROM vault_meta WHERE key = ?1",
            params![AUDIT_REDACTION_MARKER],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .is_some_and(|value| value == "1");
    if already_redacted {
        return Ok(());
    }

    let mut statement = db.prepare(
        "SELECT id, wisp_token, event_type, credential_name, target_host, target_path,
                http_method, deny_reason, project_name
         FROM audit_log
         WHERE wisp_token LIKE 'wk_%'
            OR event_type LIKE '%wk_%'
            OR credential_name LIKE '%wk_%'
            OR target_host LIKE '%wk_%'
            OR target_path LIKE '%wk_%'
            OR http_method LIKE '%wk_%'
            OR deny_reason LIKE '%wk_%'
            OR project_name LIKE '%wk_%'
         ORDER BY id",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, Option<String>>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, Option<String>>(3)?,
            row.get::<_, Option<String>>(4)?,
            row.get::<_, Option<String>>(5)?,
            row.get::<_, Option<String>>(6)?,
            row.get::<_, Option<String>>(7)?,
            row.get::<_, Option<String>>(8)?,
        ))
    })?;
    let legacy_tokens = rows.collect::<rusqlite::Result<Vec<_>>>()?;
    drop(statement);

    let key = database_fingerprint_key(db);
    for (
        id,
        token,
        event_type,
        credential_name,
        target_host,
        target_path,
        http_method,
        deny_reason,
        project_name,
    ) in legacy_tokens
    {
        let fingerprint = token.as_deref().and_then(|token| {
            if token.starts_with("wk_") {
                key.as_deref()
                    .map(|key| token_fingerprint(token, key.as_bytes()))
            } else {
                stored_token_fingerprint(Some(token.to_string()))
            }
        });
        db.execute(
            "UPDATE audit_log
             SET wisp_token = ?1, event_type = ?2, credential_name = ?3, target_host = ?4,
                 target_path = ?5, http_method = ?6, deny_reason = ?7, project_name = ?8
             WHERE id = ?9",
            params![
                fingerprint,
                redact_required(&event_type),
                redact_capabilities(credential_name.as_deref()),
                redact_capabilities(target_host.as_deref()),
                redact_capabilities(target_path.as_deref()),
                redact_capabilities(http_method.as_deref()),
                redact_capabilities(deny_reason.as_deref()),
                redact_capabilities(project_name.as_deref()),
                id
            ],
        )?;
    }
    db.execute(
        "INSERT INTO vault_meta (key, value) VALUES (?1, '1')
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![AUDIT_REDACTION_MARKER],
    )?;
    Ok(())
}

/// Writes an audit event to the SQLite audit_log table.
#[allow(clippy::too_many_arguments)]
pub fn log_event(
    db: &Connection,
    event_type: &str,
    credential_name: Option<&str>,
    wisp_token: Option<&str>,
    target_host: Option<&str>,
    target_path: Option<&str>,
    http_method: Option<&str>,
    response_status: Option<u16>,
    denied: bool,
    deny_reason: Option<&str>,
    project_name: Option<&str>,
) {
    if let Err(e) = try_log_event(
        db,
        event_type,
        credential_name,
        wisp_token,
        target_host,
        target_path,
        http_method,
        response_status,
        denied,
        deny_reason,
        project_name,
    ) {
        tracing::error!("Failed to write audit log: {}", e);
    }
}

/// Attempts to write an audit event and returns database failures to the caller.
#[allow(clippy::too_many_arguments)]
pub(crate) fn try_log_event(
    db: &Connection,
    event_type: &str,
    credential_name: Option<&str>,
    wisp_token: Option<&str>,
    target_host: Option<&str>,
    target_path: Option<&str>,
    http_method: Option<&str>,
    response_status: Option<u16>,
    denied: bool,
    deny_reason: Option<&str>,
    project_name: Option<&str>,
) -> rusqlite::Result<()> {
    let key = database_fingerprint_key(db);
    let token_fingerprint = wisp_token
        .zip(key.as_deref())
        .map(|(token, key)| token_fingerprint(token, key.as_bytes()));
    let event_type = redact_required(event_type);
    let credential_name = redact_capabilities(credential_name);
    let target_host = redact_capabilities(target_host);
    let target_path = redact_capabilities(target_path);
    let http_method = redact_capabilities(http_method);
    let deny_reason = redact_capabilities(deny_reason);
    let project_name = redact_capabilities(project_name);
    db.execute(
		"INSERT INTO audit_log (timestamp, event_type, credential_name, wisp_token, target_host, target_path, http_method, response_status, denied, deny_reason, project_name) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
		params![Utc::now().to_rfc3339(), event_type, credential_name, token_fingerprint, target_host, target_path, http_method, response_status, denied as i32, deny_reason, project_name],
    )?;
    Ok(())
}
