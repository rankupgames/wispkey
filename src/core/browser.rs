//! Short-lived, metadata-only browser requests. Request IDs never authorize disclosure.
use base64::Engine;
use chrono::Utc;
use rusqlite::{Connection, params};
use serde::Serialize;

use super::{CredentialType, LIFECYCLE_ARCHIVED, Vault, WebsiteLoginPayload, parse_https_origin};
use crate::core::audit;

const TTL_SECONDS: i64 = 300;
const MAX_PENDING: i64 = 32;
pub type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct FillRequest {
    pub request_id: String,
    pub name: String,
    pub project: String,
    pub origin: String,
    /// Untrusted, agent-supplied labels; never an authenticated identity.
    pub requester: String,
    pub reason: String,
    pub status: String,
    pub expires_at: i64,
    #[serde(skip)]
    pub(super) credential_id: String,
    #[serde(skip)]
    pub(super) revision: String,
    #[serde(skip)]
    pub(super) receiver_binding: Option<String>,
}

pub(crate) fn create_schema(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS browser_fill_requests (
        request_id TEXT PRIMARY KEY,
        name TEXT NOT NULL, project TEXT NOT NULL, origin TEXT NOT NULL,
        requester TEXT NOT NULL, reason TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('pending','approved','denied','completed','failed')),
        expires_at INTEGER NOT NULL, credential_id TEXT NOT NULL, revision TEXT NOT NULL, receiver_binding TEXT
    );",
    )
}

fn metadata_text(text: &str, max: usize) -> bool {
    !text.trim().is_empty()
        && text.len() <= max
        && !text.chars().any(|c| {
            c.is_control()
                || ('\u{202a}'..='\u{202e}').contains(&c)
                || ('\u{2066}'..='\u{2069}').contains(&c)
        })
}

pub(super) fn revision(vault: &Vault, id: &str) -> Result<String> {
    let encoded: String = vault
        .db()
        .query_row(
            "SELECT encrypted_value || updated_at FROM credentials WHERE id = ?1",
            [id],
            |row| row.get(0),
        )
        .map_err(|_| "login unavailable")?;
    Ok(base64::engine::general_purpose::STANDARD
        .encode(ring::digest::digest(&ring::digest::SHA256, encoded.as_bytes()).as_ref()))
}

fn log(vault: &Vault, request: &FillRequest, event: &str) -> Result<()> {
    // No arbitrary request text or secret material in audit events.
    audit::try_log_event(
        vault.db(),
        event,
        Some(&request.name),
        None,
        Some(&request.origin),
        None,
        None,
        None,
        event == "BrowserFillDenied",
        None,
        Some(&request.project),
    )
    .map_err(|_| "unable to audit browser request")
}

fn expire(vault: &Vault) -> Result<()> {
    let db = vault.db();
    let tx = db
        .unchecked_transaction()
        .map_err(|_| "browser request store unavailable")?;
    expire_in_transaction(vault)?;
    tx.commit().map_err(|_| "browser request store unavailable")
}

fn expire_in_transaction(vault: &Vault) -> Result<()> {
    let db = vault.db();
    let now = Utc::now().timestamp();
    let expired = read_requests(
        vault,
        "SELECT * FROM browser_fill_requests WHERE status IN ('pending','approved') AND expires_at <= ?1",
        now,
    )?;
    for request in expired {
        log(vault, &request, "BrowserFillFailed")?;
        super::browser_receiver::expired(vault, &request)?;
    }
    db.execute("UPDATE browser_fill_requests SET status='failed' WHERE status IN ('pending','approved') AND expires_at <= ?1", [now])
        .map_err(|_| "browser request store unavailable")?;
    // Retain terminal metadata for one day; the audit trail remains in audit_log.
    db.execute(
        "DELETE FROM browser_fill_requests WHERE expires_at < ?1",
        [now - 86400],
    )
    .map_err(|_| "browser request store unavailable")?;
    Ok(())
}

fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FillRequest> {
    Ok(FillRequest {
        request_id: row.get("request_id")?,
        name: row.get("name")?,
        project: row.get("project")?,
        origin: row.get("origin")?,
        requester: row.get("requester")?,
        reason: row.get("reason")?,
        status: row.get("status")?,
        expires_at: row.get("expires_at")?,
        credential_id: row.get("credential_id")?,
        revision: row.get("revision")?,
        receiver_binding: row.get("receiver_binding")?,
    })
}

fn read_requests(vault: &Vault, sql: &str, arg: impl rusqlite::ToSql) -> Result<Vec<FillRequest>> {
    let mut statement = vault
        .db()
        .prepare(sql)
        .map_err(|_| "browser request store unavailable")?;
    statement
        .query_map([arg], from_row)
        .map_err(|_| "browser request store unavailable")?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|_| "browser request store unavailable")
}

pub fn request(
    vault: &Vault,
    name: &str,
    project: &str,
    origin: &str,
    requester: &str,
    reason: &str,
) -> Result<FillRequest> {
    vault
        .ensure_unlocked()
        .map_err(|_| "unlock WispKey before requesting browser fill")?;
    if !metadata_text(name, 96)
        || !metadata_text(project, 96)
        || !metadata_text(requester, 64)
        || !metadata_text(reason, 160)
    {
        return Err(
            "name, project, requester and reason must be short, nonempty text without control characters",
        );
    }
    let origin = parse_https_origin(origin).map_err(|_| "an HTTPS origin is required")?;
    if origin.len() > 300 {
        return Err("origin is too long");
    }
    expire(vault)?;
    let tx = vault
        .db()
        .unchecked_transaction()
        .map_err(|_| "browser request store unavailable")?;
    let credential = vault
        .get_credential_in_project(project, name)
        .map_err(|_| "login unavailable")?;
    if credential.credential_type != CredentialType::WebsiteLogin
        || credential.lifecycle_state == LIFECYCLE_ARCHIVED
        || credential.origin != origin
    {
        return Err("login type, lifecycle or exact HTTPS origin does not match");
    }
    check_capacity(vault)?;
    let request = FillRequest {
        request_id: uuid::Uuid::new_v4().to_string(),
        name: name.into(),
        project: project.into(),
        origin,
        requester: requester.into(),
        reason: reason.into(),
        status: "pending".into(),
        expires_at: Utc::now().timestamp() + TTL_SECONDS,
        revision: revision(vault, &credential.id)?,
        credential_id: credential.id,
        receiver_binding: None,
    };
    insert_request(vault, &request)?;
    tx.commit()
        .map_err(|_| "browser request store unavailable")?;
    Ok(request)
}

fn check_capacity(vault: &Vault) -> Result<()> {
    let count: i64 = vault
        .db()
        .query_row(
            "SELECT COUNT(*) FROM browser_fill_requests WHERE status IN ('pending','approved')",
            [],
            |row| row.get(0),
        )
        .map_err(|_| "browser request store unavailable")?;
    if count >= MAX_PENDING {
        return Err("too many pending browser requests; deny or wait for expiry");
    }
    Ok(())
}

#[cfg(feature = "trusted-devices")]
const DEVICE_REQUESTER: &str = "Trusted device";
#[cfg(feature = "trusted-devices")]
const DEVICE_REASON: &str = "Use this login once on this device";

#[cfg(feature = "trusted-devices")]
pub(crate) fn queue_device_login(
    vault: &Vault,
    grant: &str,
    name: &str,
    project: &str,
    origin: &str,
    revision: String,
) -> Result<String> {
    if vault.db().is_autocommit()
        || !metadata_text(name, 96)
        || !metadata_text(project, 96)
        || origin.len() > 300
        || parse_https_origin(origin).ok().as_deref() != Some(origin)
    {
        return Err("invalid device login");
    }
    expire_in_transaction(vault)?;
    check_capacity(vault)?;
    let request = FillRequest {
        request_id: uuid::Uuid::new_v4().to_string(),
        name: name.into(),
        project: project.into(),
        origin: origin.into(),
        requester: DEVICE_REQUESTER.into(),
        reason: DEVICE_REASON.into(),
        status: "pending".into(),
        expires_at: Utc::now().timestamp() + TTL_SECONDS,
        revision,
        credential_id: format!("device/{grant}"),
        receiver_binding: None,
    };
    insert_request(vault, &request)?;
    Ok(request.request_id)
}

pub(super) fn insert_request(vault: &Vault, request: &FillRequest) -> Result<()> {
    vault.db().execute("INSERT INTO browser_fill_requests (request_id,name,project,origin,requester,reason,status,expires_at,credential_id,revision,receiver_binding) VALUES (?1,?2,?3,?4,?5,?6,'pending',?7,?8,?9,?10)",
        params![request.request_id,request.name,request.project,request.origin,request.requester,request.reason,request.expires_at,request.credential_id,request.revision,request.receiver_binding])
        .map_err(|_| "browser request store unavailable")?;
    log(vault, request, "BrowserFillRequested")
}

pub fn status(vault: &Vault, id: &str) -> Result<FillRequest> {
    expire(vault)?;
    load(vault, id)
}

fn load(vault: &Vault, id: &str) -> Result<FillRequest> {
    vault
        .db()
        .query_row(
            "SELECT * FROM browser_fill_requests WHERE request_id=?1",
            [id],
            from_row,
        )
        .map_err(|_| "browser request not found")
}

pub(crate) fn pending(vault: &Vault, origin: &str) -> Result<Vec<FillRequest>> {
    expire(vault)?;
    read_requests(
        vault,
        "SELECT * FROM browser_fill_requests WHERE origin=?1 AND status='pending' ORDER BY expires_at",
        origin,
    )
}

pub(crate) fn deny(vault: &Vault, id: &str) -> Result<()> {
    expire(vault)?;
    let tx = vault
        .db()
        .unchecked_transaction()
        .map_err(|_| "browser request store unavailable")?;
    let request = load(vault, id)?;
    transition(vault, &request, "pending", "denied", "BrowserFillDenied")?;
    super::browser_receiver::finish(vault, &request, false)?;
    tx.commit().map_err(|_| "browser request store unavailable")
}

fn transition(
    vault: &Vault,
    request: &FillRequest,
    from: &str,
    to: &str,
    event: &str,
) -> Result<()> {
    let updated = vault.db().execute("UPDATE browser_fill_requests SET status=?1 WHERE request_id=?2 AND status=?3 AND expires_at>?4",
        params![to, request.request_id, from, Utc::now().timestamp()]).map_err(|_| "browser request store unavailable")?;
    if updated != 1 {
        return Err("request expired or already decided");
    }
    log(vault, request, event)
}

/// Only the native host calls this, after OS user verification. Never exposed via MCP/IPC.
/// Reopen the session after the approval prompt, then revalidate within one transaction.
pub(crate) fn release(vault: &Vault, approved: &FillRequest) -> Result<WebsiteLoginPayload> {
    let result = release_approved(vault, approved);
    if result.is_err() {
        // Keep denial evidence even when a guarded release rolled back.
        log(vault, approved, "BrowserFillDenied")?;
    }
    result
}

fn release_approved(vault: &Vault, approved: &FillRequest) -> Result<WebsiteLoginPayload> {
    #[cfg(feature = "trusted-devices")]
    if let Some(grant) = approved.credential_id.strip_prefix("device/") {
        let consent = NativeDeviceConsent { approved, grant };
        consent.check(vault)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| "device unavailable")?;
        return runtime
            .block_on(crate::cloud::devices::release_login(vault, consent))
            .map_err(|_| "device login denied or unavailable");
    }
    release_in_transaction(vault, approved)
}

/// Only the native release path above can construct this evidence of OS consent.
#[cfg(feature = "trusted-devices")]
pub(crate) struct NativeDeviceConsent<'a> {
    approved: &'a FillRequest,
    grant: &'a str,
}

#[cfg(feature = "trusted-devices")]
impl NativeDeviceConsent<'_> {
    fn check(&self, vault: &Vault) -> Result<()> {
        let current = load(vault, &self.approved.request_id)?;
        if current != *self.approved
            || current.status != "pending"
            || current.requester != DEVICE_REQUESTER
            || current.reason != DEVICE_REASON
            || current.receiver_binding.is_some()
            || current.expires_at <= Utc::now().timestamp()
        {
            return Err("device fill changed or expired");
        }
        super::browser_receiver::validate_release(vault, &current)
    }

    pub(crate) fn scope(&self) -> (&str, &str, &str) {
        (self.grant, &self.approved.origin, &self.approved.revision)
    }

    pub(crate) fn display(&self) -> (&str, &str) {
        (&self.approved.project, &self.approved.name)
    }

    pub(crate) fn consume(&self, vault: &Vault) -> Result<()> {
        if vault.db().is_autocommit() {
            return Err("device fill unavailable");
        }
        self.check(vault)?;
        transition(
            vault,
            self.approved,
            "pending",
            "approved",
            "BrowserFillApproved",
        )
    }
}

fn release_in_transaction(vault: &Vault, approved: &FillRequest) -> Result<WebsiteLoginPayload> {
    expire(vault)?;
    let tx =
        rusqlite::Transaction::new_unchecked(vault.db(), rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| "browser request store unavailable")?;
    let session = vault
        .pin_current_session()
        .map_err(|_| "browser session unavailable")?;
    let current = load(vault, &approved.request_id)?;
    if current.credential_id != approved.credential_id
        || current.revision != approved.revision
        || current.origin != approved.origin
        || current.project != approved.project
        || current.name != approved.name
        || current.requester != approved.requester
        || current.reason != approved.reason
        || current.expires_at != approved.expires_at
        || current.receiver_binding != approved.receiver_binding
    {
        return Err("request changed after approval");
    }
    super::browser_receiver::validate_release(vault, &current)?;
    let credential = vault
        .get_credential_in_project(&current.project, &current.name)
        .map_err(|_| "login unavailable")?;
    if credential.id != current.credential_id
        || credential.origin != current.origin
        || credential.credential_type != CredentialType::WebsiteLogin
        || credential.lifecycle_state == LIFECYCLE_ARCHIVED
        || revision(vault, &credential.id)? != current.revision
    {
        return Err("login changed; create a new browser request");
    }
    transition(
        vault,
        &current,
        "pending",
        "approved",
        "BrowserFillApproved",
    )?;
    vault
        .ensure_owner_approved_release(&credential.id, Some(&current.origin))
        .map_err(|_| "auth unavailable")?;
    let plaintext = vault
        .decrypt_credential_value_in_project(&current.project, &current.name)
        .map_err(|_| "login unavailable")?;
    let payload = serde_json::from_str(&plaintext).map_err(|_| "invalid website login")?;
    vault
        .ensure_owner_approved_release(&credential.id, Some(&current.origin))
        .map_err(|_| "auth unavailable")?;
    super::browser_receiver::released(vault, &current)?;
    session
        .validate(vault)
        .map_err(|_| "browser session unavailable")?;
    tx.commit()
        .map_err(|_| "browser request store unavailable")?;
    Ok(payload)
}

pub(crate) fn finish(vault: &Vault, id: &str, completed: bool) -> Result<()> {
    expire(vault)?;
    let tx = vault
        .db()
        .unchecked_transaction()
        .map_err(|_| "browser request store unavailable")?;
    let request = load(vault, id)?;
    let (status, event) = if completed {
        ("completed", "BrowserFillCompleted")
    } else {
        ("failed", "BrowserFillFailed")
    };
    transition(vault, &request, "approved", status, event)?;
    super::browser_receiver::finish(vault, &request, completed)?;
    tx.commit().map_err(|_| "browser request store unavailable")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{GenerateWebsiteLoginRequest, LIFECYCLE_ACTIVE};

    // Real session files belong to one child, not the shared test environment.
    fn isolated_browser_case(name: &str) -> bool {
        if std::env::var("BROWSER_TEST_CASE").as_deref() == Ok(name) {
            return true;
        }
        let dir = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("core::browser::tests::{name}"),
                "--nocapture",
            ])
            .env("BROWSER_TEST_CASE", name)
            .env("WISPKEY_VAULT_PATH", dir.path())
            .env("WISPKEY_PROTECTOR", "file")
            .env("WISPKEY_SESSION_TIMEOUT", "30")
            .env_remove("WISPKEY_PROJECT")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    fn fixture() -> Vault {
        let db = Connection::open_in_memory().unwrap();
        Vault::create_schema(&db).unwrap();
        let now = Utc::now().to_rfc3339();
        db.execute(
            "INSERT INTO projects VALUES ('default','default','',?1,?1)",
            [&now],
        )
        .unwrap();
        db.execute(
            "INSERT INTO partitions VALUES ('personal','personal','','default',?1,?1)",
            [&now],
        )
        .unwrap();
        crate::core::access_ring::insert_access_ring_policy(&db).unwrap();
        let vault = Vault {
            db,
            master_key: Some([7; 32]),
            session_timeout_override: None,
            loaded_session: None.into(),
            _lifecycle_lease: None,
        };
        vault.write_session().unwrap();
        create_login(&vault);
        vault
    }

    fn create_login(vault: &Vault) {
        create_login_at(vault, "https://jobs.example.com");
    }

    fn create_login_at(vault: &Vault, origin: &str) {
        vault
            .generate_website_login(GenerateWebsiteLoginRequest {
                name: "careers",
                username: "test@example.com",
                url: origin,
                project: Some("default"),
                partition: None,
                review_at: None,
                length: None,
                symbols: true,
            })
            .unwrap();
    }

    fn enqueue(vault: &Vault) -> FillRequest {
        request(
            vault,
            "careers",
            "default",
            "https://jobs.example.com",
            "test-agent",
            "Apply for a job",
        )
        .unwrap()
    }

    #[test]
    fn registered_login_expiry_and_revocation_deny_actual_browser_release() {
        if !isolated_browser_case(
            "registered_login_expiry_and_revocation_deny_actual_browser_release",
        ) {
            return;
        }
        use crate::core::auth::{AuthRegistration, ProviderExpiry};
        for (origin, revoked) in [
            ("https://jobs.example.com", false),
            ("https://jobs.example.com", true),
            ("https://jobs.example.com:8443", false),
            ("https://jobs.example.com:8443", true),
        ] {
            let vault = fixture();
            vault.remove_credential("careers").unwrap();
            create_login_at(&vault, origin);
            vault
                .register_auth(
                    "default",
                    "careers",
                    AuthRegistration {
                        provider: "example".into(),
                        account: "test".into(),
                        origins: vec![origin.into()],
                        provider_expiry: ProviderExpiry::NonExpiring,
                        use_until: Some(Utc::now() + chrono::Duration::hours(1)),
                    },
                )
                .unwrap();
            // Import into a different vault key, preserving origin, port and policy.
            let exported = tempfile::tempdir().unwrap();
            let path = exported.path().join("login.wkbundle");
            let path = path.to_str().unwrap();
            let passphrase = "synthetic-roundtrip-passphrase";
            crate::sharing::export_project(&vault, "default", passphrase, path).unwrap();
            let mut restored = fixture();
            restored.remove_credential("careers").unwrap();
            restored.master_key = Some([8; 32]);
            restored.write_session().unwrap();
            crate::sharing::import_project(&restored, path, passphrase).unwrap();
            let vault = restored;
            let successful = request(
                &vault,
                "careers",
                "default",
                origin,
                "agent",
                "synthetic test",
            )
            .unwrap();
            let released = release(&vault, &successful).unwrap();
            assert_eq!(released.username, "test@example.com");
            assert!(!released.password.is_empty());
            let pending = request(
                &vault,
                "careers",
                "default",
                origin,
                "agent",
                "synthetic test",
            )
            .unwrap();
            let wrong_port = if origin.ends_with(":8443") {
                "https://jobs.example.com"
            } else {
                "https://jobs.example.com:8443"
            };
            assert!(
                request(
                    &vault,
                    "careers",
                    "default",
                    wrong_port,
                    "agent",
                    "synthetic test"
                )
                .is_err()
            );
            if revoked {
                vault.revoke_auth("default", "careers").unwrap();
            } else {
                let mut auth = vault
                    .auth_metadata_for_id(&pending.credential_id)
                    .unwrap()
                    .unwrap();
                auth.use_until = Some(Utc::now() - chrono::Duration::seconds(1));
                vault
                    .db
                    .execute(
                        "UPDATE auth_registry SET metadata_json=?1 WHERE credential_id=?2",
                        params![serde_json::to_string(&auth).unwrap(), pending.credential_id],
                    )
                    .unwrap();
            }
            assert!(release(&vault, &pending).is_err());
            assert_eq!(
                status(&vault, &pending.request_id).unwrap().status,
                "pending",
                "denied release transaction rolls back approval"
            );
        }
    }

    #[test]
    fn browser_request_metadata_and_audit_never_contain_login_payload() {
        if !isolated_browser_case("browser_request_metadata_and_audit_never_contain_login_payload")
        {
            return;
        }
        let vault = fixture();
        let request = enqueue(&vault);
        let password = release(&vault, &request).unwrap().password;
        let text = serde_json::to_string(&status(&vault, &request.request_id).unwrap()).unwrap();
        assert!(!text.contains(&password));
        assert!(!text.contains("credential_id"));
        assert!(!text.contains("revision"));
        assert!(release(&vault, &request).is_err(), "approval is one use");
        finish(&vault, &request.request_id, true).unwrap();
        assert_eq!(
            status(&vault, &request.request_id).unwrap().status,
            "completed"
        );
        assert!(finish(&vault, &request.request_id, true).is_err());
        let logs: String = vault
            .db()
            .query_row(
                "SELECT group_concat(event_type || coalesce(target_host,'')) FROM audit_log",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(logs.contains("BrowserFillApproved"));
        assert!(logs.contains("BrowserFillCompleted"));
        assert!(!logs.contains(&password));
        assert_eq!(
            vault
                .get_credential_in_project("default", "careers")
                .unwrap()
                .lifecycle_state,
            "pending"
        );
    }

    #[test]
    fn browser_requests_reject_wrong_origins_projects_and_archived_logins() {
        if !isolated_browser_case(
            "browser_requests_reject_wrong_origins_projects_and_archived_logins",
        ) {
            return;
        }
        let vault = fixture();
        for origin in [
            "http://jobs.example.com",
            "https://jobs.example.com.evil.test",
            "https://jobs.example.com:444",
        ] {
            assert!(request(&vault, "careers", "default", origin, "agent", "test").is_err());
        }
        assert!(
            request(
                &vault,
                "careers",
                "other",
                "https://jobs.example.com",
                "agent",
                "test"
            )
            .is_err()
        );
        vault
            .set_credential_lifecycle("careers", LIFECYCLE_ARCHIVED, Some("default"))
            .unwrap();
        assert!(
            request(
                &vault,
                "careers",
                "default",
                "https://jobs.example.com",
                "agent",
                "test"
            )
            .is_err()
        );
    }

    #[test]
    fn browser_requests_fail_after_expiry_denial_replacement_or_change() {
        if !isolated_browser_case("browser_requests_fail_after_expiry_denial_replacement_or_change")
        {
            return;
        }
        let vault = fixture();
        let expired = enqueue(&vault);
        vault
            .db()
            .execute(
                "UPDATE browser_fill_requests SET expires_at=?1",
                [Utc::now().timestamp() - 1],
            )
            .unwrap();
        assert_eq!(
            status(&vault, &expired.request_id).unwrap().status,
            "failed"
        );
        assert!(release(&vault, &expired).is_err());
        let denied = enqueue(&vault);
        deny(&vault, &denied.request_id).unwrap();
        assert!(release(&vault, &denied).is_err());
        let replaced = enqueue(&vault);
        vault
            .remove_credential_in_project("default", "careers")
            .unwrap();
        create_login(&vault);
        assert!(release(&vault, &replaced).is_err());
        let changed = enqueue(&vault);
        vault
            .set_credential_lifecycle("careers", LIFECYCLE_ACTIVE, Some("default"))
            .unwrap();
        assert!(release(&vault, &changed).is_err());
    }

    #[test]
    fn browser_requests_bound_pending_queue_and_untrusted_labels() {
        if !isolated_browser_case("browser_requests_bound_pending_queue_and_untrusted_labels") {
            return;
        }
        let vault = fixture();
        assert!(
            request(
                &vault,
                "careers",
                "default",
                "https://jobs.example.com",
                "agent\nApproved",
                "reason"
            )
            .is_err()
        );
        assert!(
            request(
                &vault,
                "careers",
                "default",
                "https://jobs.example.com",
                "agent",
                &"x".repeat(161)
            )
            .is_err()
        );
        for _ in 0..MAX_PENDING {
            enqueue(&vault);
        }
        assert!(
            request(
                &vault,
                "careers",
                "default",
                "https://jobs.example.com",
                "agent",
                "reason"
            )
            .is_err()
        );
    }

    #[test]
    fn browser_schema_migrates_v11_and_concurrent_release_has_one_winner() {
        if !isolated_browser_case(
            "browser_schema_migrates_v11_and_concurrent_release_has_one_winner",
        ) {
            return;
        }
        let vault = fixture();
        vault
            .db()
            .execute_batch(
                "DROP TABLE browser_fill_requests;
            INSERT INTO vault_meta VALUES ('version','11');",
            )
            .unwrap();
        Vault::migrate_schema(vault.db()).unwrap();
        let version: String = vault
            .db()
            .query_row(
                "SELECT value FROM vault_meta WHERE key='version'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(version, super::super::CURRENT_SCHEMA_VERSION);
        let request = enqueue(&vault);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("race.db");
        vault
            .db()
            .execute("VACUUM INTO ?1", [path.to_str().unwrap()])
            .unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let path = path.clone();
                let request = request.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let db = Connection::open(path).unwrap();
                    db.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
                    let vault = Vault {
                        db,
                        master_key: Some([7; 32]),
                        session_timeout_override: None,
                        loaded_session: None.into(),
                        _lifecycle_lease: None,
                    };
                    barrier.wait();
                    release(&vault, &request).is_ok()
                })
            })
            .collect();
        let winners = handles
            .into_iter()
            .map(|handle| usize::from(handle.join().unwrap()))
            .sum::<usize>();
        assert_eq!(winners, 1);
    }

    #[test]
    fn browser_release_rolls_back_if_audit_cannot_be_written() {
        if !isolated_browser_case("browser_release_rolls_back_if_audit_cannot_be_written") {
            return;
        }
        let vault = fixture();
        let request = enqueue(&vault);
        vault.db().execute_batch("CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT,'full'); END;").unwrap();
        assert!(release(&vault, &request).is_err());
        assert_eq!(
            status(&vault, &request.request_id).unwrap().status,
            "pending"
        );
    }

    #[test]
    fn native_approval_preserves_profile_snapshot_port_and_exact_expiry() {
        if !isolated_browser_case(
            "native_approval_preserves_profile_snapshot_port_and_exact_expiry",
        ) {
            return;
        }
        use crate::core::auth::{AuthRegistration, ProviderExpiry};
        use crate::core::signup::{ProfileSelection, SignupIdentity};
        let vault = fixture();
        let profile = vault
            .create_signup_profile(
                "default",
                "personal",
                "native-test",
                SignupIdentity {
                    email: "original@example.test".into(),
                    username: None,
                },
            )
            .unwrap();
        let selection = ProfileSelection {
            id: &profile.id,
            revision: &profile.revision,
            project: "default",
            partition: "personal",
            use_username: false,
        };
        let origin = "https://signup.example.test:8443";
        vault
            .generate_signup_login(
                selection,
                GenerateWebsiteLoginRequest {
                    name: "profile-login",
                    username: "",
                    url: origin,
                    project: Some("default"),
                    partition: Some("personal"),
                    review_at: None,
                    length: None,
                    symbols: true,
                },
            )
            .unwrap();
        vault
            .register_auth(
                "default",
                "profile-login",
                AuthRegistration {
                    provider: "synthetic".into(),
                    account: "synthetic".into(),
                    origins: vec![origin.into()],
                    provider_expiry: ProviderExpiry::NonExpiring,
                    use_until: Some(Utc::now() + chrono::Duration::hours(1)),
                },
            )
            .unwrap();
        for wrong in [
            "https://signup.example.test",
            "https://signup.example.test:8444",
        ] {
            assert!(request(&vault, "profile-login", "default", wrong, "agent", "test").is_err());
        }
        let pending = request(&vault, "profile-login", "default", origin, "agent", "test").unwrap();
        // A profile edit during the synthetic prompt does not replace the
        // identity already encrypted into the generated credential.
        vault
            .update_signup_profile(
                selection,
                SignupIdentity {
                    email: "edited@example.test".into(),
                    username: None,
                },
            )
            .unwrap();
        // Feed only the internal result handler; this does not invoke or prove
        // LocalAuthentication or physical user presence.
        let released = crate::browser_host::finish_approval(&vault, &pending, Ok(true)).unwrap();
        assert_eq!(released.username, "original@example.test");
        assert!(crate::browser_host::finish_approval(&vault, &pending, Ok(true)).is_err());

        let pending = request(
            &vault,
            "profile-login",
            "default",
            origin,
            "agent",
            "expiry",
        )
        .unwrap();
        vault
            .db()
            .execute(
                "UPDATE browser_fill_requests SET expires_at=expires_at+60 WHERE request_id=?1",
                [&pending.request_id],
            )
            .unwrap();
        assert!(crate::browser_host::finish_approval(&vault, &pending, Ok(true)).is_err());
        assert_eq!(
            status(&vault, &pending.request_id).unwrap().status,
            "pending"
        );
        assert_eq!(
            vault
                .get_credential_in_project("default", "profile-login")
                .unwrap()
                .lifecycle_state,
            "pending"
        );
    }

    #[test]
    fn native_cancel_denial_and_unavailable_are_terminal_without_decryption() {
        if !isolated_browser_case(
            "native_cancel_denial_and_unavailable_are_terminal_without_decryption",
        ) {
            return;
        }
        // Synthetic OS outcomes exercise the production state transition, not
        // LocalAuthentication or physical user presence.
        for outcome in [Ok(false), Err("OS verification unavailable")] {
            let mut vault = fixture();
            let request = enqueue(&vault);
            vault.master_key = None;
            assert!(crate::browser_host::finish_approval(&vault, &request, outcome).is_err());
            assert_eq!(
                status(&vault, &request.request_id).unwrap().status,
                "denied"
            );
            vault.master_key = Some([7; 32]);
            assert!(crate::browser_host::finish_approval(&vault, &request, Ok(true)).is_err());
            assert_eq!(
                vault
                    .get_credential_in_project("default", "careers")
                    .unwrap()
                    .lifecycle_state,
                "pending"
            );
        }
    }

    #[test]
    fn approval_binds_every_request_field_including_deadline() {
        if !isolated_browser_case("approval_binds_every_request_field_including_deadline") {
            return;
        }
        for column in [
            "name",
            "project",
            "origin",
            "requester",
            "reason",
            "credential_id",
            "revision",
            "expires_at",
        ] {
            let vault = fixture();
            let request = enqueue(&vault);
            let value = if column == "expires_at" {
                (request.expires_at + 60).to_string()
            } else {
                "changed-after-prompt".into()
            };
            vault
                .db()
                .execute(
                    &format!("UPDATE browser_fill_requests SET {column}=?1 WHERE request_id=?2"),
                    params![value, request.request_id],
                )
                .unwrap();
            assert!(
                crate::browser_host::finish_approval(&vault, &request, Ok(true)).is_err(),
                "{column}"
            );
            let approved: i64 = vault
                .db()
                .query_row(
                    "SELECT count(*) FROM audit_log WHERE event_type='BrowserFillApproved'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(approved, 0, "{column}");
        }
    }

    #[test]
    fn approved_snapshot_cannot_release_after_lock_or_replay() {
        if !isolated_browser_case("approved_snapshot_cannot_release_after_lock_or_replay") {
            return;
        }
        let mut vault = fixture();
        let request = enqueue(&vault);
        vault.master_key = None;
        assert!(crate::browser_host::finish_approval(&vault, &request, Ok(true)).is_err());
        assert_eq!(
            status(&vault, &request.request_id).unwrap().status,
            "pending"
        );
        vault.master_key = Some([7; 32]);
        // External revocation must defeat a previously loaded in-memory key.
        Vault::lock_session().unwrap();
        assert!(crate::browser_host::finish_approval(&vault, &request, Ok(true)).is_err());
        assert_eq!(
            status(&vault, &request.request_id).unwrap().status,
            "pending"
        );
        vault.write_session().unwrap();
        assert!(crate::browser_host::finish_approval(&vault, &request, Ok(true)).is_ok());
        assert!(crate::browser_host::finish_approval(&vault, &request, Ok(true)).is_err());
    }

    #[test]
    fn critical_ring_denies_owner_approved_browser_release() {
        if !isolated_browser_case("critical_ring_denies_owner_approved_browser_release") {
            return;
        }
        let vault = fixture();
        let request = enqueue(&vault);
        let set_ring = |ring: &str| {
            vault
                .db
                .execute(
                    "UPDATE credentials SET access_ring=?1 WHERE name='careers'",
                    [ring],
                )
                .unwrap();
        };
        set_ring("critical");
        assert!(crate::browser_host::finish_approval(&vault, &request, Ok(true)).is_err());
        let denials: i64 = vault
            .db()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE event_type='BrowserFillDenied'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            denials, 1,
            "release denial must survive transaction rollback"
        );
        assert_eq!(
            status(&vault, &request.request_id).unwrap().status,
            "pending"
        );
        set_ring("restricted");
        assert!(crate::browser_host::finish_approval(&vault, &request, Ok(true)).is_ok());
    }

    #[test]
    fn browser_release_preserves_unbounded_owner_sessions() {
        if !isolated_browser_case("browser_release_preserves_unbounded_owner_sessions") {
            return;
        }
        let mut vault = fixture();
        vault.session_timeout_override = Some(0);
        vault.write_session().unwrap();
        let request = enqueue(&vault);
        assert!(release(&vault, &request).is_ok());
    }

    #[test]
    fn native_outcome_audit_redacts_payload_and_untrusted_labels() {
        if !isolated_browser_case("native_outcome_audit_redacts_payload_and_untrusted_labels") {
            return;
        }
        let vault = fixture();
        let request = request(
            &vault,
            "careers",
            "default",
            "https://jobs.example.com",
            "private-agent-label",
            "private-reason-label",
        )
        .unwrap();
        let login = crate::browser_host::finish_approval(&vault, &request, Ok(true)).unwrap();
        let denied = enqueue(&vault);
        assert!(crate::browser_host::finish_approval(&vault, &denied, Ok(false)).is_err());
        let mut statement = vault.db().prepare("SELECT * FROM audit_log").unwrap();
        let columns = statement.column_count();
        let rows = statement
            .query_map([], |row| {
                Ok((0..columns)
                    .filter_map(|index| {
                        row.get_ref(index)
                            .ok()
                            .and_then(|v| v.as_str().ok())
                            .map(str::to_owned)
                    })
                    .collect::<Vec<_>>()
                    .join(" "))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
            .join(" ");
        for private in [
            login.password.as_str(),
            "test@example.com",
            "private-agent-label",
            "private-reason-label",
        ] {
            assert!(!rows.contains(private));
        }
        assert!(rows.contains("BrowserFillApproved"));
        assert!(rows.contains("BrowserFillDenied"));
    }
}
