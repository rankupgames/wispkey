//! Owner-local grants. No live grant or runner secret is portable.
use super::{
    auth::{AuthBundle, normalize_origin},
    instances::{hash_instance_secret, verify_secret_hash},
    *,
};
use rusqlite::{Connection, Transaction, TransactionBehavior, params};
use uuid::Uuid;

const DENIED: VaultError = VaultError::AuthRejected("agent session denied");

pub(super) fn create_schema(db: &Connection) -> Result<()> {
    // Preserve the restriction across backup/restore and secret re-enrollment.
    // Grants themselves are deliberately absent from the backup table list.
    if !super::rows::table_has_column(db, "instances", "session_only")? {
        db.execute("ALTER TABLE instances ADD COLUMN session_only INTEGER NOT NULL DEFAULT 0 CHECK(session_only IN (0,1))",[])?;
    }
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS agent_sessions(
        id TEXT PRIMARY KEY, runner TEXT NOT NULL REFERENCES instances(id) ON DELETE CASCADE,
        scope TEXT NOT NULL, secret_hash TEXT NOT NULL, expires INTEGER NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0);",
    )?;
    Ok(())
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RunScope {
    pub bundle: AuthBundle,
    pub alternative: String,
    pub origin: String,
    pub method: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct AgentSession {
    pub id: String,
    pub runner: String,
    pub scope: RunScope,
    pub expires: i64,
    pub revoked: bool,
}

/// Selectors only. The owner resolves the bundle and runner from the vault.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RunRequest {
    pub runner: String,
    pub project: String,
    pub partition: String,
    pub bundle: String,
    pub alternative: String,
    pub origin: String,
    pub method: String,
    pub ttl_seconds: u32,
}

impl RunRequest {
    pub fn resolve(self, vault: &Vault) -> Result<(String, RunScope, u32)> {
        let bundle = vault
            .list_auth_bundles(&self.project, &self.partition)?
            .into_iter()
            .find(|b| b.name == self.bundle)
            .ok_or(VaultError::AuthRejected("auth bundle unavailable"))?;
        let scope = RunScope {
            bundle,
            alternative: self.alternative,
            origin: normalize_origin(&self.origin)?,
            method: self.method,
        };
        Ok((self.runner, scope, self.ttl_seconds))
    }
}

impl Vault {
    pub(crate) fn enroll_session_runner(
        &self,
        name: &str,
        description: &str,
        scopes: &[InstanceScopeInput],
    ) -> Result<EnrollInstanceResult> {
        let tx = self.db.unchecked_transaction()?;
        let mut result = self.enroll_instance(name, description, scopes)?;
        tx.execute(
            "UPDATE instances SET session_only=1 WHERE id=?1",
            [&result.instance.id],
        )?;
        tx.commit()?;
        result.instance.session_only = true;
        Ok(result)
    }

    pub(crate) fn session_only(&self, runner: &str) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT session_only FROM instances WHERE id=?1",
            [runner],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn start_run(
        &self,
        runner: &str,
        scope: RunScope,
        seconds: u32,
    ) -> Result<(AgentSession, String)> {
        // Keep the direct CLI lifetime independent of the cost of hashing.
        let secret = random::alphanumeric(48, false)?;
        let hash = hash_instance_secret(&secret)?;
        let tx = self.db.unchecked_transaction()?;
        let (run, _) = self.prepare_run(runner, scope, seconds)?;
        self.insert_run(&run, &hash)?;
        tx.commit()?;
        Ok((run, secret))
    }

    /// Pin the requested scope and deadline before presenting the review.
    pub(crate) fn prepare_run(
        &self,
        runner: &str,
        scope: RunScope,
        seconds: u32,
    ) -> Result<(AgentSession, String)> {
        self.ensure_unlocked()?;
        if seconds == 0
            || !matches!(
                scope.method.as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE"
            )
            || normalize_origin(&scope.origin)? != scope.origin
        {
            return Err(DENIED);
        }
        let runner = self.get_instance(runner)?;
        let run = AgentSession {
            id: Uuid::new_v4().to_string(),
            runner: runner.id,
            scope,
            expires: Utc::now().timestamp() + i64::from(seconds),
            revoked: false,
        };
        self.check_run(&run, None)?;
        Ok((run, runner.name))
    }

    /// Only the CLI that collects the decision creates a live grant. Recheck
    /// eligibility, the original unlock and the approval under the write lock.
    pub(crate) fn issue_approved_run(
        &self,
        run: AgentSession,
        issued_at: DateTime<Utc>,
        verified_hash: &str,
    ) -> Result<(AgentSession, String)> {
        let secret = random::alphanumeric(48, false)?;
        let hash = hash_instance_secret(&secret)?;
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let pin = self.pin_current_session()?;
        if pin.issued_at() != issued_at {
            return Err(VaultError::SessionInvalid);
        }
        self.relay_critical_passphrase_unchanged(verified_hash)?;
        self.check_run(&run, None)?;
        self.insert_run(&run, &hash)?;
        pin.validate(self)?;
        tx.commit()?;
        Ok((run, secret))
    }

    fn insert_run(&self, run: &AgentSession, hash: &str) -> Result<()> {
        self.db.execute("INSERT INTO agent_sessions(id,runner,scope,secret_hash,expires) VALUES(?1,?2,?3,?4,?5)",
            params![run.id,run.runner,serde_json::to_string(&run.scope).map_err(|_|DENIED)?,hash,run.expires])?;
        run.audit(self, "AgentRunStarted", false)
    }

    pub(crate) fn unexpired_runs(&self) -> Result<Vec<(AgentSession, String)>> {
        self.ensure_unlocked()?;
        let mut query = self.db.prepare(
            "SELECT s.id, s.runner, s.scope, s.expires, s.revoked, i.name
             FROM agent_sessions s JOIN instances i ON i.id=s.runner
             WHERE s.expires > ?1 ORDER BY s.revoked, s.rowid DESC",
        )?;
        let mut rows = query.query([Utc::now().timestamp()])?;
        let mut runs = Vec::new();
        while let Some(row) = rows.next()? {
            runs.push((AgentSession::from_row(row)?, row.get(5)?));
        }
        Ok(runs)
    }

    pub(crate) fn inspect_run(&self, id: &str) -> Result<AgentSession> {
        self.ensure_unlocked()?;
        self.db.query_row(
            "SELECT id,runner,scope,expires,revoked FROM agent_sessions WHERE id=?1",
            [id],
            |row| Ok(AgentSession::from_row(row)),
        )?
    }

    pub(crate) fn revoke_run(&self, id: &str) -> Result<AgentSession> {
        self.ensure_unlocked()?;
        let tx = self.db.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE agent_sessions SET revoked=1 WHERE id=?1 AND revoked=0",
            [id],
        )?;
        let run = self.inspect_run(id)?;
        if changed == 1 {
            run.audit(self, "AgentRunRevoked", false)?;
        }
        tx.commit()?;
        Ok(run)
    }

    /// Requires the runner secret and a live grant. Only both together record
    /// activity or end secret rotation grace. `None` means the secret failed.
    pub(crate) fn authenticate_session_runner(
        &self,
        runner: &str,
        secret: &str,
        capability: &str,
    ) -> Result<Option<AgentSession>> {
        let mut run = None;
        let verified = self.verify_instance_secret_inner(runner, secret, |_| {
            run = Some(self.authenticate_run(runner, capability)?);
            Ok(())
        })?;
        Ok(run.filter(|_| verified))
    }

    pub(super) fn authenticate_run(&self, runner: &str, capability: &str) -> Result<AgentSession> {
        let (id, secret) = capability.split_once('.').ok_or(DENIED)?;
        let run = self.inspect_run(id)?;
        if run.runner != runner || secret.len() != 48 {
            return Err(DENIED);
        }
        let hash: String = self.db.query_row(
            "SELECT secret_hash FROM agent_sessions WHERE id=?1",
            [id],
            |row| row.get(0),
        )?;
        if !verify_secret_hash(secret, &hash)? {
            return Err(DENIED);
        }
        self.check_run(&run, None)?;
        Ok(run)
    }

    // Pin all references and revisions. Re-evaluate the entire selected alternative
    // even when this particular request uses only one of its members.
    // The proxy never releases website logins, so they cannot satisfy a grant.
    fn check_run(&self, run: &AgentSession, credential: Option<&str>) -> Result<()> {
        let scope = &run.scope;
        let bundle = &scope.bundle;
        if run.revoked
            || run.expires <= Utc::now().timestamp()
            || !self.session_only(&run.runner)?
            || !self
                .list_auth_bundles(&bundle.project, &bundle.partition)?
                .contains(bundle)
        {
            return Err(DENIED);
        }
        let choice = bundle
            .alternatives
            .iter()
            .find(|a| a.name == scope.alternative)
            .ok_or(DENIED)?;
        let mut matched = false;
        for member in &choice.members {
            let (cred, metadata) = self.resolve_auth_reference(bundle, member, false)?;
            metadata.ensure_usable_at(Utc::now(), true)?;
            self.ensure_auth_usable(&cred.id, true, Some(&scope.origin))?;
            if cred.lifecycle_state == LIFECYCLE_ARCHIVED
                || !self.credential_in_scope(&run.runner, &cred.id)?
            {
                return Err(DENIED);
            }
            matched |= cred.credential_type != CredentialType::WebsiteLogin
                && credential.is_none_or(|id| id == cred.id);
        }
        if !matched {
            return Err(DENIED);
        }
        Ok(())
    }

    pub(crate) fn authorize_run(
        &self,
        run: &AgentSession,
        origin: &str,
        method: &str,
        credential: Option<&str>,
    ) -> Result<()> {
        if run.scope.origin != origin || run.scope.method != method {
            return Err(DENIED);
        }
        let current = self.inspect_run(&run.id)?;
        if current.runner != run.runner || current.scope != run.scope {
            return Err(DENIED);
        }
        self.check_run(&current, credential)
    }

    /// Final check before network release. Holding the write lock orders the
    /// recorded authorization against revocation by any other process.
    pub(crate) fn release_run<'a>(
        &self,
        run: &AgentSession,
        origin: &str,
        method: &str,
        credentials: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        for (id, token) in credentials {
            self.authorize_run(run, origin, method, Some(id))?;
            self.recheck_auth_token(id, token, origin)?;
        }
        run.audit(self, "AgentRunAuthorized", false)?;
        tx.commit()?;
        Ok(())
    }
}

impl AgentSession {
    fn from_row(row: &rusqlite::Row<'_>) -> Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            runner: row.get(1)?,
            scope: serde_json::from_str(&row.get::<_, String>(2)?).map_err(|_| DENIED)?,
            expires: row.get(3)?,
            revoked: row.get(4)?,
        })
    }

    pub(crate) fn audit(&self, vault: &Vault, event: &str, denied: bool) -> Result<()> {
        audit::try_log_event(
            &vault.db,
            event,
            None,
            None,
            Some(&self.scope.origin),
            None,
            Some(&self.scope.method),
            None,
            denied,
            Some(&format!("runner={} run={}", self.runner, self.id)),
            Some(&self.scope.bundle.project),
        )?;
        Ok(())
    }
}
