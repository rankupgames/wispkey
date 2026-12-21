//! Owner-local grants. No live grant or runner secret is portable.
use super::{
    auth::{AuthBundle, normalize_origin},
    instances::{hash_instance_secret, verify_secret_hash},
    *,
};
use rusqlite::{Connection, params};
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
        let secret = random::alphanumeric(48, false)?;
        let hash = hash_instance_secret(&secret)?;
        let tx = self.db.unchecked_transaction()?;
        let runner = self.get_instance(runner)?.id;
        let run = AgentSession {
            id: Uuid::new_v4().to_string(),
            runner,
            scope,
            expires: Utc::now().timestamp() + i64::from(seconds),
            revoked: false,
        };
        self.check_run(&run, None)?;
        tx.execute("INSERT INTO agent_sessions(id,runner,scope,secret_hash,expires) VALUES(?1,?2,?3,?4,?5)",
            params![run.id,run.runner,serde_json::to_string(&run.scope).map_err(|_|DENIED)?,hash,run.expires])?;
        run.audit(self, "AgentRunStarted", false)?;
        tx.commit()?;
        Ok((run, secret))
    }

    pub(crate) fn inspect_run(&self, id: &str) -> Result<AgentSession> {
        self.ensure_unlocked()?;
        let (runner, json, expires, revoked): (String, String, i64, bool) = self.db.query_row(
            "SELECT runner,scope,expires,revoked FROM agent_sessions WHERE id=?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
        Ok(AgentSession {
            id: id.into(),
            runner,
            scope: serde_json::from_str(&json).map_err(|_| DENIED)?,
            expires,
            revoked,
        })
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

    pub(crate) fn authenticate_run(&self, runner: &str, capability: &str) -> Result<AgentSession> {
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
        let mut matched = credential.is_none();
        for member in &choice.members {
            let (cred, metadata) = self.resolve_auth_reference(bundle, member, false)?;
            metadata.ensure_usable_at(Utc::now(), true)?;
            self.ensure_auth_usable(&cred.id, true, Some(&scope.origin))?;
            if cred.lifecycle_state == LIFECYCLE_ARCHIVED
                || !self.credential_in_scope(&run.runner, &cred.id)?
            {
                return Err(DENIED);
            }
            matched |= credential == Some(cred.id.as_str());
        }
        if !matched || choice.members.is_empty() {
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
        let tx = self.db.unchecked_transaction()?;
        let current = self.inspect_run(&run.id)?;
        if current.runner != run.runner || current.scope != run.scope {
            return Err(DENIED);
        }
        self.check_run(&current, credential)?;
        tx.commit()?;
        Ok(())
    }
}

impl AgentSession {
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
