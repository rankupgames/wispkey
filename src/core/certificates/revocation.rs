//! The owner database is the only status authority. Each check must read
//! both its current revision and the complete, authenticated transition log.
use super::*;
use crypto::SealKey;

const DOMAIN: &[u8] = b"wispkey-local-leaf-status-v1";
pub(super) const UNKNOWN: &str = "certificate status unavailable";
pub(super) const REVOKED: &str = "leaf certificate revoked";
const INVALID_STATE: VaultError = VaultError::AuthRejected(UNKNOWN);

pub(crate) fn create_schema(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS leaf_status_heads (
             fingerprint TEXT PRIMARY KEY NOT NULL,
             revision INTEGER NOT NULL CHECK (revision IN (1,2))
         );
         CREATE TABLE IF NOT EXISTS leaf_status_events (
             fingerprint TEXT NOT NULL,
             revision INTEGER NOT NULL CHECK (revision IN (1,2)),
             changed_at INTEGER NOT NULL,
             seal TEXT NOT NULL,
             PRIMARY KEY (fingerprint,revision)
         );",
    )?;
    Ok(())
}

#[derive(Serialize)]
struct Event<'a> {
    fingerprint: &'a str,
    revision: u8,
    changed_at: i64,
}

impl Event<'_> {
    fn binding(&self, leaf: &IssuedLeaf) -> Result<Vec<u8>> {
        serde_json::to_vec(&(self, leaf)).map_err(|_| INVALID_STATE)
    }

    fn append(&self, vault: &Vault, leaf: &IssuedLeaf) -> Result<()> {
        let key = SealKey::for_domain(vault.ensure_unlocked()?, DOMAIN)?;
        let proof = key.seal(&self.binding(leaf)?, &[])?;
        if vault.db.execute(
            "INSERT INTO leaf_status_events(fingerprint,revision,changed_at,seal) VALUES(?1,?2,?3,?4)",
            params![self.fingerprint,self.revision,self.changed_at,BASE64.encode(proof)]
        )?!=1 {return Err(INVALID_STATE);}
        Ok(())
    }

    fn verify(&self, key: &SealKey, leaf: &IssuedLeaf, seal: &str) -> Result<()> {
        let proof = BASE64.decode(seal).map_err(|_| INVALID_STATE)?;
        if !key
            .open(&self.binding(leaf)?, &proof)
            .map_err(|_| INVALID_STATE)?
            .is_empty()
        {
            return Err(INVALID_STATE);
        }
        Ok(())
    }
}

#[derive(PartialEq, Eq)]
pub(super) enum Status {
    Active,
    Revoked(i64),
}

impl Status {
    pub(super) fn label(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked(_) => "revoked",
        }
    }
}

impl Vault {
    pub(super) fn register_leaf_status(&self, leaf: &IssuedLeaf) -> Result<()> {
        let fingerprint = &leaf.identity.fingerprint;
        if self.db.is_autocommit()
            || self.db.execute(
                "INSERT INTO leaf_status_heads(fingerprint,revision) VALUES(?1,1)",
                [fingerprint],
            )? != 1
        {
            return Err(INVALID_STATE);
        }
        Event {
            fingerprint,
            revision: 1,
            changed_at: leaf.issued_at,
        }
        .append(self, leaf)
    }

    pub(super) fn leaf_status(&self, leaf: &IssuedLeaf) -> Result<Status> {
        if self.db.is_autocommit() {
            return Err(INVALID_STATE);
        }
        let key = SealKey::for_domain(self.ensure_unlocked()?, DOMAIN)?;
        read_status(&self.db, leaf, &key, None).map_err(|_| INVALID_STATE)
    }

    pub(super) fn require_active_leaf(&self, leaf: &IssuedLeaf) -> Result<()> {
        match self.leaf_status(leaf)? {
            Status::Active => Ok(()),
            Status::Revoked(_) => Err(VaultError::AuthRejected(REVOKED)),
        }
    }

    // Revocation stays available after issuer expiry or removal. The original
    // owner and project still have to match the sealed issuance.
    pub fn revoke_leaf(&self, project: &str, owner_id: &str, fingerprint: &str) -> Result<i64> {
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let pin = self.pin_loaded_session()?;
        let leaf = self.leaf_record(fingerprint)?;
        if self.certificate_owner()? != owner_id
            || leaf.authority.owner_id != owner_id
            || self.resolve_project_id(project)? != leaf.authority.project_id
        {
            return Err(MISMATCH);
        }
        let (at, action) = match self.leaf_status(&leaf)? {
            Status::Revoked(at) => (at, "CertificateRevocationConfirmed"),
            Status::Active => (self.mark_revoked(&leaf)?, "CertificateRevoked"),
        };
        self.leaf_audit(action, project, &leaf.identity, None)?;
        if self.leaf_status(&leaf)? != Status::Revoked(at) {
            return Err(INVALID_STATE);
        }
        pin.validate(self)?;
        tx.commit()?;
        Ok(at)
    }

    pub(super) fn mark_revoked(&self, leaf: &IssuedLeaf) -> Result<i64> {
        let fingerprint = &leaf.identity.fingerprint;
        let at = Utc::now().timestamp();
        if self.db.is_autocommit()
            || self.db.execute(
                "UPDATE leaf_status_heads SET revision=2 WHERE fingerprint=?1 AND revision=1",
                [fingerprint],
            )? != 1
        {
            return Err(INVALID_STATE);
        }
        Event {
            fingerprint,
            revision: 2,
            changed_at: at,
        }
        .append(self, leaf)?;
        Ok(at)
    }
}

// A head that lags an event, a missing event and a broken seal all deny use.
// No wall-clock grace period or process cache can turn a missing read into active.
fn read_status(
    db: &Connection,
    leaf: &IssuedLeaf,
    key: &SealKey,
    rekey: Option<&SealKey>,
) -> Result<Status> {
    let fingerprint = &leaf.identity.fingerprint;
    let head: u8 = db.query_row(
        "SELECT revision FROM leaf_status_heads WHERE fingerprint=?1",
        [fingerprint],
        |row| row.get(0),
    )?;
    let mut stmt=db.prepare(
        "SELECT revision,changed_at,seal FROM leaf_status_events WHERE fingerprint=?1 ORDER BY revision"
    )?;
    let mut events = stmt.query([fingerprint])?;
    let mut status = None;
    while let Some(row) = events.next()? {
        let event = Event {
            fingerprint,
            revision: row.get(0)?,
            changed_at: row.get(1)?,
        };
        let seal: String = row.get(2)?;
        event.verify(key, leaf, &seal)?;
        status = Some(match (status, event.revision) {
            (None, 1) if event.changed_at == leaf.issued_at => Status::Active,
            (Some(Status::Active), 2) => Status::Revoked(event.changed_at),
            _ => return Err(INVALID_STATE),
        });
        if let Some(next) = rekey {
            let updated = BASE64.encode(next.seal(&event.binding(leaf)?, &[])?);
            event.verify(next, leaf, &updated)?;
            if db.execute(
                "UPDATE leaf_status_events SET seal=?1 WHERE fingerprint=?2 AND revision=?3 AND seal=?4",
                params![updated,fingerprint,event.revision,seal]
            )?!=1 {return Err(INVALID_STATE);}
        }
    }
    match (status, head) {
        (Some(value @ Status::Active), 1) | (Some(value @ Status::Revoked(_)), 2) => Ok(value),
        _ => Err(INVALID_STATE),
    }
}

pub(crate) fn rewrap(db: &Connection, old: &[u8; 32], new: &[u8; 32]) -> Result<()> {
    let old = SealKey::for_domain(old, DOMAIN)?;
    let new = SealKey::for_domain(new, DOMAIN)?;
    // An older inventory without an initial event has no positive status to
    // transfer. Leave it unverified even across a password change.
    let mut stmt=db.prepare(&format!(
        "SELECT {COLUMNS} FROM issued_leaves
         WHERE fingerprint IN (SELECT fingerprint FROM leaf_status_heads UNION SELECT fingerprint FROM leaf_status_events)"
    ))?;
    let rows = stmt.query_map([], IssuedLeaf::read)?;
    for row in rows {
        read_status(db, &row?, &old, Some(&new))?;
    }
    Ok(())
}
