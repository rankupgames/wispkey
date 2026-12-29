//! Local issuance inventory. The authenticated owner vault is the authority.
//! No client label, key, subject, CSR or certificate bytes are stored.
use super::*;
use ring::digest;
use rusqlite::{Transaction, TransactionBehavior};
use x509_parser::{pem::parse_x509_pem, prelude::parse_x509_certificate};

pub(super) mod revocation;
mod rotation;

pub(crate) use rotation::Rotation;

const EXPIRED: &str = "leaf certificate expired";
const FUTURE: &str = "leaf certificate is not yet valid";

impl LeafIdentity {
    /// Use the signed UTC seconds. Do not add another skew allowance to the
    /// issuer's backdating or extend the cut-off at notAfter.
    fn require_current(&self, now: i64) -> Result<()> {
        if now < self.not_before {
            return Err(VaultError::AuthRejected(FUTURE));
        }
        if now >= self.not_after {
            return Err(VaultError::AuthRejected(EXPIRED));
        }
        Ok(())
    }
}

fn clock() -> i64 {
    Utc::now().timestamp()
}

fn denial_reason(error: &VaultError) -> &'static str {
    match error {
        VaultError::AuthRejected(EXPIRED) => EXPIRED,
        VaultError::AuthRejected(FUTURE) => FUTURE,
        VaultError::AuthRejected(revocation::REVOKED) => revocation::REVOKED,
        VaultError::AuthRejected(revocation::UNKNOWN) => revocation::UNKNOWN,
        _ => "ownership unavailable",
    }
}

const INVALID: VaultError = VaultError::AuthRejected("invalid issued leaf certificate");
const UNAVAILABLE: VaultError = VaultError::AuthRejected("certificate ownership unavailable");
const MISMATCH: VaultError = VaultError::AuthRejected("certificate scope mismatch");
const DUPLICATE: VaultError =
    VaultError::AuthRejected("certificate request or identity already recorded");

pub(super) fn create_schema(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS certificate_owner (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            id TEXT UNIQUE NOT NULL
        );
        CREATE TABLE IF NOT EXISTS issued_leaves (
            fingerprint TEXT PRIMARY KEY NOT NULL,
            request_id TEXT NOT NULL UNIQUE,
            owner_id TEXT NOT NULL,
            project_id TEXT NOT NULL,
            partition_id TEXT NOT NULL,
            issuer_id TEXT NOT NULL,
            issuer_revision TEXT NOT NULL,
            serial TEXT NOT NULL,
            issued_at INTEGER NOT NULL,
            not_before INTEGER NOT NULL,
            not_after INTEGER NOT NULL CHECK(not_before < not_after),
            source TEXT NOT NULL CHECK(source IN ('generated','csr')),
            state TEXT NOT NULL CHECK(state='issued'),
            seal TEXT NOT NULL,
            UNIQUE(issuer_id,serial)
        );
        CREATE INDEX IF NOT EXISTS issued_leaf_inventory ON issued_leaves(project_id,partition_id,issued_at);"
    )?;
    // Device-bound authority, never imported from a project, backup or relay.
    db.execute(
        "INSERT OR IGNORE INTO certificate_owner(singleton,id) VALUES(1,?1)",
        [Uuid::new_v4().to_string()],
    )?;
    Ok(())
}

const COLUMNS: &str = "fingerprint,request_id,owner_id,project_id,partition_id,issuer_id,issuer_revision,serial,issued_at,not_before,not_after,source,state,seal";

#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct LeafIdentity {
    pub fingerprint: String,
    pub serial: String,
    pub not_before: i64,
    pub not_after: i64,
}

fn leaf_pem(input: &str) -> Result<x509_parser::pem::Pem> {
    let pem = input.trim();
    if pem.len() > 64 * 1024 || !pem.starts_with("-----BEGIN CERTIFICATE-----") {
        return Err(INVALID);
    }
    let (rest, pem) = parse_x509_pem(pem.as_bytes()).map_err(|_| INVALID)?;
    if pem.label != "CERTIFICATE" || !rest.is_empty() {
        return Err(INVALID);
    }
    Ok(pem)
}

fn leaf_der(input: &[u8]) -> Result<x509_parser::prelude::X509Certificate<'_>> {
    let (rest, cert) = parse_x509_certificate(input).map_err(|_| INVALID)?;
    if !rest.is_empty() || cert.is_ca() || cert.raw_serial().is_empty() {
        return Err(INVALID);
    }
    Ok(cert)
}

impl LeafIdentity {
    /// Identify exactly one public X.509 object by SHA-256 of the signed DER.
    pub fn from_pem(input: &str) -> Result<Self> {
        let pem = leaf_pem(input)?;
        let cert = leaf_der(&pem.contents)?;
        let identity = Self {
            fingerprint: hex(digest::digest(&digest::SHA256, &pem.contents).as_ref()),
            serial: hex(cert.raw_serial()),
            not_before: cert.validity().not_before.timestamp(),
            not_after: cert.validity().not_after.timestamp(),
        };
        if identity.not_before >= identity.not_after {
            return Err(INVALID);
        }
        Ok(identity)
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            write!(out, "{b:02x}").expect("string write");
            out
        })
}

#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct Authority {
    pub owner_id: String,
    pub project_id: String,
    pub partition_id: String,
    pub issuer_id: String,
    pub issuer_revision: String,
}

#[derive(Serialize)]
pub struct IssuedLeaf {
    #[serde(flatten)]
    pub identity: LeafIdentity,
    #[serde(flatten)]
    pub authority: Authority,
    pub request_id: String,
    pub issued_at: i64,
    pub source: String,
    pub state: String,
}

#[derive(Clone, Copy)]
pub struct LeafScope<'a> {
    pub project: &'a str,
    pub partition: &'a str,
    pub ca_credential: &'a str,
}

impl IssuedLeaf {
    fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            identity: LeafIdentity {
                fingerprint: row.get(0)?,
                serial: row.get(7)?,
                not_before: row.get(9)?,
                not_after: row.get(10)?,
            },
            authority: Authority {
                owner_id: row.get(2)?,
                project_id: row.get(3)?,
                partition_id: row.get(4)?,
                issuer_id: row.get(5)?,
                issuer_revision: row.get(6)?,
            },
            request_id: row.get(1)?,
            issued_at: row.get(8)?,
            source: row.get(11)?,
            state: row.get(12)?,
        })
    }
}

const DOMAIN: &[u8] = b"wispkey-local-certificate-v1";

impl IssuedLeaf {
    fn binding(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| UNAVAILABLE)
    }

    fn seal(&self, key: &crypto::SealKey) -> Result<String> {
        Ok(BASE64.encode(key.seal(&self.binding()?, &[])?))
    }

    fn authenticate(&self, key: &crypto::SealKey, seal: &str) -> Result<()> {
        let proof = BASE64.decode(seal).map_err(|_| UNAVAILABLE)?;
        if !key
            .open(&self.binding()?, &proof)
            .map_err(|_| UNAVAILABLE)?
            .is_empty()
        {
            return Err(UNAVAILABLE);
        }
        Ok(())
    }
}

pub(super) fn rewrap(db: &Connection, old: &[u8; 32], new: &[u8; 32]) -> Result<()> {
    let old = crypto::SealKey::for_domain(old, DOMAIN)?;
    let new = crypto::SealKey::for_domain(new, DOMAIN)?;
    let mut query = db.prepare(&format!("SELECT {COLUMNS} FROM issued_leaves"))?;
    let rows = query.query_map([], |r| Ok((IssuedLeaf::read(r)?, r.get::<_, String>(13)?)))?;
    for row in rows {
        let (leaf, seal) = row?;
        leaf.authenticate(&old, &seal)?;
        let rebound = leaf.seal(&new)?;
        leaf.authenticate(&new, &rebound)?;
        if db.execute(
            "UPDATE issued_leaves SET seal=?1 WHERE fingerprint=?2 AND seal=?3",
            params![rebound, leaf.identity.fingerprint, seal],
        )? != 1
        {
            return Err(UNAVAILABLE);
        }
    }
    Ok(())
}

pub(crate) struct SigningContext {
    pub(crate) authority: Authority,
    pub(crate) partition: String,
    pub(crate) ca_pem: zeroize::Zeroizing<String>,
}

impl Vault {
    fn certificate_owner(&self) -> Result<String> {
        let id: String = self
            .db
            .query_row(
                "SELECT id FROM certificate_owner WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(UNAVAILABLE)?;
        if Uuid::parse_str(&id).is_err() {
            return Err(UNAVAILABLE);
        }
        Ok(id)
    }

    fn certificate_authority(&self, project: &str, issuer: &str) -> Result<(Authority, String)> {
        let project_id = self.resolve_project_id(project)?;
        let count: i64 = self.db.query_row(
            "SELECT COUNT(*) FROM credentials c JOIN partitions p ON p.id=c.partition_id
             WHERE p.project_id=?1 AND c.name=?2",
            params![project_id, issuer],
            |r| r.get(0),
        )?;
        if count != 1 {
            return Err(UNAVAILABLE);
        }
        let credential = self.get_credential_in_project(project, issuer)?;
        let partition =
            self.get_partition_by_id(credential.partition_id.as_deref().ok_or(UNAVAILABLE)?)?;
        if partition.project_id.as_ref() != Some(&project_id)
            || credential.lifecycle_state != LIFECYCLE_ACTIVE
            || credential.credential_type == CredentialType::WebsiteLogin
        {
            return Err(MISMATCH);
        }
        self.ensure_auth_usable(&credential.id, true, None)?;
        let revision = serde_json::to_vec(&(
            credential.created_at,
            credential.updated_at,
            self.transport_access_ring(&credential.id)?,
            self.auth_metadata_for_id(&credential.id)?
                .map(|value| value.revision),
        ))
        .map_err(|_| UNAVAILABLE)?;
        Ok((
            Authority {
                owner_id: self.certificate_owner()?,
                project_id,
                partition_id: partition.id,
                issuer_id: credential.id,
                issuer_revision: hex(digest::digest(&digest::SHA256, &revision).as_ref()),
            },
            partition.name,
        ))
    }

    // Generate keys outside the writer. Re-check the complete owner and issuer
    // binding after signing and before recording or releasing any result.
    pub(crate) fn prepare_leaf_issuer(
        &self,
        project: &str,
        issuer: &str,
    ) -> Result<SigningContext> {
        let tx = self.db.unchecked_transaction()?;
        let pin = self.pin_loaded_session()?;
        let (authority, partition) = self.certificate_authority(project, issuer)?;
        let ca_pem =
            zeroize::Zeroizing::new(self.decrypt_credential_for_delegated_use(project, issuer)?);
        pin.validate(self)?;
        tx.commit()?;
        Ok(SigningContext {
            authority,
            partition,
            ca_pem,
        })
    }

    fn leaf_audit(
        &self,
        event: &str,
        project: &str,
        identity: &LeafIdentity,
        reason: Option<&str>,
    ) -> Result<()> {
        audit::try_log_event(
            &self.db,
            event,
            None,
            None,
            None,
            Some(&format!("leaf/{}", identity.fingerprint)),
            None,
            None,
            reason.is_some(),
            reason,
            Some(project),
        )?;
        Ok(())
    }

    fn certificate_key(&self) -> Result<crypto::SealKey> {
        crypto::SealKey::for_domain(self.ensure_unlocked()?, DOMAIN)
    }

    fn leaf_record(&self, fingerprint: &str) -> Result<IssuedLeaf> {
        let (leaf, seal) = self
            .db
            .query_row(
                &format!("SELECT {COLUMNS} FROM issued_leaves WHERE fingerprint=?1"),
                [fingerprint],
                |r| Ok((IssuedLeaf::read(r)?, r.get::<_, String>(13)?)),
            )
            .optional()?
            .ok_or(UNAVAILABLE)?;
        leaf.authenticate(&self.certificate_key()?, &seal)?;
        Ok(leaf)
    }

    pub fn certificate_inventory(&self, project: &str) -> Result<Vec<IssuedLeaf>> {
        let tx = self.db.unchecked_transaction()?;
        let pin = self.pin_loaded_session()?;
        let project_id = self.resolve_project_id(project)?;
        let owner_id = self.certificate_owner()?;
        let key = self.certificate_key()?;
        let mut leaves = Vec::new();
        {
            let mut statement = self.db.prepare(&format!(
                "SELECT {COLUMNS} FROM issued_leaves WHERE project_id=?1
                 ORDER BY issued_at DESC,fingerprint"
            ))?;
            let mut rows = statement.query([project_id])?;
            while let Some(row) = rows.next()? {
                let mut leaf = IssuedLeaf::read(row)?;
                leaf.authenticate(&key, &row.get::<_, String>(13)?)?;
                if leaf.authority.owner_id != owner_id {
                    return Err(MISMATCH);
                }
                leaf.state = match self.leaf_status(&leaf) {
                    Ok(status) => status.label(),
                    Err(_) => "unavailable",
                }
                .to_owned();
                leaves.push(leaf);
            }
        }
        pin.validate(self)?;
        tx.commit()?;
        Ok(leaves)
    }

    fn match_leaf(
        &self,
        scope: LeafScope<'_>,
        owner_id: &str,
        identity: &LeafIdentity,
    ) -> Result<IssuedLeaf> {
        let leaf = self.leaf_record(&identity.fingerprint)?;
        let (authority, partition) =
            self.certificate_authority(scope.project, scope.ca_credential)?;
        if authority.owner_id != owner_id
            || partition != scope.partition
            || leaf.authority != authority
            || &leaf.identity != identity
            || leaf.state != "issued"
        {
            return Err(MISMATCH);
        }
        self.require_active_leaf(&leaf)?;
        Ok(leaf)
    }

    pub fn check_issued_leaf(
        &self,
        scope: LeafScope<'_>,
        owner_id: &str,
        pem: &str,
    ) -> Result<IssuedLeaf> {
        self.check_leaf_with_clock(scope, owner_id, pem, clock)
    }

    // Only the test module substitutes the wall clock. Public callers cannot
    // choose a check time, cache a positive result or skip an endpoint.
    fn check_leaf_with_clock(
        &self,
        scope: LeafScope<'_>,
        owner_id: &str,
        pem: &str,
        mut now: impl FnMut() -> i64,
    ) -> Result<IssuedLeaf> {
        let identity = LeafIdentity::from_pem(pem)?;
        let mut tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let pin = self.pin_loaded_session()?;
        let check = self
            .match_leaf(scope, owner_id, &identity)
            .and_then(|leaf| {
                leaf.identity.require_current(now())?;
                Ok(leaf)
            });
        let decision = match check {
            Ok(leaf) => {
                let mut allow = tx.savepoint()?;
                self.leaf_audit("CertificateChecked", scope.project, &identity, None)?;
                // Keep the writer reservation while replacing a late allow
                // with a denial. The session lock was acquired second.
                if let Err(error) = self
                    .require_active_leaf(&leaf)
                    .and_then(|()| leaf.identity.require_current(now()))
                {
                    allow.rollback()?;
                    allow.commit()?;
                    self.leaf_audit(
                        "CertificateDenied",
                        scope.project,
                        &identity,
                        Some(denial_reason(&error)),
                    )?;
                    Err(error)
                } else {
                    allow.commit()?;
                    Ok(leaf)
                }
            }
            Err(error) => {
                self.leaf_audit(
                    "CertificateDenied",
                    scope.project,
                    &identity,
                    Some(denial_reason(&error)),
                )?;
                Err(error)
            }
        };
        pin.validate(self)?;
        tx.commit()?;
        decision.map(|mut leaf| {
            leaf.state = "active".to_owned();
            leaf
        })
    }

    pub(crate) fn record_issued_leaf(
        &self,
        scope: LeafScope<'_>,
        authority: &Authority,
        request_id: Uuid,
        issued: &crate::pki::IssuedCertificate,
    ) -> Result<IssuedLeaf> {
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let pin = self.pin_loaded_session()?;
        let leaf = self.insert_issued_leaf(scope, authority, request_id, issued)?;
        pin.validate(self)?;
        tx.commit()?;
        Ok(leaf)
    }

    fn insert_issued_leaf(
        &self,
        scope: LeafScope<'_>,
        authority: &Authority,
        request_id: Uuid,
        issued: &crate::pki::IssuedCertificate,
    ) -> Result<IssuedLeaf> {
        if self.db.is_autocommit() {
            return Err(UNAVAILABLE);
        }
        let identity = LeafIdentity::from_pem(&issued.certificate_pem)?;
        if identity.serial != issued.serial_hex {
            return Err(INVALID);
        }
        let (live, partition) = self.certificate_authority(scope.project, scope.ca_credential)?;
        if live != *authority || partition != scope.partition {
            return Err(MISMATCH);
        }
        let leaf = IssuedLeaf {
            identity,
            authority: live,
            request_id: request_id.to_string(),
            issued_at: Utc::now().timestamp(),
            source: issued.source.to_owned(),
            state: "issued".to_owned(),
        };
        let id = &leaf.identity;
        let seal = leaf.seal(&self.certificate_key()?)?;
        let added = self.db.execute(
            &format!(
                "INSERT INTO issued_leaves({COLUMNS})
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14) ON CONFLICT DO NOTHING"
            ),
            params![
                id.fingerprint,
                leaf.request_id,
                authority.owner_id,
                authority.project_id,
                authority.partition_id,
                authority.issuer_id,
                authority.issuer_revision,
                id.serial,
                leaf.issued_at,
                id.not_before,
                id.not_after,
                leaf.source,
                leaf.state,
                seal
            ],
        )?;
        if added != 1 {
            return Err(DUPLICATE);
        }
        self.register_leaf_status(&leaf)?;
        self.leaf_audit("CertificateIssued", scope.project, id, None)?;
        self.match_leaf(scope, &authority.owner_id, id)?;
        id.require_current(clock())?;
        Ok(leaf)
    }
}

#[cfg(test)]
mod tests;
