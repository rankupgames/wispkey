//! Device-local signing identities have no generic credential or proxy token.
use super::{Result, VaultError, crypto::SealKey};
use rusqlite::Connection;

const DOMAIN: &[u8] = b"wispkey-ssh-agent-ed25519-v1";

pub(super) fn create_schema(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS ssh_signing_keys (
        id TEXT PRIMARY KEY NOT NULL,
        project_id TEXT NOT NULL REFERENCES projects(id),
        name TEXT NOT NULL,
        sealed BLOB NOT NULL,
        UNIQUE(project_id,name)
    )",
    )?;
    Ok(())
}

fn binding(id: &str, project: &str, name: &str) -> Result<Vec<u8>> {
    serde_json::to_vec(&(id, project, name))
        .map_err(|_| VaultError::AuthRejected("invalid signing identity"))
}

pub(super) fn rewrap(db: &Connection, old: &[u8; 32], new: &[u8; 32]) -> Result<()> {
    let old = SealKey::for_domain(old, DOMAIN)?;
    let new = SealKey::for_domain(new, DOMAIN)?;
    let rows = db
        .prepare("SELECT id,project_id,name,sealed FROM ssh_signing_keys")?
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Vec<u8>>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (id, project, name, sealed) in rows {
        let aad = binding(&id, &project, &name)?;
        let raw = old.open(&aad, &sealed)?;
        let next = new.seal(&aad, &raw)?;
        if new.open(&aad, &next)? != raw
            || db.execute(
                "UPDATE ssh_signing_keys SET sealed=?1 WHERE id=?2 AND sealed=?3",
                rusqlite::params![next, id, sealed],
            )? != 1
        {
            return Err(VaultError::AuthRejected("signing key rewrap failed"));
        }
    }
    Ok(())
}

#[cfg(unix)]
mod local {
    use super::*;
    use crate::core::{Vault, audit};
    use russh::keys::{Algorithm, PrivateKey, ssh_key::LineEnding};

    const INVALID: VaultError = VaultError::AuthRejected("invalid signing key");

    impl Vault {
        pub(crate) fn store_signing_key(
            &self,
            project: &str,
            name: &str,
            key: &PrivateKey,
        ) -> Result<()> {
            if name.trim().is_empty()
                || name.len() > 128
                || name.chars().any(char::is_control)
                || key.algorithm() != Algorithm::Ed25519
                || key.is_encrypted()
            {
                return Err(INVALID);
            }
            let project_id = self.resolve_project_id(project)?;
            let id = uuid::Uuid::new_v4().to_string();
            let pem = key.to_openssh(LineEnding::LF).map_err(|_| INVALID)?;
            let sealed = SealKey::for_domain(self.ensure_unlocked()?, DOMAIN)?
                .seal(&binding(&id, &project_id, name)?, pem.as_bytes())?;
            let session = self.import_session_revision()?;
            self.with_current_import_session(&session, || {
                self.db.execute(
                    "INSERT INTO ssh_signing_keys(id,project_id,name,sealed) VALUES(?1,?2,?3,?4)",
                    rusqlite::params![id, project_id, name, sealed],
                )?;
                audit::try_log_event(
                    &self.db,
                    "SshKeyCreated",
                    Some(name),
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    None,
                    Some(project),
                )?;
                Ok(())
            })
        }

        pub(crate) fn signing_key(
            &self,
            project: &str,
            name: &str,
        ) -> Result<(PrivateKey, String)> {
            let project_id = self.resolve_project_id(project)?;
            let (id, sealed): (String, Vec<u8>) = self.db.query_row(
                "SELECT id,sealed FROM ssh_signing_keys WHERE project_id=?1 AND name=?2",
                [&project_id, name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let pem = SealKey::for_domain(self.ensure_unlocked()?, DOMAIN)?
                .open(&binding(&id, &project_id, name)?, &sealed)?;
            let key = PrivateKey::from_openssh(&*pem).map_err(|_| INVALID)?;
            if key.algorithm() != Algorithm::Ed25519 || key.is_encrypted() {
                return Err(INVALID);
            }
            Ok((key, id))
        }

        pub(crate) fn revoke_signing_key(
            &self,
            project: &str,
            name: &str,
            id: &str,
            session: &str,
            approval: &str,
        ) -> Result<()> {
            self.with_current_import_session(session, || {
                self.relay_critical_passphrase_unchanged(approval)?;
                let project_id = self.resolve_project_id(project)?;
                if self.db.execute(
                    "DELETE FROM ssh_signing_keys WHERE id=?1 AND project_id=?2 AND name=?3",
                    [id, &project_id, name],
                )? != 1
                {
                    return Err(INVALID);
                }
                audit::try_log_event(
                    &self.db,
                    "SshKeyRevoked",
                    Some(name),
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    None,
                    Some(project),
                )?;
                Ok(())
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{CURRENT_SCHEMA_VERSION, Vault};

    #[test]
    fn upgrade_and_rotation_keep_signing_material_bound_to_its_identity() {
        let db = Connection::open_in_memory().unwrap();
        Vault::create_schema(&db).unwrap();
        db.execute_batch(
            "DROP TABLE ssh_signing_keys;
            INSERT INTO vault_meta(key,value) VALUES('version','17');
            INSERT INTO projects VALUES('p','project','','','');",
        )
        .unwrap();
        Vault::migrate_schema(&db).unwrap();
        Vault::migrate_schema(&db).unwrap();
        let version: String = db
            .query_row(
                "SELECT value FROM vault_meta WHERE key='version'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(version, CURRENT_SCHEMA_VERSION);
        let aad = binding("id", "p", "key").unwrap();
        let before = SealKey::for_domain(&[1; 32], DOMAIN).unwrap();
        let sealed = before.seal(&aad, b"synthetic").unwrap();
        db.execute(
            "INSERT INTO ssh_signing_keys VALUES('id','p','key',?1)",
            [sealed],
        )
        .unwrap();
        rewrap(&db, &[1; 32], &[2; 32]).unwrap();
        let new: Vec<u8> = db
            .query_row("SELECT sealed FROM ssh_signing_keys", [], |r| r.get(0))
            .unwrap();
        let after = SealKey::for_domain(&[2; 32], DOMAIN).unwrap();
        assert!(before.open(&aad, &new).is_err());
        assert!(
            after
                .open(&binding("id", "other", "key").unwrap(), &new)
                .is_err()
        );
        assert!(SealKey::derive(&[2; 32]).unwrap().open(&aad, &new).is_err());
        assert_eq!(&**after.open(&aad, &new).unwrap(), b"synthetic");
    }
}
