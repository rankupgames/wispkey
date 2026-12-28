//! Local owner recovery. Only the revision metadata is serializable across IPC.
//! A revision is scoped to the original project and partition identities. It
//! contains no wisp token, instance selector, approval or execution grant.
use super::{access_ring::AccessRing, auth::AuthMetadata, crypto::SealKey, *};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::hmac;
use rusqlite::{Transaction, TransactionBehavior};
use zeroize::{Zeroize, Zeroizing};

const DOMAIN: &[u8] = b"wispkey-item-history-v1";
const STALE: VaultError = VaultError::AuthRejected("history or scope changed; review again");
const INVALID: VaultError = VaultError::AuthRejected("invalid item revision");

pub(super) fn create_schema(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS item_revisions (
            id TEXT PRIMARY KEY NOT NULL,
            item_id TEXT NOT NULL,
            position INTEGER NOT NULL CHECK(position > 0),
            credential_id TEXT NOT NULL,
            project_id TEXT NOT NULL,
            partition_id TEXT NOT NULL,
            name TEXT NOT NULL,
            recorded_at TEXT NOT NULL,
            action TEXT NOT NULL CHECK(action IN ('edit','restore','trash','recover')),
            sealed TEXT NOT NULL,
            UNIQUE(item_id,position)
        );
        CREATE INDEX IF NOT EXISTS item_revisions_scope ON item_revisions(project_id,name);
        CREATE INDEX IF NOT EXISTS item_revisions_credential ON item_revisions(credential_id,position);"
    )?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Edit,
    Restore,
    Trash,
    Recover,
}

impl Action {
    pub fn label(self) -> &'static str {
        match self {
            Self::Edit => "edit",
            Self::Restore => "restore",
            Self::Trash => "trash",
            Self::Recover => "recover",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revision {
    pub id: String,
    pub position: u64,
    pub recorded_at: String,
    pub action: Action,
}

#[derive(Serialize)]
pub struct ItemHistory {
    pub item_id: String,
    pub name: String,
    pub project: String,
    pub partition: String,
    pub trashed: bool,
    pub can_restore: bool,
    pub review: String,
    pub revisions: Vec<Revision>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    value: String,
    kind: CredentialType,
    description: String,
    hosts: Vec<String>,
    tags: Vec<String>,
    origin: String,
    lifecycle: String,
    review_at: Option<DateTime<Utc>>,
    ring: Option<AccessRing>,
    auth: Option<AuthMetadata>,
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

#[derive(Serialize)]
struct Record {
    revision: Revision,
    item_id: String,
    credential_id: String,
    project_id: String,
    partition_id: String,
    name: String,
}

const COLUMNS: &str =
    "id,position,recorded_at,action,item_id,credential_id,project_id,partition_id,name";

impl Record {
    fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let action = match row.get::<_, String>(3)?.as_str() {
            "edit" => Action::Edit,
            "restore" => Action::Restore,
            "trash" => Action::Trash,
            "recover" => Action::Recover,
            _ => return Err(rusqlite::Error::InvalidQuery),
        };
        Ok(Self {
            revision: Revision {
                id: row.get(0)?,
                position: row.get(1)?,
                recorded_at: row.get(2)?,
                action,
            },
            item_id: row.get(4)?,
            credential_id: row.get(5)?,
            project_id: row.get(6)?,
            partition_id: row.get(7)?,
            name: row.get(8)?,
        })
    }

    fn binding(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| INVALID)
    }
}

pub(super) fn rewrap(db: &Connection, old: &[u8; 32], new: &[u8; 32]) -> Result<()> {
    let old = SealKey::for_domain(old, DOMAIN)?;
    let new = SealKey::for_domain(new, DOMAIN)?;
    let mut query = db.prepare(&format!("SELECT {COLUMNS},sealed FROM item_revisions"))?;
    let rows = query.query_map([], |row| Ok((Record::read(row)?, row.get::<_, String>(9)?)))?;
    for row in rows {
        let (record, original) = row?;
        let aad = record.binding()?;
        let clear = old.open(&aad, &BASE64.decode(&original).map_err(|_| INVALID)?)?;
        let sealed = new.seal(&aad, &clear)?;
        if new.open(&aad, &sealed)? != clear
            || db.execute(
                "UPDATE item_revisions SET sealed=?1 WHERE id=?2 AND sealed=?3",
                params![BASE64.encode(sealed), record.revision.id, original],
            )? != 1
        {
            return Err(INVALID);
        }
    }
    Ok(())
}

impl Vault {
    pub(super) fn capture_revision(
        &self,
        project: &str,
        credential: &Credential,
        action: Action,
    ) -> Result<()> {
        if self.db.is_autocommit() {
            return Err(INVALID);
        }
        let project_id = self.resolve_project_id(project)?;
        let partition_id = credential.partition_id.as_deref().ok_or(STALE)?;
        if self
            .get_partition_by_id(partition_id)?
            .project_id
            .as_deref()
            != Some(project_id.as_str())
        {
            return Err(STALE);
        }
        let previous: Option<(String, u64)> = self
            .db
            .query_row(
                "SELECT item_id,position FROM item_revisions
             WHERE credential_id=?1 AND project_id=?2 AND partition_id=?3 AND name=?4
             ORDER BY position DESC LIMIT 1",
                params![credential.id, project_id, partition_id, credential.name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (item, position) = previous.unwrap_or_else(|| (Uuid::new_v4().to_string(), 0));
        let snapshot = Snapshot {
            kind: credential.credential_type.clone(),
            description: credential.description.clone(),
            hosts: credential.hosts.clone(),
            tags: credential.tags.clone(),
            origin: credential.origin.clone(),
            lifecycle: credential.lifecycle_state.clone(),
            review_at: credential.review_at,
            ring: self.explicit_access_ring(&credential.id)?,
            auth: self.auth_metadata_for_id(&credential.id)?,
            value: self.decrypt_credential_for_transfer(project, &credential.name)?,
        };
        let record = Record {
            item_id: item,
            project_id,
            partition_id: partition_id.into(),
            credential_id: credential.id.clone(),
            name: credential.name.clone(),
            revision: new_revision(position, action)?,
        };
        self.append_snapshot(&record, &snapshot)
    }

    fn append_snapshot(&self, record: &Record, snapshot: &Snapshot) -> Result<()> {
        let key = SealKey::for_domain(self.ensure_unlocked()?, DOMAIN)?;
        let plain = Zeroizing::new(serde_json::to_vec(snapshot).map_err(|_| INVALID)?);
        let sealed = key.seal(&record.binding()?, &plain)?;
        let revision = &record.revision;
        if self.db.execute(
            "INSERT INTO item_revisions(id,item_id,position,credential_id,project_id,partition_id,name,recorded_at,action,sealed)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                revision.id, record.item_id, revision.position, record.credential_id,
                record.project_id, record.partition_id, record.name, revision.recorded_at,
                revision.action.label(), BASE64.encode(sealed)
            ],
        )? != 1 {
            return Err(INVALID);
        }
        Ok(())
    }

    fn revision_snapshot(&self, item: &str, revision: &str) -> Result<(Record, Snapshot)> {
        let (record, sealed) = self
            .db
            .query_row(
                &format!("SELECT {COLUMNS},sealed FROM item_revisions WHERE item_id=?1 AND id=?2"),
                params![item, revision],
                |r| Ok((Record::read(r)?, r.get::<_, String>(9)?)),
            )
            .optional()?
            .ok_or(STALE)?;
        let key = SealKey::for_domain(self.ensure_unlocked()?, DOMAIN)?;
        let plain = key.open(
            &record.binding()?,
            &BASE64.decode(sealed).map_err(|_| INVALID)?,
        )?;
        let state = serde_json::from_slice(&plain).map_err(|_| INVALID)?;
        Ok((record, state))
    }

    // The review marker is an optimistic concurrency check, never a release grant.
    fn history_view(&self, project: &str, head: &Record, pin: &SessionPin) -> Result<ItemHistory> {
        let partition = self.get_partition_by_id(&head.partition_id)?;
        if partition.project_id.as_ref() != Some(&head.project_id) {
            return Err(STALE);
        }
        let live = match self.get_credential_in_project(project, &head.name) {
            Ok(c) => Some(c),
            Err(VaultError::CredentialNotFound(_)) => None,
            Err(e) => return Err(e),
        };
        let trashed = head.revision.action == Action::Trash;
        let can_restore = if trashed {
            live.is_none()
        } else {
            live.as_ref().is_some_and(|c| {
                c.id == head.credential_id && c.partition_id.as_ref() == Some(&head.partition_id)
            })
        };
        let current = if let Some(c) = &live {
            Some((
                &c.id,
                c.updated_at,
                &c.partition_id,
                &c.lifecycle_state,
                self.explicit_access_ring(&c.id)?,
                self.auth_metadata_for_id(&c.id)?.map(|v| v.revision),
            ))
        } else {
            None
        };
        let bytes = serde_json::to_vec(&("wispkey-item-review-v1", pin.issued_at(), head, current))
            .map_err(|_| INVALID)?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.ensure_unlocked()?);
        let review = format!("r1_{}", URL_SAFE_NO_PAD.encode(hmac::sign(&key, &bytes)));
        Ok(ItemHistory {
            item_id: head.item_id.clone(),
            name: head.name.clone(),
            project: project.into(),
            partition: partition.name,
            trashed,
            can_restore,
            review,
            revisions: Vec::new(),
        })
    }

    pub fn item_history(
        &self,
        project: &str,
        name: Option<&str>,
        trash: bool,
    ) -> Result<Vec<ItemHistory>> {
        let tx = self.db.unchecked_transaction()?;
        let pin = self.pin_loaded_session()?;
        let project_id = self.resolve_project_id(project)?;
        let mut histories: Vec<ItemHistory> = Vec::new();
        {
            let mut statement = self.db.prepare(&format!(
                "SELECT {COLUMNS} FROM item_revisions WHERE project_id=?1 AND (?2 IS NULL OR name=?2)
                 ORDER BY name,item_id,position DESC"
            ))?;
            let rows = statement.query_map(params![project_id, name], Record::read)?;
            for row in rows {
                let record = row?;
                if histories.last().is_none_or(|v| v.item_id != record.item_id) {
                    histories.push(self.history_view(project, &record, &pin)?);
                }
                histories
                    .last_mut()
                    .ok_or(INVALID)?
                    .revisions
                    .push(record.revision);
            }
        }
        histories.retain(|v| v.trashed == trash);
        pin.validate(self)?;
        tx.commit()?;
        Ok(histories)
    }

    pub fn restore_item(
        &self,
        project: &str,
        item: &str,
        review: &str,
        revision: &str,
    ) -> Result<()> {
        self.apply_history(project, item, review, Some(revision))
    }

    pub fn purge_item_history(&self, project: &str, item: &str, review: &str) -> Result<()> {
        self.apply_history(project, item, review, None)
    }

    fn apply_history(
        &self,
        project: &str,
        item: &str,
        review: &str,
        revision: Option<&str>,
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let pin = self.pin_loaded_session()?;
        let head = self.db.query_row(
            &format!("SELECT {COLUMNS} FROM item_revisions WHERE item_id=?1 AND project_id=?2 ORDER BY position DESC LIMIT 1"),
            params![item, self.resolve_project_id(project)?],
            Record::read,
        ).optional()?.ok_or(STALE)?;
        let view = self.history_view(project, &head, &pin)?;
        if view.review != review {
            return Err(STALE);
        }
        if let Some(revision) = revision {
            let (source, snapshot) = self.revision_snapshot(item, revision)?;
            if !view.can_restore
                || source.name != head.name
                || source.project_id != head.project_id
                || source.partition_id != head.partition_id
            {
                return Err(STALE);
            }
            let current_id = if view.trashed {
                if head.revision.id != revision {
                    return Err(STALE);
                }
                self.recover_trashed(&view, &head, &snapshot)?
            } else {
                self.restore_value(&view, &head, &snapshot)?
            };
            self.audit_history("ItemRestored", project, &head.name)?;
            self.ensure_auth_usable(&current_id, false, None)?;
        } else {
            if self.db.execute(
                "DELETE FROM item_revisions WHERE item_id=?1 AND project_id=?2",
                params![item, head.project_id],
            )? as u64
                != head.revision.position
            {
                return Err(INVALID);
            }
            self.audit_history("ItemHistoryPurged", project, &head.name)?;
        }
        pin.validate(self)?;
        tx.commit()?;
        Ok(())
    }

    fn restore_value(
        &self,
        view: &ItemHistory,
        head: &Record,
        snapshot: &Snapshot,
    ) -> Result<String> {
        let c = self.get_credential_in_project(&view.project, &view.name)?;
        self.ensure_auth_usable(&c.id, false, None)?;
        if c.id != head.credential_id
            || c.credential_type != snapshot.kind
            || c.origin != snapshot.origin
            || c.hosts != snapshot.hosts
            || c.tags != snapshot.tags
            || c.lifecycle_state != snapshot.lifecycle
            || !matches!(
                c.lifecycle_state.as_str(),
                LIFECYCLE_ACTIVE | LIFECYCLE_PENDING
            )
            || self.explicit_access_ring(&c.id)? != snapshot.ring
            || self.auth_metadata_for_id(&c.id)? != snapshot.auth
        {
            return Err(STALE);
        }
        self.capture_revision(&view.project, &c, Action::Restore)?;
        let encrypted = self.encrypt_bytes(self.ensure_unlocked()?, snapshot.value.as_bytes())?;
        let prefix = if snapshot.auth.is_some() {
            auth::CIPHERTEXT_PREFIX
        } else {
            ""
        };
        if self.db.execute(
            "UPDATE credentials SET encrypted_value=?1,updated_at=?2 WHERE id=?3",
            params![
                format!("{prefix}{}", BASE64.encode(encrypted)),
                Utc::now().to_rfc3339(),
                c.id
            ],
        )? != 1
        {
            return Err(STALE);
        }
        Ok(c.id)
    }

    fn recover_trashed(
        &self,
        view: &ItemHistory,
        head: &Record,
        snapshot: &Snapshot,
    ) -> Result<String> {
        if let Some(metadata) = &snapshot.auth {
            metadata.ensure_usable_at(Utc::now(), false)?;
        }
        let record = self.insert_transport_credential(AddCredentialRequest {
            name: &view.name,
            credential_type: snapshot.kind.clone(),
            value: &snapshot.value,
            hosts: Some(&snapshot.hosts.join(",")),
            tags: Some(&snapshot.tags.join(",")),
            description: Some(&snapshot.description),
            project: Some(&view.project),
            partition: Some(&view.partition),
            origin: Some(&snapshot.origin),
            lifecycle_state: Some(&snapshot.lifecycle),
            review_at: snapshot.review_at.map(|v| v.to_rfc3339()).as_deref(),
        })?;
        if let Some(ring) = snapshot.ring {
            self.classify_new_credential(&record, ring, &view.project)?;
        }
        if let Some(metadata) = &snapshot.auth {
            self.write_auth_metadata(&record.id, metadata)?;
        }
        self.ensure_auth_usable(&record.id, false, None)?;
        self.append_snapshot(
            &Record {
                item_id: head.item_id.clone(),
                project_id: head.project_id.clone(),
                partition_id: head.partition_id.clone(),
                credential_id: record.id.clone(),
                name: head.name.clone(),
                revision: new_revision(head.revision.position, Action::Recover)?,
            },
            snapshot,
        )?;
        Ok(record.id)
    }

    pub(super) fn audit_history(&self, event: &str, project: &str, name: &str) -> Result<()> {
        audit::try_log_event(
            &self.db,
            event,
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
    }
}

fn new_revision(previous: u64, action: Action) -> Result<Revision> {
    Ok(Revision {
        id: Uuid::new_v4().to_string(),
        position: previous.checked_add(1).ok_or(INVALID)?,
        action,
        recorded_at: Utc::now().to_rfc3339(),
    })
}
