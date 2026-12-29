//! Owner partition consent is independent from selected-record delivery.
//! Only a manually paired local owner can enable it. No data key crosses
//! this authority channel.
use super::*;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncTicket {
    pub scope: Scope,
    pub request: Signed,
    pub consent: Signed,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Consent {
    request: String,
    binding: String,
    object: String,
    issued_at: i64,
    expires_at: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Attempt {
    request: String,
    consent: String,
    nonce: String,
    action: Phase,
    revision: Option<String>,
    content: Option<String>,
    issued_at: i64,
    expires_at: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Permit {
    request: String,
    consent: String,
    query: String,
    issued_at: i64,
    expires_at: i64,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Phase {
    Open,
    Metadata,
    Payload,
    Upload,
    Commit,
}

impl Attempt {
    fn validate(&self) -> Result<()> {
        require(
            matches!(self.action, Phase::Payload | Phase::Upload) == self.revision.is_some()
                && (self.action == Phase::Upload) == self.content.is_some()
                && self.revision.as_ref().is_none_or(|r| {
                    matches!(r.len(), 32 | 36)
                        && r.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-')
                })
                && self
                    .content
                    .as_ref()
                    .is_none_or(|d| decode_key32(d).is_ok()),
        )
    }
}

fn binding(project: &str, partition: &str, remote: &str) -> Result<String> {
    require(
        remote.len() == 64
            && remote
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            && [project, partition, remote]
                .iter()
                .all(|v| !v.is_empty() && v.len() <= 256),
    )?;
    Ok(digest(
        &serde_json::to_vec(&("wispkey-owner-partition-v1", project, partition, remote))
            .map_err(|_| denied())?,
    ))
}

// Local primary keys (including the built-in default partition) are distinct
// from the authenticated directory UUIDs. Keep their approved mapping sealed.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerTarget {
    request: String,
    project: String,
    partition: String,
}

impl Session {
    /// Requires separate owner presence for this partition, even if the
    /// device already holds permission to replicate individual credentials.
    pub(crate) fn allow_owner_sync(
        &self,
        owner: &Vault,
        request: &Signed,
        project: &str,
        partition: &str,
        remote: &str,
        passphrase: &str,
    ) -> Result<SyncTicket> {
        let i = self.approved(owner, request)?;
        require(i.rights.contains(&Right::Replicate))?;
        let scope = i.scope;
        let fingerprint = request.fingerprint();
        let target = binding(project, partition, remote)?;
        let confirmed =
            owner.relay_verify_confirmation_for(&fingerprint, &target, passphrase.into())?;
        let grant_issued = now();
        let grant = Consent {
            request: fingerprint,
            binding: target,
            object: remote.into(),
            issued_at: grant_issued,
            expires_at: i.expires_at,
        };
        let consent = Signed::owner(owner, &scope.root, "owner-sync", grant, Some(&confirmed))?;
        store::transaction(owner, || {
            self.approved(owner, request)?;
            let target = OwnerTarget {
                request: request.fingerprint(),
                project: owner.get_project(project)?.id,
                partition: owner.get_partition_in_project(project, partition)?.id,
            };
            owner.check_scheduled_policy(&target.project, &target.partition)?;
            time(grant_issued, i.expires_at, now(), TTL, i.expires_at)?;
            confirmed.revalidate(owner)?;
            store::put(
                owner,
                "owner-sync",
                &consent.fingerprint(),
                &serde_json::to_vec(&target).map_err(|_| denied())?,
                true,
            )?;
            Ok(SyncTicket {
                scope,
                request: request.clone(),
                consent,
            })
        })
    }

    /// Host integration for the named private owner's confirmation channel.
    /// Never sign a caller-provided body or an unrelated lease.
    pub fn confirm_sync(
        &self,
        owner: &Vault,
        ticket: &SyncTicket,
        query: &Signed,
    ) -> Result<Signed> {
        require(&ticket.scope == self.owner(owner)?)?;
        let (intent, attempt) = ticket.attempt(query)?;
        let check = || -> Result<()> {
            self.approved(owner, &ticket.request)?;
            let target: OwnerTarget =
                serde_json::from_slice(&store::read(owner, "owner-sync", &attempt.consent)?)
                    .map_err(|_| denied())?;
            require(target.request == attempt.request)?;
            owner.check_scheduled_policy(&target.project, &target.partition)
        };
        store::transaction(owner, || {
            check()?;
            store::consume(owner, &attempt.nonce, attempt.expires_at)
        })?;
        let permit = Signed::owner(
            owner,
            &intent.scope.root,
            "sync-permit",
            Permit {
                request: attempt.request.clone(),
                consent: attempt.consent.clone(),
                query: query.fingerprint(),
                issued_at: now(),
                expires_at: attempt.expires_at,
            },
            None,
        )?;
        store::transaction(owner, || {
            check()?;
            ticket.verify(query, &permit)?;
            Ok(permit)
        })
    }
}

impl SyncTicket {
    fn current(&self) -> Result<(Intent, Consent)> {
        let i = self.request.intent(&self.scope, now())?;
        let c: Consent = self.consent.verify(&self.scope.root, "owner-sync")?;
        require(
            i.rights.contains(&Right::Replicate)
                && c.request == self.request.fingerprint()
                && c.issued_at >= i.issued_at,
        )?;
        time(c.issued_at, c.expires_at, now(), TTL, i.expires_at)?;
        Ok((i, c))
    }

    pub(crate) fn check(
        &self,
        vault: &Vault,
        project: &str,
        partition: &str,
        remote: &str,
    ) -> Result<String> {
        let (i, c) = self.current()?;
        require(c.object == remote && c.binding == binding(project, partition, remote)?)?;
        let k = RequesterKeys::from_secret_bytes(&store::read(vault, "recipient", &c.request)?)?;
        require(
            i.signing_key == k.signing_public_key()? && i.recipient_key == k.reply_public_key()?,
        )?;
        Ok(i.id)
    }

    pub(crate) fn device(&self) -> Result<String> {
        Ok(self.current()?.0.id)
    }

    pub(crate) fn query(
        &self,
        vault: &Vault,
        action: Phase,
        revision: Option<&str>,
        body: &[u8],
    ) -> Result<Signed> {
        let (i, c) = self.current()?;
        let at = now();
        store::transaction(vault, || {
            let k =
                RequesterKeys::from_secret_bytes(&store::read(vault, "recipient", &c.request)?)?;
            require(
                i.signing_key == k.signing_public_key()?
                    && i.recipient_key == k.reply_public_key()?,
            )?;
            let op = Attempt {
                request: c.request,
                consent: self.consent.fingerprint(),
                nonce: id(),
                action,
                revision: revision.map(str::to_owned),
                content: (!body.is_empty()).then(|| digest(body)),
                issued_at: at,
                expires_at: (at + FRESH).min(c.expires_at),
            };
            op.validate()?;
            Signed::peer(&k, "synchronize", op)
        })
    }

    fn attempt(&self, query: &Signed) -> Result<(Intent, Attempt)> {
        let (i, c) = self.current()?;
        let attempt: Attempt = query.verify(&i.signing_key, "synchronize")?;
        attempt.validate()?;
        require(
            attempt.request == c.request
                && attempt.consent == self.consent.fingerprint()
                && canonical_uuid_v4(&attempt.nonce)
                && attempt.issued_at >= c.issued_at,
        )?;
        time(
            attempt.issued_at,
            attempt.expires_at,
            now(),
            FRESH,
            c.expires_at,
        )?;
        Ok((i, attempt))
    }

    pub(crate) fn verify(&self, query: &Signed, permit: &Signed) -> Result<i64> {
        let (_, attempt) = self.attempt(query)?;
        let p: Permit = permit.verify(&self.scope.root, "sync-permit")?;
        require(
            p.query == query.fingerprint()
                && p.request == attempt.request
                && p.consent == attempt.consent
                && p.issued_at >= attempt.issued_at,
        )?;
        time(p.issued_at, p.expires_at, now(), FRESH, attempt.expires_at)?;
        Ok(p.expires_at)
    }
}

const SCHEDULE: &str = "background-owner";
const KEY: &str = "background-passphrase";

impl Vault {
    // Do not decrypt records for this check. Run it at both ends of each
    // exchange, including under the local writer before a snapshot commits.
    pub(crate) fn check_scheduled_policy(&self, project: &str, partition: &str) -> Result<()> {
        self.ensure_access_ring_policy()?;
        require(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM partitions WHERE id=?1 AND project_id=?2)
             AND NOT EXISTS(SELECT 1 FROM credentials WHERE partition_id=?1 AND
                (access_ring IS NULL OR access_ring!='routine' OR hosts=''))
             AND NOT EXISTS(SELECT 1 FROM signup_profiles WHERE partition_id=?1)",
            [partition, project],
            |row| row.get(0),
        )?)
    }

    // A disabled scheduler must not load the vault key, migrate a database
    // or create a session while checking for work.
    pub(crate) fn background_due_check() -> Result<bool> {
        Ok(Self::session_path().exists() && Self::has_background_schedule()?)
    }

    pub(crate) fn has_background_schedule() -> Result<bool> {
        if !Self::exists() {
            return Ok(false);
        }
        let db = rusqlite::Connection::open_with_flags(
            Self::db_path(),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        Ok(!Self::schedule_ids(&db)?.is_empty())
    }

    pub(crate) fn sync_opt_ins(&self) -> Result<Vec<String>> {
        self.ensure_unlocked()?;
        Self::schedule_ids(&self.db)
    }

    fn schedule_ids(db: &rusqlite::Connection) -> Result<Vec<String>> {
        let exists: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master
                           WHERE type='table' AND name='local_device_records_v1')",
            [],
            |row| row.get(0),
        )?;
        if !exists {
            return Ok(Vec::new());
        }
        let mut query = db.prepare(
            "SELECT digest FROM local_device_records_v1 WHERE slot=?1 ORDER BY digest LIMIT 11",
        )?;
        let ids = query
            .query_map([SCHEDULE], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        require(ids.len() <= 10)?;
        Ok(ids)
    }

    pub(crate) fn sync_preferences(
        &self,
        remote: &str,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
        if !self.sync_opt_ins()?.iter().any(|id| id == remote) {
            return Ok(None);
        }
        store::optional(self, SCHEDULE, remote)
    }

    /// An authorized owner can withdraw the local opt-in even after the
    /// old sealed key has become unreadable. Never open the partition key.
    pub(crate) fn forget_sync_preferences(&self, remote: &str) -> Result<()> {
        store::transaction(self, || {
            store::forget(self, SCHEDULE, remote)?;
            self.db.execute(
                "DELETE FROM local_device_records_v1 WHERE slot=?1 AND digest=?2",
                [KEY, remote],
            )?;
            Ok(())
        })
    }

    /// Compare the entire sealed configuration before saving a new cursor.
    /// A disabled or replaced generation cannot be re-enabled by a slow job.
    pub(crate) fn save_sync_preferences(
        &self,
        remote: &str,
        previous: Option<&[u8]>,
        next: &[u8],
        passphrase: Option<&str>,
    ) -> Result<()> {
        store::transaction(self, || {
            let current = store::optional(self, SCHEDULE, remote)?;
            require(current.as_deref().map(Vec::as_slice) == previous)?;
            match (previous, passphrase) {
                (None, Some(secret)) => {
                    let count: u64 = self.db.query_row(
                        "SELECT count(*) FROM local_device_records_v1 WHERE slot=?1",
                        [SCHEDULE],
                        |row| row.get(0),
                    )?;
                    require(count < 10 && secret.chars().count() >= 12 && secret.len() <= 16384)?;
                    store::put(self, KEY, remote, secret.as_bytes(), true)?;
                    store::put(self, SCHEDULE, remote, next, true)
                }
                (Some(_), None) => store::put(self, SCHEDULE, remote, next, false),
                _ => Err(denied()),
            }
        })
    }
}

impl SyncTicket {
    pub(crate) fn partition_key(
        &self,
        vault: &Vault,
        remote: &str,
        query: &Signed,
        permit: &Signed,
        expected: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        store::transaction(vault, || {
            self.verify(query, permit)?;
            require(*store::read(vault, SCHEDULE, remote)? == expected)?;
            let (_, attempt) = self.attempt(query)?;
            require(attempt.action == Phase::Open)?;
            store::consume(
                vault,
                &format!("cycle:{}", attempt.nonce),
                attempt.expires_at,
            )?;
            store::read(vault, KEY, remote)
        })
    }
}
