//! One ciphertext and independently wrapped data key per recipient and
//! revision. Do not insert these rows in the owner's ordinary credential
//! table. A signed delivery is not authority to release a credential.
use super::*;
use crate::core::{cloud_sync::Snapshot, crypto::SealKey};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"WKDS\x01";
const MAX: usize = 6 * 1024 * 1024;
const DOMAIN: &[u8] = b"wispkey-device-payload-v1";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Head {
    request: String,
    sequence: u64,
    mutation: String,
    previous: Option<String>,
    ciphertext: String,
    size: usize,
    wrapped_key: String,
    issued_at: i64,
    expires_at: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Read {
    request: String,
    nonce: String,
    issued_at: i64,
    expires_at: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Delivery {
    request: String,
    query: String,
    head: String,
    issued_at: i64,
    expires_at: i64,
}

#[derive(Clone)]
pub struct Packet {
    pub header: Signed,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revision {
    pub sequence: u64,
    pub digest: String,
    pub mutation: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reviewed {
    header: Signed,
    grants: Vec<String>,
}

impl Head {
    fn aad(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&(
            "wispkey-device-content-v1",
            &self.request,
            self.sequence,
            &self.mutation,
            &self.previous,
            self.issued_at,
            self.expires_at,
        ))
        .map_err(|_| denied())
    }
    fn key_aad(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&(
            "wispkey-device-key-v1",
            digest(&self.aad()?),
            &self.ciphertext,
        ))
        .map_err(|_| denied())
    }
    fn revision(&self, h: &Signed) -> Revision {
        Revision {
            sequence: self.sequence,
            digest: h.fingerprint(),
            mutation: self.mutation.clone(),
        }
    }
    fn follows(&self, previous: Option<&Revision>) -> Result<()> {
        require(
            self.sequence == previous.map_or(1, |p| p.sequence.saturating_add(1))
                && self.previous.as_ref() == previous.map(|p| &p.digest)
                && previous.is_none_or(|p| p.mutation != self.mutation),
        )
    }
}

fn read_head(request: &Signed, i: &Intent, h: &Signed) -> Result<Head> {
    let msg: Head = h.verify(&i.scope.root, "snapshot")?;
    time(msg.issued_at, msg.expires_at, now(), TTL, i.expires_at)?;
    require(
        msg.request == request.fingerprint()
            && msg.issued_at >= i.issued_at
            && (1..=64).contains(&msg.sequence)
            && canonical_uuid_v4(&msg.mutation)
            && (MAGIC.len() + 29..=MAX).contains(&msg.size),
    )?;
    Ok(msg)
}

fn read_query(request: &Signed, i: &Intent, query: &Signed) -> Result<Read> {
    let r: Read = query.verify(&i.signing_key, "read")?;
    require(
        r.request == request.fingerprint()
            && canonical_uuid_v4(&r.nonce)
            && r.issued_at >= i.issued_at,
    )?;
    time(r.issued_at, r.expires_at, now(), FRESH, i.expires_at)?;
    Ok(r)
}

impl Session {
    /// Each selected item needs an independent signed replication proof.
    /// A previous head always refers to the same signed device request.
    pub fn package(
        &self,
        owner: &Vault,
        request: &Signed,
        selected: &[(&str, &Signed)],
        previous: Option<&Signed>,
    ) -> Result<Packet> {
        require((1..=64).contains(&selected.len()))?;
        let i = self.approved(owner, request)?;
        let mut handles = Vec::new();
        for (handle, proof) in selected {
            self.replication(owner, handle, proof, request)?;
            handles.push(handle.to_string());
        }
        let prior = previous
            .map(|p| read_head(request, &i, p).map(|h| h.revision(p)))
            .transpose()?;
        let mut msg = Head {
            request: request.fingerprint(),
            sequence: prior.as_ref().map_or(1, |p| p.sequence + 1),
            mutation: id(),
            previous: prior.map(|p| p.digest),
            ciphertext: String::new(),
            size: 0,
            wrapped_key: String::new(),
            issued_at: now(),
            expires_at: i.expires_at,
        };
        require(msg.sequence <= 64)?;
        let bytes = store::transaction(owner, || {
            let rules = self.selection(owner, request, &handles)?;
            let names: Vec<_> = rules.iter().map(|r| r.credential.as_str()).collect();
            let snapshot = owner.device_snapshot(&rules[0].project, &rules[0].partition, &names)?;
            let clear = Zeroizing::new(serde_json::to_vec(&snapshot).map_err(|_| denied())?);
            require(clear.len() <= MAX - 28 - MAGIC.len())?;
            let key = random_32()?;
            let mut bytes = MAGIC.to_vec();
            bytes.extend(SealKey::for_domain(&key, DOMAIN)?.seal(&msg.aad()?, &clear)?);
            msg.size = bytes.len();
            msg.ciphertext = digest(&bytes);
            msg.wrapped_key = envelope::seal(
                &i.recipient_key,
                envelope::KIND_DEVICE_REVISION,
                &msg.key_aad()?,
                key.as_ref(),
                82,
            )?;
            Ok(bytes)
        })?;
        let header = Signed::owner(owner, &i.scope.root, "snapshot", &msg, None)?;
        store::transaction(owner, || {
            self.selection(owner, request, &handles)?;
            let checked = read_head(request, &i, &header)?;
            let old = store::optional(owner, "issued", &checked.request)?;
            let previous = old
                .as_deref()
                .map(|row| {
                    let last: Reviewed = serde_json::from_slice(row).map_err(|_| denied())?;
                    Ok::<_, VaultError>(
                        read_head(request, &i, &last.header)?.revision(&last.header),
                    )
                })
                .transpose()?;
            checked.follows(previous.as_ref())?;
            let review = Reviewed {
                header: header.clone(),
                grants: handles,
            };
            let row = serde_json::to_vec(&review).map_err(|_| denied())?;
            store::put(owner, "issued", &checked.request, &row, old.is_none())?;
            store::put(owner, "outbound", &checked.request, &bytes, old.is_none())?;
            self.current()?;
            Ok(Packet { header, bytes })
        })
    }

    /// Reuse the exact signed mutation after a lost response. Only the
    /// current head is retained. Recheck the selected grants before release.
    pub fn retry_packet(&self, owner: &Vault, request: &Signed) -> Result<Packet> {
        store::transaction(owner, || {
            let i = self.approved(owner, request)?;
            let fingerprint = request.fingerprint();
            let reviewed: Reviewed =
                serde_json::from_slice(&store::read(owner, "issued", &fingerprint)?)
                    .map_err(|_| denied())?;
            let h = read_head(request, &i, &reviewed.header)?;
            let bytes = store::read(owner, "outbound", &fingerprint)?;
            require(bytes.len() == h.size && digest(&bytes) == h.ciphertext)?;
            self.selection(owner, request, &reviewed.grants)?;
            self.current()?;
            Ok(Packet {
                header: reviewed.header,
                bytes: bytes.to_vec(),
            })
        })
    }

    pub fn read_request(&self, vault: &Vault, request: &Signed) -> Result<Signed> {
        let i = self.inspect(request)?;
        require(i.rights.contains(&Right::Replicate))?;
        store::transaction(vault, || {
            let keys = self.recipient(vault, request)?;
            let at = now();
            Signed::peer(
                &keys,
                "read",
                Read {
                    request: request.fingerprint(),
                    nonce: id(),
                    issued_at: at,
                    expires_at: (at + FRESH).min(i.expires_at),
                },
            )
        })
    }

    pub fn permit_read(
        &self,
        owner: &Vault,
        request: &Signed,
        query: &Signed,
        header: &Signed,
    ) -> Result<Signed> {
        let i = self.approved(owner, request)?;
        let r = read_query(request, &i, query)?;
        let state = || -> Result<()> {
            read_head(request, &i, header)?;
            let bytes = store::read(owner, "issued", &r.request)?;
            let issued: Reviewed = serde_json::from_slice(&bytes).map_err(|_| denied())?;
            require(issued.header.as_bytes() == header.as_bytes())?;
            self.selection(owner, request, &issued.grants)?;
            Ok(())
        };
        store::transaction(owner, || {
            state()?;
            store::consume(owner, &r.nonce, r.expires_at)
        })?;
        let proof = Signed::owner(
            owner,
            &i.scope.root,
            "permit",
            Delivery {
                request: r.request.clone(),
                query: query.fingerprint(),
                head: header.fingerprint(),
                issued_at: now(),
                expires_at: r.expires_at,
            },
            None,
        )?;
        store::transaction(owner, || {
            state()?;
            read_query(request, &i, query)?;
            Ok(proof)
        })
    }

    fn open(
        &self,
        vault: &Vault,
        request: &Signed,
        query: &Signed,
        permit: &Signed,
        packet: &Packet,
    ) -> Result<(Head, Snapshot)> {
        let i = self.inspect(request)?;
        require(i.rights.contains(&Right::Replicate))?;
        let k = self.recipient(vault, request)?;
        let q = read_query(request, &i, query)?;
        let grant: Delivery = permit.verify(&i.scope.root, "permit")?;
        let h = read_head(request, &i, &packet.header)?;
        time(
            grant.issued_at,
            grant.expires_at,
            now(),
            FRESH,
            q.expires_at,
        )?;
        require(
            grant.issued_at >= q.issued_at
                && grant.request == q.request
                && grant.query == query.fingerprint()
                && grant.head == packet.header.fingerprint()
                && packet.bytes.len() == h.size
                && packet.bytes.starts_with(MAGIC)
                && digest(&packet.bytes) == h.ciphertext,
        )?;
        store::consume(vault, &format!("receive:{}", q.nonce), q.expires_at)?;
        let key = envelope::open(
            &k.reply_private_key()?,
            envelope::KIND_DEVICE_REVISION,
            &h.key_aad()?,
            &h.wrapped_key,
            82,
        )?;
        let bytes = SealKey::for_domain(key.as_slice().try_into().map_err(|_| denied())?, DOMAIN)?
            .open(&h.aad()?, &packet.bytes[MAGIC.len()..])?;
        let snapshot: Snapshot = serde_json::from_slice(&bytes).map_err(|_| denied())?;
        snapshot.validate_replica()?;
        time(
            grant.issued_at,
            grant.expires_at,
            now(),
            FRESH,
            q.expires_at,
        )?;
        self.current()?;
        Ok((h, snapshot))
    }

    pub fn receive(
        &self,
        vault: &Vault,
        request: &Signed,
        query: &Signed,
        permit: &Signed,
        packet: &Packet,
    ) -> Result<Revision> {
        store::transaction(vault, || {
            let (h, snapshot) = self.open(vault, request, query, permit, packet)?;
            let old = store::optional(vault, "received", &h.request)?;
            let revision = old
                .as_deref()
                .map(|b| serde_json::from_slice::<Revision>(b).map_err(|_| denied()))
                .transpose()?;
            h.follows(revision.as_ref())?;
            let next = h.revision(&packet.header);
            let sealed = Zeroizing::new(serde_json::to_vec(&snapshot).map_err(|_| denied())?);
            store::put(vault, "replica", &h.request, &sealed, old.is_none())?;
            store::put(
                vault,
                "received",
                &h.request,
                &serde_json::to_vec(&next).map_err(|_| denied())?,
                old.is_none(),
            )?;
            self.current()?;
            read_query(request, &self.inspect(request)?, query)?;
            Ok(next)
        })
        .map_err(|_| denied())
    }
}
