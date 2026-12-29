//! A request is not a release. The live challenge binds the grant, destination,
//! operation, current package, expiry and an ephemeral response key. Neither
//! side persists a reusable authorization or stores decrypted device values.
use super::access::{Issued, PrivateGrant, Record, Source, record_aad, record_key};
use super::*;
use crate::core::{
    CredentialType, WebsiteLoginPayload,
    relay::{
        PreparedRelayHttp, RelayHttpMethod, decode_b64url,
        execute::{credential_header, header_value},
        parse_relay_http_target,
    },
    resolve_active_project,
};
use serde_json::{Value, json};
use std::time::Instant;

#[derive(Serialize, Deserialize, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
struct Challenge {
    grant: String,
    target: String,
    action: String,
    reply: String,
    ask_only: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    challenge: Challenge,
    at: i64,
    source: Source,
    key: [u8; 32],
    transient: Option<String>,
}

/// Only the owner contacts the provider for a critical grant. The signed
/// receipt cannot carry a credential, record key, provider body or headers.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerStatus {
    challenge: Challenge,
    at: i64,
    source: String,
    status: u16,
}

impl Drop for Answer {
    fn drop(&mut self) {
        self.key.zeroize();
        self.transient.zeroize();
    }
}

fn bound(
    b: &Binding,
    row: &Remote,
    seq: u64,
    expiry: i64,
    package: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    encode(&(
        b,
        row.revision,
        row.active()?,
        seq,
        expiry,
        reference_revision(package.as_bytes()),
    ))
}

fn check(rights: Rights, ring: AccessRing, ask_only: bool) -> Result<()> {
    if ring == AccessRing::Critical && rights.replicate
        || ask_only && !rights.request
        || !ask_only && (!rights.use_secret || ring != AccessRing::Routine && !rights.request)
    {
        return Err(DENIED);
    }
    Ok(())
}

pub(crate) struct Decision {
    binding: Binding,
    scope: Scope,
    sealed_challenge: String,
    challenge: Challenge,
    sequence: u64,
    deadline: i64,
    source: Source,
    aad: Zeroizing<Vec<u8>>,
}

impl Decision {
    pub(crate) fn open(vault: &Vault, b: Binding, row: &Remote) -> Result<Self> {
        let issued = Issued::load(vault, &b, row)?;
        let deadline = row.challenge_until.ok_or(STALE)?;
        if deadline <= now() || deadline > now() + 300_000 || row.sequence <= issued.last_sequence {
            return Err(STALE);
        }
        let aad = bound(&b, row, row.sequence, deadline, &issued.package)?;
        let raw = open(
            &vault.relay_device_secret()?.encryption_private_key()?,
            KIND_USE,
            &aad,
            row.challenge.as_deref().ok_or(STALE)?,
            MAX_INTENT,
        )?;
        let challenge: Challenge = verified(&b.device, KIND_USE, &aad, &raw)?;
        let grant = issued
            .grants
            .iter()
            .find(|g| g.handle == challenge.grant)
            .ok_or(DENIED)?;
        let source = &grant.source;
        if challenge.target != source.spec.target
            || challenge.action != source.action()
            || challenge.reply == b.recipient
            || challenge.reply == b.owner.encryption
        {
            return Err(DENIED);
        }
        decode_key32(&challenge.reply)?;
        check(source.spec.permissions, source.ring, challenge.ask_only)?;
        source.current(vault, &issued.scope)?;
        Ok(Self {
            binding: b,
            scope: issued.scope,
            sealed_challenge: row.challenge.clone().ok_or(STALE)?,
            sequence: row.sequence,
            challenge,
            source: source.clone(),
            deadline,
            aad,
        })
    }

    pub(crate) fn review(&self) -> Value {
        json!({"id":self.binding.id,"scope":self.scope,"account":self.binding.owner.account,
            "sequence":self.sequence,"credential":self.source.spec.name,
            "target":self.challenge.target,"operation":self.challenge.action,"ring":self.source.ring,
            "ask_only":self.challenge.ask_only,"expires":self.deadline,
            "owner_executes":self.owner_executes()})
    }

    pub(crate) fn requires_presence(&self) -> bool {
        self.source.ring != AccessRing::Routine
    }
    pub(crate) fn ask_only(&self) -> bool {
        self.challenge.ask_only
    }
    pub(crate) fn id(&self) -> &str {
        &self.binding.id
    }

    pub(crate) fn deadline(&self) -> i64 {
        self.deadline
    }

    pub(crate) fn owner_executes(&self) -> bool {
        self.source.ring == AccessRing::Critical
    }

    fn authorize<'a>(
        &self,
        vault: &Vault,
        row: &Remote,
        proof: Option<&VerifiedOwner>,
        issued: &'a Issued,
    ) -> Result<&'a PrivateGrant> {
        let b = &self.binding;
        let grant = issued
            .grants
            .iter()
            .find(|g| g.handle == self.challenge.grant)
            .ok_or(DENIED)?;
        let source = &grant.source;
        if row.sequence != self.sequence
            || issued.last_sequence >= self.sequence
            || self.challenge.ask_only
            || row.challenge.as_ref() != Some(&self.sealed_challenge)
            || row.challenge_until != Some(self.deadline)
            || row.answer_until.is_some()
            || self.scope != issued.scope
            || self.source != *source
            || self.deadline <= now()
            || self.aad != bound(b, row, self.sequence, self.deadline, &issued.package)?
        {
            return Err(STALE);
        }
        check(source.spec.permissions, source.ring, false)?;
        if self.requires_presence() {
            proof.ok_or(DENIED)?.revalidate(vault)?;
        }
        source.current(vault, &issued.scope)?;
        Ok(grant)
    }

    /// A signed claim consumes the exact live challenge at the Worker before
    /// the owner prepares any HTTP header. A lost claim cannot be replayed.
    pub(crate) fn claim(
        &self,
        vault: &Vault,
        row: &Remote,
        verified: &VerifiedOwner,
    ) -> Result<Value> {
        if !self.owner_executes() {
            return Err(DENIED);
        }
        let issued = Issued::load(vault, &self.binding, row)?;
        self.authorize(vault, row, Some(verified), &issued)?;
        Ok(
            json!({"id":self.id(),"revision":row.revision,"sequence":self.sequence,
            "challenge":self.sealed_challenge}),
        )
    }

    /// Pin the current session and writer again after the network round trip.
    /// Commit the sequence before the single outbound request, even on timeout.
    pub(crate) fn prepare_owner_get(
        &self,
        vault: &Vault,
        row: &Remote,
        verified: &VerifiedOwner,
    ) -> Result<(PreparedRelayHttp, i64)> {
        if !self.owner_executes() || self.challenge.action != "https-get" {
            return Err(DENIED);
        }
        let mut issued = Issued::load(vault, &self.binding, row)?;
        let grant = self.authorize(vault, row, Some(verified), &issued)?;
        if grant.key.is_some() || grant.source.spec.permissions.replicate {
            return Err(DENIED);
        }
        let source = &self.source;
        let until = self.deadline.min(issued.valid_until);
        let url = parse_relay_http_target(&source.spec.target)?;
        let header_name = credential_header(&source.kind)?;
        let clear = vault.relay_decrypt_credential(&source.project_id, &source.id)?;
        let secret = std::str::from_utf8(&clear).map_err(|_| INVALID)?;
        let request = PreparedRelayHttp {
            method: RelayHttpMethod::Get,
            api: None,
            body: None,
            url,
            header_name,
            header_value: header_value(&source.kind, secret),
        };
        self.consume(vault, &mut issued)?;
        Ok((request, until))
    }

    pub(crate) fn status(self, vault: &Vault, row: &Remote, status: u16) -> Result<Value> {
        let issued = Issued::load(vault, &self.binding, row)?;
        if !self.owner_executes()
            || !(100..=599).contains(&status)
            || issued.last_sequence != self.sequence
            || row.sequence != self.sequence
        {
            return Err(STALE);
        }
        self.source.current(vault, &issued.scope)?;
        let result = OwnerStatus {
            challenge: self.challenge.clone(),
            at: now(),
            source: reference_revision(&encode(&self.source)?),
            status,
        };
        self.seal_response(vault, &issued, result.at, &result)
    }

    pub(crate) fn release(
        self,
        vault: &Vault,
        row: &Remote,
        proof: Option<&VerifiedOwner>,
    ) -> Result<Value> {
        if self.owner_executes() {
            return Err(DENIED);
        }
        let b = &self.binding;
        let mut issued = Issued::load(vault, b, row)?;
        let grant = self.authorize(vault, row, proof, &issued)?;
        let source = &self.source;
        let at = now();
        let (key, transient) = if source.spec.permissions.replicate {
            (Zeroizing::new(grant.key.ok_or(DENIED)?), None)
        } else {
            let key = random_32()?;
            let data = source.data(vault, &issued.scope)?;
            let aad = record_aad(b, row.revision, &grant.handle, source)?;
            let ciphertext = record_key(&key)?.seal(&aad, data.as_bytes())?;
            (key, Some(encode_b64url(&ciphertext)))
        };
        let answer = Answer {
            at,
            challenge: self.challenge.clone(),
            key: *key,
            source: source.clone(),
            transient,
        };
        let response = self.seal_response(vault, &issued, at, &answer)?;
        self.consume(vault, &mut issued)?;
        Ok(response)
    }

    fn consume(&self, vault: &Vault, issued: &mut Issued) -> Result<()> {
        self.source.current(vault, &issued.scope)?;
        if now() >= self.deadline.min(issued.valid_until) {
            return Err(STALE);
        }
        issued.last_sequence = self.sequence;
        vault.store_device_record(self.id(), issued)?;
        audit_device(
            vault,
            self.id(),
            issued.revision,
            self.source.action(),
            Some(self.source.ring),
            None,
        )
    }

    fn seal_response(
        &self,
        vault: &Vault,
        issued: &Issued,
        at: i64,
        response: &impl Serialize,
    ) -> Result<Value> {
        let expires = (at + 25_000).min(self.deadline).min(issued.valid_until);
        let aad = encode(&(&self.aad[..], expires))?;
        let signed = seal_signed(&self.challenge.reply, KIND_RELEASE, &aad, response, |m| {
            vault.relay_device_secret()?.sign(m)
        })?;
        if now() < at || now() >= expires {
            return Err(STALE);
        }
        Ok(
            json!({"id":self.id(),"revision":issued.revision,"sequence":self.sequence,"expires":expires,"answer":signed}),
        )
    }
}

/// This object is never serialized. An interrupted collection loses the
/// ephemeral private key and must begin a new operation.
pub(crate) struct Use {
    keys: RequesterKeys,
    binding: Binding,
    challenge: Challenge,
    aad: Zeroizing<Vec<u8>>,
    record: Record,
    pub revision: u64,
    pub sequence: u64,
    pub expires: i64,
    started: Instant,
    issued_at: i64,
}

pub(crate) enum Released {
    Http(Box<PreparedRelayHttp>),
    Status(u16),
    Login(WebsiteLoginPayload),
}

impl Use {
    fn record(
        peer: &Peer,
        row: &Remote,
        grant: &str,
        target: &str,
        action: &str,
        ask_only: bool,
    ) -> Result<Record> {
        if resolve_active_project() != peer.scope.project || !valid_text(target, 512) {
            return Err(DENIED);
        }
        let package = peer.package(row)?;
        let record = package
            .records
            .into_iter()
            .find(|r| r.handle == grant)
            .ok_or(DENIED)?;
        check(record.permissions, record.ring, ask_only)?;
        if record.action != action
            || record
                .target
                .as_deref()
                .is_some_and(|exact| exact != target)
        {
            return Err(DENIED);
        }
        Ok(record)
    }

    pub(crate) fn fill_name(
        peer: &Peer,
        row: &Remote,
        grant: &str,
        origin: &str,
    ) -> Result<String> {
        let record = Self::record(peer, row, grant, origin, "browser-fill", false)?;
        Ok(record.name.unwrap_or_else(|| grant.to_owned()))
    }

    pub(crate) fn start(
        peer: &Peer,
        row: &Remote,
        grant: &str,
        target: &str,
        action: &str,
        ask_only: bool,
    ) -> Result<(Self, Value)> {
        let record = Self::record(peer, row, grant, target, action, ask_only)?;
        let keys = RequesterKeys::generate()?;
        let challenge = Challenge {
            grant: grant.into(),
            target: target.into(),
            action: action.into(),
            reply: keys.reply_public_key()?,
            ask_only,
        };
        let issued_at = now();
        let expires = (issued_at + 240_000).min(row.active()?);
        let sequence = row.sequence.checked_add(1).ok_or(STALE)?;
        let aad = bound(
            &peer.binding,
            row,
            sequence,
            expires,
            peer.package.as_deref().ok_or(STALE)?,
        )?;
        let sealed = seal_signed(
            &peer.binding.owner.encryption,
            KIND_USE,
            &aad,
            &challenge,
            |m| sign(&peer.keys()?, m),
        )?;
        let payload = json!({"id":row.id,"revision":row.revision,"sequence":row.sequence,"expires":expires,"challenge":sealed});
        Ok((
            Self {
                keys,
                binding: peer.binding.clone(),
                challenge,
                aad,
                record,
                revision: row.revision,
                sequence,
                expires,
                issued_at,
                started: Instant::now(),
            },
            payload,
        ))
    }

    pub(crate) fn active(&self, row: &Remote) -> Result<()> {
        if row.revision != self.revision
            || row.sequence != self.sequence
            || row.challenge_until != Some(self.expires)
            || row.state != State::Approved
            || now() < self.issued_at
            || now() >= self.expires
            || self.started.elapsed().as_millis() >= (self.expires - self.issued_at) as u128
        {
            return Err(STALE);
        }
        Ok(())
    }

    pub(crate) fn finish(
        self,
        vault: &Vault,
        row: &Remote,
        answer: &str,
        until: i64,
    ) -> Result<Released> {
        self.active(row)?;
        vault.ensure_access_ring_policy()?;
        let b = &self.binding;
        let mut peer = Peer::load(vault, &b.owner, &b.endpoint)?;
        peer.matches(row)?;
        if self.challenge.ask_only
            || peer.binding != *b
            || peer.revision != self.revision
            || peer.last_sequence > self.sequence
            || resolve_active_project() != peer.scope.project
            || row.answer_until != Some(until)
            || until > self.expires
            || until <= now()
            || self.aad
                != bound(
                    b,
                    row,
                    self.sequence,
                    self.expires,
                    peer.package.as_deref().ok_or(STALE)?,
                )?
        {
            return Err(STALE);
        }
        let aad = encode(&(&self.aad[..], until))?;
        let raw = open(
            &self.keys.reply_private_key()?,
            KIND_RELEASE,
            &aad,
            answer,
            MAX_PACKAGE,
        )?;
        let r = &self.record;
        check(r.permissions, r.ring, false)?;
        let current = |at: i64| {
            at >= self.issued_at.saturating_sub(5_000)
                && at <= now() + 5_000
                && until > at
                && until <= at.saturating_add(FRESH)
        };
        let released = if r.ring == AccessRing::Critical {
            let answer: OwnerStatus = verified(&b.owner.signing, KIND_RELEASE, &aad, &raw)?;
            if answer.challenge != self.challenge
                || answer.source != r.source
                || !current(answer.at)
                || !(100..=599).contains(&answer.status)
                || r.action != "https-get"
                || r.ciphertext.is_some()
            {
                return Err(INVALID);
            }
            Released::Status(answer.status)
        } else {
            let answer: Answer = verified(&b.owner.signing, KIND_RELEASE, &aad, &raw)?;
            if answer.challenge != self.challenge || !current(answer.at) {
                return Err(INVALID);
            }
            self.open_record(vault, &peer, answer)?
        };
        peer.last_sequence = self.sequence;
        vault.store_device_record(PEER, &peer)?;
        audit_device(
            vault,
            &b.id,
            row.revision,
            match &released {
                Released::Login(_) => "browser-fill",
                Released::Http(_) | Released::Status(_) => "https-get",
            },
            Some(r.ring),
            None,
        )?;
        self.active(row)?;
        if now() >= until {
            return Err(STALE);
        }
        Ok(released)
    }

    fn open_record(&self, vault: &Vault, peer: &Peer, answer: Answer) -> Result<Released> {
        let r = &self.record;
        let source = &answer.source;
        if source.ring == AccessRing::Critical
            || source.action() != self.challenge.action
            || source.spec.target != self.challenge.target
            || source.ring != r.ring
            || source.spec.permissions != r.permissions
            || reference_revision(&encode(source)?) != r.source
        {
            return Err(INVALID);
        }
        source.destination()?;
        // The local credential namespace is independent. Never shadow or
        // downgrade an existing local record, even if it shares a name.
        let project = vault.get_project(&peer.scope.project)?;
        let conflict: bool = vault.db().query_row(
            "SELECT EXISTS(SELECT 1 FROM credentials c JOIN partitions p ON c.partition_id=p.id
             WHERE p.project_id=?1 AND c.name=?2)",
            (&project.id, &source.spec.name),
            |r| r.get(0),
        )?;
        if conflict {
            return Err(rejected("local credential conflicts with device grant"));
        }
        let sealed = match (&r.ciphertext, &answer.transient) {
            (Some(bytes), None) if r.permissions.replicate => bytes,
            (None, Some(bytes)) if !r.permissions.replicate => bytes,
            _ => return Err(INVALID),
        };
        let bytes = decode_b64url(sealed, MAX_PACKAGE)?;
        let clear = record_key(&answer.key)?.open(
            &record_aad(&self.binding, self.revision, &r.handle, source)?,
            &bytes,
        )?;
        let released = if source.kind == CredentialType::WebsiteLogin {
            Released::Login(serde_json::from_slice(&clear).map_err(|_| INVALID)?)
        } else {
            let secret = std::str::from_utf8(&clear).map_err(|_| INVALID)?;
            Released::Http(Box::new(PreparedRelayHttp {
                method: RelayHttpMethod::Get,
                api: None,
                body: None,
                url: parse_relay_http_target(&source.spec.target)?,
                header_name: credential_header(&source.kind)?,
                header_value: header_value(&source.kind, secret),
            }))
        };
        source.destination()?;
        Ok(released)
    }
}
