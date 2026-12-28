//! Approval and rotation replace one set of records. A device never receives
//! an owner's token, signing secret, partition key or copy of an auth bundle.
use super::*;
use crate::core::{
    CredentialType, LIFECYCLE_ACTIVE,
    access_ring::ACCESS_RING_POLICY_VERSION,
    auth::{AuthMetadata, normalize_origin},
    relay::{
        RelayDestination, RelayHttpMethod, execute::credential_header, parse_relay_http_target,
    },
};
use crate::policy::PolicyEngine;
use crate::proxy::relay::check_relay_destination;
use serde_json::{Value, json};

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct GrantSpec {
    pub name: String,
    pub target: String,
    pub permissions: Rights,
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Source {
    pub spec: GrantSpec,
    pub ring: AccessRing,
    pub kind: CredentialType,
    pub(super) id: String,
    revision: String,
    pub(super) project_id: String,
    partition_id: String,
    hosts: Vec<String>,
    origin: String,
    pub auth: Option<AuthMetadata>,
    policy: String,
}

impl Source {
    pub(super) fn action(&self) -> &'static str {
        if self.kind == CredentialType::WebsiteLogin {
            "browser-fill"
        } else {
            "https-get"
        }
    }

    /// Apply the same lifecycle, origin and ring checks as the existing
    /// delegated paths. Pin the ciphertext, auth identity and policy for use.
    fn read(vault: &Vault, scope: &Scope, spec: &GrantSpec) -> Result<Self> {
        if !spec.permissions.within(scope.permissions)
            || !valid_text(&spec.name, 96)
            || !valid_text(&spec.target, 512)
            || scope.project != crate::core::resolve_active_project()
        {
            return Err(DENIED);
        }
        let project_id = vault.get_project(&scope.project)?.id;
        let partition_id = vault
            .get_partition_in_project(&scope.project, &scope.partition)?
            .id;
        let c = vault.get_credential_in_project(&scope.project, &spec.name)?;
        if c.partition_id.as_ref() != Some(&partition_id) || c.lifecycle_state != LIFECYCLE_ACTIVE {
            return Err(DENIED);
        }
        let origin = if c.credential_type == CredentialType::WebsiteLogin {
            if c.origin != spec.target || normalize_origin(&spec.target)? != spec.target {
                return Err(DENIED);
            }
            c.origin.clone()
        } else {
            let url = parse_relay_http_target(&spec.target)?;
            if url.query().is_some() {
                return Err(DENIED);
            }
            if spec.permissions.use_secret {
                credential_header(&c.credential_type)?;
            }
            url.origin().ascii_serialization()
        };
        let ring = vault.transport_access_ring(&c.id)?;
        if ring == AccessRing::Critical {
            // A grant names an owner-side operation. It never authorizes a
            // delegated decryption, a browser fill, or an encrypted replica.
            if spec.permissions.replicate || c.credential_type == CredentialType::WebsiteLogin {
                return Err(rejected("critical credentials allow owner HTTPS use only"));
            }
            vault.ensure_auth_lifecycle(&c.id, true, Some(&origin))?;
        } else {
            vault.ensure_auth_usable(&c.id, true, Some(&origin))?;
        }
        if ring != AccessRing::Routine && spec.permissions.use_secret && !spec.permissions.request {
            return Err(rejected("confirmed use also requires request permission"));
        }
        let revision = crate::core::browser::revision(vault, &c.id).map_err(rejected)?;
        let auth = vault.auth_metadata_for_id(&c.id)?;
        let mut source = Self {
            spec: spec.clone(),
            ring,
            kind: c.credential_type,
            id: c.id,
            revision,
            project_id,
            partition_id,
            hosts: c.hosts,
            origin,
            auth,
            policy: String::new(),
        };
        source.policy = source.destination()?;
        Ok(source)
    }

    /// Re-evaluated on the owner and on the recipient. A local rule can only
    /// narrow permission. No agent identity is inferred from a display name.
    pub(super) fn destination(&self) -> Result<String> {
        if self.ring == AccessRing::Critical
            && (self.spec.permissions.replicate || self.kind == CredentialType::WebsiteLogin)
        {
            return Err(DENIED);
        }
        if let Some(auth) = &self.auth {
            auth.ensure_usable_at(Utc::now(), true)?;
            if !auth.origins.contains(&self.origin) {
                return Err(DENIED);
            }
        }
        let policy = PolicyEngine::load();
        if policy.device_rate_limit(&self.spec.name) {
            return Err(rejected("device use requires a shared rate limiter"));
        }
        let url = url::Url::parse(&self.spec.target).map_err(|_| DENIED)?;
        if url.origin().ascii_serialization() != self.origin {
            return Err(DENIED);
        }
        let host = url.host_str().ok_or(DENIED)?;
        if self.kind == CredentialType::WebsiteLogin {
            let authority = &url[url::Position::BeforeHost..url::Position::AfterPort];
            if self.spec.target != self.origin
                || !self.hosts.iter().any(|h| h == authority)
                || policy
                    .evaluate(&self.spec.name, None, host, "/", "FILL")
                    .is_some()
            {
                return Err(DENIED);
            }
        } else {
            check_relay_destination(
                &policy,
                &RelayDestination {
                    credential_name: &self.spec.name,
                    credential_hosts: &self.hosts,
                    host,
                    path: url.path(),
                    method: RelayHttpMethod::Get,
                },
            )
            .map_err(rejected)?;
        }
        Ok(reference_revision(&encode(policy.policies())?))
    }

    pub(super) fn current(&self, vault: &Vault, scope: &Scope) -> Result<()> {
        if *self != Self::read(vault, scope, &self.spec)? {
            return Err(STALE);
        }
        Ok(())
    }

    pub(super) fn data(&self, vault: &Vault, scope: &Scope) -> Result<Zeroizing<String>> {
        if self.ring == AccessRing::Critical {
            return Err(DENIED);
        }
        self.current(vault, scope)?;
        let data = Zeroizing::new(
            vault.decrypt_credential_for_delegated_use(&scope.project, &self.spec.name)?,
        );
        self.current(vault, scope)?;
        Ok(data)
    }

    fn summary(&self) -> Value {
        json!({"credential":self.spec.name,"target":self.spec.target,"operation":self.action(),
            "ring":self.ring,"permissions":self.spec.permissions})
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub handle: String,
    pub name: Option<String>,
    pub ring: AccessRing,
    pub permissions: Rights,
    pub action: String,
    pub target: Option<String>,
    pub source: String,
    pub ciphertext: Option<String>,
}

impl Record {
    pub(super) fn view(&self) -> Value {
        let reason = if !self.permissions.use_secret {
            if self.permissions.request {
                "owner_grant_required"
            } else {
                "use_denied"
            }
        } else if self.ring != AccessRing::Routine {
            "owner_confirmation_required"
        } else {
            "online_check_required"
        };
        json!({"grant":self.handle, "name":self.name, "ring":self.ring,
            "permissions":self.permissions, "replicated":self.ciphertext.is_some(),
            "operation":self.action,"target":self.target, "status":reason})
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Package {
    version: String,
    pub records: Vec<Record>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PrivateGrant {
    pub handle: String,
    pub source: Source,
    pub key: Option<[u8; 32]>,
}

impl Drop for PrivateGrant {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Issued {
    pub binding: Binding,
    pub scope: Scope,
    pub revision: u64,
    pub valid_until: i64,
    pub package: String,
    pub grants: Vec<PrivateGrant>,
    pub last_sequence: u64,
}

pub(super) fn record_key(bytes: &[u8; 32]) -> Result<SealKey> {
    SealKey::for_domain(bytes, b"wispkey-device-record-v1")
}

pub(super) fn record_aad(
    binding: &Binding,
    revision: u64,
    handle: &str,
    source: &Source,
) -> Result<Zeroizing<Vec<u8>>> {
    encode(&(
        binding,
        revision,
        handle,
        source,
        ACCESS_RING_POLICY_VERSION,
    ))
}

impl Issued {
    pub(super) fn load(vault: &Vault, binding: &Binding, remote: &Remote) -> Result<Self> {
        let issued = vault.device_record::<Self>(&binding.id)?.ok_or(STALE)?;
        if issued.binding != *binding
            || issued.revision != remote.revision
            || issued.valid_until != remote.active()?
            || issued.scope != remote.scope(vault, binding)?
        {
            return Err(STALE);
        }
        Ok(issued)
    }
}

/// Immutable input to the presence prompt. A review cannot be reconstructed
/// from client-supplied flags or replayed against a different local snapshot.
pub(crate) struct Review {
    binding: Binding,
    scope: Scope,
    revision: u64,
    valid_until: i64,
    sources: Vec<Source>,
    sequence: u64,
    deadline: i64,
}

impl Review {
    pub(crate) fn new(
        vault: &Vault,
        b: Binding,
        row: &Remote,
        compare: Option<&str>,
        specs: &[GrantSpec],
        seconds: u32,
    ) -> Result<Self> {
        let scope = row.scope(vault, &b)?;
        let at = now();
        let (deadline, valid_until) = match row.state {
            State::Pending if row.revision == 0 && (1..=604800).contains(&seconds) => {
                if compare != Some(&b.code(&scope)?) || b.deadline > at + 300_000 {
                    return Err(rejected("device comparison failed"));
                }
                (b.deadline, at + i64::from(seconds) * 1000)
            }
            State::Approved if compare.is_none() => {
                let current = Issued::load(vault, &b, row)?;
                (current.valid_until, current.valid_until)
            }
            _ => return Err(STALE),
        };
        if deadline <= at || specs.is_empty() || specs.len() > MAX_RECORDS {
            return Err(DENIED);
        }
        let mut sources = Vec::new();
        for spec in specs {
            let source = Source::read(vault, &scope, spec)?;
            if sources.iter().any(|prior: &Source| prior.id == source.id) {
                return Err(DENIED);
            }
            sources.push(source);
        }
        Ok(Self {
            binding: b,
            scope,
            revision: row.revision,
            valid_until,
            sources,
            sequence: row.sequence,
            deadline: deadline.min(at + 120_000),
        })
    }

    pub(crate) fn summary(&self) -> Value {
        json!({"id":self.binding.id,"scope":self.scope,"revision":self.revision+1,"valid_until":self.valid_until,
            "account":self.binding.owner.account, "expires":self.deadline,
            "grants":self.sources.iter().map(Source::summary).collect::<Vec<_>>()})
    }

    pub(crate) fn audit_context(&self) -> (&str, &'static str) {
        (&self.binding.id, grant_action(self.revision))
    }

    pub(crate) fn deadline(&self) -> i64 {
        self.deadline
    }

    pub(crate) fn operation(
        &self,
        vault: &Vault,
        row: &Remote,
        owner: &Owner,
        endpoint: &str,
    ) -> Result<&'static str> {
        if self.binding != row.binding(owner, endpoint)?
            || self.scope != row.scope(vault, &self.binding)?
            || self.revision != row.revision
            || self.deadline <= now()
            || self.valid_until <= now()
        {
            return Err(STALE);
        }
        match (row.state, row.revision) {
            (State::Pending, 0) if row.deadline > now() => {}
            (State::Approved, _) if row.active()? == self.valid_until => {}
            _ => return Err(STALE),
        }
        Ok(grant_action(self.revision))
    }

    /// Requires the writer and session pin after confirming the owner.
    pub(crate) fn issue(self, vault: &Vault, proof: &VerifiedOwner) -> Result<Value> {
        let b = &self.binding;
        b.owner.local(vault)?;
        proof.revalidate(vault)?;
        let prior = vault.device_record::<Issued>(&b.id)?;
        if prior
            .as_ref()
            .is_some_and(|old| old.binding != *b || old.revision != self.revision)
            || prior.is_none() && self.revision != 0
            || self.deadline <= now()
            || self.valid_until <= now()
        {
            return Err(STALE);
        }
        let revision = self.revision.checked_add(1).ok_or(INVALID)?;
        let mut grants = Vec::new();
        let mut records = Vec::new();
        for source in self.sources {
            source.current(vault, &self.scope)?;
            let handle = uuid::Uuid::new_v4().to_string();
            let permissions = source.spec.permissions;
            let (ciphertext, key) = if permissions.replicate {
                let key = random_32()?;
                let aad = record_aad(b, revision, &handle, &source)?;
                let data = source.data(vault, &self.scope)?;
                let ciphertext = record_key(&key)?.seal(&aad, data.as_bytes())?;
                (Some(encode_b64url(&ciphertext)), Some(*key))
            } else {
                (None, None)
            };
            records.push(Record {
                handle: handle.clone(),
                name: permissions.discover.then(|| source.spec.name.clone()),
                ring: source.ring,
                permissions,
                action: source.action().to_owned(),
                target: permissions.discover.then(|| source.spec.target.clone()),
                source: reference_revision(&encode(&source)?),
                ciphertext,
            });
            grants.push(PrivateGrant {
                handle,
                source,
                key,
            });
        }
        let package = Package {
            version: ACCESS_RING_POLICY_VERSION.to_owned(),
            records,
        };
        let aad = encode(&(b, &self.scope, revision, self.valid_until))?;
        let sealed = seal_signed(&b.recipient, KIND_GRANTS, &aad, &package, |m| {
            vault.relay_device_secret()?.sign(m)
        })?;
        if now() >= self.deadline || now() >= self.valid_until {
            return Err(STALE);
        }
        let issued = Issued {
            binding: b.clone(),
            scope: self.scope,
            revision,
            valid_until: self.valid_until,
            package: sealed,
            grants,
            last_sequence: self.sequence,
        };
        // Fence the old keys locally first. A lost reply is resolved with the
        // exact same signed package, never by permitting the previous revision.
        vault.store_device_record(&b.id, &issued)?;
        for grant in &issued.grants {
            audit_device(
                vault,
                &b.id,
                revision,
                "grant",
                Some(grant.source.ring),
                None,
            )?;
        }
        Ok(issued.upload())
    }
}

impl Issued {
    fn upload(&self) -> Value {
        json!({"id":self.binding.id,"device":self.binding.device,"revision":self.revision-1,
            "valid_until":self.valid_until, "package":self.package})
    }
}

impl Owner {
    /// A confirmed cancellation can retire an interrupted first upload.
    /// Never discard a different account's record or a later rotation.
    pub(crate) fn discard_cancelled_grant(
        &self,
        vault: &Vault,
        endpoint: &str,
        id: &str,
    ) -> Result<()> {
        self.local(vault)?;
        if !canonical_uuid_v4(id) {
            return Err(INVALID);
        }
        let Some(issued) = vault.device_record::<Issued>(id)? else {
            return Ok(());
        };
        if issued.binding.id != id
            || issued.binding.owner != *self
            || issued.binding.endpoint != endpoint
            || issued.revision != 1
        {
            return Err(STALE);
        }
        vault.remove_device_record(id)
    }
}

impl Remote {
    pub(crate) fn resume(&self, vault: &Vault, b: &Binding) -> Result<Value> {
        let issued = vault.device_record::<Issued>(&b.id)?.ok_or(STALE)?;
        if issued.binding != *b
            || issued.scope != self.scope(vault, b)?
            || issued.revision != self.revision.checked_add(1).ok_or(INVALID)?
            || !matches!(self.state, State::Approved | State::Pending)
            || self.state == State::Pending && self.deadline <= now()
            || issued.valid_until <= now()
        {
            return Err(STALE);
        }
        for grant in &issued.grants {
            grant.source.current(vault, &issued.scope)?;
        }
        Ok(issued.upload())
    }

    pub(crate) fn inventory(&self, vault: &Vault, b: &Binding) -> Result<Value> {
        let scope = self.scope(vault, b)?;
        let mut view = json!({"id":b.id,"scope":scope,"state":self.state,"revision":self.revision,
            "expires":self.valid_until.unwrap_or(self.deadline)});
        if self.state == State::Approved || self.state == State::Pending {
            let issued = vault.device_record::<Issued>(&b.id)?;
            if let Some(ref s) = issued
                && s.binding == *b
                && s.revision == self.revision
            {
                view["grants"] =
                    Value::Array(s.grants.iter().map(|g| g.source.summary()).collect());
            } else if self.revision > 0 || issued.is_some() {
                view["status"] = json!("reconciliation_required");
            }
        }
        if self.challenge_until.is_some() && self.answer_until.is_none() {
            view["request_sequence"] = json!(self.sequence);
            view["request_expires"] = json!(self.challenge_until);
            if self.challenge.is_none() {
                view["request"] = json!({"status":"owner_claimed"});
            }
        }
        Ok(view)
    }
}

impl Peer {
    pub(super) fn package(&self, row: &Remote) -> Result<Package> {
        self.matches(row)?;
        let until = row.active()?;
        let sealed = row.package.as_deref().ok_or(INVALID)?;
        if self.revision == row.revision && self.package.as_deref() != Some(sealed) {
            return Err(STALE);
        }
        let aad = encode(&(&self.binding, &self.scope, row.revision, until))?;
        let raw = open(
            &self.keys()?.reply_private_key()?,
            KIND_GRANTS,
            &aad,
            sealed,
            MAX_PACKAGE,
        )?;
        let package: Package = verified(&self.binding.owner.signing, KIND_GRANTS, &aad, &raw)?;
        if package.version != ACCESS_RING_POLICY_VERSION
            || package.records.is_empty()
            || package.records.len() > MAX_RECORDS
        {
            return Err(INVALID);
        }
        let mut ids = std::collections::HashSet::new();
        for r in &package.records {
            if !canonical_uuid_v4(&r.handle)
                || !ids.insert(&r.handle)
                || !r.permissions.within(self.scope.permissions)
                || r.name.is_some() != r.permissions.discover
                || r.target.is_some() != r.permissions.discover
                || r.ciphertext.is_some() != r.permissions.replicate
                || r.ring == AccessRing::Critical
                    && (r.permissions.replicate || r.action != "https-get")
                || r.ring != AccessRing::Routine
                    && r.permissions.use_secret
                    && !r.permissions.request
                || !matches!(r.action.as_str(), "https-get" | "browser-fill")
            {
                return Err(INVALID);
            }
        }
        Ok(package)
    }

    pub(crate) fn synchronize(&mut self, vault: &Vault, row: &Remote) -> Result<Value> {
        self.matches(row)?;
        let saved = Peer::load(vault, &self.binding.owner, &self.binding.endpoint)?;
        saved.matches(row)?;
        let mut view = json!({"id":row.id,"state":row.state,"revision":row.revision,
            "scope":self.scope,"expires":row.valid_until.unwrap_or(row.deadline)});
        if row.state == State::Approved {
            vault.ensure_access_ring_policy()?;
            let package = self.package(row)?;
            self.revision = row.revision;
            self.last_sequence = row.sequence;
            self.package = row.package.clone();
            view["grants"] = Value::Array(package.records.iter().map(Record::view).collect());
        } else if row.state == State::Pending && row.deadline > now() {
            view["comparison"] = json!(self.code()?);
        } else {
            self.package = None;
        }
        if saved.package != self.package || saved.last_sequence != self.last_sequence {
            vault.store_device_record(PEER, self)?;
            audit_device(vault, &row.id, row.revision, "sync", None, None)?;
        }
        Ok(view)
    }
}
