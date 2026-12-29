//! Versioned grants are stored under the owner key. The selector has no bearer
//! semantics. Every decision also needs a fresh signature by the bound client.
use super::super::{
    OpenedRelayRequest,
    local::{LocalExecutor, Receipt, StatusCall},
    parse_relay_http_target,
};
use super::*;
use crate::core::{Credential, LIFECYCLE_ACTIVE, access_ring::AccessRing, audit::try_log_event};
use tokio::sync::watch;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub project: String,
    pub partition: String,
    pub credential: String,
    pub target: String,
    pub rights: Vec<Right>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Identity {
    Device(Signed),
    Plugin {
        client: String,
        resource: String,
        signing_key: String,
        expires_at: i64,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    version: u8,
    scope: Scope,
    nonce: String,
    identity: Identity,
    rule: Selection,
    project_id: String,
    partition_id: String,
    credential_id: String,
    revision: String,
    ring: AccessRing,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Operation {
    grant: String,
    right: Right,
    job: Option<String>,
    nonce: String,
    issued_at: i64,
    expires_at: i64,
}

#[derive(Debug, Serialize)]
pub struct Capabilities {
    pub visible: bool,
    pub replication_allowed: bool,
    pub requestable: bool,
    pub use_allowed: bool,
    pub needs_confirmation: bool,
    pub ring: AccessRing,
    pub policy_revision: u64,
    pub expires_at: i64,
}

/// The role-specific signing key and current enrollment come from sealed
/// owner state. The caller cannot choose a second principal in the proof.
impl Grant {
    fn signing_key(&self, s: &Session, owner: &Vault) -> Result<(String, i64)> {
        require(self.version == 1 && &self.scope == s.owner(owner)?)?;
        match &self.identity {
            Identity::Device(request) => {
                let device = s.approved(owner, request)?;
                require(self.rule.rights.iter().all(|r| device.rights.contains(r)))?;
                Ok((device.signing_key, device.expires_at))
            }
            Identity::Plugin {
                client,
                resource,
                signing_key,
                expires_at,
            } => {
                require(
                    valid_identifier(client)
                        && client != &self.scope.client
                        && resource == &self.scope.resource
                        && self
                            .rule
                            .rights
                            .iter()
                            .all(|r| matches!(r, Right::Discover | Right::Request))
                        && *expires_at > now()
                        && signing_key != &self.scope.root
                        && decode_key32(signing_key)? != [0; 32],
                )?;
                Ok((signing_key.clone(), *expires_at))
            }
        }
    }

    fn load(owner: &Vault, handle: &str) -> Result<Self> {
        decode_key32(handle)?;
        let bytes = store::read(owner, "grant", handle)?;
        require(digest(&bytes) == handle)?;
        serde_json::from_slice(&bytes).map_err(|_| denied())
    }

    fn current(&self, s: &Session, owner: &Vault) -> Result<(String, i64)> {
        let identity = self.signing_key(s, owner)?;
        let (credential, project, partition, ring, revision) = inspect(owner, &self.rule)?;
        require(
            self.credential_id == credential.id
                && self.project_id == project
                && self.partition_id == partition
                && self.ring == ring
                && self.revision == revision,
        )?;
        Ok(identity)
    }
}

fn inspect(
    owner: &Vault,
    rule: &Selection,
) -> Result<(Credential, String, String, AccessRing, String)> {
    let target = parse_relay_http_target(&rule.target)?;
    require(
        target.query().is_none()
            && rule.target.len() <= 512
            && (1..=4).contains(&rule.rights.len())
            && rule
                .rights
                .iter()
                .enumerate()
                .all(|(i, r)| !rule.rights[..i].contains(r)),
    )?;
    let host = target.host_str().ok_or_else(denied)?;
    let project = owner.resolve_project_id(&rule.project)?;
    let partition = owner
        .get_partition_in_project(&rule.project, &rule.partition)?
        .id;
    let credential = owner.get_credential_in_project(&rule.project, &rule.credential)?;
    let (ring, revision) =
        if credential.credential_type == crate::core::CredentialType::WebsiteLogin {
            // Login records may be selected for encrypted replication, never
            // supplied as headers. The named-operation check rejects them.
            let revision = serde_json::to_vec(&(
                &credential.updated_at,
                &credential.origin,
                &credential.hosts,
                owner.auth_metadata_for_id(&credential.id)?,
            ))
            .map_err(|_| denied())?;
            (
                owner.transport_access_ring(&credential.id)?,
                digest(&revision),
            )
        } else {
            owner.relay_scope_revision(&project, &credential.id, Utc::now())?
        };
    require(
        credential.partition_id.as_deref() == Some(&partition)
            && credential.lifecycle_state == LIFECYCLE_ACTIVE
            && credential
                .hosts
                .iter()
                .any(|h| h.eq_ignore_ascii_case(host))
            && (!rule.rights.contains(&Right::Replicate) || ring == AccessRing::Routine)
            && (!rule.rights.contains(&Right::Use) || ring != AccessRing::Critical),
    )?;
    let origin = target.origin().ascii_serialization();
    if credential.credential_type == crate::core::CredentialType::WebsiteLogin {
        require(credential.origin == origin && !rule.rights.contains(&Right::Use))?;
    }
    owner.ensure_auth_lifecycle(&credential.id, true, Some(&origin))?;
    Ok((credential, project, partition, ring, revision))
}

pub struct Plugin<'a> {
    pub client: &'a str,
    pub resource: &'a str,
    pub signing_key: &'a str,
    pub expires_at: i64,
}

impl Session {
    pub fn grant_device(
        &self,
        owner: &Vault,
        request: &Signed,
        rule: Selection,
        passphrase: &str,
    ) -> Result<String> {
        self.grant(owner, Identity::Device(request.clone()), rule, passphrase)
    }

    /// Register the reviewed plugin's verification key separately, even when
    /// the account also has authorized devices. No device inherits this grant.
    pub fn grant_plugin(
        &self,
        owner: &Vault,
        plugin: Plugin<'_>,
        rule: Selection,
        passphrase: &str,
    ) -> Result<String> {
        require(plugin.expires_at <= now() + TTL)?;
        self.grant(
            owner,
            Identity::Plugin {
                client: plugin.client.into(),
                resource: plugin.resource.into(),
                signing_key: plugin.signing_key.into(),
                expires_at: plugin.expires_at,
            },
            rule,
            passphrase,
        )
    }

    fn grant(
        &self,
        owner: &Vault,
        identity: Identity,
        rule: Selection,
        passphrase: &str,
    ) -> Result<String> {
        let pin = self.owner(owner)?;
        let (row, project_id, partition_id, ring, revision) =
            inspect(owner, &rule).map_err(|_| denied())?;
        let grant = Grant {
            version: 1,
            scope: pin.clone(),
            nonce: id(),
            identity,
            rule,
            project_id,
            partition_id,
            credential_id: row.id,
            ring,
            revision,
        };
        grant.signing_key(self, owner)?;
        let hash = owner.relay_verify_critical_passphrase(passphrase)?;
        store::transaction(owner, || {
            owner.relay_critical_passphrase_unchanged(&hash)?;
            grant.current(self, owner)?;
            let bytes = serde_json::to_vec(&grant).map_err(|_| denied())?;
            let handle = digest(&bytes);
            store::put(owner, "grant", &handle, &bytes, true)?;
            Ok(handle)
        })
        .map_err(|_| denied())
    }

    pub fn withdraw(&self, owner: &Vault, grant: &str) -> Result<()> {
        store::transaction(owner, || {
            require(&Grant::load(owner, grant)?.scope == self.owner(owner)?)?;
            store::forget(owner, "grant", grant)
        })
    }

    pub fn prove(
        &self,
        vault: &Vault,
        request: &Signed,
        grant: &str,
        right: Right,
        call: Option<&StatusCall>,
    ) -> Result<Signed> {
        let i = self.inspect(request)?;
        require(i.rights.contains(&right) && (right == Right::Use) == call.is_some())?;
        decode_key32(grant)?;
        store::transaction(vault, || {
            let keys = self.recipient(vault, request)?;
            let at = now();
            Signed::peer(
                &keys,
                "operation",
                Operation {
                    grant: grant.into(),
                    right,
                    job: call.map(StatusCall::request_id).transpose()?,
                    nonce: id(),
                    issued_at: at,
                    expires_at: (at + FRESH).min(i.expires_at),
                },
            )
        })
    }

    /// Metadata is returned only for an explicit discovery proof. A grant
    /// selector, device description or account label is never a credential.
    pub fn capabilities(
        &self,
        owner: &Vault,
        handle: &str,
        proof: &Signed,
    ) -> Result<Capabilities> {
        let (grant, expires_at, _) =
            self.verify(owner, handle, proof, Right::Discover, None, None)?;
        let allows = |r| grant.rule.rights.contains(&r);
        Ok(Capabilities {
            visible: true,
            replication_allowed: allows(Right::Replicate),
            requestable: allows(Right::Request),
            use_allowed: allows(Right::Use),
            needs_confirmation: allows(Right::Use) && grant.ring == AccessRing::Restricted,
            ring: grant.ring,
            policy_revision: grant.scope.policy_revision,
            expires_at,
        })
    }

    pub fn check_request(&self, owner: &Vault, handle: &str, proof: &Signed) -> Result<()> {
        self.verify(owner, handle, proof, Right::Request, None, None)
            .map(|_| ())
    }

    pub fn permit_use<'a>(
        &'a self,
        owner: &Vault,
        handle: &str,
        proof: &Signed,
        call: &StatusCall,
        passphrase: Option<&str>,
    ) -> Result<UsePermit<'a>> {
        let (grant, end, hash) =
            self.verify(owner, handle, proof, Right::Use, Some(call), passphrase)?;
        Ok(UsePermit {
            session: self,
            handle: handle.into(),
            id: call.request_id()?,
            end,
            hash,
            grant,
        })
    }

    pub(super) fn selection(
        &self,
        owner: &Vault,
        request: &Signed,
        handles: &[String],
    ) -> Result<Vec<Selection>> {
        require((1..=64).contains(&handles.len()))?;
        let mut rules: Vec<Selection> = Vec::new();
        for handle in handles {
            let g = Grant::load(owner, handle)?;
            g.current(self, owner)?;
            require(
                matches!(&g.identity,Identity::Device(d) if d.as_bytes()==request.as_bytes())
                    && g.rule.rights.contains(&Right::Replicate)
                    && g.ring == AccessRing::Routine
                    && rules.iter().all(|r| {
                        r.project == g.rule.project
                            && r.partition == g.rule.partition
                            && r.credential != g.rule.credential
                    }),
            )?;
            rules.push(g.rule);
        }
        Ok(rules)
    }

    pub(super) fn replication(
        &self,
        owner: &Vault,
        handle: &str,
        proof: &Signed,
        request: &Signed,
    ) -> Result<Selection> {
        let (g, _, _) = self.verify(owner, handle, proof, Right::Replicate, None, None)?;
        require(matches!(&g.identity,Identity::Device(d) if d.as_bytes()==request.as_bytes()))?;
        Ok(g.rule)
    }

    fn verify(
        &self,
        owner: &Vault,
        handle: &str,
        proof: &Signed,
        right: Right,
        call: Option<&StatusCall>,
        passphrase: Option<&str>,
    ) -> Result<(Grant, i64, Option<String>)> {
        let hash = passphrase
            .map(|p| owner.relay_verify_critical_passphrase(p))
            .transpose()?;
        store::transaction(owner, || {
            let mut subject = String::from("unknown");
            let result = (|| {
                let g = Grant::load(owner, handle)?;
                let (key, expires) = g.current(self, owner)?;
                let principal = match &g.identity {
                    Identity::Device(d) => format!("device={}", self.inspect(d)?.device),
                    Identity::Plugin { client, .. } => {
                        format!("plugin={}", digest(client.as_bytes()))
                    }
                };
                subject = format!(
                    "{principal} policy={} ring={}",
                    g.scope.policy_revision,
                    g.ring.as_str()
                );
                let op: Operation = proof.verify(&key, "operation")?;
                let at = now();
                time(op.issued_at, op.expires_at, at, FRESH, expires)?;
                require(
                    op.grant == handle
                        && op.right == right
                        && g.rule.rights.contains(&right)
                        && canonical_uuid_v4(&op.nonce)
                        && op.job == call.map(StatusCall::request_id).transpose()?,
                )?;
                if let Some(call) = call {
                    require(
                        call.scope.credential == g.credential_id
                            && call.scope.tenant == g.scope.account
                            && call.scope.client == g.scope.client
                            && call.scope.target == g.rule.target
                            && call.scope.policy_revision == g.scope.policy_revision
                            && call.scope.ring == g.ring.as_str()
                            && call.expires_at > at
                            && call.expires_at <= expires,
                    )?;
                    owner.ensure_auth_usable(
                        &g.credential_id,
                        true,
                        Some(
                            &parse_relay_http_target(&g.rule.target)?
                                .origin()
                                .ascii_serialization(),
                        ),
                    )?;
                    if g.ring == AccessRing::Restricted {
                        owner.relay_critical_passphrase_unchanged(
                            hash.as_deref().ok_or_else(denied)?,
                        )?;
                    }
                }
                store::consume(owner, &op.nonce, op.expires_at)?;
                self.current()?;
                Ok((
                    g,
                    if call.is_some() {
                        op.expires_at
                    } else {
                        expires
                    },
                    hash,
                ))
            })();
            let event = format!("Device{right:?}");
            try_log_event(
                &owner.db,
                &event,
                None,
                None,
                None,
                Some(&subject),
                None,
                None,
                result.is_err(),
                result
                    .is_err()
                    .then_some("device proof or policy unavailable"),
                None,
            )?;
            Ok(result)
        })?
        .map_err(|_: VaultError| denied())
    }
}

/// A one-use approval. It can only further restrict a named operation whose
/// existing relay pairing and owner decision must still be valid.
pub struct UsePermit<'a> {
    session: &'a Session,
    handle: String,
    id: String,
    end: i64,
    hash: Option<String>,
    grant: Grant,
}

impl UsePermit<'_> {
    pub fn check(
        &self,
        owner: &Vault,
        opened: &OpenedRelayRequest,
        call: &StatusCall,
    ) -> Result<()> {
        let req = opened.request();
        require(
            now() < self.end
                && call.request_id()? == self.id
                && opened.context().account == self.grant.scope.account
                && opened.context().owner_generation == self.grant.scope.epoch
                && req.project == self.grant.rule.project
                && req.credential == self.grant.rule.credential
                && req.target == self.grant.rule.target
                && req.action == "http.get",
        )?;
        Grant::load(owner, &self.handle)?.current(self.session, owner)?;
        if let Some(hash) = &self.hash {
            owner.relay_critical_passphrase_unchanged(hash)?;
        }
        Ok(())
    }

    pub async fn execute(
        self,
        executor: &LocalExecutor<'_>,
        owner: &Vault,
        opened: &OpenedRelayRequest,
        call: &StatusCall,
        authority: watch::Receiver<Option<StatusCall>>,
    ) -> Result<Receipt> {
        executor
            .execute_guarded(owner, opened, call, authority, || {
                self.check(owner, opened, call)
            })
            .await
    }
}
