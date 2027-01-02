//! A signing key is explicitly tagged and never returned through the signing API.
use super::{
    CredentialType, LIFECYCLE_ACTIVE, Result, Vault, VaultError, operation_grants,
    relay::VerifiedOwner,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::Utc;
use p256::{
    ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner},
    pkcs8::{DecodePrivateKey, EncodePublicKey},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub(crate) const DENIED: VaultError =
    VaultError::AuthRejected("signing unavailable or request changed");
pub(crate) const PATH: &str = "/api/operations/sign";
pub(crate) const HOST: &str = "sign.wispkey.invalid";
pub(crate) const MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub instance: String,
    pub project: String,
    pub credential: String,
    pub bytes: u64,
    pub sha256: [u8; 32],
}

#[derive(Serialize, PartialEq)]
pub(crate) struct Binding {
    pub runner: String,
    pub key_id: String,
    revision: String,
    ring: super::access_ring::AccessRing,
    #[serde(skip)]
    enrollment: super::relay::ApprovalEnrollment,
    rotation: chrono::DateTime<Utc>,
    policies: String,
    #[cfg(target_os = "macos")]
    touch: Option<String>,
}

impl Request {
    pub fn binding(&self, vault: &Vault) -> Result<Binding> {
        let caller = vault.get_instance(&self.instance)?;
        let key = vault.get_credential_in_project(&self.project, &self.credential)?;
        if self.bytes == 0
            || self.bytes > MAX_BYTES
            || caller.id != self.instance
            || caller.session_only
            || !vault.credential_in_scope(&caller.id, &key.id)?
            || key.credential_type != CredentialType::ApiKey
            || key.lifecycle_state != LIFECYCLE_ACTIVE
            || !key.tags.iter().any(|tag| tag == "signing")
            || !key.hosts.is_empty()
        {
            return Err(DENIED);
        }
        vault.ensure_auth_lifecycle(&key.id, true, Some("https://sign.wispkey.invalid"))?;
        let revision = operation_grants::credential_revision_at(
            vault.db(),
            &vault.resolve_project_id(&self.project)?,
            &key.id,
            Utc::now(),
        )
        .map_err(|_| DENIED)?;
        let config = crate::policy::load_policies_from_disk();
        let policies = serde_json::to_vec(&config).map_err(|_| DENIED)?;
        if !self.allowed(&crate::policy::PolicyEngine::from_config(config)) {
            return Err(DENIED);
        }
        Ok(Binding {
            enrollment: vault.approval_enrollment()?,
            runner: caller.name,
            key_id: key.id.clone(),
            revision,
            ring: vault.transport_access_ring(&key.id)?,
            rotation: caller.secret_rotated_at,
            policies: STANDARD.encode(ring::digest::digest(&ring::digest::SHA256, &policies)),
            #[cfg(target_os = "macos")]
            touch: super::touch_id::enrolled()
                .then(super::touch_id::approval_envelope)
                .transpose()?,
        })
    }

    pub fn allowed(&self, policy: &crate::policy::PolicyEngine) -> bool {
        policy
            .evaluate(
                &self.credential,
                Some(&format!("instance:{}", self.instance)),
                HOST,
                PATH,
                "POST",
            )
            .is_none()
    }
    pub fn audit(&self, vault: &Vault, id: &str, event: &str, denied: bool) -> Result<()> {
        super::audit::try_log_event(
            vault.db(),
            event,
            Some(&self.credential),
            None,
            Some(HOST),
            Some(PATH),
            Some("POST"),
            None,
            denied,
            Some(&format!(
                "request={id} instance={} bytes={} sha256={}",
                self.instance,
                self.bytes,
                STANDARD.encode(self.sha256)
            )),
            Some(&self.project),
        )?;
        Ok(())
    }

    pub fn sign(&self, vault: &Vault, bound: &Binding, owner: VerifiedOwner) -> Result<Value> {
        owner.revalidate(vault)?;
        if &self.binding(vault)? != bound {
            return Err(DENIED);
        }
        let pem = Zeroizing::new(vault.decrypt_credential_for_use(
            &self.project,
            &self.credential,
            false,
            false,
        )?);
        let key = SigningKey::from_pkcs8_pem(&pem).map_err(|_| DENIED)?;
        let signature: Signature = key.sign_prehash(&self.sha256).map_err(|_| DENIED)?;
        let public = key
            .verifying_key()
            .to_public_key_der()
            .map_err(|_| DENIED)?;
        Ok(
            json!({"algorithm":"ECDSA-P256-SHA256","signature_der":STANDARD.encode(signature.to_der().as_bytes()),
      "public_key_spki":STANDARD.encode(public.as_bytes()),"sha256":STANDARD.encode(self.sha256),"key_id":bound.key_id}),
        )
    }
}
