//! Headless requester enrollment through the existing owner pairing approval.
//! Invites admit one pairing intent. Device keys stay on the requester.

use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use super::{RequesterFlow, RequesterOutcome, RequesterSigner, store_error};
use crate::cloud::CloudResult;
use crate::cloud::oauth::relay::relay_api_url;
use crate::cloud::relay::{Owner, RelayClient, VaultOwnerSigner};
use crate::core::Vault;
use crate::core::relay::{RequesterKeys, valid_text};
use crate::secure_files;

const MAX_PRIVATE_BYTES: u64 = 4096;
const PAIR_LIFETIME: Duration = Duration::from_secs(270);

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnrollmentOwner {
    generation: u64,
    signing_key: [u8; 32],
    encryption_key: [u8; 32],
}

impl EnrollmentOwner {
    pub(crate) fn matches(&self, owner: &Owner) -> bool {
        self.generation == owner.generation
            && self.signing_key == owner.signing_public_key
            && self.encryption_key == owner.encryption_public_key
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnrollmentInvite {
    version: u8,
    pub(crate) id: String,
    pub(crate) api_origin: String,
    pub(crate) account: String,
    pub(crate) owner: EnrollmentOwner,
    pub(super) project: String,
    expires_at_ms: u64,
}

impl EnrollmentInvite {
    fn validate(&self) -> CloudResult<()> {
        let origin = url::Url::parse(&self.api_origin).ok();
        if self.version != 1
            || !Uuid::parse_str(&self.id)
                .is_ok_and(|id| id.get_version_num() == 4 && id.to_string() == self.id)
            || self.api_origin != relay_api_url()?
            || !origin.is_some_and(|url| {
                url.scheme() == "https" && url.origin().ascii_serialization() == self.api_origin
            })
            || !crate::cloud::oauth::valid_account_id(&self.account)
            || !valid_text(&self.project, 128)
            || self.owner.generation == 0
        {
            return Err(store_error("relay_enrollment_invalid"));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedEnrollment {
    invite: EnrollmentInvite,
    device_secret: String,
}

impl Drop for SavedEnrollment {
    fn drop(&mut self) {
        self.device_secret.zeroize();
    }
}

fn saved_path() -> PathBuf {
    Vault::vault_dir().join("cloud-relay-enrollment.json")
}

fn load_saved() -> CloudResult<Option<SavedEnrollment>> {
    let path = saved_path();
    if !super::reject_link(&path)? {
        return Ok(None);
    }
    let raw = Zeroizing::new(
        secure_files::read_private_string(&path, MAX_PRIVATE_BYTES)
            .map_err(|_| store_error("relay_enrollment_store_unreadable"))?,
    );
    let saved: SavedEnrollment =
        serde_json::from_str(&raw).map_err(|_| store_error("relay_enrollment_invalid"))?;
    saved.invite.validate()?;
    Ok(Some(saved))
}

pub(super) fn load_enrollment() -> CloudResult<Option<(EnrollmentInvite, RequesterSigner)>> {
    let Some(saved) = load_saved()? else {
        return Ok(None);
    };
    let secret = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(&saved.device_secret)
            .map_err(|_| store_error("relay_enrollment_key_invalid"))?,
    );
    let keys = RequesterKeys::from_secret_bytes(&secret)
        .map_err(|_| store_error("relay_enrollment_key_invalid"))?;
    let signer = RequesterSigner::from_keys(keys)
        .map_err(|_| store_error("relay_enrollment_key_invalid"))?;
    // Keep the private key in the signer and drop the serialized copy.
    Ok(Some((saved.invite.clone(), signer)))
}

pub(crate) fn enrollment_summary() -> CloudResult<Option<String>> {
    Ok(load_saved()?.map(|saved| saved.invite.project.clone()))
}

pub(crate) async fn create_enrollment_invite(project: &str, output: &Path) -> CloudResult<u64> {
    if !valid_text(project, 128) || super::reject_link(output)? {
        return Err(store_error(
            "relay_enrollment_invite_output_or_project_invalid",
        ));
    }
    let vault = Vault::open_with_session().map_err(|_| store_error("relay_owner_locked"))?;
    vault
        .resolve_project_id(project)
        .map_err(|_| store_error("relay_project_unavailable"))?;
    let client = RelayClient::load()?;
    let signer = VaultOwnerSigner::load().map_err(|_| store_error("relay_owner_unavailable"))?;
    let lookup = client
        .owner()
        .await
        .map_err(|error| store_error(&error.to_string()))?;
    let owner = lookup
        .owner
        .filter(|owner| {
            owner.device_id == signer.device_id
                && owner.signing_public_key == signer.signing_public_key
                && owner.encryption_public_key == signer.encryption_public_key
        })
        .ok_or_else(|| store_error("relay_owner_unavailable"))?;
    let owner = EnrollmentOwner {
        generation: owner.generation,
        signing_key: owner.signing_public_key,
        encryption_key: owner.encryption_public_key,
    };
    let id = Uuid::new_v4();
    let response = client
        .invite_requester(id, owner.generation, project, &signer)
        .await
        .map_err(|error| store_error(&error.to_string()))?;
    let invite = EnrollmentInvite {
        version: 1,
        id: response.id,
        api_origin: client.origin().to_owned(),
        account: lookup.account,
        owner,
        project: response.project,
        expires_at_ms: response.expires_at,
    };
    invite.validate()?;
    let bytes = Zeroizing::new(
        serde_json::to_vec(&invite).map_err(|_| store_error("relay_enrollment_invite_invalid"))?,
    );
    if !secure_files::publish_private(output, &bytes)
        .map_err(|_| store_error("relay_enrollment_invite_write_failed"))?
    {
        return Err(store_error("relay_enrollment_invite_output_exists"));
    }
    Ok(invite.expires_at_ms)
}

pub(crate) async fn enroll_requester(invite_file: &Path, label: &str) -> CloudResult<()> {
    if load_saved()?.is_some() {
        return Err(store_error("relay_enrollment_already_saved"));
    }
    let invite = read_invite(invite_file)?;
    if !valid_text(label, 128) {
        return Err(store_error("relay_enrollment_label_invalid"));
    }
    if invite.expires_at_ms <= crate::cloud::relay::now_ms() {
        return Err(store_error("relay_enrollment_invite_expired"));
    }
    let keys =
        RequesterKeys::generate().map_err(|_| store_error("relay_enrollment_key_unavailable"))?;
    let device_secret = Zeroizing::new(URL_SAFE_NO_PAD.encode(keys.to_secret_bytes().as_slice()));
    let signer = RequesterSigner::from_keys(keys)
        .map_err(|_| store_error("relay_enrollment_key_invalid"))?;
    let flow = RequesterFlow::for_enrollment(&invite, signer);
    let receipt = flow
        .submit_pairing(&invite.project, label, PAIR_LIFETIME)
        .await
        .map_err(|error| store_error(&error.to_string()))?;
    if let Some(code) = receipt.comparison_code() {
        eprintln!("Match device code {code} and approve enrollment in the Mac owner tray.");
    }
    let result = flow
        .wait(&receipt, Duration::from_secs(2))
        .await
        .map_err(|error| store_error(&error.to_string()))?;
    if result.outcome() != RequesterOutcome::Released {
        return Err(store_error("relay_enrollment_not_approved"));
    }
    let path = saved_path();
    super::reject_link(&path)?;
    let saved = SavedEnrollment {
        invite,
        device_secret: device_secret.to_string(),
    };
    let bytes = Zeroizing::new(
        serde_json::to_vec(&saved).map_err(|_| store_error("relay_enrollment_store_failed"))?,
    );
    secure_files::ensure_private_directory(&Vault::vault_dir())
        .map_err(|_| store_error("relay_enrollment_store_failed"))?;
    if !secure_files::publish_private(&path, &bytes)
        .map_err(|_| store_error("relay_enrollment_store_failed"))?
    {
        return Err(store_error("relay_enrollment_already_saved"));
    }
    Ok(())
}

fn read_invite(path: &Path) -> CloudResult<EnrollmentInvite> {
    let raw = Zeroizing::new(
        secure_files::read_private_string(path, MAX_PRIVATE_BYTES)
            .map_err(|_| store_error("relay_enrollment_invite_unreadable"))?,
    );
    let invite: EnrollmentInvite =
        serde_json::from_str(&raw).map_err(|_| store_error("relay_enrollment_invite_invalid"))?;
    invite.validate()?;
    Ok(invite)
}

pub(crate) async fn revoke_enrollment(invite_file: &Path) -> CloudResult<()> {
    let invite = read_invite(invite_file)?;
    let client = RelayClient::load()?;
    let signer = VaultOwnerSigner::load().map_err(|_| store_error("relay_owner_unavailable"))?;
    let lookup = client
        .owner()
        .await
        .map_err(|error| store_error(&error.to_string()))?;
    if lookup.account != invite.account
        || lookup
            .owner
            .as_ref()
            .is_none_or(|owner| !invite.owner.matches(owner))
    {
        return Err(store_error("relay_enrollment_owner_changed"));
    }
    client
        .revoke_enrollment(&invite.id, &signer)
        .await
        .map_err(|error| store_error(&error.to_string()))
}

pub(crate) fn clear_enrollment() -> CloudResult<bool> {
    let path = saved_path();
    if !super::reject_link(&path)? {
        return Ok(false);
    }
    std::fs::remove_file(path).map_err(|_| store_error("relay_enrollment_store_failed"))?;
    Ok(true)
}
