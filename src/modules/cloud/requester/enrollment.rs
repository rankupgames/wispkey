//! Headless requester enrollment through the existing owner pairing approval.
//! Invites admit one pairing intent. Device keys stay on the requester.

use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use super::flow::PairCheckpoint;
use super::{
    RequesterError, RequesterFlow, RequesterOutcome, RequesterReceipt, RequesterSigner, store_error,
};
use crate::cloud::CloudResult;
use crate::cloud::oauth::ConfigLock;
use crate::cloud::oauth::relay::relay_api_url;
use crate::cloud::relay::{Owner, RelayClient, VaultOwnerSigner};
use crate::core::Vault;
use crate::core::relay::{RequesterKeys, valid_text};
use crate::secure_files;

const MAX_PRIVATE_BYTES: u64 = 4096;
const PAIR_LIFETIME: Duration = Duration::from_secs(270);

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnrollmentOwner {
    generation: u64,
    signing_key: [u8; 32],
    encryption_key: [u8; 32],
}

impl EnrollmentOwner {
    /// The owner identity from pairing. Cloud cannot change it.
    pub(super) fn pinned(&self) -> (u64, &[u8; 32]) {
        (self.generation, &self.signing_key)
    }

    pub(crate) fn matches(&self, owner: &Owner) -> bool {
        self.generation == owner.generation
            && self.signing_key == owner.signing_public_key
            && self.encryption_key == owner.encryption_public_key
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    fn same_scope(&self, other: &Self) -> bool {
        self.api_origin == other.api_origin
            && self.account == other.account
            && self.owner == other.owner
            && self.project == other.project
    }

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
    let signer = saved.signer()?;
    Ok(Some((saved.invite.clone(), signer)))
}

impl SavedEnrollment {
    fn signer(&self) -> CloudResult<RequesterSigner> {
        let secret = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(&self.device_secret)
                .map_err(|_| store_error("relay_enrollment_key_invalid"))?,
        );
        let keys = RequesterKeys::from_secret_bytes(&secret)
            .map_err(|_| store_error("relay_enrollment_key_invalid"))?;
        RequesterSigner::from_keys(keys).map_err(|_| store_error("relay_enrollment_key_invalid"))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingEnrollment {
    device: SavedEnrollment,
    attempt: PairCheckpoint,
}

fn pending_path() -> PathBuf {
    Vault::vault_dir().join("cloud-relay-enrollment-pending.json")
}

fn load_pending() -> CloudResult<Option<PendingEnrollment>> {
    let path = pending_path();
    if !super::reject_link(&path)? {
        return Ok(None);
    }
    let raw = Zeroizing::new(
        secure_files::read_private_string(&path, 16384)
            .map_err(|_| store_error("relay_enrollment_store_unreadable"))?,
    );
    let pending: PendingEnrollment =
        serde_json::from_str(&raw).map_err(|_| store_error("relay_enrollment_invalid"))?;
    pending.device.invite.validate()?;
    Ok(Some(pending))
}

fn persist(path: &Path, value: &impl Serialize) -> CloudResult<()> {
    super::reject_link(path)?;
    let bytes = Zeroizing::new(
        serde_json::to_vec(value).map_err(|_| store_error("relay_enrollment_store_failed"))?,
    );
    secure_files::replace_private(path, &bytes)
        .map_err(|_| store_error("relay_enrollment_store_failed"))
}

pub(super) fn begin_interactive_pairing() -> CloudResult<impl Drop> {
    let guard = ConfigLock::pairing()?;
    if load_saved()?.is_some() || load_pending()?.is_some() {
        return Err(store_error("relay_enrollment_already_started"));
    }
    Ok(guard)
}

/// Expose only the comparison code of a confirmed, unexpired submission.
/// The pending key never authorizes a relay operation.
pub(crate) fn pending_device_code() -> CloudResult<Option<String>> {
    let Some(pending) = load_pending()? else {
        return Ok(None);
    };
    let attempt = pending.attempt;
    if attempt.server_id.is_none()
        || attempt.expires_at_ms <= crate::cloud::relay::now_ms()
        || load_saved()?.is_some_and(|saved| saved.invite == pending.device.invite)
    {
        return Ok(None);
    }
    let code = attempt.comparison_code;
    if code.len() != 16
        || !code
            .bytes()
            .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit())
    {
        return Err(store_error("relay_enrollment_invalid"));
    }
    Ok(Some(code))
}

pub(crate) fn enrollment_summary() -> CloudResult<Option<String>> {
    Ok(load_saved()?.map(|saved| saved.invite.project.clone()))
}

pub(crate) fn enrolled_account() -> CloudResult<Option<String>> {
    Ok(load_saved()?.map(|saved| saved.invite.account.clone()))
}

fn invite_device_name(output: &Path) -> Option<&str> {
    output.file_stem()?.to_str()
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
    let device_name = invite_device_name(output);
    let response = client
        .invite_requester(id, owner.generation, project, device_name, &signer)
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

/// Serialize the entire approval, including the final save. A pending request
/// is never used as an active grant, even if the process stops during a write.
pub(crate) async fn enroll_requester(
    invite_file: &Path,
    label: &str,
    renew: bool,
) -> CloudResult<()> {
    let _lock = ConfigLock::pairing()?;
    let invite = read_invite(invite_file)?;
    if !valid_text(label, 128) {
        return Err(store_error("relay_enrollment_label_invalid"));
    }
    let saved = load_saved()?;
    let pending = load_pending()?;
    // The previous run installed this grant but stopped before removing its checkpoint.
    if let (Some(active), Some(checkpoint)) = (&saved, &pending)
        && active.invite == invite
        && checkpoint.device.invite == invite
        && checkpoint.device.device_secret == active.device_secret
        && checkpoint.attempt.label == label
        && checkpoint.attempt.expires_at_ms != 0
        && checkpoint
            .attempt
            .server_id
            .as_deref()
            .is_some_and(|id| Uuid::parse_str(id).is_ok())
    {
        active.signer()?;
        remove_private(&pending_path())?;
        return Ok(());
    }
    let (device, attempt) = enrollment_attempt(invite, renew, saved, pending)?;
    let flow = RequesterFlow::for_enrollment(&device.invite, device.signer()?);
    let (receipt, attempt) = flow
        .prepare_pairing(&device.invite.project, label, PAIR_LIFETIME, attempt)
        .await
        .map_err(|error| store_error(&error.to_string()))?;
    let mut pending = PendingEnrollment { device, attempt };
    persist(&pending_path(), &pending)?;
    let submission = flow.submit_enrollment(receipt, &pending.attempt).await;
    let receipt = record_submission(&mut pending, submission)?;
    if let Some(code) = receipt.comparison_code() {
        eprintln!("Match device code {code} and approve enrollment in the owner tray.");
    }
    let result = flow
        .wait(&receipt, Duration::from_secs(2))
        .await
        .map_err(|error| store_error(&error.to_string()))?;
    finish_enrollment(&mut pending, result.outcome())
}

fn record_submission(
    pending: &mut PendingEnrollment,
    submission: Result<RequesterReceipt, RequesterError>,
) -> CloudResult<RequesterReceipt> {
    // Cloud checks for an exact replay before reporting the device limit. A
    // limit refusal therefore leaves the invite unused. Uncertain writes must
    // retain the original sealed request for reconciliation.
    if matches!(submission, Err(RequesterError::MachineLimitReached)) {
        retire_attempt(pending)?;
    }
    let receipt = submission.map_err(|error| store_error(&error.to_string()))?;
    pending.attempt.server_id = receipt.server_id().map(|id| id.to_string());
    persist(&pending_path(), pending)?;
    Ok(receipt)
}

fn retire_attempt(pending: &mut PendingEnrollment) -> CloudResult<()> {
    // Keep the device key for the next attempt, including a first enrollment.
    pending.attempt.expires_at_ms = 0;
    persist(&pending_path(), pending)
}

fn finish_enrollment(
    pending: &mut PendingEnrollment,
    outcome: RequesterOutcome,
) -> CloudResult<()> {
    match outcome {
        RequesterOutcome::Released => persist(&saved_path(), &pending.device)?,
        RequesterOutcome::Expired => {
            retire_attempt(pending)?;
            return Err(store_error(
                "Pairing expired. Request a new invite and enroll with --renew.",
            ));
        }
        RequesterOutcome::Denied | RequesterOutcome::Cancelled => {}
        RequesterOutcome::Failed | RequesterOutcome::OutcomeUnknown => {
            return Err(store_error("relay_enrollment_not_approved"));
        }
    }
    remove_private(&pending_path())?;
    match outcome {
        RequesterOutcome::Released => Ok(()),
        RequesterOutcome::Cancelled => Err(store_error(
            "Pairing was cancelled. Request a new invite to try again.",
        )),
        _ => Err(store_error("relay_enrollment_not_approved")),
    }
}

fn enrollment_attempt(
    invite: EnrollmentInvite,
    renew: bool,
    mut device: Option<SavedEnrollment>,
    pending: Option<PendingEnrollment>,
) -> CloudResult<(SavedEnrollment, Option<PairCheckpoint>)> {
    let now = crate::cloud::relay::now_ms();
    if let Some(active) = &device {
        if active.invite == invite || !renew {
            return Err(store_error("relay_enrollment_already_saved"));
        }
        if !active.invite.same_scope(&invite) {
            return Err(store_error("relay_enrollment_scope_changed"));
        }
    }
    if let Some(pending) = pending {
        if device
            .as_ref()
            .is_some_and(|active| active.device_secret != pending.device.device_secret)
        {
            return Err(store_error("relay_enrollment_key_changed"));
        }
        if pending.device.invite == invite {
            if pending.attempt.expires_at_ms == 0 {
                // A refused create has no request ID. Unlike an expired
                // submission, it has not consumed the invite.
                if pending.attempt.server_id.is_none() && invite.expires_at_ms > now {
                    return Ok((pending.device, None));
                }
                return Err(store_error("relay_enrollment_invite_expired"));
            }
            return Ok((pending.device, Some(pending.attempt)));
        }
        let committed = device
            .as_ref()
            .is_some_and(|active| active.invite == pending.device.invite);
        if !renew || (!committed && pending.attempt.expires_at_ms > now) {
            return Err(store_error("relay_enrollment_pending"));
        }
        device = Some(pending.device);
    }
    if invite.expires_at_ms <= now {
        return Err(store_error("relay_enrollment_invite_expired"));
    }
    if let Some(mut device) = device {
        if !device.invite.same_scope(&invite) {
            return Err(store_error("relay_enrollment_scope_changed"));
        }
        device.invite = invite;
        return Ok((device, None));
    }
    if renew {
        return Err(store_error("relay_enrollment_missing"));
    }
    let keys =
        RequesterKeys::generate().map_err(|_| store_error("relay_enrollment_key_unavailable"))?;
    Ok((
        SavedEnrollment {
            invite,
            device_secret: URL_SAFE_NO_PAD.encode(keys.to_secret_bytes().as_slice()),
        },
        None,
    ))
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
    let _lock = ConfigLock::pairing()?;
    let pending = remove_private(&pending_path())?;
    Ok(remove_private(&saved_path())? || pending)
}

fn remove_private(path: &Path) -> CloudResult<bool> {
    if !super::reject_link(path)? {
        return Ok(false);
    }
    std::fs::remove_file(path).map_err(|_| store_error("relay_enrollment_store_failed"))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::relay::{RelaySigner, now_ms};

    #[test]
    fn invite_name_excludes_the_directory_and_final_extension() {
        assert_eq!(
            invite_device_name(Path::new("private/a/build.linux.invite")),
            Some("build.linux")
        );
        assert_eq!(
            invite_device_name(Path::new("private/build-linux")),
            Some("build-linux")
        );
        assert_eq!(invite_device_name(Path::new("..")), None);
    }

    #[tokio::test]
    async fn one_identity_per_profile_survives_renewal_and_concurrent_starts() {
        const CHILD: &str = "WISPKEY_ENROLLMENT_FIXTURE";
        if std::env::var_os(CHILD).is_none() {
            let dir = tempfile::tempdir().unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("one_identity_per_profile_survives_renewal_and_concurrent_starts")
                .env(CHILD, "1")
                .env("WISPKEY_VAULT_PATH", dir.path())
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        let guard = ConfigLock::pairing().unwrap();
        assert!(ConfigLock::pairing().is_err());
        assert!(clear_enrollment().is_err());
        assert!(ConfigLock::acquire().is_ok());
        let invite = EnrollmentInvite {
            version: 1,
            id: Uuid::new_v4().to_string(),
            api_origin: relay_api_url().unwrap(),
            account: "user_synthetic".into(),
            project: "default".into(),
            owner: EnrollmentOwner {
                generation: 1,
                signing_key: [1; 32],
                encryption_key: [2; 32],
            },
            expires_at_ms: now_ms() + 600_000,
        };
        let attempt_for =
            |invite, renew| enrollment_attempt(invite, renew, load_saved()?, load_pending()?);
        assert!(attempt_for(invite.clone(), true).is_err());
        let (first, _) = attempt_for(invite.clone(), false).unwrap();
        let key = first.signer().unwrap().public_key();
        let attempt = serde_json::from_value(serde_json::json!({
            "client_request_id": Uuid::new_v4().to_string(), "expires_at_ms": now_ms()+60_000,
            "sealed":"synthetic", "label":"office", "server_id":null,
            "comparison_code":"ABCD2345EFGH6789"
        }))
        .unwrap();
        persist(
            &pending_path(),
            &PendingEnrollment {
                device: first,
                attempt,
            },
        )
        .unwrap();
        assert!(load_enrollment().unwrap().is_none());
        assert!(pending_device_code().unwrap().is_none());
        let mut confirmed = load_pending().unwrap().unwrap();
        let mut fresh = invite.clone();
        fresh.id = Uuid::new_v4().to_string();
        let original = std::fs::read(pending_path()).unwrap();
        let uncertain = RequesterError::Transport(crate::cloud::relay::RelayError::Unconfirmed);
        assert!(record_submission(&mut confirmed, Err(uncertain)).is_err());
        assert!(std::fs::read(pending_path()).unwrap() == original);
        assert!(attempt_for(fresh.clone(), true).is_err());

        let mut refused = load_pending().unwrap().unwrap();
        let limit = Err(RequesterError::MachineLimitReached);
        let error = record_submission(&mut refused, limit).err().unwrap();
        assert!(error.to_string().contains("device limit"));
        let (same, attempt) = attempt_for(invite.clone(), false).unwrap();
        assert!(attempt.is_none());
        assert_eq!(same.signer().unwrap().public_key(), key);
        let (replacement, attempt) = attempt_for(fresh.clone(), true).unwrap();
        assert!(attempt.is_none());
        assert_eq!(replacement.signer().unwrap().public_key(), key);
        assert!(load_saved().unwrap().is_none());

        confirmed.attempt.server_id = Some(Uuid::new_v4().to_string());
        persist(&pending_path(), &confirmed).unwrap();
        assert_eq!(
            pending_device_code().unwrap().as_deref(),
            Some("ABCD2345EFGH6789")
        );
        assert!(attempt_for(fresh.clone(), false).is_err());
        assert!(attempt_for(fresh.clone(), true).is_err());
        drop(guard);
        assert!(begin_interactive_pairing().is_err());
        let (retry, attempt) = attempt_for(invite.clone(), false).unwrap();
        assert!(attempt.is_some());
        assert_eq!(retry.signer().unwrap().public_key(), key);
        assert!(finish_enrollment(&mut confirmed, RequesterOutcome::Expired).is_err());
        assert!(load_enrollment().unwrap().is_none());
        assert!(pending_device_code().unwrap().is_none());
        assert!(attempt_for(invite.clone(), false).is_err());
        assert!(attempt_for(fresh.clone(), false).is_err());
        let mut other = fresh.clone();
        other.project = "other".into();
        assert!(attempt_for(other, true).is_err());
        let (retry, attempt) = attempt_for(fresh.clone(), true).unwrap();
        assert_eq!(retry.signer().unwrap().public_key(), key);
        assert!(attempt.is_none());
        let invite = fresh.clone();
        fresh.id = Uuid::new_v4().to_string();
        confirmed.device.invite = invite.clone();
        confirmed.attempt.expires_at_ms = now_ms() + 60_000;
        persist(&pending_path(), &confirmed).unwrap();
        persist(&saved_path(), &retry).unwrap();
        assert!(pending_device_code().unwrap().is_none());
        // Simulate interruption after the approved grant was saved but before cleanup.
        let path = Vault::vault_dir().join("office.invite");
        persist(&path, &invite).unwrap();
        assert!(enroll_requester(&path, "another", true).await.is_err());
        let mut other = load_pending().unwrap().unwrap();
        let mut unconfirmed = load_pending().unwrap().unwrap();
        let keys = RequesterKeys::generate().unwrap();
        other.device.device_secret = URL_SAFE_NO_PAD.encode(keys.to_secret_bytes().as_slice());
        persist(&pending_path(), &other).unwrap();
        assert!(enroll_requester(&path, "office", true).await.is_err());
        assert!(load_pending().unwrap().is_some());
        unconfirmed.attempt.server_id = None;
        persist(&pending_path(), &unconfirmed).unwrap();
        assert!(enroll_requester(&path, "office", true).await.is_err());
        assert!(load_pending().unwrap().is_some());
        persist(&pending_path(), &confirmed).unwrap();
        enroll_requester(&path, "office", true).await.unwrap();
        assert!(load_pending().unwrap().is_none());
        let refused_projects = crate::cloud::set_machine_reports(true, true).unwrap_err();
        assert!(refused_projects.to_string().contains("paired device"));
        assert_eq!(load_enrollment().unwrap().unwrap().1.public_key(), key);
        assert!(enroll_requester(&path, "office", true).await.is_err());
        assert!(attempt_for(invite, false).is_err());
        assert!(attempt_for(fresh.clone(), false).is_err());
        let (renewal, attempt) = attempt_for(fresh.clone(), true).unwrap();
        assert!(attempt.is_none());
        assert_eq!(renewal.signer().unwrap().public_key(), key);
        confirmed.device.invite = fresh.clone();
        refused.device.invite = fresh.clone();
        refused.attempt.expires_at_ms = now_ms() + 60_000;
        persist(&pending_path(), &refused).unwrap();
        assert!(record_submission(&mut refused, Err(RequesterError::MachineLimitReached)).is_err());
        assert_eq!(load_saved().unwrap().unwrap().invite.id, retry.invite.id);
        assert_eq!(load_enrollment().unwrap().unwrap().1.public_key(), key);
        let mut next = fresh.clone();
        next.id = Uuid::new_v4().to_string();
        assert!(attempt_for(next, true).is_ok());
        persist(&pending_path(), &confirmed).unwrap();
        let failed = finish_enrollment(&mut confirmed, RequesterOutcome::OutcomeUnknown);
        assert!(failed.is_err());
        assert!(load_pending().unwrap().is_some());
        let cancelled = finish_enrollment(&mut confirmed, RequesterOutcome::Cancelled).unwrap_err();
        assert!(cancelled.to_string().contains("cancelled"));
        assert!(load_pending().unwrap().is_none());
        assert_eq!(load_saved().unwrap().unwrap().invite.id, retry.invite.id);
        assert_eq!(load_enrollment().unwrap().unwrap().1.public_key(), key);
        fresh.project = "other".into();
        assert!(attempt_for(fresh.clone(), true).is_err());
        fresh.project = "default".into();
        fresh.owner.generation += 1;
        assert!(attempt_for(fresh, true).is_err());
        assert!(clear_enrollment().unwrap());
        assert!(begin_interactive_pairing().is_ok());
    }
}
