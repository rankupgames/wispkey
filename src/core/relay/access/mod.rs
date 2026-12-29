//! Owner-approved, account-bound device access. An authenticated embedding
//! supplies the live session pin. This library does not start a transport.
#[cfg(feature = "experimental-background-sync")]
mod background;
#[cfg(feature = "experimental-background-sync")]
pub(crate) use background::Phase;
#[cfg(feature = "experimental-background-sync")]
pub use background::SyncTicket;
mod policy;
mod replica;
pub use replica::{Packet, Revision};
mod store;
pub use policy::{Capabilities, Plugin, Selection, UsePermit};
mod wire;

use super::{
    RequesterKeys, Result, VerifiedOwner, decode_key32,
    device::{canonical_uuid_v4, random_32},
    encode_b64url, envelope, rejected, valid_identifier,
};
use crate::core::{Vault, VaultError};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use wire::{Answer, Approval, Challenge, FRESH, Inventory, Manage, TTL, digest, id, time};
pub use wire::{Intent, Right, Scope, Signed};

#[cfg(test)]
pub(in crate::core::relay) fn verify_test_replica(
    vault: &Vault,
    r: &Signed,
    api: &str,
    login: &str,
) {
    let bytes = store::read(vault, "replica", &r.fingerprint()).unwrap();
    let data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(data["credentials"].as_array().unwrap().len() == 2);
    assert!(data["credentials"][0]["name"] == "api" && data["credentials"][0]["value"] == api);
    assert!(
        data["credentials"][1]["name"] == "login"
            && data["credentials"][1]["origin"] == "https://api.example"
    );
    let payload: serde_json::Value =
        serde_json::from_str(data["credentials"][1]["value"].as_str().unwrap()).unwrap();
    assert!(payload["password"] == login);
    let auth = &data["auth_data"]["records"][0]["metadata"];
    assert!(
        data["credentials"][0]["auth_id"] == auth["id"]
            && auth["use_until"].is_string()
            && auth["revision"].is_string()
    );
    for row in data["credentials"].as_array().unwrap() {
        assert!(row["access_ring"] == "routine" && row["hosts"][0] == "api.example");
    }
}

fn denied() -> VaultError {
    rejected("device access unavailable")
}
fn require(valid: bool) -> Result<()> {
    if valid { Ok(()) } else { Err(denied()) }
}
fn now() -> i64 {
    Utc::now().timestamp()
}

/// A scope pin must come from the signed-in client and independent owner
/// checkpoint. Replace or close the channel on any account, policy, grant
/// or enrollment change. Old connections can never skip an intermediate event.
pub struct Session {
    pin: Scope,
    authority: tokio::sync::watch::Receiver<Option<Scope>>,
    opened: std::time::Instant,
    issued: i64,
}

impl Session {
    pub fn bind(
        pin: Scope,
        authority: tokio::sync::watch::Receiver<Option<Scope>>,
    ) -> Result<Self> {
        pin.check()?;
        let s = Self {
            pin,
            authority,
            opened: std::time::Instant::now(),
            issued: now(),
        };
        s.current()?;
        Ok(s)
    }

    fn current(&self) -> Result<&Scope> {
        let at = now();
        require(
            at >= self.issued
                && at - self.issued < FRESH
                && self.opened.elapsed().as_secs() < FRESH as u64
                && self.authority.borrow().as_ref() == Some(&self.pin)
                && matches!(self.authority.has_changed(), Ok(false)),
        )?;
        Ok(&self.pin)
    }

    fn owner(&self, vault: &Vault) -> Result<&Scope> {
        let pin = self.current()?;
        require(
            vault
                .relay_device_public()?
                .is_some_and(|v| v.signing_public_key == pin.root),
        )?;
        Ok(pin)
    }

    pub fn propose(&self, vault: &Vault, label: &str, rights: &[Right]) -> Result<Signed> {
        let pin = self.current()?;
        let keys = RequesterKeys::generate()?;
        let at = now();
        let i = Intent {
            scope: pin.clone(),
            id: id(),
            nonce: id(),
            device: id(),
            signing_key: keys.signing_public_key()?,
            recipient_key: keys.reply_public_key()?,
            description: label.to_owned(),
            rights: rights.to_vec(),
            issued_at: at,
            expires_at: at + TTL,
        };
        i.validate(pin, at)?;
        let signed = Signed::peer(&keys, "request", i)?;
        store::transaction(vault, || {
            store::put(
                vault,
                "recipient",
                &signed.fingerprint(),
                &keys.to_secret_bytes(),
                true,
            )?;
            self.current()?;
            Ok(signed)
        })
    }

    pub fn inspect(&self, request: &Signed) -> Result<Intent> {
        request.intent(self.current()?, now())
    }

    pub fn challenge(&self, owner: &Vault, request: &Signed) -> Result<Signed> {
        let pin = self.owner(owner)?;
        let intent = self.inspect(request)?;
        let proof = random_32()?;
        let handle = request.fingerprint();
        let sealed = envelope::seal(
            &intent.recipient_key,
            envelope::KIND_DEVICE_CHALLENGE,
            handle.as_bytes(),
            proof.as_ref(),
            82,
        )?;
        let at = now();
        Signed::owner(
            owner,
            &pin.root,
            "challenge",
            Challenge {
                request: handle,
                commitment: digest(proof.as_ref()),
                sealed,
                issued_at: at,
                expires_at: (at + FRESH).min(intent.expires_at),
            },
            None,
        )
    }

    fn check_challenge(&self, request: &Signed, challenge: &Signed) -> Result<(Intent, Challenge)> {
        let i = self.inspect(request)?;
        let c: Challenge = challenge.verify(&i.scope.root, "challenge")?;
        require(c.request == request.fingerprint() && c.issued_at >= i.issued_at)?;
        time(c.issued_at, c.expires_at, now(), FRESH, i.expires_at)?;
        Ok((i, c))
    }

    fn recipient(&self, vault: &Vault, request: &Signed) -> Result<RequesterKeys> {
        let i = self.inspect(request)?;
        let keys = RequesterKeys::from_secret_bytes(&store::read(
            vault,
            "recipient",
            &request.fingerprint(),
        )?)?;
        require(
            keys.signing_public_key()? == i.signing_key
                && keys.reply_public_key()? == i.recipient_key,
        )?;
        Ok(keys)
    }

    pub fn answer(&self, vault: &Vault, request: &Signed, challenge: &Signed) -> Result<Signed> {
        let (_, c) = self.check_challenge(request, challenge)?;
        store::transaction(vault, || {
            let keys = self.recipient(vault, request)?;
            let proof = envelope::open(
                &keys.reply_private_key()?,
                envelope::KIND_DEVICE_CHALLENGE,
                c.request.as_bytes(),
                &c.sealed,
                82,
            )?;
            require(proof.len() == 32 && digest(&proof) == c.commitment)?;
            Signed::peer(
                &keys,
                "answer",
                Answer {
                    request: c.request,
                    challenge: challenge.fingerprint(),
                    proof: encode_b64url(&proof),
                },
            )
        })
    }

    /// Have the owner inspect the complete request and enter the fingerprint
    /// displayed independently by the enrolling client. No approval Boolean.
    pub fn approve(
        &self,
        owner: &Vault,
        request: &Signed,
        challenge: &Signed,
        answer: &Signed,
        comparison: &str,
        passphrase: &str,
    ) -> Result<Signed> {
        let pin = self.owner(owner)?;
        let (i, c) = self.check_challenge(request, challenge)?;
        let response: Answer = answer.verify(&i.signing_key, "answer")?;
        require(
            c.request == comparison
                && response.request == comparison
                && response.challenge == challenge.fingerprint()
                && digest(&decode_key32(&response.proof)?) == c.commitment,
        )?;
        let answer_digest = answer.fingerprint();
        let confirmed =
            owner.relay_verify_confirmation_for(&c.request, &answer_digest, passphrase.into())?;
        let at = now();
        time(c.issued_at, c.expires_at, at, FRESH, i.expires_at)?;
        let approval = Signed::owner(
            owner,
            &pin.root,
            "approve",
            Approval {
                request: c.request.clone(),
                challenge: response.challenge,
                answer: answer_digest,
                comparison: comparison.into(),
                issued_at: at,
                expires_at: i.expires_at,
            },
            Some(&confirmed),
        )?;
        store::transaction(owner, || {
            self.owner(owner)?;
            confirmed.revalidate(owner)?;
            time(c.issued_at, c.expires_at, now(), FRESH, i.expires_at)?;
            // Keep the grant bound to this exact approval. The row becomes a
            // tombstone on withdrawal, including if a late reply arrives.
            store::put(owner, "consent", &c.request, approval.as_bytes(), true)?;
            Ok(approval)
        })
    }

    /// Resume delivery of an existing approval without extending its lifetime.
    pub fn retry_approval(&self, owner: &Vault, request: &Signed) -> Result<Signed> {
        store::transaction(owner, || {
            self.approved(owner, request)?;
            Signed::from_bytes(&store::read(owner, "consent", &request.fingerprint())?)
        })
    }

    fn approved(&self, owner: &Vault, request: &Signed) -> Result<Intent> {
        let pin = self.owner(owner)?;
        let i = self.inspect(request)?;
        let handle = request.fingerprint();
        let signed = Signed::from_bytes(&store::read(owner, "consent", &handle)?)?;
        let a: Approval = signed.verify(&pin.root, "approve")?;
        require(a.comparison == handle && a.request == handle && a.issued_at >= i.issued_at)?;
        time(a.issued_at, a.expires_at, now(), TTL, i.expires_at)?;
        Ok(i)
    }

    pub fn inventory(&self, owner: &Vault) -> Result<Signed> {
        let pin = self.owner(owner)?;
        let at = now();
        Signed::owner(
            owner,
            &pin.root,
            "inventory",
            Inventory {
                scope: pin,
                nonce: id(),
                issued_at: at,
                expires_at: at + FRESH,
            },
            None,
        )
    }

    pub fn revoke(&self, owner: &Vault, request: &Signed) -> Result<Signed> {
        let pin = self.owner(owner)?;
        self.inspect(request)?;
        let handle = request.fingerprint();
        let at = now();
        let msg = Signed::owner(
            owner,
            &pin.root,
            "manage",
            Manage {
                request: &handle,
                action: "revoke",
                nonce: id(),
                issued_at: at,
                expires_at: at + FRESH,
            },
            None,
        )?;
        store::transaction(owner, || {
            self.owner(owner)?;
            if !store::try_retire(owner, &handle)? {
                store::put(owner, "consent", &handle, b"revoked", true)?;
            }
            Ok(msg)
        })
    }

    pub fn cancel(&self, vault: &Vault, request: &Signed) -> Result<Signed> {
        let handle = request.fingerprint();
        store::transaction(vault, || {
            let keys = self.recipient(vault, request)?;
            let at = now();
            let msg = Signed::peer(
                &keys,
                "manage",
                Manage {
                    request: &handle,
                    action: "cancel",
                    nonce: id(),
                    issued_at: at,
                    expires_at: at + FRESH,
                },
            )?;
            store::forget(vault, "recipient", &handle)?;
            Ok(msg)
        })
    }
}
