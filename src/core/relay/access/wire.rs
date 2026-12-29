//! Version 1 device messages. Sign the original bytes. Parsing and then
//! re-encoding also rejects duplicate keys, trailing bytes and alternate forms.
use super::*;
use serde::de::DeserializeOwned;

pub(super) const TTL: i64 = 300;
pub(super) const FRESH: i64 = 30;

#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Signed(Vec<u8>);

#[derive(Serialize, Deserialize)]
struct Document<T> {
    version: u8,
    purpose: String,
    #[serde(flatten)]
    body: T,
}

fn payload<T: Serialize>(purpose: &str, value: T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(&Document {
        version: 1,
        purpose: format!("wispkey-device-{purpose}-v1"),
        body: value,
    })
    .map_err(|_| denied())?;
    require(bytes.len() <= 4096 - 64)?;
    Ok(bytes)
}

pub(super) fn digest(bytes: &[u8]) -> String {
    encode_b64url(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

pub(super) fn id() -> String {
    uuid::Uuid::new_v4().to_string()
}

impl Signed {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        require((65..=4096).contains(&bytes.len()))?;
        Ok(Self(bytes.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn fingerprint(&self) -> String {
        digest(self.as_bytes())
    }

    fn parse<T: Serialize + DeserializeOwned>(&self, purpose: &str) -> Result<T> {
        require((65..=4096).contains(&self.0.len()))?;
        let msg: Document<T> = serde_json::from_slice(&self.0[64..]).map_err(|_| denied())?;
        require(msg.version == 1 && payload(purpose, &msg.body)? == self.0[64..])?;
        Ok(msg.body)
    }

    pub(super) fn verify<T: Serialize + DeserializeOwned>(
        &self,
        key: &str,
        purpose: &str,
    ) -> Result<T> {
        require((65..=4096).contains(&self.0.len()))?;
        envelope::verify_signature(key, &self.0[64..], &self.0[..64]).map_err(|_| denied())?;
        self.parse(purpose)
    }

    pub(super) fn intent(&self, pin: &Scope, now: i64) -> Result<Intent> {
        let i: Intent = self.parse("request")?;
        // A self-signature proves control of the proposed signing key only.
        let _: Intent = self.verify(&i.signing_key, "request")?;
        i.validate(pin, now)?;
        Ok(i)
    }

    pub(super) fn peer<T: Serialize>(
        keys: &RequesterKeys,
        purpose: &str,
        value: T,
    ) -> Result<Self> {
        let bytes = payload(purpose, value)?;
        let sig = keys.signing_pair()?.sign(&bytes);
        Ok(Self([sig.as_ref(), &bytes].concat()))
    }

    pub(super) fn owner<T: Serialize>(
        vault: &Vault,
        root: &str,
        purpose: &str,
        value: T,
        confirmation: Option<&VerifiedOwner>,
    ) -> Result<Self> {
        let bytes = payload(purpose, value)?;
        let signature = vault.relay_sign_pinned(&decode_key32(root)?, &bytes, confirmation)?;
        Ok(Self([signature.as_slice(), &bytes].concat()))
    }
}

pub(super) fn time(issued: i64, expires: i64, now: i64, lifetime: i64, end: i64) -> Result<()> {
    require(
        issued > 0
            && issued <= now
            && now < expires
            && expires <= end
            && expires - issued <= lifetime,
    )
}

/// The trusted host pins these values from the authenticated CLI session
/// and the chosen owner. Do not construct the pin from the incoming request.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Scope {
    pub issuer: String,
    pub resource: String,
    pub account: String,
    pub client: String,
    pub vault: String,
    pub project: String,
    pub partition: String,
    pub root: String,
    pub epoch: u64,
    pub policy_revision: u64,
}

impl Scope {
    pub(super) fn check(&self) -> Result<()> {
        for origin in [&self.issuer, &self.resource] {
            let parsed = url::Url::parse(origin).map_err(|_| denied())?;
            let suffix = if origin == &self.issuer {
                ""
            } else {
                "/api/v1"
            };
            require(
                parsed.scheme() == "https"
                    && parsed.host_str().is_some()
                    && *origin == parsed.origin().ascii_serialization() + suffix,
            )?;
        }
        require(
            self.resource.ends_with("/api/v1")
                && [&self.account, &self.client]
                    .iter()
                    .all(|x| valid_identifier(x))
                && [&self.vault, &self.project, &self.partition]
                    .iter()
                    .all(|v| canonical_uuid_v4(v))
                && [self.epoch, self.policy_revision]
                    .into_iter()
                    .all(|v| (1..=9_007_199_254_740_991).contains(&v))
                && decode_key32(&self.root)? != [0; 32],
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Right {
    Discover,
    Replicate,
    Request,
    Use,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Intent {
    pub scope: Scope,
    pub id: String,
    pub nonce: String,
    pub device: String,
    pub signing_key: String,
    pub recipient_key: String,
    pub description: String,
    pub rights: Vec<Right>,
    pub issued_at: i64,
    pub expires_at: i64,
}

impl Intent {
    pub(super) fn validate(&self, pin: &Scope, now: i64) -> Result<()> {
        pin.check()?;
        time(self.issued_at, self.expires_at, now, TTL, i64::MAX)?;
        require(
            &self.scope == pin
                && [&self.id, &self.nonce, &self.device]
                    .iter()
                    .all(|s| canonical_uuid_v4(s))
                && self.signing_key != self.recipient_key
                && self.signing_key != pin.root
                && self.recipient_key != pin.root
                && decode_key32(&self.signing_key)? != [0; 32]
                && decode_key32(&self.recipient_key)? != [0; 32]
                && (1..=64).contains(&self.description.len())
                && self.description.as_bytes()[0].is_ascii_alphanumeric()
                && self
                    .description
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b))
                && (1..=4).contains(&self.rights.len())
                && self
                    .rights
                    .iter()
                    .enumerate()
                    .all(|(i, r)| !self.rights[..i].contains(r)),
        )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Challenge {
    pub request: String,
    pub commitment: String,
    pub sealed: String,
    pub issued_at: i64,
    pub expires_at: i64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Answer {
    pub request: String,
    pub challenge: String,
    pub proof: String,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Approval {
    pub request: String,
    pub challenge: String,
    pub answer: String,
    pub comparison: String,
    pub issued_at: i64,
    pub expires_at: i64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Manage<'a> {
    pub request: &'a str,
    pub action: &'static str,
    pub nonce: String,
    pub issued_at: i64,
    pub expires_at: i64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Inventory<'a> {
    pub scope: &'a Scope,
    pub nonce: String,
    pub issued_at: i64,
    pub expires_at: i64,
}
