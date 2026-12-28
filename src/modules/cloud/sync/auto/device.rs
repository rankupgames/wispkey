//! The operator pins two public keys outside the account API. Never use relay keys here.
use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as URL64;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::sync::atomic::{AtomicI64, Ordering};

pub(crate) struct Device {
    key: Ed25519KeyPair,
    id: String,
    last_ms: AtomicI64,
    choice: Option<String>,
}

impl Device {
    pub(super) fn new(permit: &Permit, choice: Option<(&str, &str)>) -> CloudResult<Self> {
        Ok(Self {
            key: Ed25519KeyPair::from_seed_unchecked(&permit.seed)
                .map_err(|_| invalid("sync_device_key_unavailable"))?,
            id: permit.remote_id.clone(),
            last_ms: AtomicI64::new(0),
            choice: choice.map(|(side, _)| side.to_string()),
        })
    }

    pub(super) fn public_key(&self) -> String {
        URL64.encode(self.key.public_key().as_ref())
    }

    pub(super) fn approval_request(&self, revision: &str) -> String {
        let request = format!(
            "wkpair1.{}.{}.{}.{}",
            self.id,
            revision,
            now() + 300_000,
            self.public_key()
        );
        format!(
            "{request}.{}",
            URL64.encode(self.key.sign(request.as_bytes()).as_ref())
        )
    }

    pub(in crate::modules::cloud::sync) async fn send(
        &self,
        client: &CloudClient,
        builder: reqwest::RequestBuilder,
        interrupted: &str,
    ) -> CloudResult<reqwest::Response> {
        let mut request = builder
            .build()
            .map_err(|_| invalid("invalid_sync_request"))?;
        let path = request.url().path();
        let root = format!("/api/v1/partitions/{}", self.id);
        if path != root && !path.starts_with(&format!("{root}/")) || request.url().query().is_some()
        {
            return Err(invalid("invalid_device_scope"));
        }
        let stamp = now().max(self.last_ms.load(Ordering::Relaxed) + 1);
        self.last_ms.store(stamp, Ordering::Relaxed);
        let expected = match request.headers().get(reqwest::header::IF_MATCH) {
            Some(v) => v.to_str().map_err(|_| invalid("invalid_remote_revision"))?,
            None => "",
        };
        let choice = if request.method() == reqwest::Method::PUT
            && self.choice.as_deref() == Some("local")
        {
            "local"
        } else {
            ""
        };
        let body = match request.body() {
            Some(b) => b
                .as_bytes()
                .ok_or_else(|| invalid("invalid_sync_request"))?,
            None => &[],
        };
        let key = self.public_key();
        let account = client
            .config
            .user_id
            .as_deref()
            .ok_or(CloudError::NotAuthenticated)?;
        let message = format!(
            "wispkey-sync-v1\n{key} {expected} {choice}\n{} {path}\n{account}\n{stamp}\n{}",
            request.method(),
            digest(body)
        );
        let signature = URL64.encode(self.key.sign(message.as_bytes()).as_ref());
        let headers = request.headers_mut();
        headers.insert(
            "x-wispkey-sync-key",
            key.parse().map_err(|_| invalid("invalid_device_key"))?,
        );
        headers.insert(
            "x-wispkey-sync-signature",
            signature
                .parse()
                .map_err(|_| invalid("invalid_device_signature"))?,
        );
        headers.insert("x-wispkey-sync-time", stamp.into());
        if !choice.is_empty() {
            headers.insert(
                "x-wispkey-sync-resolve",
                reqwest::header::HeaderValue::from_static("local"),
            );
        }
        let response = client
            .http_client
            .execute(request)
            .await
            .map_err(|e| network_error(e, interrupted))?;
        CloudClient::check_response(&response)?;
        if response
            .headers()
            .get("x-wispkey-sync-time")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<i64>().ok())
            != Some(stamp)
        {
            return Err(invalid("unconfirmed_device_request"));
        }
        if let Some(conflict) = response.headers().get("x-wispkey-sync-conflict")
            && (conflict != "local" || self.choice.is_none())
            && response.url().path() == root
            && response.status().is_success()
        {
            return Err(invalid(if conflict == "peer" {
                "peer_conflict"
            } else {
                "device_conflict"
            }));
        }
        Ok(response)
    }
}

impl CloudClient {
    /// Conflict, acknowledgement and revocation never accept a client-selected account or peer.
    pub(in crate::modules::cloud::sync) async fn control(
        &self,
        action: &str,
        revision: Option<&str>,
    ) -> CloudResult<Option<i64>> {
        let device = self
            .device
            .as_ref()
            .ok_or_else(|| invalid("missing_sync_device"))?;
        let path = format!("/api/v1/partitions/{}/sync/{action}", device.id);
        let mut builder = self.request(reqwest::Method::POST, &path)?;
        if let Some(r) = revision {
            if !valid_revision(r) {
                return Err(invalid("invalid_remote_revision"));
            }
            builder = builder.header(reqwest::header::IF_MATCH, format!("\"{r}\""));
        }
        let response = device
            .send(self, builder, "device_control_interrupted")
            .await?;
        let peer_age = response
            .headers()
            .get("x-wispkey-sync-peer-age")
            .and_then(|v| v.to_str().ok())
            .and_then(|ms| ms.parse::<u64>().ok())
            .and_then(|ms| i64::try_from(ms).ok());
        let result: serde_json::Value =
            serde_json::from_slice(&Self::response_bytes(response, 1024).await?)
                .map_err(|_| invalid("invalid_device_receipt"))?;
        if result["success"] != true || result["data"]["action"] != action {
            return Err(invalid("invalid_device_receipt"));
        }
        Ok(peer_age)
    }
}
