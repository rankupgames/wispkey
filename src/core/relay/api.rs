//! Canonical JSON binds payload and response selection to the signed target
//! and the existing one-use decision digest.
use super::{RelayRequest, Result, execute::parse_relay_http_target, rejected};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApiTarget {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json: Option<Value>,
    /// Public review facts of a binary or multipart body. The bytes travel
    /// only in the sealed payload; see `upload`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<super::UploadMeta>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub select: Option<String>,
}

impl RelayRequest {
    pub(crate) fn is_api(&self) -> bool {
        self.action.starts_with("api.")
    }

    pub(crate) fn requires_once(&self) -> bool {
        self.is_ssh_operation() || self.is_api()
    }

    pub(crate) fn api_target(&self) -> Result<ApiTarget> {
        let invalid = || rejected("relay API target invalid");
        let target: ApiTarget = serde_json::from_str(&self.target).map_err(|_| invalid())?;
        if !matches!(
            self.action.as_str(),
            "api.get" | "api.post" | "api.put" | "api.patch" | "api.delete"
        ) || self.target.len() > 3072
            || !self.target.is_ascii()
            || serde_json::to_string(&target).map_err(|_| invalid())? != self.target
            || (self.action == "api.get" && target.json.is_some())
            || target.upload.as_ref().is_some_and(|upload| {
                target.json.is_some()
                    || !upload.valid()
                    || !matches!(self.action.as_str(), "api.post" | "api.put" | "api.patch")
            })
            || target.select.as_ref().is_some_and(|path| {
                !path.starts_with('/')
                    || path.len() > 128
                    || path[1..].split('/').any(|key| {
                        key.is_empty()
                            || !key
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                    })
            })
        {
            return Err(invalid());
        }
        parse_relay_http_target(&target.url)?;
        Ok(target)
    }
}
