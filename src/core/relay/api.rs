//! Canonical JSON binds payload and response selection to the signed target
//! and the existing one-use decision digest.
use super::{RelayRequest, Result, execute::parse_relay_http_target, rejected};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApiTarget {
    pub url: String,
    /// An explicit `null` is a body. An absent field sends none.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub json: Option<Value>,
    /// Public review facts of a binary or multipart body. The bytes travel
    /// only in the sealed payload; see `upload`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<super::UploadMeta>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub select: Option<String>,
}

fn present<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

impl ApiTarget {
    /// The one signed spelling. It escapes every character outside printable
    /// ASCII, so the owner reviews exactly the text that was signed.
    pub(crate) fn canonical(&self) -> serde_json::Result<String> {
        let json = serde_json::to_string(self)?;
        let mut canonical = String::with_capacity(json.len());
        for c in json.chars() {
            if matches!(c, ' '..='~') {
                canonical.push(c);
            } else {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    canonical.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
        Ok(canonical)
    }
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
            || target.canonical().map_err(|_| invalid())? != self.target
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
