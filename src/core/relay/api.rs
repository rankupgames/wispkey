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

/// True when every number in `json` keeps its exact decimal value once parsed
/// and written again. `Value` stores a number as an integer or an `f64`, which
/// rounds what neither can hold. `json` must already have parsed as JSON.
pub(crate) fn numbers_are_exact(json: &[u8]) -> bool {
    let mut rest = json;
    while let Some(start) = rest
        .iter()
        .position(|b| matches!(b, b'"' | b'-' | b'0'..=b'9'))
    {
        rest = &rest[start..];
        if rest[0] == b'"' {
            let mut end = 1;
            while rest.get(end).is_some_and(|b| *b != b'"') {
                end += if rest[end] == b'\\' { 2 } else { 1 };
            }
            rest = rest.get(end + 1..).unwrap_or_default();
            continue;
        }
        let end = rest
            .iter()
            .position(|b| !matches!(b, b'0'..=b'9' | b'+' | b'-' | b'.' | b'e' | b'E'))
            .unwrap_or(rest.len());
        let (token, tail) = rest.split_at(end);
        let exact = std::str::from_utf8(token).is_ok_and(|token| {
            decimal(token).is_some_and(|value| {
                serde_json::from_str::<Value>(token)
                    .is_ok_and(|number| decimal(&number.to_string()) == Some(value))
            })
        });
        if !exact {
            return false;
        }
        rest = tail;
    }
    true
}

/// The value of a JSON number as sign, significant digits and power of ten.
fn decimal(number: &str) -> Option<(bool, String, i64)> {
    let unsigned = number.trim_start_matches('-');
    let (mantissa, exponent) = unsigned.split_once(['e', 'E']).unwrap_or((unsigned, "0"));
    let (integer, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{integer}{fraction}");
    let significant = digits.trim_end_matches('0');
    let shift = (digits.len() - significant.len()) as i64 - fraction.len() as i64;
    let exponent = exponent.parse::<i64>().ok()?.checked_add(shift)?;
    let significant = significant.trim_start_matches('0');
    let exponent = if significant.is_empty() { 0 } else { exponent };
    Some((unsigned.len() < number.len(), significant.into(), exponent))
}

/// RFC 6901 syntax for a pointer below the root. `~` only starts `~0` or `~1`.
fn valid_pointer(path: &str) -> bool {
    path.starts_with('/')
        && path
            .split('~')
            .skip(1)
            .all(|rest| rest.starts_with(['0', '1']))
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
            || target
                .select
                .as_ref()
                .is_some_and(|path| path.len() > 128 || !valid_pointer(path))
        {
            return Err(invalid());
        }
        parse_relay_http_target(&target.url)?;
        Ok(target)
    }
}
