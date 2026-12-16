//! Standard Webhooks validation over the original signed bytes.
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use hyper::StatusCode;
use ring::hmac;
use zeroize::Zeroizing;

pub(crate) const VERIFY_PATH: &str = "/api/webhooks/verify";
const MAX_WEBHOOK_ID_BYTES: usize = 256;
const MAX_SIGNATURE_HEADER_BYTES: usize = 4096;
const MAX_SIGNATURE_CANDIDATES: usize = 16;
/// 9999-12-31T23:59:59Z; keeps timestamp arithmetic far from `i64` limits.
const MAX_TIMESTAMP_SECONDS: i64 = 253_402_300_799;
const MAX_TIMESTAMP_DIGITS: usize = 12;
const TOLERANCE_SECONDS: i64 = 300;
const SIGNING_SECRET_PREFIX: &[u8] = b"whsec_";
const SIGNATURE_VERSION: &str = "v1";
const HMAC_SHA256_BYTES: usize = 32;

/// Semantic verification result. Only these values produce `200 OK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WebhookResult {
    Valid,
    Invalid,
    Stale,
}

/// Fail-closed denials after the request passes boundary validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WebhookDenial {
    /// Vault locked, session expired, storage or audit failure.
    Unavailable,
    /// Unknown, revoked or wrong instance identity.
    Unauthenticated,
    /// Credential absent, out of scope, wrong kind, or auth revoked or expired.
    Forbidden,
}

impl WebhookDenial {
    pub(crate) fn status(self) -> StatusCode {
        match self {
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
        }
    }

    pub(crate) fn audit_reason(self) -> &'static str {
        match self {
            Self::Unavailable => "verifier_unavailable",
            Self::Unauthenticated => "instance_authentication_failed",
            Self::Forbidden => "credential_not_permitted",
        }
    }
}

/// The stored credential value is not a `whsec_` + base64 signing secret.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct InvalidSigningSecret;

/// Boundary rejection of malformed webhook metadata.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct MalformedWebhook;

/// Validated Standard Webhooks metadata.
#[derive(Debug)]
pub(crate) struct WebhookHeaders {
    id: String,
    timestamp: String,
    timestamp_seconds: i64,
    signatures: Vec<[u8; HMAC_SHA256_BYTES]>,
}

impl WebhookHeaders {
    pub(crate) fn with_body(self, body: Bytes) -> SignedWebhook {
        SignedWebhook {
            headers: self,
            body,
        }
    }

    pub(crate) fn parse(
        id: &str,
        timestamp: &str,
        signature: &str,
    ) -> Result<Self, MalformedWebhook> {
        Ok(Self {
            id: parse_webhook_id(id)?.to_owned(),
            timestamp: timestamp.to_owned(),
            timestamp_seconds: parse_timestamp(timestamp)?,
            signatures: parse_signatures(signature)?,
        })
    }
}

/// One webhook delivery: validated metadata plus the exact raw body bytes.
pub(crate) struct SignedWebhook {
    headers: WebhookHeaders,
    body: Bytes,
}

impl SignedWebhook {
    /// True when the signed timestamp is within the tolerance of the trusted current time.
    pub(crate) fn is_fresh_at(&self, now_unix_seconds: i64) -> bool {
        now_unix_seconds
            .checked_sub(self.headers.timestamp_seconds)
            .is_some_and(|age| (-TOLERANCE_SECONDS..=TOLERANCE_SECONDS).contains(&age))
    }

    /// Uses constant-time HMAC comparison for each candidate until one matches.
    pub(crate) fn matches_signing_secret(
        &self,
        signing_secret: &[u8],
    ) -> Result<bool, InvalidSigningSecret> {
        let encoded_key = signing_secret
            .strip_prefix(SIGNING_SECRET_PREFIX)
            .ok_or(InvalidSigningSecret)?;
        let key_bytes = Zeroizing::new(
            BASE64
                .decode(encoded_key)
                .map_err(|_| InvalidSigningSecret)?,
        );
        if key_bytes.is_empty() {
            return Err(InvalidSigningSecret);
        }
        let key = hmac::Key::new(hmac::HMAC_SHA256, &key_bytes);
        let message = self.signed_content();
        Ok(self
            .headers
            .signatures
            .iter()
            .any(|signature| hmac::verify(&key, &message, signature).is_ok()))
    }

    /// `id + "." + timestamp + "." + body` over raw bytes; the body is never decoded.
    fn signed_content(&self) -> Vec<u8> {
        let headers = &self.headers;
        let mut message =
            Vec::with_capacity(headers.id.len() + headers.timestamp.len() + self.body.len() + 2);
        message.extend_from_slice(headers.id.as_bytes());
        message.push(b'.');
        message.extend_from_slice(headers.timestamp.as_bytes());
        message.push(b'.');
        message.extend_from_slice(&self.body);
        message
    }
}

fn parse_webhook_id(id: &str) -> Result<&str, MalformedWebhook> {
    let printable_ascii = id.bytes().all(|byte| (b' '..=b'~').contains(&byte));
    if id.is_empty() || id.len() > MAX_WEBHOOK_ID_BYTES || !printable_ascii {
        return Err(MalformedWebhook);
    }
    Ok(id)
}

/// Strict canonical non-negative Unix seconds: digits only, no sign, no leading zero.
fn parse_timestamp(timestamp: &str) -> Result<i64, MalformedWebhook> {
    let canonical_digits = !timestamp.is_empty()
        && timestamp.len() <= MAX_TIMESTAMP_DIGITS
        && timestamp.bytes().all(|byte| byte.is_ascii_digit())
        && (timestamp == "0" || !timestamp.starts_with('0'));
    if !canonical_digits {
        return Err(MalformedWebhook);
    }
    timestamp
        .parse::<i64>()
        .ok()
        .filter(|seconds| *seconds <= MAX_TIMESTAMP_SECONDS)
        .ok_or(MalformedWebhook)
}

/// Space-separated `v1,<base64 HMAC-SHA256>` candidates. Any unsupported or
/// malformed candidate rejects the whole header.
fn parse_signatures(header: &str) -> Result<Vec<[u8; HMAC_SHA256_BYTES]>, MalformedWebhook> {
    if header.is_empty() || header.len() > MAX_SIGNATURE_HEADER_BYTES {
        return Err(MalformedWebhook);
    }
    let candidates: Vec<&str> = header.split(' ').collect();
    if candidates.len() > MAX_SIGNATURE_CANDIDATES {
        return Err(MalformedWebhook);
    }
    candidates
        .into_iter()
        .map(|candidate| {
            let (version, encoded) = candidate.split_once(',').ok_or(MalformedWebhook)?;
            if version != SIGNATURE_VERSION {
                return Err(MalformedWebhook);
            }
            let decoded = BASE64.decode(encoded).map_err(|_| MalformedWebhook)?;
            <[u8; HMAC_SHA256_BYTES]>::try_from(decoded.as_slice()).map_err(|_| MalformedWebhook)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Published Standard Webhooks reference vector.
    const VECTOR_SECRET: &[u8] = b"whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    const VECTOR_ID: &str = "msg_p5jXN8AQM9LWM0D4loKWxJek";
    const VECTOR_TIMESTAMP: &str = "1614265330";
    const VECTOR_BODY: &[u8] = br#"{"test": 2432232314}"#;
    const VECTOR_SIGNATURE: &str = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=";
    const OTHER_SIGNATURE: &str = "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn webhook(id: &str, timestamp: &str, signature: &str, body: &'static [u8]) -> SignedWebhook {
        SignedWebhook {
            headers: WebhookHeaders::parse(id, timestamp, signature).expect("valid headers"),
            body: Bytes::from_static(body),
        }
    }

    #[test]
    fn reference_vector_matches_only_exact_signed_content() {
        let second_candidate = format!("{OTHER_SIGNATURE} {VECTOR_SIGNATURE}");
        let (id, ts, sig, body) = (VECTOR_ID, VECTOR_TIMESTAMP, VECTOR_SIGNATURE, VECTOR_BODY);
        let cases: [(&str, &str, &str, &'static [u8], bool); 6] = [
            (id, ts, sig, body, true),
            (id, ts, &second_candidate, body, true),
            ("msg_other", ts, sig, body, false),
            (id, "1614265331", sig, body, false),
            (id, ts, sig, br#"{"test":2432232314}"#, false),
            (id, ts, OTHER_SIGNATURE, body, false),
        ];
        for (id, timestamp, signature, body, expected) in cases {
            let delivery = webhook(id, timestamp, signature, body);
            assert_eq!(
                delivery.matches_signing_secret(VECTOR_SECRET),
                Ok(expected),
                "id={id} timestamp={timestamp}"
            );
        }
    }

    #[test]
    fn signing_secret_requires_whsec_base64() {
        let delivery = webhook(VECTOR_ID, VECTOR_TIMESTAMP, VECTOR_SIGNATURE, VECTOR_BODY);
        for secret in [
            &b"MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"[..],
            b"whsec_",
            b"whsec_not base64!",
            b"whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw\n",
        ] {
            assert_eq!(
                delivery.matches_signing_secret(secret),
                Err(InvalidSigningSecret)
            );
        }
    }

    #[test]
    fn freshness_boundaries_are_inclusive_at_tolerance() {
        let delivery = webhook(VECTOR_ID, VECTOR_TIMESTAMP, VECTOR_SIGNATURE, VECTOR_BODY);
        let signed_at = 1_614_265_330_i64;
        for (offset, fresh) in [
            (0, true),
            (300, true),
            (-300, true),
            (301, false),
            (-301, false),
        ] {
            let now = signed_at + offset;
            assert_eq!(delivery.is_fresh_at(now), fresh, "offset={offset}");
        }
        assert!(!delivery.is_fresh_at(i64::MIN));
    }

    #[test]
    fn timestamp_parser_accepts_only_canonical_bounded_seconds() {
        assert_eq!(parse_timestamp("0"), Ok(0));
        assert_eq!(parse_timestamp("253402300799"), Ok(MAX_TIMESTAMP_SECONDS));
        for rejected in [
            "",
            "-1",
            "+1",
            "01",
            " 1",
            "1.5",
            "1e9",
            "253402300800",
            "9999999999999",
            "99999999999999999999",
        ] {
            assert_eq!(
                parse_timestamp(rejected),
                Err(MalformedWebhook),
                "{rejected:?}"
            );
        }
    }

    #[test]
    fn signature_parser_rejects_unsupported_and_oversized_headers() {
        let sixteen = vec![OTHER_SIGNATURE; MAX_SIGNATURE_CANDIDATES].join(" ");
        assert_eq!(parse_signatures(&sixteen).map(|list| list.len()), Ok(16));
        let seventeen = vec![OTHER_SIGNATURE; MAX_SIGNATURE_CANDIDATES + 1].join(" ");
        let oversized = format!("v1,{}", "A".repeat(MAX_SIGNATURE_HEADER_BYTES));
        for rejected in [
            "",
            "v1",
            "v1,",
            "v2,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
            "v1a,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
            "v1,not-base64!",
            "v1,AAAA",
            "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE= ",
            &seventeen,
            &oversized,
        ] {
            assert_eq!(
                parse_signatures(rejected),
                Err(MalformedWebhook),
                "{rejected:?}"
            );
        }
    }

    #[test]
    fn webhook_id_parser_bounds_length_and_bytes() {
        let longest = "m".repeat(MAX_WEBHOOK_ID_BYTES);
        assert_eq!(parse_webhook_id(&longest), Ok(longest.as_str()));
        let too_long = "m".repeat(MAX_WEBHOOK_ID_BYTES + 1);
        for rejected in ["", too_long.as_str(), "msg\tid", "msg\u{e9}"] {
            assert_eq!(
                parse_webhook_id(rejected),
                Err(MalformedWebhook),
                "{rejected:?}"
            );
        }
    }
}
