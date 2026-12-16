/*
 * Author: Miguel A. Lopez
 * Company: RankUp Games LLC
 * Project: WispKey
 * Description: Standard Webhooks v1 verification for instance-authenticated callers.
 * Created: 2026-11-03
 * Last Modified: 2026-11-03
 */

use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use zeroize::Zeroizing;

use crate::core::Vault;
use crate::proxy::{INSTANCE_ID_HEADER, INSTANCE_SECRET_HEADER};

pub(crate) use crate::core::webhook::VERIFY_PATH;
use crate::core::webhook::{MalformedWebhook, WebhookDenial, WebhookHeaders, WebhookResult};

const CREDENTIAL_ID_HEADER: &str = "x-wispkey-credential-id";
const WEBHOOK_ID_HEADER: &str = "webhook-id";
const WEBHOOK_TIMESTAMP_HEADER: &str = "webhook-timestamp";
const WEBHOOK_SIGNATURE_HEADER: &str = "webhook-signature";

const MAX_BODY_BYTES: usize = 1024 * 1024;
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(5);

impl WebhookResult {
    fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Invalid => "invalid",
            Self::Stale => "stale",
        }
    }
}

impl WebhookDenial {
    fn message(self) -> &'static str {
        match self {
            Self::Unavailable => "verifier unavailable",
            Self::Unauthenticated => "instance authentication failed",
            Self::Forbidden => "credential not permitted",
        }
    }
}

/// Exactly one non-empty, visible-ASCII value for the header.
fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok().filter(|value| !value.is_empty())
}

/// Canonical lowercase hyphenated non-nil UUID, as WispKey stores credential IDs.
fn parse_credential_id(value: &str) -> Option<&str> {
    let parsed = uuid::Uuid::parse_str(value).ok()?;
    (!parsed.is_nil() && parsed.hyphenated().to_string() == value).then_some(value)
}

fn response(status: StatusCode, body: serde_json::Value) -> Response<Full<Bytes>> {
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("cache-control", "no-store");
    if status == StatusCode::METHOD_NOT_ALLOWED {
        builder = builder.header("allow", "POST");
    }
    builder
        .body(Full::new(Bytes::from(body.to_string())))
        .expect("webhook response must build")
}

fn error(status: StatusCode, message: &'static str) -> Response<Full<Bytes>> {
    response(status, serde_json::json!({ "error": message }))
}

fn denial(denial: WebhookDenial) -> Response<Full<Bytes>> {
    error(denial.status(), denial.message())
}

/// Handles `POST /api/webhooks/verify`. Never returns the signing key, the body
/// or the signatures. No CORS headers: this is not a browser API.
pub(crate) async fn handle_verify_request(
    request: Request<Incoming>,
    project_scope: Option<String>,
) -> Response<Full<Bytes>> {
    if request.method() != Method::POST {
        return error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let headers = request.headers();
    if request.uri().query().is_some()
        || request.uri().authority().is_some()
        || headers.contains_key("origin")
    {
        return error(StatusCode::BAD_REQUEST, "malformed verification request");
    }
    let (Some(instance_id), Some(instance_secret)) = (
        single_header(headers, INSTANCE_ID_HEADER),
        single_header(headers, INSTANCE_SECRET_HEADER),
    ) else {
        if let Ok(vault) = Vault::open_with_session() {
            vault.audit_webhook_denial(WebhookDenial::Unauthenticated, None);
        }
        return denial(WebhookDenial::Unauthenticated);
    };
    let Some(credential_id) =
        single_header(headers, CREDENTIAL_ID_HEADER).and_then(parse_credential_id)
    else {
        return error(StatusCode::BAD_REQUEST, "malformed verification request");
    };
    let parsed_headers = match (
        single_header(headers, WEBHOOK_ID_HEADER),
        single_header(headers, WEBHOOK_TIMESTAMP_HEADER),
        single_header(headers, WEBHOOK_SIGNATURE_HEADER),
    ) {
        (Some(id), Some(timestamp), Some(signature)) => {
            WebhookHeaders::parse(id, timestamp, signature)
        }
        _ => Err(MalformedWebhook),
    };
    let Ok(webhook_headers) = parsed_headers else {
        return error(StatusCode::BAD_REQUEST, "malformed verification request");
    };
    let declared_length = headers
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if declared_length.is_some_and(|length| length > MAX_BODY_BYTES as u64) {
        return error(StatusCode::PAYLOAD_TOO_LARGE, "webhook body too large");
    }
    let credential_id = credential_id.to_owned();
    let instance_id = instance_id.to_owned();
    let instance_secret = Zeroizing::new(instance_secret.to_owned());

    {
        let Ok(vault) = Vault::open_with_session() else {
            return denial(WebhookDenial::Unavailable);
        };
        if let Err(rejection) = vault.authenticate_webhook_instance(&instance_id, &instance_secret)
        {
            return denial(rejection);
        }
    }

    let body = match tokio::time::timeout(
        BODY_READ_TIMEOUT,
        Limited::new(request.into_body(), MAX_BODY_BYTES).collect(),
    )
    .await
    {
        Err(_elapsed) => return error(StatusCode::REQUEST_TIMEOUT, "webhook body timed out"),
        Ok(Err(read_error)) if read_error.downcast_ref::<LengthLimitError>().is_some() => {
            return error(StatusCode::PAYLOAD_TOO_LARGE, "webhook body too large");
        }
        Ok(Err(_)) => return error(StatusCode::BAD_REQUEST, "malformed verification request"),
        Ok(Ok(collected)) => collected.to_bytes(),
    };

    let webhook = webhook_headers.with_body(body);
    // Body collection yields. Reopen the session and authenticate again so lock,
    // expiry and instance-secret changes during upload cannot retain authority.
    let Ok(mut vault) = Vault::open_with_session() else {
        return denial(WebhookDenial::Unavailable);
    };
    let instance = match vault.authenticate_webhook_instance(&instance_id, &instance_secret) {
        Ok(instance) => instance,
        Err(rejection) => return denial(rejection),
    };
    // Authentication performs password hashing. Revalidate the session after
    // that work as well; this reload does not extend its deadline.
    if vault.restore_or_refresh_session(None).is_err() {
        return denial(WebhookDenial::Unavailable);
    }
    match vault.verify_webhook(
        &instance,
        &credential_id,
        project_scope.as_deref(),
        &webhook,
    ) {
        Ok(result) => response(
            StatusCode::OK,
            serde_json::json!({ "result": result.as_str() }),
        ),
        Err(rejection) => denial(rejection),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_id_must_be_canonical_non_nil_uuid() {
        let canonical = "0f8fad5b-d9cb-469f-a165-70867728950e";
        assert_eq!(parse_credential_id(canonical), Some(canonical));
        for rejected in [
            "00000000-0000-0000-0000-000000000000",
            "0F8FAD5B-D9CB-469F-A165-70867728950E",
            "0f8fad5bd9cb469fa16570867728950e",
            "{0f8fad5b-d9cb-469f-a165-70867728950e}",
            "openai-key",
        ] {
            assert_eq!(parse_credential_id(rejected), None, "{rejected:?}");
        }
    }
}
