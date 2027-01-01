//! Hash a bounded byte stream locally. No artifact or private key crosses owner IPC.
use super::*;
use crate::core::signing::{MAX_BYTES, Request as SignRequest};
use crate::owner_ipc;
use ring::digest::{Context, SHA256};
use serde_json::{Value, json};
use std::time::Duration;
use zeroize::Zeroizing;

async fn hash<B: hyper::body::Body<Data = Bytes> + Unpin>(mut body: B) -> Option<(u64, [u8; 32])> {
    let mut size = 0u64;
    let mut hash = Context::new(&SHA256);
    while let Some(frame) = body.frame().await {
        let chunk = frame.ok()?.into_data().ok()?;
        size = size.checked_add(chunk.len() as u64)?;
        if size > MAX_BYTES {
            return None;
        }
        hash.update(&chunk);
    }
    (size > 0).then_some((size, hash.finish().as_ref().try_into().ok()?))
}

async fn call(method: &str, params: Value) -> Result<Value, StatusCode> {
    let mut reply = owner_ipc::call(
        &owner_ipc::socket_path(),
        json!({"method":method,"params":params}),
    )
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if reply["ok"] != true {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(reply["result"].take())
}

async fn submit(request: SignRequest, secret: &str) -> Result<Value, StatusCode> {
    if !owner_ipc::is_live().await {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut reply = call(
        "sign_request",
        json!({"request":request,"instance_secret":secret}),
    )
    .await?;
    let id = reply["id"].take();
    let receipt = match reply["receipt"].take() {
        Value::String(s) if s.len() == 48 && id.is_string() => Zeroizing::new(s),
        _ => return Err(StatusCode::BAD_GATEWAY),
    };
    loop {
        tokio::time::sleep(Duration::from_millis(750)).await;
        let result = call("sign_collect", json!({"id":id,"receipt":receipt.as_str()})).await?;
        if result["pending"] == true {
            continue;
        }
        if result["request_id"] != id {
            return Err(StatusCode::BAD_GATEWAY);
        }
        return Ok(result);
    }
}

pub(super) async fn handle(
    req: Request<Incoming>,
    id: &str,
    secret: &str,
    scope: Option<&str>,
) -> Response<Full<Bytes>> {
    let header = |name: &str| {
        let mut values = req.headers().get_all(name).iter();
        let value = values.next()?.to_str().ok()?;
        (values.next().is_none() && !value.is_empty() && value.len() <= 255 && !value.contains(','))
            .then(|| value.to_owned())
    };
    let bad = || {
        error_response(
            StatusCode::BAD_REQUEST,
            "expected POST with project, credential and original bytes",
        )
    };
    let (Some(project), Some(credential)) =
        (header("x-wispkey-project"), header("x-wispkey-credential"))
    else {
        return bad();
    };
    if req.method() != Method::POST
        || header("content-type").as_deref() != Some("application/octet-stream")
        || req.headers().contains_key("content-encoding")
    {
        return bad();
    }
    let instance = id.to_owned();
    let auth = Zeroizing::new(secret.to_owned());
    let authenticated = tokio::task::spawn_blocking(move || {
        Vault::open_with_session()
            .and_then(|v| v.verify_instance_secret(&instance, &auth))
            .unwrap_or(false)
    })
    .await
    .unwrap_or(false);
    if !authenticated || scope.is_some_and(|s| s != project) {
        crate::operations::runtime::audit_identity_denial();
        return error_response(StatusCode::FORBIDDEN, "signing access denied");
    }
    let Ok(Some((bytes, sha256))) =
        tokio::time::timeout(Duration::from_secs(210), hash(req.into_body())).await
    else {
        return bad();
    };
    let request = SignRequest {
        instance: id.to_owned(),
        project,
        credential,
        bytes,
        sha256,
    };
    match tokio::time::timeout(Duration::from_secs(130), submit(request, secret)).await {
        Ok(Ok(value)) => json_response(StatusCode::OK, &value),
        Ok(Err(code)) => error_response(code, "signing denied, expired or unavailable"),
        Err(_) => error_response(StatusCode::GATEWAY_TIMEOUT, "owner review expired"),
    }
}
