//! A private receipt connects the requesting proxy to one owner decision.
//! Only the review metadata and public request ID reach the renderer.
use super::protocol::{error_body, manual_confirmation, vault_error};
use super::relay::{prompt_text, touch_id_scan};
use crate::core::{
    Vault,
    relay::{CriticalConfirmation, VerifiedOwner},
    signing::{Binding, DENIED, Request},
};
use crate::policy::PolicyEngine;
use chrono::Utc;
use ring::digest::{Digest, SHA256, digest};
use serde_json::{Value, json};
use std::{
    sync::{LazyLock, Mutex, MutexGuard},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

struct Review {
    id: String,
    request: Request,
    bound: Binding,
    session: String,
    receipt: Digest,
    deadline: Instant,
    expires: i64,
    checking: bool,
    confirmed: Option<VerifiedOwner>,
}
static QUEUE: Mutex<Vec<Review>> = Mutex::new(Vec::new());
static POLICY: LazyLock<Mutex<PolicyEngine>> = LazyLock::new(|| Mutex::new(PolicyEngine::load()));
fn denied() -> Value {
    error_body("denied", "Signing denied, expired or unavailable")
}
pub(super) fn clear() {
    if let Ok(mut q) = QUEUE.lock() {
        q.clear()
    }
}
fn queue(v: &Vault) -> Result<MutexGuard<'static, Vec<Review>>, Value> {
    let session = v.import_session_revision().map_err(vault_error)?;
    let mut q = QUEUE.lock().map_err(|_| denied())?;
    for r in q.extract_if(.., |r| r.session != session || !r.live()) {
        r.request
            .audit(v, &r.id, "SigningExpired", true)
            .map_err(vault_error)?;
    }
    Ok(q)
}
impl Review {
    fn live(&self) -> bool {
        self.deadline > Instant::now() && self.expires > Utc::now().timestamp()
    }
    fn hash(&self) -> String {
        self.request
            .sha256
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}
pub(super) fn attention(v: &Vault) -> Result<Option<String>, Value> {
    if QUEUE.lock().map_err(|_| denied())?.is_empty() {
        return Ok(None);
    }
    Ok(queue(v)?
        .iter()
        .find(|r| r.confirmed.is_none())
        .map(|r| r.id.clone()))
}
pub(super) fn list(v: &Vault) -> Result<Vec<Value>, Value> {
    if QUEUE.lock().map_err(|_| denied())?.is_empty() {
        return Ok(Vec::new());
    }
    Ok(queue(v)?
        .iter()
        .map(|r| {
            json!({
                "id": r.id, "runner": r.bound.runner, "runner_id": r.request.instance,
                "project": r.request.project, "key_id": r.bound.key_id,
                "credential": r.request.credential, "method": "SIGN",
                "sha256": r.hash(), "bytes": r.request.bytes, "expires": r.expires,
                "state": if r.confirmed.is_some() { "starting" } else { "pending" }
            })
        })
        .collect())
}

pub(super) fn request(params: &Value) -> Result<Value, Value> {
    let request: Request =
        serde_json::from_value(params["request"].clone()).map_err(|_| denied())?;
    let v = Vault::open_with_session().map_err(vault_error)?;
    if !v
        .verify_instance_secret(
            &request.instance,
            params["instance_secret"].as_str().ok_or_else(denied)?,
        )
        .unwrap_or(false)
    {
        return Err(denied());
    }
    let id = format!("sign-{}", uuid::Uuid::new_v4());
    let tx = v.db().unchecked_transaction().map_err(|_| denied())?;
    let bound = request.binding(&v).map_err(|_| denied())?;
    let session = v.import_session_revision().map_err(vault_error)?;
    tx.commit().map_err(|_| denied())?;
    let receipt = Zeroizing::new(crate::random::alphanumeric(48, false).map_err(vault_error)?);
    let mut q = queue(&v)?;
    if q.len() >= 32 {
        return Err(denied());
    }
    request
        .audit(&v, &id, "SigningRequested", false)
        .map_err(vault_error)?;
    q.push(Review {
        id: id.clone(),
        request,
        bound,
        session,
        receipt: digest(&SHA256, receipt.as_bytes()),
        deadline: Instant::now() + Duration::from_secs(120),
        expires: Utc::now().timestamp() + 120,
        checking: false,
        confirmed: None,
    });
    Ok(json!({"id":id,"receipt":receipt.as_str()}))
}

pub(super) fn decide(params: &Value) -> Result<Value, Value> {
    let v = Vault::open_with_session().map_err(vault_error)?;
    let id = params["id"].as_str().ok_or_else(denied)?;
    let (binding, reason) = {
        let mut q = queue(&v)?;
        let index = q
            .iter()
            .position(|r| r.id == id && r.confirmed.is_none() && !r.checking)
            .ok_or_else(denied)?;
        if params["decision"] == "deny" {
            let r = q.remove(index);
            r.request
                .audit(&v, id, "SigningDenied", true)
                .map_err(vault_error)?;
            return Ok(json!({"id":id,"state":"denied"}));
        }
        let r = &mut q[index];
        if params["decision"] != "allow"
            || !r
                .request
                .binding(&v)
                .is_ok_and(|current| current == r.bound)
        {
            let r = q.remove(index);
            r.request
                .audit(&v, id, "SigningDenied", true)
                .map_err(vault_error)?;
            return Err(denied());
        }
        let binding = serde_json::to_string(&(id, &r.request, &r.bound, &r.session, r.expires))
            .map_err(|_| denied())?;
        let reason = format!(
            "Sign {} bytes for {} with {} / {} (SHA-256 {})",
            r.request.bytes,
            prompt_text(&r.bound.runner),
            prompt_text(&r.request.project),
            prompt_text(&r.request.credential),
            r.hash()
        );
        r.checking = true;
        (binding, reason)
    };
    // Collection may poll while a biometric prompt is in progress.
    let verified = (|| {
        let scan = touch_id_scan();
        #[cfg(target_os = "macos")]
        let scan = scan.filter(|_| crate::core::touch_id::available());
        let proof;
        let input = match (manual_confirmation(params)?, scan) {
            (None, Some(scan)) => {
                proof = v
                    .relay_touch_id_for(id, binding.clone())
                    .and_then(|p| p.scan(|| scan(&v, &reason)))
                    .map_err(vault_error)?;
                CriticalConfirmation::TouchId(&proof)
            }
            (Some(input @ CriticalConfirmation::MasterPassword(_)), None) => input,
            _ => return Err(denied()),
        };
        v.relay_verify_confirmation_for(id, &binding, input)
            .map_err(|_| denied())
    })();
    let mut q = queue(&v)?;
    let index = q
        .iter()
        .position(|r| r.id == id && r.checking)
        .ok_or_else(denied)?;
    match verified {
        Ok(owner) => {
            q[index].confirmed = Some(owner);
            q[index].checking = false;
        }
        Err(error) => {
            let r = q.remove(index);
            r.request
                .audit(&v, id, "SigningDenied", true)
                .map_err(vault_error)?;
            return Err(error);
        }
    }
    Ok(json!({"id":id,"state":"starting"}))
}

pub(super) fn collect(params: &Value) -> Result<Value, Value> {
    let v = Vault::open_with_session().map_err(vault_error)?;
    let receipt = params["receipt"]
        .as_str()
        .filter(|s| s.len() == 48)
        .ok_or_else(denied)?;
    let hash = digest(&SHA256, receipt.as_bytes());
    let mut q = queue(&v)?;
    let index = q
        .iter()
        .position(|r| r.receipt.as_ref() == hash.as_ref() && params["id"] == r.id)
        .ok_or_else(denied)?;
    let Some(owner) = q[index].confirmed.take() else {
        return Ok(json!({"pending":true}));
    };
    let r = q.remove(index);
    drop(q);
    let result = v.with_current_import_session(&r.session, || {
        let mut policy = POLICY.lock().map_err(|_| DENIED)?;
        policy.reload();
        if !r.live() || !r.request.allowed(&policy) {
            return Err(DENIED);
        }
        let mut result = r.request.sign(&v, &r.bound, owner)?;
        if !r.live() {
            return Err(DENIED);
        }
        r.request.audit(&v, &r.id, "CredentialSigned", false)?;
        result["request_id"] = json!(r.id);
        Ok(result)
    });
    if result.is_err() {
        r.request
            .audit(&v, &r.id, "SigningDenied", true)
            .map_err(vault_error)?
    }
    result.map_err(|_| denied())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{
        AddCredentialRequest, CredentialType, InstanceScopeInput, access_ring::AccessRing,
    };
    use base64::{Engine, engine::general_purpose::STANDARD};
    use p256::{
        ecdsa::{Signature, SigningKey, signature::Verifier},
        pkcs8::{EncodePrivateKey, LineEnding},
    };
    #[tokio::test]
    async fn owner_signing_is_bound_and_single_use() {
        const CHILD: &str = "WISPKEY_SIGN_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let dir = tempfile::tempdir().unwrap();
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "modules::owner_ipc::signing::tests::owner_signing_is_bound_and_single_use",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env("WISPKEY_VAULT_PATH", dir.path().canonicalize().unwrap())
                .env("WISPKEY_PROTECTOR", "file")
                .env_remove("WISPKEY_PROJECT")
                .status()
                .unwrap();
            assert!(result.success());
            return;
        }
        const MASTER: &str = "synthetic-signing-fixture";
        Vault::init(MASTER).unwrap();
        let mut v = Vault::open().unwrap();
        v.unlock(MASTER).unwrap();
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let pem = key.to_pkcs8_pem(LineEnding::LF).unwrap();
        v.add_classified_credential(
            AddCredentialRequest::new("artifact", CredentialType::ApiKey, &pem)
                .tags(Some("signing")),
            Some(AccessRing::Critical),
        )
        .unwrap();
        assert!(v.decrypt_credential_value("artifact").is_err());
        let caller = v
            .enroll_instance(
                "fixture",
                "",
                &[InstanceScopeInput::new("credential", "artifact")],
            )
            .unwrap();
        let data = b"synthetic artifact";
        let req = json!({"instance_secret":caller.secret,"request":{"instance":caller.instance.id,"credential":"artifact","project":"default","bytes":data.len(),"sha256":digest(&SHA256,data).as_ref()}});
        let mut wrong = req.clone();
        wrong["instance_secret"] = json!("wrong");
        assert!(request(&wrong).is_err());
        let allow = |ticket: &Value| {
            decide(&json!({"id":ticket["id"],"decision":"allow","master_password":MASTER}))
        };
        let first = request(&req).unwrap();
        assert_eq!(collect(&first).unwrap()["pending"], true);
        decide(&json!({"id":first["id"],"decision":"deny"})).unwrap();
        assert!(allow(&first).is_err() && collect(&first).is_err());
        let expired = request(&req).unwrap();
        QUEUE.lock().unwrap()[0].deadline = Instant::now();
        assert!(allow(&expired).is_err());
        let ticket = request(&req).unwrap();
        let mut other = req.clone();
        other["request"]["sha256"] = json!([0u8; 32].to_vec());
        let second = request(&other).unwrap();
        allow(&ticket).unwrap();
        assert!(allow(&ticket).is_err());
        assert!(collect(&json!({"id":second["id"],"receipt":ticket["receipt"]})).is_err());
        assert_eq!(collect(&second).unwrap()["pending"], true);
        let result = collect(&ticket).unwrap();
        assert!(collect(&ticket).is_err());
        let sig = Signature::from_der(
            &STANDARD
                .decode(result["signature_der"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        key.verifying_key().verify(data, &sig).unwrap();
        assert!(key.verifying_key().verify(b"other", &sig).is_err());
        assert!(!result.to_string().contains("PRIVATE KEY"));
        if std::env::var_os("WISPKEY_TEST_NODE_VERIFY").is_some() {
            let status=std::process::Command::new("node").arg("-e").arg(r#"
 const c=require('node:crypto'),r=JSON.parse(process.argv[1]);
 const pub=c.createPublicKey({key:Buffer.from(r.public_key_spki,'base64'),format:'der',type:'spki'});
 process.exit(c.verify('sha256',Buffer.from('synthetic artifact'),pub,Buffer.from(r.signature_der,'base64'))?0:1);
 "#).arg(result.to_string()).status().unwrap();
            assert!(status.success());
        }
        allow(&second).unwrap();
        v.rotate_wisp_token_in_project("default", "artifact")
            .unwrap();
        assert!(collect(&second).is_err());
        let stale = request(&req).unwrap();
        let policy_path = crate::policy::policies_path();
        std::fs::write(&policy_path, "[invalid").unwrap();
        assert!(request(&req).is_err());
        assert!(allow(&stale).is_err());
        std::fs::remove_file(policy_path).unwrap();
        assert!(allow(&stale).is_err());
        assert!(collect(&stale).is_err());
        let no_proof = request(&req).unwrap();
        assert!(decide(&json!({"id":no_proof["id"],"decision":"allow","verified":true})).is_err());
        assert!(collect(&no_proof).is_err());
        #[cfg(unix)]
        tokio::time::timeout(
            Duration::from_secs(45),
            http_round_trip(&caller.instance.id, &caller.secret, MASTER),
        )
        .await
        .unwrap();
    }

    #[cfg(unix)]
    async fn http_round_trip(instance: &str, secret: &str, master: &str) {
        use crate::owner_ipc::{
            dispatch::handle_request, read_request_line, socket_path, write_line, write_metadata,
        };
        rustls::crypto::ring::default_provider()
            .install_default()
            .unwrap();
        let listener = tokio::net::UnixListener::bind(socket_path()).unwrap();
        write_metadata(&socket_path()).unwrap();
        let proxy = tokio::spawn(crate::proxy::start_proxy(0, false));
        let metadata = loop {
            if let Some(metadata) = crate::proxy::lifecycle::read_status().await.metadata {
                break metadata;
            }
            assert!(!proxy.is_finished());
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let server = async {
            for method in ["status", "sign_request", "sign_collect"] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let line = read_request_line(&mut tokio::io::BufReader::new(&mut stream))
                    .await
                    .unwrap()
                    .unwrap();
                let msg: Value = serde_json::from_slice(&line).unwrap();
                assert_eq!(msg["method"], method);
                let reply = handle_request(msg);
                assert_eq!(reply["ok"], true);
                if method == "sign_request" {
                    let id = &reply["result"]["id"];
                    let view = handle_request(json!({"method":"agent_run_list"}));
                    assert_eq!(&view["result"]["runs"][0]["id"], id);
                    assert_eq!(view["result"]["runs"][0]["bytes"], 11 * 1024 * 1024);
                    assert!(view["result"]["runs"][0].get("receipt").is_none());
                    assert_eq!(
                        handle_request(
                            json!({"method":"agent_run_decide","params":{"id":id,"decision":"allow","master_password":master}})
                        )["ok"],
                        true
                    );
                }
                write_line(&mut stream, &reply).await.unwrap();
            }
        };
        let client = async {
            let client = reqwest::Client::builder().no_proxy().build().unwrap();
            let url = format!("{}{}", metadata.address, crate::core::signing::PATH);
            assert_eq!(client.post(&url).send().await.unwrap().status(), 401);
            let post = |target: &str| {
                client
                    .post(target)
                    .header("content-type", "application/octet-stream")
                    .header("x-wispkey-instance-id", instance)
                    .header("x-wispkey-instance-secret", secret)
                    .header("x-wispkey-project", "default")
                    .header("x-wispkey-credential", "artifact")
            };
            for target in [
                format!("{url}?dry_run=true"),
                format!("{url}?unknown=true"),
                format!("{}/api/operations/execute", metadata.address),
            ] {
                let rejected = post(&target).body("synthetic").send().await.unwrap();
                assert_eq!(rejected.status(), 401);
            }
            let reply = post(&url)
                .body(vec![42u8; 11 * 1024 * 1024])
                .send()
                .await
                .unwrap();
            assert_eq!(reply.status(), 200);
            let reply: Value = reply.json().await.unwrap();
            let spki = STANDARD
                .decode(reply["public_key_spki"].as_str().unwrap())
                .unwrap();
            let sig = STANDARD
                .decode(reply["signature_der"].as_str().unwrap())
                .unwrap();
            use p256::pkcs8::DecodePublicKey;
            let public = p256::ecdsa::VerifyingKey::from_public_key_der(&spki).unwrap();
            public
                .verify(
                    &vec![42u8; 11 * 1024 * 1024],
                    &Signature::from_der(&sig).unwrap(),
                )
                .unwrap();
        };
        tokio::join!(client, server);
        proxy.abort();
    }
}
