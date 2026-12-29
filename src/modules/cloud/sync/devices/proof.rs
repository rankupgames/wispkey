//! Subprocess seam for the disposable CLI + Worker proof. Compiled only in
//! the unit test executable. No installed binary, tray or real OS prompt.
use super::*;
use crate::owner_ipc::synthetic_device_request;
use std::io::Read;

const PHRASE: &str = "synthetic-owner-presence-phrase";
const TARGET: &str = "https://api.example.test/v1/status";

// The isolated proof never connects to a provider. Verify the header on
// the owner, then give the real signed result path only an HTTP status.
pub(super) fn owner_response(
    request: crate::core::relay::PreparedRelayHttp,
    _client: &reqwest::Client,
    limit: Duration,
) -> RelayHttpReport {
    assert!(request.url.as_str() == TARGET && request.header_name == "authorization");
    assert!(request.header_value.as_str() == "Bearer synthetic-owner-only-critical-marker");
    assert!(request.api.is_none() && request.body.is_none() && request.method.as_str() == "GET");
    assert!(!limit.is_zero() && limit.as_millis() <= FRESH as u128);
    RelayHttpReport::Delivered { status: 204 }
}

fn step(vault: &Vault, input: &Value) -> Result<Value, Value> {
    let refused = || json!({"code":"test_operation_refused"});
    match input["step"].as_str() {
        Some("setup") => {
            let keys = vault.relay_device_ensure().map_err(|_| refused())?;
            vault
                .relay_set_critical_passphrase(None, PHRASE)
                .map_err(|_| refused())?;
            Ok(
                json!({"id":keys.device_id,"signing":keys.signing_public_key,"encryption":keys.encryption_public_key}),
            )
        }
        Some("review" | "wrong" | "lock" | "narrow") => {
            let preview = synthetic_device_request(&json!({"command":input["command"]}), None)?;
            let id = preview["review_id"].as_str().ok_or_else(refused)?;
            // Declining the system scan must leave exactly this review available
            // for the following explicit passphrase decision.
            #[cfg(target_os = "macos")]
            {
                let declined = synthetic_device_request(
                    &json!({"review_id":id}),
                    Some(|_, reason| {
                        assert!(!reason.is_empty());
                        Err(VaultError::AuthRejected(
                            crate::core::touch_id::SCAN_DECLINED,
                        ))
                    }),
                );
                assert_eq!(declined.unwrap_err()["code"], "touch_id_declined");
            }
            if input["step"] == "lock" {
                Vault::lock_session().map_err(|_| refused())?;
            }
            if input["step"] == "narrow" {
                vault
                    .set_access_ring(
                        "sync-proof",
                        "bound-site",
                        crate::core::access_ring::AccessRing::Critical,
                        None,
                    )
                    .unwrap();
            }
            let phrase = if input["step"] == "wrong" {
                "incorrect"
            } else {
                PHRASE
            };
            let confirmation = json!({"review_id":id,"approval_passphrase":phrase});
            let result = synthetic_device_request(&confirmation, None);
            if input["command"]["action"] == "rotate" && result.is_err() {
                let last: String = vault.db().query_row(
                    "SELECT target_path FROM audit_log WHERE event_type='DeviceAccess' AND denied=1 ORDER BY id DESC LIMIT 1",
                    [], |row| row.get(0),
                ).unwrap();
                assert!(last.ends_with("/rotate"));
            }
            assert!(synthetic_device_request(&confirmation, None).is_err());
            result
        }
        Some("get" | "critical") => {
            let grant = input["grant"].as_str().ok_or_else(refused)?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let s = Session::connect(vault).await.map_err(|_| refused())?;
                // Stop at the same one-use transport boundary without contacting a provider.
                let (delivery, _) = s
                    .use_once(grant, TARGET, None)
                    .await
                    .map_err(|err| json!({"code":crate::cli::devices::reason(&err)}))?;
                if input["step"] == "critical" {
                    let Released::Status(status) = delivery else {
                        return Err(refused());
                    };
                    return Ok(json!({"status":status}));
                }
                let Released::Http(request) = delivery else {
                    return Err(refused());
                };
                if request.url.as_str() != TARGET
                    || request.header_name != "authorization"
                    || request.header_value.as_str()
                        != "Bearer synthetic-cloud-value-never-service-plaintext"
                {
                    return Err(refused());
                }
                Ok(json!({"delivered":true}))
            })
        }
        Some("fill" | "deny") => {
            let id = input["id"].as_str().ok_or_else(refused)?;
            let request = browser::status(vault, id).map_err(|_| refused())?;
            if request.origin != "https://login.example.test" {
                return Err(refused());
            }
            let login =
                crate::browser_host::finish_approval(vault, &request, Ok(input["step"] == "fill"))
                    .map_err(|_| refused())?;
            if login.username != "fixture@example.test"
                || login.password != "synthetic-device-login-marker"
            {
                return Err(refused());
            }
            browser::finish(vault, id, true).map_err(|_| refused())?;
            Ok(json!({"filled":true}))
        }
        _ => Err(refused()),
    }
}

fn recover_fixture(root: &std::path::Path, input: &Value) -> Result<Value, Value> {
    use crate::core::access_ring::AccessRing;
    let v = Vault::open_with_session().unwrap();
    let paths =
        ["owner.wkcred", "offline.wkcred"].map(|file| root.join(file).to_str().unwrap().to_owned());
    let restored = crate::sharing::recovery::recover(
        &v,
        &paths,
        "synthetic-separate-bundle-passphrase",
        &mut |review| {
            assert!(review["restore_data_only"][0]["auth"]["revoked"] == true);
            assert!(review["restore_data_only"][0]["ring"] == "routine");
            assert!(review["restore_data_only"][0]["project"] == "sync-proof");
            assert!(!review.to_string().contains("synthetic-cloud-"));
            Ok(Zeroizing::new(
                if input["step"] == "recover" {
                    "synthetic-vault-password"
                } else {
                    "wrong"
                }
                .into(),
            ))
        },
    )
    .map_err(|e| json!({"code":crate::cli::devices::reason(&e)}))?;
    let c = v
        .get_credential_in_project("sync-proof", "bound-key")
        .unwrap();
    assert!(c.hosts == ["api.example.test"]);
    assert!(v.transport_access_ring(&c.id).unwrap() == AccessRing::Routine);
    let auth = v.auth_metadata_for_id(&c.id).unwrap().unwrap();
    assert!(
        auth.revoked_at.is_some()
            && auth.use_until.is_some()
            && auth.origins == ["https://api.example.test"]
    );
    assert!(v.ensure_auth_usable(&c.id, false, None).is_err());
    assert!(v.credential_count().unwrap() == 2 && !v.relay_device_configured().unwrap());
    assert!(
        v.db()
            .query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='device_custody')",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    Ok(restored)
}

#[test]
#[ignore = "driven by the local cross-repository device fixture"]
fn device_step() {
    // Do not even open a vault outside the private loopback test harness.
    let root = std::env::temp_dir().canonicalize().unwrap();
    let path = Vault::vault_dir().canonicalize().unwrap();
    assert!(
        root.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("wispkey-ciphertext-")
    );
    assert!(path.parent() == Some(&root));
    let input: Value = serde_json::from_reader(std::io::stdin().take(16384)).unwrap();
    let result = if path == root.join("recovery") {
        assert!(matches!(
            input["step"].as_str(),
            Some("recover" | "wrong-recovery")
        ));
        assert!(!config_path().try_exists().unwrap());
        recover_fixture(&root, &input)
    } else {
        assert!(matches!(
            path.file_name().unwrap().to_str(),
            Some("first" | "second" | "third")
        ));
        let config = load_config().unwrap();
        let url = url::Url::parse(&config.api_url).unwrap();
        assert!(
            config.user_id.as_deref() == Some("user_trustedfixture")
                && url.scheme() == "http"
                && url.host_str() == Some("127.0.0.1")
                && url.port().is_some()
        );
        step(&Vault::open_with_session().unwrap(), &input)
    };
    let output = match result {
        Ok(value) => value,
        Err(value) => json!({"denied":true,"reason":value["code"]}),
    };
    println!("fixture_result={output}");
}
