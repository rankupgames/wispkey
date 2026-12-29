use super::shared::{json_output, print_json};
use crate::cloud::{self, CloudClient, CloudError, CloudTier};
use crate::core::Vault;
use crate::core::relay::RelayRequest;
use std::time::Duration;

// Leave room for clock skew inside the Cloud's five-minute admission cap.
const RELAY_CLI_LIFETIME: Duration = Duration::from_secs(270);
const RELAY_CLI_POLL: Duration = Duration::from_secs(2);

async fn sync_config() -> Result<cloud::CloudConfig, CloudError> {
    if cloud::renew_sync_if_due().await.is_err() {
        tracing::warn!("could not renew Cloud sync sign-in");
    }
    cloud::load_config()
}

pub async fn handle_cloud_status(remote: bool) {
    let config = match if remote {
        sync_config().await
    } else {
        cloud::load_config()
    } {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {}", e);
            crate::cli::exit(1);
        }
    };
    if config.has_active_session() && Vault::exists() {
        let opened = Vault::open_with_session()
            .or_else(|error| if remote { Err(error) } else { Vault::open() });
        match opened {
            Ok(vault) => {
                let client = CloudClient::new(config.clone());
                match client.sync_status(&vault, remote).await {
                    Ok(status) => {
                        #[cfg(feature = "experimental-background-sync")]
                        let status = {
                            let mut status = status;
                            status["background"] = cloud::background::summary(&config)
                                .unwrap_or_else(|_| serde_json::json!({"state":"unavailable"}));
                            status
                        };
                        if json_output() {
                            print_json(status);
                        } else {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&status).expect("status serializes")
                            );
                        }
                        return;
                    }
                    Err(error) => {
                        print_cloud_error(&error);
                        crate::cli::exit(1);
                    }
                }
            }
            Err(error) => {
                eprintln!("Error: {error}");
                crate::cli::exit(1);
            }
        }
    } else if remote {
        eprintln!("Error: remote status requires an authenticated session and an unlocked vault");
        crate::cli::exit(1);
    }
    let status = match cloud::summarize_local_cloud_status(&config) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error: {}", e);
            crate::cli::exit(1);
        }
    };
    if json_output() {
        let mut output = serde_json::to_value(&status).expect("cloud status is serializable");
        output["source"] = serde_json::json!("local");
        #[cfg(feature = "experimental-background-sync")]
        {
            output["background"] = cloud::background::summary(&config)
                .unwrap_or_else(|_| serde_json::json!({"state":"unavailable"}));
        }
        output["remote_verified"] = serde_json::json!(false);
        output["sync_available"] = serde_json::json!(true);
        output["pending_changes"] = serde_json::json!("unknown_until_unlocked");
        output["api_url"] = serde_json::json!(config.api_url);
        output["last_sync"] = serde_json::json!(config.last_sync);
        output["reauthentication_required"] =
            serde_json::json!(config.clerk_session_token.is_some() && !status.authenticated);
        output["session_expires_at"] = serde_json::json!(
            config
                .oauth_session
                .as_ref()
                .map(|session| session.expires_at)
        );
        print_json(output);
        return;
    }
    if !status.authenticated {
        println!("WispKey Cloud: not connected");
        if config.clerk_session_token.is_some() {
            println!(
                "Saved session is expired, legacy, or has changed bindings. Run `wispkey cloud login` again."
            );
        } else {
            println!("Run `wispkey cloud login` to connect.");
        }
        println!("Pricing: Personal free local-only | Cloud $1.99/mo | Enterprise contact us");
        println!("API: {}", config.api_url);
        return;
    }
    println!("WispKey Cloud: connected (local session)");
    println!("API:          {}", config.api_url);
    println!("Tier:         {}", cloud_tier_label(&status.tier));
    if let Some(user_id) = config.user_id.as_ref() {
        println!("User ID:      {}", user_id);
    }
    if let Some(org_id) = config.org_id.as_ref() {
        println!("Org ID:       {}", org_id);
    }
    if let Some(last) = config.last_sync.as_ref() {
        println!("Last sync:    {}", last);
    }
    println!("Partitions (local manifest): {}", status.synced_partitions);
    println!(
        "Storage:      {} / {} bytes (local estimate until API is live)",
        status.storage_used_bytes, status.storage_limit_bytes
    );
}

/// Opens an interactive WispKey Cloud login and persists the local session.
pub async fn handle_cloud_login() {
    let config = match cloud::load_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {}", e);
            crate::cli::exit(1);
        }
    };
    let mut client = CloudClient::new(config);
    match client.login().await {
        Ok(_) => {
            if json_output() {
                print_json(serde_json::json!({"ok":true,"authenticated":true}));
            } else {
                println!("Logged in to WispKey Cloud.");
            }
        }
        Err(e) => {
            print_cloud_error(&e);
            crate::cli::exit(1);
        }
    }
}

/// Clears the stored WispKey Cloud session from local configuration.
pub async fn handle_cloud_logout() {
    let config = match cloud::load_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {}", e);
            crate::cli::exit(1);
        }
    };
    let mut client = CloudClient::new(config);
    match client.logout().await {
        Ok(report) => {
            if json_output() {
                print_json(serde_json::to_value(&report).expect("logout report serializes"));
            } else {
                println!("{}", report.warning);
                println!("Remote revocation: {}", report.remote_revocation);
                if let Some(expires_at) = report.may_remain_valid_until {
                    println!("Token expiry (Unix seconds): {expires_at}");
                }
            }
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            crate::cli::exit(1);
        }
    }
}

fn relay_client() -> CloudClient {
    CloudClient::for_relay().unwrap_or_else(|error| {
        print_cloud_error(&error);
        crate::cli::exit(1)
    })
}

fn print_relay_status(status: &cloud::RelayStatus, requester: Option<&cloud::RequesterIdentity>) {
    if json_output() {
        let mut output = serde_json::to_value(status).expect("relay status serializes");
        output["requester"] = serde_json::to_value(requester).expect("identity serializes");
        print_json(output);
        return;
    }
    println!(
        "Relay sign-in: {}",
        if status.authenticated {
            "active"
        } else {
            "inactive"
        }
    );
    if let Some(account) = &status.account_id {
        println!("Account:       {account}");
    }
    if let Some(origin) = &status.api_origin {
        println!("Cloud:         {origin}");
    }
    if let Some(expires_at) = status.expires_at {
        println!("Expires (Unix seconds): {expires_at}");
    }
    match requester {
        Some(identity) => {
            println!("Requester key: {}", identity.signing_public_key);
            println!("Reply key:     {}", identity.reply_public_key);
        }
        None => println!("Requester key: not initialized"),
    }
}

fn exit_on_cloud_error<T>(result: Result<T, CloudError>) -> T {
    result.unwrap_or_else(|error| {
        print_cloud_error(&error);
        crate::cli::exit(1)
    })
}

/// Opens a browser sign-in for the separate `wispkey:relay` grant. With
/// `requester`, it also creates this device's requester keys once.
pub async fn handle_cloud_relay_login(requester: bool) {
    let status = exit_on_cloud_error(relay_client().relay_login().await);
    let identity = if requester {
        Some(exit_on_cloud_error(cloud::ensure_relay_requester()))
    } else {
        exit_on_cloud_error(cloud::relay_requester_identity())
    };
    print_relay_status(&status, identity.as_ref());
}

/// One local offer, one claim. Never resubmit an uncertain claim.
pub async fn handle_dot_offer(action: &str, client_id: Option<&str>) {
    let (flow, _) = exit_on_cloud_error(cloud::RequesterFlow::load_enrolled());
    let id = uuid::Uuid::new_v4().to_string();
    let mut offer = serde_json::json!({"op":"offer","id":id,"action":action});
    if let Some(client_id) = client_id {
        offer["client_id"] = client_id.into();
    }
    if exit_on_requester_error(flow.dot(offer).await) != "available" {
        exit_on_requester_error::<()>(Err(cloud::RequesterError::ResultMismatch));
    }
    let deadline = tokio::time::Instant::now() + RELAY_CLI_LIFETIME;
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(RELAY_CLI_POLL).await;
        let claim = serde_json::json!({"op":"claim","id":id});
        match exit_on_requester_error(flow.dot(claim).await).as_str() {
            "available" => continue,
            "claimed" => {
                print_json(serde_json::json!({"id":id}));
                return;
            }
            _ => break,
        }
    }
    exit_on_requester_error::<()>(Err(cloud::RequesterError::Unconfirmed));
}

pub async fn handle_dot_finish(id: uuid::Uuid, state: &str) {
    let (flow, _) = exit_on_cloud_error(cloud::RequesterFlow::load_enrolled());
    let finish = serde_json::json!({"op":"finish","id":id.to_string(),"state":state});
    if exit_on_requester_error(flow.dot(finish).await) != state {
        exit_on_requester_error::<()>(Err(cloud::RequesterError::ResultMismatch));
    }
}

/// Shows relay sign-in metadata and public requester keys. Never creates keys.
pub fn handle_cloud_relay_status() {
    let status = exit_on_cloud_error(cloud::relay_status());
    let identity = exit_on_cloud_error(cloud::relay_requester_identity());
    if let Some(project) = exit_on_cloud_error(cloud::enrollment_summary()) {
        if json_output() {
            let mut output = serde_json::to_value(&status).expect("relay status serializes");
            output["requester"] = serde_json::to_value(&identity).expect("identity serializes");
            output["headless_enrollment_project"] = serde_json::Value::String(project);
            print_json(output);
        } else {
            print_relay_status(&status, identity.as_ref());
            println!("Headless enrollment saved for project: {project}");
        }
        return;
    }
    print_relay_status(&status, identity.as_ref());
}

/// Changes or shows the local opt-in. This sends nothing.
pub fn handle_cloud_relay_reports(state: &str, create_projects: bool) {
    if create_projects && state != "on" {
        eprintln!("Use --create-projects only with `reports on`.");
        crate::cli::exit(2);
    }
    if state != "status" {
        exit_on_cloud_error(cloud::set_machine_reports(state == "on", create_projects));
    }
    let setting = exit_on_cloud_error(cloud::machine_report_setting());
    if json_output() {
        print_json(serde_json::to_value(setting).expect("report setting serializes"));
        return;
    }
    let shown = |enabled| if enabled { "on" } else { "off" };
    println!("Machine reports: {}", shown(setting.machine_reports));
    println!("Create Cloud projects: {}", shown(setting.create_projects));
}

pub async fn handle_cloud_relay_invite(project: &str, output: &std::path::Path) {
    let expires_at = exit_on_cloud_error(cloud::create_enrollment_invite(project, output).await);
    if json_output() {
        print_json(serde_json::json!({ "project": project, "expires_at_ms": expires_at }));
    } else {
        println!("Private enrollment invite written. It expires in ten minutes.");
    }
}

pub async fn handle_cloud_relay_enroll(invite_file: &std::path::Path, label: &str, renew: bool) {
    exit_on_cloud_error(cloud::enroll_requester(invite_file, label, renew).await);
    if json_output() {
        print_json(serde_json::json!({ "enrolled": true }));
    } else {
        println!("The owner approved enrollment for this device.");
    }
}

/// Revokes the owner's invite and the requester grant it issued.
pub async fn handle_cloud_relay_revoke_enrollment(invite_file: &std::path::Path) {
    exit_on_cloud_error(cloud::revoke_enrollment(invite_file).await);
    if json_output() {
        print_json(serde_json::json!({ "revoked": true }));
    } else {
        println!("Headless enrollment revoked.");
    }
}

/// Requests approval for this requester identity to use one project.
pub async fn handle_cloud_relay_pair(project: &str, label: &str) {
    let (flow, _lock) = exit_on_cloud_error(cloud::RequesterFlow::load_for_pairing());
    let receipt = exit_on_requester_error(
        flow.submit_pairing(project, label, RELAY_CLI_LIFETIME)
            .await,
    );
    let request_id = confirmed_relay_request_id(&receipt);
    let code = receipt
        .comparison_code()
        .expect("pairing receipt includes its code");
    eprintln!("Compare device code {code} in the owner tray before approving.");
    let result = exit_on_wait_error(request_id, flow.wait(&receipt, RELAY_CLI_POLL).await);
    print_requester_outcome(request_id, &result, true);
}

pub async fn handle_cloud_relay_import(path: &std::path::Path, keys: &[String]) {
    let (flow, project) = exit_on_cloud_error(cloud::RequesterFlow::load_enrolled());
    let batch = crate::local_import::read_relay_import(path, keys).unwrap_or_else(|error| {
        eprintln!("Error: {error}");
        crate::cli::exit(1);
    });
    let receipt = exit_on_requester_error(
        flow.submit_import(&project, batch, RELAY_CLI_LIFETIME)
            .await,
    );
    let id = confirmed_relay_request_id(&receipt);
    eprintln!("Review import {id} in the owner tray.");
    let result = exit_on_wait_error(id, flow.wait(&receipt, RELAY_CLI_POLL).await);
    if result.outcome() != cloud::RequesterOutcome::Released {
        print_requester_outcome(id, &result, false);
    } else if json_output() {
        print_json(serde_json::json!({"request_id":id.to_string(),"outcome":"imported"}));
    } else {
        println!("Import saved by owner.");
    }
}

/// Reviewed fields of one relay upload; the body comes from `file` or stdin (`-`).
pub struct RelayUploadArgs {
    pub project: String,
    pub credential: String,
    pub method: String,
    pub url: String,
    pub content_type: String,
    pub file: std::path::PathBuf,
    pub select: Option<String>,
}

/// Sends one owner-approved HTTPS upload of at most 32 MiB through the relay proxy.
pub async fn handle_cloud_relay_upload(args: RelayUploadArgs) {
    use std::io::Read;
    let limit = crate::core::relay::MAX_UPLOAD_BYTES;
    let mut body = Vec::new();
    let read = if args.file.as_os_str() == "-" {
        std::io::stdin().take(limit + 1).read_to_end(&mut body)
    } else {
        std::fs::File::open(&args.file).and_then(|file| file.take(limit + 1).read_to_end(&mut body))
    };
    if read.is_err() || body.is_empty() || body.len() as u64 > limit {
        eprintln!("Upload must be 1 byte to 32 MiB and readable");
        crate::cli::exit(1);
    }
    let input = serde_json::json!({
        "project": args.project,
        "credential": args.credential,
        "method": args.method.to_ascii_uppercase(),
        "target": crate::core::relay::ApiTarget {
            url: args.url,
            json: None,
            upload: Some(crate::core::relay::UploadMeta::for_body(&args.content_type, &body)),
            select: args.select,
        },
    });
    let input = serde_json::to_vec(&input).expect("upload input serializes");
    print_relay_api_result(crate::proxy::request_upload(&input, body).await);
}

/// Sends one owner-approved HTTPS API call read from stdin through the relay proxy.
pub async fn handle_cloud_relay_api() {
    use std::io::Read;
    let mut bytes = Vec::new();
    if std::io::stdin().take(2049).read_to_end(&mut bytes).is_err() || bytes.len() > 2048 {
        eprintln!("Invalid input or request exceeds 2048 bytes");
        crate::cli::exit(1);
    }
    print_relay_api_result(crate::proxy::request_api(&bytes).await);
}

/// Prints the proxy reply and exits nonzero unless the reviewed call succeeded.
fn print_relay_api_result(result: Result<serde_json::Value, &'static str>) {
    let result = result.unwrap_or_else(|error| {
        eprintln!("{error}");
        crate::cli::exit(1);
    });
    println!("{result}");
    if !crate::proxy::relay_api_succeeded(&result) {
        crate::cli::exit(1);
    }
}

/// Sends one approved HTTPS read using the remote owner vault.
pub async fn handle_cloud_relay_request(project: &str, credential: &str, method: &str, url: &str) {
    let action = match method {
        "get" => "http.get",
        "head" => "http.head",
        _ => {
            eprintln!("Error: relay requests support GET and HEAD");
            crate::cli::exit(1);
        }
    };
    let flow = exit_on_cloud_error(cloud::RequesterFlow::load());
    let receipt = exit_on_requester_error(
        flow.submit(
            &RelayRequest {
                project: project.into(),
                credential: credential.into(),
                action: action.into(),
                target: url.into(),
            },
            RELAY_CLI_LIFETIME,
        )
        .await,
    );
    let request_id = confirmed_relay_request_id(&receipt);
    let result = exit_on_wait_error(request_id, flow.wait(&receipt, RELAY_CLI_POLL).await);
    print_requester_outcome(request_id, &result, false);
}

fn confirmed_relay_request_id(receipt: &cloud::RequesterReceipt) -> uuid::Uuid {
    exit_on_requester_error(
        receipt
            .server_id()
            .ok_or(cloud::RequesterError::Unconfirmed),
    )
}

fn exit_on_requester_error<T>(result: Result<T, cloud::RequesterError>) -> T {
    result.unwrap_or_else(|error| {
        eprintln!("Error: {error}");
        crate::cli::exit(1);
    })
}

/// The owner can still decide a confirmed request, so its ID stays visible.
fn exit_on_wait_error<T>(id: uuid::Uuid, result: Result<T, cloud::RequesterError>) -> T {
    if result.is_err() {
        eprintln!("Request {id}");
    }
    exit_on_requester_error(result)
}

fn print_requester_outcome(id: uuid::Uuid, callback: &cloud::RequesterCallback, pairing: bool) {
    let outcome = callback.outcome();
    let released = outcome == cloud::RequesterOutcome::Released;
    let label = if released && pairing {
        serde_json::Value::String("paired".into())
    } else {
        serde_json::to_value(outcome).expect("outcome serializes")
    };
    if json_output() {
        print_json(
            serde_json::json!({"request_id": id.to_string(), "outcome": label, "http_status": callback.http_status()}),
        );
    } else {
        println!("Request {id}");
        println!("Relay outcome: {}", label.as_str().expect("outcome label"));
        if let Some(status) = callback.http_status() {
            println!("HTTP status: {status}");
        }
    }
    if !released {
        crate::cli::exit(1);
    }
}

/// Clears the local relay grant first; sync sign-in stays unchanged.
pub async fn handle_cloud_relay_logout() {
    let removed_enrollment = exit_on_cloud_error(cloud::clear_enrollment());
    match relay_client().relay_logout().await {
        Ok(report) => {
            if json_output() {
                let mut output = serde_json::to_value(&report).expect("logout report serializes");
                if removed_enrollment {
                    output["local_headless_enrollment_removed"] = serde_json::Value::Bool(true);
                }
                print_json(output);
            } else {
                if removed_enrollment {
                    println!("Local headless enrollment removed.");
                }
                println!("{}", report.warning);
                println!("Remote revocation: {}", report.remote_revocation);
                if let Some(expires_at) = report.may_remain_valid_until {
                    println!("Token expiry (Unix seconds): {expires_at}");
                }
            }
        }
        Err(error) => {
            print_cloud_error(&error);
            crate::cli::exit(1);
        }
    }
}

/// Synchronizes one partition or all tracked partitions in the active project.
pub async fn handle_cloud_transfer(
    partition: Option<&str>,
    mode: cloud::SyncMode,
    passphrase_file: Option<&str>,
    resolution: Option<(&str, &str)>,
) {
    let vault = Vault::open_with_session().unwrap_or_else(|error| {
        eprintln!("Error: {error}");
        crate::cli::exit(1)
    });
    let config = sync_config().await.unwrap_or_else(|error| {
        print_cloud_error(&error);
        crate::cli::exit(1)
    });
    let passphrase = super::shared::prompt_export_bundle_passphrase(passphrase_file);
    let client = CloudClient::new(config);
    let result = if let Some(partition) = partition {
        client
            .synchronize_partition(&vault, partition, &passphrase, mode, resolution)
            .await
            .map(|result| vec![result])
    } else {
        client.sync_all(&vault, &passphrase).await
    };
    match result {
        Ok(results) => {
            if json_output() {
                print_json(serde_json::json!({"ok":true,"partitions":results}));
            } else {
                for result in results {
                    println!(
                        "{} / {}: {} (revision {})",
                        result.project,
                        result.partition_name,
                        result.outcome,
                        result.remote_revision.as_deref().unwrap_or("absent")
                    );
                    if result.local_changes_pending {
                        println!("Local changes remain pending; run sync again.");
                    }
                    if let Some(path) = result.recovery_path {
                        println!("Encrypted recovery copy: {path}");
                    }
                }
            }
        }
        Err(error) => {
            if json_output() {
                let status = client.sync_status(&vault, false).await.ok();
                print_json(
                    serde_json::json!({"ok":false,"error":error.to_string(),"status":status}),
                );
            } else {
                print_cloud_error(&error);
            }
            crate::cli::exit(1);
        }
    }
}

/// Saves one verified encrypted snapshot to a new file without opening a vault.
pub async fn handle_cloud_download(
    project: &str,
    partition: &str,
    expected_revision: Option<&str>,
    destination: &str,
) {
    let config = sync_config().await.unwrap_or_else(|error| {
        print_cloud_error(&error);
        crate::cli::exit(1)
    });
    let mut client = CloudClient::new(config);
    match client
        .download_ciphertext(
            project,
            partition,
            expected_revision,
            std::path::Path::new(destination),
        )
        .await
    {
        Ok(result) if json_output() => print_json(result),
        Ok(result) => println!(
            "{project} / {partition}: encrypted snapshot saved to {destination} (revision {}); not decrypted or imported",
            result["remote_revision"].as_str().unwrap_or("unknown")
        ),
        Err(error) => {
            print_cloud_error(&error);
            crate::cli::exit(1);
        }
    }
}

fn cloud_tier_label(tier: &CloudTier) -> &'static str {
    match tier {
        CloudTier::Personal => "Personal",
        CloudTier::Cloud => "Cloud",
        CloudTier::Enterprise => "Enterprise",
    }
}

pub fn handle_cloud_recover(path: &str, passphrase_file: Option<&str>) {
    let vault = Vault::open_with_session().unwrap_or_else(|error| {
        eprintln!("Error: {error}");
        crate::cli::exit(1)
    });
    let passphrase = super::shared::prompt_import_bundle_passphrase(passphrase_file);
    match cloud::recover_partition(&vault, std::path::Path::new(path), &passphrase) {
        Ok(result) => {
            if json_output() {
                print_json(result);
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result).expect("recovery metadata serializes")
                );
            }
        }
        Err(error) => {
            print_cloud_error(&error);
            crate::cli::exit(1);
        }
    }
}

fn print_cloud_error(error: &CloudError) {
    match error {
        CloudError::Vault(vault_error) => eprintln!("Error: {}", vault_error),
        other => eprintln!("Error: {}", other),
    }
}

#[cfg(feature = "experimental-background-sync")]
#[derive(clap::Subcommand)]
pub enum BackgroundCommand {
    /// Enable one manually paired partition with a native owner approval
    Enable {
        partition: String,
        /// Owner-only file containing a signed device ticket
        #[arg(long)]
        approval: std::path::PathBuf,
    },
    /// Forget this partition's local schedule and sealed passphrase
    Disable { partition: String },
    /// Show local worker state without contacting Cloud
    Status,
    /// Run the scheduler on a device without owner IPC, until interrupted
    Run,
}

#[cfg(feature = "experimental-background-sync")]
async fn background_command(command: BackgroundCommand) -> cloud::CloudResult<serde_json::Value> {
    use cloud::background;
    if matches!(command, BackgroundCommand::Run) {
        tokio::select! {
            _=background::run_worker()=>return Err(CloudError::ApiError("scheduler_stopped".into())),
            result=tokio::signal::ctrl_c()=>return result.map(|_|serde_json::json!({"state":"stopped"}))
                .map_err(|_|CloudError::ApiError("interrupt_unavailable".into())),
        }
    }
    let config = cloud::load_config()?;
    if matches!(command, BackgroundCommand::Status) {
        return background::summary(&config);
    }
    let vault = Vault::open_with_session()?;
    let mut client = CloudClient::new(config);
    match command {
        BackgroundCommand::Enable {
            partition,
            approval,
        } => {
            use std::io::IsTerminal;
            let fail = || CloudError::ApiError("owner_approval_required".into());
            let raw =
                crate::secure_files::read_private_string(&approval, 32768).map_err(|_| fail())?;
            let ticket = serde_json::from_str(&raw).map_err(|_| fail())?;
            if !std::io::stdin().is_terminal() {
                return Err(fail());
            }
            let passphrase = zeroize::Zeroizing::new(
                rpassword::prompt_password("Partition passphrase for automatic sync: ")
                    .map_err(|_| fail())?,
            );
            client
                .enable_background(&vault, &partition, ticket, &passphrase)
                .await?;
            Ok(serde_json::json!({"state":"pending","partition":partition}))
        }
        BackgroundCommand::Disable { partition } => {
            client.disable_background(&vault, &partition)?;
            Ok(serde_json::json!({"state":"disabled","partition":partition}))
        }
        _ => unreachable!(),
    }
}

#[cfg(feature = "experimental-background-sync")]
pub async fn handle_cloud_background(command: BackgroundCommand) {
    match background_command(command).await {
        Ok(result) => print_json(result),
        Err(error) => {
            let reason = match error {
                CloudError::NotAuthenticated => "Sign in to Cloud.",
                CloudError::Network(_) => "Cloud is offline. No approval was confirmed.",
                CloudError::Vault(
                    crate::core::VaultError::Locked | crate::core::VaultError::SessionExpired,
                ) => "Unlock the local vault.",
                CloudError::ApiError(ref s) if s == "already_enabled" => {
                    "Disable this partition before replacing the approval."
                }
                CloudError::ApiError(ref s) if s == "not_enabled" => {
                    "This partition has no local schedule."
                }
                CloudError::ApiError(ref s) if s == "manual_pairing_required" => {
                    "Sync this partition manually before enabling it."
                }
                _ => {
                    "Cannot confirm automatic sync. Check the current account, partition, enrollment and owner approval."
                }
            };
            eprintln!("{reason}");
            crate::cli::exit(1)
        }
    }
}

#[cfg(feature = "experimental-sync")]
#[derive(clap::Subcommand)]
pub enum AutoCommand {
    /// Print this vault's public approval request for an already paired partition
    Prepare {
        #[arg(long)]
        project: String,
        partition: String,
    },
    /// Verify the approved pair and save encrypted consent in this unlocked vault
    On {
        #[arg(long)]
        project: String,
        partition: String,
        /// Read the bundle passphrase once from standard input instead of a hidden prompt
        #[arg(long)]
        bundle_passphrase_stdin: bool,
    },
    /// Cancel pending setup or stop local polling and discard the saved bundle passphrase
    Off,
    /// Stop both devices at the Worker. Previously copied data cannot be erased
    Revoke,
    /// Inspect this device's local state without a network request
    Status,
    /// Reconcile once with the same checks as the desktop
    Once,
    /// Poll without a desktop session for a bounded number of seconds
    Run {
        #[arg(long,value_parser=clap::value_parser!(u64).range(1..=3600))]
        for_seconds: u64,
    },
}

#[cfg(feature = "experimental-sync")]
fn auto_passphrase(stdin: bool) -> Result<zeroize::Zeroizing<String>, CloudError> {
    use std::io::{IsTerminal, Read};
    let mut password = zeroize::Zeroizing::new(String::new());
    let failed = || CloudError::ApiError("automatic_sync_passphrase_unavailable".into());
    if stdin {
        std::io::stdin()
            .take(16_387)
            .read_to_string(&mut password)
            .map_err(|_| failed())?;
        let end = password.trim_end_matches(['\r', '\n']).len();
        if password.len() > 16_386 {
            return Err(failed());
        }
        password.truncate(end);
    } else if std::io::stdin().is_terminal() {
        *password = rpassword::prompt_password("Bundle passphrase: ").map_err(|_| failed())?;
    } else {
        return Err(failed());
    }
    Ok(password)
}

#[cfg(feature = "experimental-sync")]
pub async fn handle_cloud_auto(command: AutoCommand) {
    use cloud::auto;
    let result = match command {
        AutoCommand::Prepare { project, partition } => auto::prepare(&project, &partition),
        AutoCommand::On {
            project,
            partition,
            bundle_passphrase_stdin,
        } => match auto_passphrase(bundle_passphrase_stdin) {
            Ok(password) => auto::enable(&project, &partition, password).await,
            Err(error) => Err(error),
        },
        AutoCommand::Off => auto::disable(),
        AutoCommand::Revoke => auto::revoke().await,
        AutoCommand::Once => auto::once().await,
        AutoCommand::Status => Ok(auto::status()),
        AutoCommand::Run { for_seconds } => auto::run(for_seconds).await,
    };
    match result {
        Ok(report) => print_json(report),
        Err(error) => {
            if json_output() {
                print_json(
                    serde_json::json!({"ok":false,"status":auto::status(),"error":error.to_string()}),
                );
            } else {
                print_cloud_error(&error)
            }
            crate::cli::exit(1)
        }
    }
}

/// Explicit foreground opt-in; no environment passphrase fallback or enrollment.
#[cfg(feature = "experimental-sync")]
pub async fn handle_cloud_watch(
    partitions: &[String],
    passphrase_file: &str,
    seconds: Option<u64>,
) {
    let contents =
        crate::secure_files::read_private_string(std::path::Path::new(passphrase_file), 16 * 1024)
            .map(zeroize::Zeroizing::new)
            .unwrap_or_else(|_| {
                eprintln!("Error: watch_passphrase_file_unavailable");
                crate::cli::exit(1)
            });
    let passphrase = zeroize::Zeroizing::new(contents.trim_end_matches(['\n', '\r']).to_owned());
    if passphrase.chars().count() < 12 {
        drop(passphrase);
        drop(contents);
        eprintln!("Error: watch_passphrase_too_short");
        crate::cli::exit(1);
    }
    let result = cloud::watch::watch_partitions(partitions, &passphrase, seconds).await;
    // Ensure passphrase buffers are wiped before any process::exit path.
    drop(passphrase);
    drop(contents);
    match result {
        Ok(report) => print_json(serde_json::json!({"ok":true,"watch":report})),
        Err(error) => {
            print_cloud_error(&error);
            crate::cli::exit(1);
        }
    }
}
