//! Authenticated transport. A Cloud login cannot claim or replace the owner.
//! No local session lock or SQLite transaction spans network I/O or a prompt.
use super::*;
use crate::core::relay::trusted::{
    Decision, FRESH, GrantSpec, Owner, Peer, Released, Remote, Review, Scope, Signer, State, Use,
    audit_device, grant_action, now,
};
use crate::core::{
    WebsiteLoginPayload, browser,
    relay::{CriticalConfirmation, VerifiedOwner},
};
use crate::proxy::relay::{RelayHttpReport, relay_http_client_builder, send_relay_http};
use serde_json::Value;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const PATH: &str = "/api/v1/devices";
#[cfg(test)]
mod proof;
#[cfg(test)]
mod tests;
const NO_DEVICE: VaultError = VaultError::AuthRejected("device unavailable");
const STALE: VaultError = VaultError::AuthRejected("device permission expired or changed");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    v: u8,
    ok: Option<bool>,
    devices: Option<Vec<Remote>>,
    device: Option<Remote>,
    answer: Option<String>,
    answer_until: Option<i64>,
}

pub(crate) struct Session<'a> {
    client: CloudClient,
    owner: Owner,
    endpoint: String,
    vault: &'a Vault,
}

pub(crate) enum Confirm<'a> {
    Terminal(fn(&Value) -> CloudResult<Zeroizing<String>>),
    Desktop(CriticalConfirmation<'a>),
}

enum Plan {
    Grant(Box<Review>),
    Respond(Box<Decision>),
}

/// Never serialized. Desktop callers get a local one-use handle to the same
/// reviewed snapshot the terminal uses. A lock or sign-in change invalidates it.
pub(crate) struct Approval {
    plan: Plan,
    session: String,
    started: Instant,
}

impl Approval {
    pub(crate) fn audit_context(&self) -> (&str, &'static str) {
        match &self.plan {
            Plan::Grant(review) => review.audit_context(),
            Plan::Respond(request) => (request.id(), "respond"),
        }
    }

    pub(crate) fn summary(&self) -> Value {
        match &self.plan {
            Plan::Grant(g) => g.summary(),
            Plan::Respond(r) => r.review(),
        }
    }

    pub(crate) fn current(&self) -> bool {
        let deadline = match &self.plan {
            Plan::Grant(review) => review.deadline(),
            Plan::Respond(request) => request.deadline(),
        };
        self.started.elapsed() < Duration::from_secs(120) && now() < deadline
    }
}

impl<'a> Session<'a> {
    pub(crate) async fn connect(vault: &'a Vault) -> CloudResult<Self> {
        vault.pin_loaded_session()?;
        vault.operation_session_binding()?;
        renew_sync_if_due().await?;
        let client = CloudClient::new(load_config()?);
        client.ensure_authenticated()?;
        client.check_tier_limit("trusted devices")?;
        let endpoint = client.base_url()?;
        let request = client.request(reqwest::Method::GET, "/api/v1/devices/owner")?;
        let response = request
            .send()
            .await
            .map_err(|e| network_error(e, "device_offline"))?;
        match response.status().as_u16() {
            404 => return Err(invalid("trusted_devices_disabled")),
            409 => return Err(invalid("registered_owner_required")),
            _ => CloudClient::check_response(&response)?,
        }
        let owner: Owner =
            serde_json::from_slice(&CloudClient::response_bytes(response, 2048).await?)
                .map_err(|_| invalid("invalid_device_owner"))?;
        owner.validate(
            client
                .config
                .user_id
                .as_deref()
                .ok_or(CloudError::NotAuthenticated)?,
        )?;
        let session = Self {
            client,
            owner,
            endpoint,
            vault,
        };
        session.check()?;
        Ok(session)
    }

    fn check(&self) -> CloudResult<()> {
        check_cloud_session(&self.client.config)?;
        self.vault.pin_loaded_session()?;
        Ok(())
    }

    /// Guard the last local read/write, in the same order as partition import.
    fn guarded<T>(&self, f: impl FnOnce(&Vault) -> crate::core::Result<T>) -> CloudResult<T> {
        let tx = rusqlite::Transaction::new_unchecked(
            self.vault.db(),
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(VaultError::from)?;
        let _config = ConfigLock::acquire()?;
        let pin = self.vault.pin_loaded_session()?;
        check_cloud_session(&self.client.config)?;
        let result = f(self.vault)?;
        pin.validate(self.vault)?;
        check_cloud_session(&self.client.config)?;
        tx.commit().map_err(VaultError::from)?;
        Ok(result)
    }

    fn peer(&self) -> CloudResult<Peer> {
        Ok(Peer::load(self.vault, &self.owner, &self.endpoint)?)
    }

    async fn post(
        &self,
        signer: Signer<'_>,
        op: &'static str,
        fields: Value,
    ) -> CloudResult<Response> {
        self.exchange(signer, op, |_| Ok(fields)).await
    }

    async fn exchange(
        &self,
        signer: Signer<'_>,
        op: &'static str,
        prepare: impl FnOnce(&Vault) -> crate::core::Result<Value>,
    ) -> CloudResult<Response> {
        let started = Instant::now();
        let (body, stamp, signature) = self.guarded(|v| {
            let mut fields = prepare(v)?;
            fields["op"] = json!(op);
            fields["v"] = json!(1);
            fields["signer"] = json!(signer.public(&self.owner));
            fields["generation"] = json!(self.owner.generation);
            let body = serde_json::to_vec(&fields).map_err(|_| STALE)?;
            let stamp = now();
            let signature = signer.proof(v, &self.owner, op, stamp, &body)?;
            Ok((body, stamp, signature))
        })?;
        self.check()?;
        let response = self
            .client
            .request(reqwest::Method::POST, PATH)?
            .header("Content-Type", "application/json")
            .header("X-WispKey-Device-Timestamp", stamp)
            .header("X-WispKey-Device-Signature", signature)
            .body(body)
            .send()
            .await
            .map_err(|e| network_error(e, "device_offline"))?;
        match response.status().as_u16() {
            403 => return Err(invalid("device_permission_denied")),
            404 => return Err(invalid("trusted_devices_disabled")),
            409 => return Err(invalid("device_state_changed")),
            _ => CloudClient::check_response(&response)?,
        }
        if response
            .headers()
            .get("x-wispkey-device-timestamp")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<i64>().ok())
            != Some(stamp)
        {
            return Err(STALE.into());
        }
        let result: Response =
            serde_json::from_slice(&CloudClient::response_bytes(response, 1024 * 1024).await?)
                .map_err(|_| invalid("invalid_device_reply"))?;
        self.check()?;
        if result.v != 1
            || !(stamp..stamp + FRESH).contains(&now())
            || started.elapsed() >= Duration::from_millis(FRESH as u64)
        {
            return Err(STALE.into());
        }
        Ok(result)
    }

    async fn change(
        &self,
        signer: Signer<'_>,
        op: &'static str,
        prepare: impl FnOnce(&Vault) -> crate::core::Result<Value>,
    ) -> CloudResult<Value> {
        let response = self.exchange(signer, op, prepare).await?;
        if response.ok != Some(true) {
            return Err(invalid("unconfirmed_device_change"));
        }
        Ok(json!({"ok":true,"action":op}))
    }

    async fn read(&self, signer: Signer<'_>, id: &str) -> CloudResult<Remote> {
        let row = self
            .post(signer, "read", json!({"id":id}))
            .await?
            .device
            .ok_or(NO_DEVICE)?;
        if row.id != id {
            return Err(NO_DEVICE.into());
        }
        Ok(row)
    }

    pub(crate) async fn enroll(&self, scope: Scope) -> CloudResult<Value> {
        let mut p = self.guarded(|v| Peer::prepare(v, &self.owner, &self.endpoint, scope))?;
        let b = &p.binding;
        let row = self
            .post(
                Signer::Device(&p),
                "enroll",
                json!({"id":b.id,"recipient":b.recipient,
            "deadline":b.deadline,"intent":p.intent}),
            )
            .await?
            .device
            .ok_or(NO_DEVICE)?;
        if row.state != State::Pending || row.deadline <= now() {
            return Err(STALE.into());
        }
        self.guarded(|v| p.synchronize(v, &row))
    }

    async fn sync(&self) -> CloudResult<(Peer, Remote, Value)> {
        let mut p = self.peer()?;
        let row = self.read(Signer::Device(&p), &p.binding.id).await?;
        let view = self.guarded(|v| p.synchronize(v, &row))?;
        Ok((p, row, view))
    }

    pub(crate) async fn status(&self) -> CloudResult<Value> {
        Ok(self.sync().await?.2)
    }

    async fn rows(&self) -> CloudResult<Vec<Remote>> {
        self.post(Signer::Owner, "inventory", json!({}))
            .await?
            .devices
            .ok_or(NO_DEVICE.into())
    }

    pub(crate) async fn list(&self) -> CloudResult<Value> {
        let mut views = Vec::new();
        for row in self.rows().await? {
            // An invalid signed intent must not hide other devices or prevent
            // the owner from revoking the offending opaque id.
            let Ok((binding, mut item)) = row
                .binding(&self.owner, &self.endpoint)
                .and_then(|b| row.inventory(self.vault, &b).map(|item| (b, item)))
            else {
                if !row.valid_id() {
                    return Err(STALE.into());
                }
                views.push(json!({"id":row.id,"state":row.state,"status":"invalid_intent"}));
                continue;
            };
            if row.challenge.is_some() {
                item["request"] = match Decision::open(self.vault, binding, &row) {
                    Ok(decision) => decision.review(),
                    Err(_) => json!({"status":"permission_changed"}),
                };
            }
            views.push(item);
        }
        self.check()?;
        Ok(json!({"devices":views}))
    }

    fn verify(&self, prompt: Confirm<'_>, review: &Value) -> CloudResult<VerifiedOwner> {
        let started = Instant::now();
        let passphrase;
        let confirmation = match prompt {
            Confirm::Terminal(read) => {
                passphrase = read(review)?;
                CriticalConfirmation::Passphrase(&passphrase)
            }
            Confirm::Desktop(confirmation) => confirmation,
        };
        let verified = self.vault.relay_verify_confirmation_for(
            review["id"].as_str().ok_or(STALE)?,
            &review.to_string(),
            confirmation,
        )?;
        if started.elapsed() >= Duration::from_secs(120) {
            return Err(STALE.into());
        }
        self.check()?;
        Ok(verified)
    }

    fn identity(&self) -> CloudResult<String> {
        let local = self.vault.import_session_revision()?;
        let login = &self
            .client
            .config
            .oauth_session
            .as_ref()
            .ok_or(CloudError::NotAuthenticated)?
            .binding_sha256;
        Ok(digest(
            format!(
                "wispkey-devices-v1\0{local}\0{login}\0{}\0{}\0{}",
                self.owner.generation, self.owner.signing, self.owner.encryption
            )
            .as_bytes(),
        ))
    }

    pub(crate) async fn grant(
        &self,
        id: &str,
        compare: Option<&str>,
        grants: &[GrantSpec],
        seconds: u32,
    ) -> CloudResult<Approval> {
        let row = self.read(Signer::Owner, id).await?;
        let b = row.binding(&self.owner, &self.endpoint)?;
        let review = Review::new(self.vault, b, &row, compare, grants, seconds)?;
        Ok(Approval {
            plan: Plan::Grant(Box::new(review)),
            session: self.identity()?,
            started: Instant::now(),
        })
    }

    pub(crate) async fn confirm(
        mut self,
        approval: Approval,
        confirm: Confirm<'_>,
    ) -> CloudResult<Value> {
        if !approval.current() || approval.session != self.identity()? {
            return Err(STALE.into());
        }
        let verified = self.verify(confirm, &approval.summary())?;
        // The prompt and passphrase check block this runtime, so it cannot see
        // the server close an idle connection. Send signed requests on a new one.
        self.client = CloudClient::new(self.client.config);
        let (id, _) = approval.audit_context();
        let row = self.read(Signer::Owner, id).await?;
        if !approval.current() || approval.session != self.identity()? {
            return Err(STALE.into());
        }
        match approval.plan {
            Plan::Grant(review) => {
                let op = review.operation(self.vault, &row, &self.owner, &self.endpoint)?;
                self.change(Signer::Owner, op, |v| review.issue(v, &verified))
                    .await
            }
            Plan::Respond(decision) => self.send_answer(*decision, &row, Some(&verified)).await,
        }
    }

    pub(crate) async fn resume(&self, id: &str) -> CloudResult<Value> {
        let row = self.read(Signer::Owner, id).await?;
        let b = row.binding(&self.owner, &self.endpoint)?;
        self.change(Signer::Owner, grant_action(row.revision), |v| {
            row.resume(v, &b)
        })
        .await
    }

    pub(crate) async fn cancel(&self, id: Option<&str>) -> CloudResult<Value> {
        if let Some(id) = id {
            let receipt = self
                .change(Signer::Owner, "cancel", |_| Ok(json!({"id":id})))
                .await?;
            self.guarded(|v| self.owner.discard_cancelled_grant(v, &self.endpoint, id))?;
            Ok(receipt)
        } else {
            let p = self.peer()?;
            self.change(Signer::Device(&p), "cancel", |_| {
                Ok(json!({"id":p.binding.id}))
            })
            .await
        }
    }

    pub(crate) async fn revoke(&self, id: &str) -> CloudResult<Value> {
        let row = self.read(Signer::Owner, id).await?;
        self.change(Signer::Owner, "revoke", |v| {
            audit_device(v, id, row.revision, "revoke", None, None)?;
            v.remove_device_record(id)?;
            Ok(json!({"id":id}))
        })
        .await
    }

    pub(crate) async fn deny(&self, id: &str, sequence: u64) -> CloudResult<Value> {
        let row = self.read(Signer::Owner, id).await?;
        if row.sequence != sequence || row.challenge_until.is_none() {
            return Err(STALE.into());
        }
        self.change(Signer::Owner, "deny", |v| {
            if row.challenge.is_none() {
                audit_device(v, id, row.revision, "discard-result", None, None)?;
            } else {
                audit_device(v, id, row.revision, "request", None, Some("owner refused"))?;
            }
            Ok(json!({"id":id,"revision":row.revision,"sequence":sequence}))
        })
        .await
    }

    pub(crate) async fn respond(&self, id: &str, sequence: u64) -> CloudResult<Option<Approval>> {
        let row = self.read(Signer::Owner, id).await?;
        if row.sequence != sequence {
            return Err(STALE.into());
        }
        let b = row.binding(&self.owner, &self.endpoint)?;
        let decision = Decision::open(self.vault, b, &row)?;
        if decision.ask_only() {
            return Err(invalid("new_owner_grant_required"));
        }
        if decision.requires_presence() {
            return Ok(Some(Approval {
                plan: Plan::Respond(Box::new(decision)),
                session: self.identity()?,
                started: Instant::now(),
            }));
        }
        self.send_answer(decision, &row, None).await?;
        Ok(None)
    }

    async fn send_answer(
        &self,
        decision: Decision,
        row: &Remote,
        verified: Option<&VerifiedOwner>,
    ) -> CloudResult<Value> {
        if decision.owner_executes() {
            let verified = verified.ok_or(STALE)?;
            let client = relay_http_client_builder()
                .build()
                .map_err(|_| invalid("device_transport_unavailable"))?;
            // The Worker claims the exact challenge with a live grant, account
            // and quota. A lost receipt never results in an outbound retry.
            let started = Instant::now();
            let at = now();
            self.change(Signer::Owner, "claim", |v| decision.claim(v, row, verified))
                .await?;
            let (request, until) =
                self.guarded(|v| decision.prepare_owner_get(v, row, verified))?;
            self.check()?;
            let budget = (until - now()).min(FRESH - (now() - at));
            if now() < at || budget <= 0 || started.elapsed() >= Duration::from_millis(FRESH as u64)
            {
                return Err(STALE.into());
            }
            let limit = Duration::from_millis(budget as u64);
            #[cfg(not(test))]
            let result = send_relay_http(request, &client, limit).await;
            #[cfg(test)]
            let result = proof::owner_response(request, &client, limit);
            let RelayHttpReport::Delivered { status } = result else {
                return Err(invalid("device_delivery_unconfirmed"));
            };
            if now() < at
                || now() >= until
                || started.elapsed() >= Duration::from_millis(FRESH as u64)
            {
                return Err(STALE.into());
            }
            return self
                .change(Signer::Owner, "respond", |v| {
                    decision.status(v, row, status)
                })
                .await;
        }
        self.change(Signer::Owner, "respond", |v| {
            decision.release(v, row, verified)
        })
        .await
    }

    /// Explicit, bounded foreground service. It cannot turn on enrollment or
    /// approve restricted grants, even if a terminal or passphrase is present.
    pub(crate) async fn serve(&self, seconds: u64) -> CloudResult<Value> {
        let until = tokio::time::Instant::now() + Duration::from_secs(seconds);
        let mut count = 0;
        let mut ticks = tokio::time::interval(Duration::from_secs(2));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        while tokio::time::Instant::now() < until {
            if tokio::time::timeout_at(until, ticks.tick()).await.is_err() {
                break;
            }
            let Ok(rows) = tokio::time::timeout_at(until, self.rows()).await else {
                break;
            };
            for row in rows? {
                if row.challenge.is_none() {
                    continue;
                }
                let Ok(decision) = row
                    .binding(&self.owner, &self.endpoint)
                    .and_then(|b| Decision::open(self.vault, b, &row))
                else {
                    continue;
                };
                if decision.requires_presence() || decision.ask_only() {
                    continue;
                }
                if tokio::time::Instant::now() >= until {
                    break;
                }
                match tokio::time::timeout_at(until, self.send_answer(decision, &row, None))
                    .await
                    .map_err(|_| invalid("device_delivery_unconfirmed"))?
                {
                    Ok(_) => count += 1,
                    // Another owner decision won this row. Check our session
                    // before moving on. A lost response is still fatal.
                    Err(CloudError::ApiError(code)) if code == "device_state_changed" => {
                        self.check()?
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(json!({"served":count}))
    }
}

impl Session<'_> {
    fn fill_revision(
        &self,
        row: &Remote,
        grant: &str,
        origin: &str,
        display: (&str, &str),
    ) -> CloudResult<String> {
        let package = row.package.as_ref().ok_or(STALE)?;
        let bound = (
            "wispkey-device-fill-v1",
            self.identity()?,
            package,
            grant,
            origin,
            display,
        );
        Ok(digest(&serde_json::to_vec(&bound).map_err(|_| STALE)?))
    }

    pub(crate) async fn queue_fill(&self, grant: &str, origin: &str) -> CloudResult<Value> {
        let (p, row, _) = self.sync().await?;
        // Validate the exact destination and rights before showing the native
        // user anything. No use request or secret leaves this method.
        let name = Use::fill_name(&p, &row, grant, origin)?;
        let revision = self.fill_revision(&row, grant, origin, (&p.scope.project, &name))?;
        let request = self.guarded(|v| {
            browser::queue_device_login(v, grant, &name, &p.scope.project, origin, revision)
                .map_err(VaultError::AuthRejected)
        })?;
        Ok(json!({"request_id":request,"status":"pending"}))
    }

    pub(crate) async fn ask(&self, grant: &str, target: &str, action: &str) -> CloudResult<Value> {
        let (p, row, _) = self.sync().await?;
        let (pending, fields) = Use::start(&p, &row, grant, target, action, true)?;
        self.change(Signer::Device(&p), "request", |_| Ok(fields))
            .await?;
        Ok(json!({"status":"requested","sequence":pending.sequence,"expires":pending.expires}))
    }

    async fn use_once(
        &self,
        grant: &str,
        target: &str,
        consent: Option<&browser::NativeDeviceConsent<'_>>,
    ) -> CloudResult<(Released, i64)> {
        let (p, row, _) = self.sync().await?;
        let action = if let Some(native) = consent {
            if self.fill_revision(&row, grant, target, native.display())? != native.scope().2 {
                return Err(STALE.into());
            }
            "browser-fill"
        } else {
            "https-get"
        };
        let (pending, fields) = Use::start(&p, &row, grant, target, action, false)?;
        self.change(Signer::Device(&p), "request", |_| Ok(fields))
            .await?;
        let mut ticks = tokio::time::interval(Duration::from_secs(1));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            if now() >= pending.expires {
                return Err(STALE.into());
            }
            let current = self.read(Signer::Device(&p), &row.id).await?;
            p.matches(&current)?;
            pending.active(&current)?;
            let Some(until) = current.answer_until else {
                continue;
            };
            if until <= now() {
                return Err(STALE.into());
            }
            let receipt = self
                .post(
                    Signer::Device(&p),
                    "consume",
                    json!({"id":row.id,"revision":pending.revision,"sequence":pending.sequence}),
                )
                .await?;
            if receipt.answer_until != Some(until) {
                return Err(STALE.into());
            }
            let wrapped = receipt.answer.ok_or(STALE)?;
            let result = self.guarded(|v| {
                if let Some(native) = consent {
                    native.consume(v).map_err(VaultError::AuthRejected)?;
                }
                pending.finish(v, &current, &wrapped, until)
            })?;
            self.check()?;
            if now() >= until {
                return Err(STALE.into());
            }
            return Ok((result, until));
        }
    }

    pub(crate) async fn get(&self, grant: &str, url: &str) -> CloudResult<Value> {
        let client = relay_http_client_builder()
            .build()
            .map_err(|_| invalid("device_transport_unavailable"))?;
        let (result, until) = self.use_once(grant, url, None).await?;
        let remaining = until - now();
        if remaining <= 0 {
            return Err(STALE.into());
        }
        let request = match result {
            Released::Status(status) => return Ok(json!({"status":status})),
            Released::Http(request) => request,
            Released::Login(_) => return Err(STALE.into()),
        };
        match send_relay_http(*request, &client, Duration::from_millis(remaining as u64)).await {
            RelayHttpReport::Delivered { status } => Ok(json!({"status":status})),
            _ => Err(invalid("device_delivery_unconfirmed")),
        }
    }
}

/// Only an OS-approved native browser request can reach a login. No generic
/// IPC, token, CLI or MCP result ever contains a website password.
pub(crate) async fn release_login(
    vault: &Vault,
    consent: browser::NativeDeviceConsent<'_>,
) -> CloudResult<WebsiteLoginPayload> {
    let result = async {
        let session = Session::connect(vault).await?;
        let (grant, origin, _) = consent.scope();
        let (Released::Login(login), _) = session.use_once(grant, origin, Some(&consent)).await?
        else {
            return Err(STALE.into());
        };
        Ok(login)
    }
    .await;
    if result.is_err() {
        crate::core::relay::trusted::audit_refusal(
            vault,
            None,
            "browser-fill",
            "approval changed or unavailable",
        )?;
    }
    result
}

pub(crate) fn forget(vault: &Vault) -> CloudResult<Value> {
    let revision = vault.import_session_revision()?;
    vault.with_current_import_session(&revision, || Peer::forget(vault))?;
    Ok(json!({"local":"removed","cloud_revoked":false}))
}
