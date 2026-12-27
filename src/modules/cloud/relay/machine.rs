//! Signed machine reports and owner-signed updates (wispkey-cloud `docs/machine-reports.md`).

use super::*;
use crate::core::relay::{RelayUpdate, valid_text};
use std::sync::atomic::{AtomicU64, Ordering};

const UPDATE_LIMIT: usize = 32;
const PROJECT_LIMIT: usize = 32;

/// Cloud accepts only a newer report proof from each machine.
static LAST_REPORT_PROOF: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CheckState {
    Ok,
    Failed,
    Unknown,
}

/// The fixed health checks. A check has a state and no detail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachineChecks {
    pub vault_permissions: CheckState,
    pub session: CheckState,
    pub proxy: CheckState,
    pub policy: CheckState,
    pub audit_log: CheckState,
    pub mcp_server: CheckState,
}

/// One activity event. It never names a credential, host, path or command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct MachineEvent {
    pub id: String,
    pub at: u64,
    pub event: &'static str,
    pub result: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachineReport {
    /// The client sets it for the owner. An enrolled machine must not send it.
    #[serde(skip_serializing_if = "Option::is_none")]
    generation: Option<u64>,
    pub version: &'static str,
    pub platform: &'static str,
    pub checks: MachineChecks,
    pub events: Vec<MachineEvent>,
    /// Cloud projects that this machine created locally.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub synced_projects: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_update: Option<String>,
}

impl MachineReport {
    pub(crate) fn new(
        version: &'static str,
        platform: &'static str,
        checks: MachineChecks,
        events: Vec<MachineEvent>,
    ) -> Self {
        Self {
            generation: None,
            version,
            platform,
            checks,
            events,
            synced_projects: Vec::new(),
            failed_update: None,
        }
    }
}

/// A project that Cloud asks this machine to create.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CloudProject {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MachineReply {
    pub projects: Vec<CloudProject>,
    pub update: Option<DeliveredUpdate>,
}

/// An update from Cloud with the owner signature. It is untrusted until
/// `RelayUpdate::authorize` accepts it with the pinned owner key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeliveredUpdate {
    pub update: RelayUpdate,
    pub authorization: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RequestedUpdate {
    pub update: RelayUpdate,
    pub machine_name: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DecisionBody<'a> {
    generation: u64,
    decision: &'static str,
    machine_id: &'a str,
    from_version: &'a str,
    version: &'a str,
    platform: &'a str,
    sha256: &'a str,
    expires_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization: Option<String>,
}

fn next_report_proof(now: u64) -> u64 {
    let mut last = LAST_REPORT_PROOF.load(Ordering::Acquire);
    loop {
        let next = now.max(last + 1);
        match LAST_REPORT_PROOF.compare_exchange_weak(
            last,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return next,
            Err(observed) => last = observed,
        }
    }
}

/// Splits one extra field from an update, then rejects every other unknown field.
fn update_from_wire(
    mut wire: serde_json::Value,
    extra: &str,
) -> Result<(RelayUpdate, serde_json::Value), RelayError> {
    let extra = wire
        .as_object_mut()
        .and_then(|fields| fields.remove(extra))
        .ok_or(RelayError::InvalidResponse("update"))?;
    Ok((parse(wire)?, extra))
}

impl RelayClient {
    pub(crate) async fn report_owner(
        &self,
        generation: u64,
        mut report: MachineReport,
        signer: &dyn RelaySigner,
    ) -> Result<MachineReply, RelayError> {
        positive(generation)?;
        report.generation = Some(generation);
        self.report(&report, owner_proof("report", "Signature", signer))
            .await
    }

    pub(crate) async fn report_enrolled(
        &self,
        report: &MachineReport,
        signer: &dyn RelaySigner,
    ) -> Result<MachineReply, RelayError> {
        if !matches!(self.auth, RelayAuthSource::Enrollment { .. }) {
            return Err(RelayError::InvalidInput("enrollment_required"));
        }
        self.report(report, requester_proof("report", signer)).await
    }

    async fn report(
        &self,
        report: &MachineReport,
        proof: Proof<'_>,
    ) -> Result<MachineReply, RelayError> {
        let (_, mut data) = self
            .send_at(
                reqwest::Method::POST,
                "/api/v1/relay/report",
                Some(json_bytes(report)?),
                &[proof],
                true,
                next_report_proof(now_ms()),
            )
            .await?;
        let projects: Vec<CloudProject> = parse(data["projects"].take())?;
        if projects.len() > PROJECT_LIMIT
            || projects
                .iter()
                .any(|project| !id_text(&project.id, 1, 128) || !valid_text(&project.name, 128))
        {
            return Err(RelayError::InvalidResponse("projects"));
        }
        let update = match data.get_mut("update").map(serde_json::Value::take) {
            Some(serde_json::Value::Null) => None,
            Some(wire) => {
                let (update, authorization) = update_from_wire(wire, "authorization")?;
                Some(DeliveredUpdate {
                    update,
                    authorization: parse(authorization)?,
                })
            }
            None => return Err(RelayError::InvalidResponse("update")),
        };
        Ok(MachineReply { projects, update })
    }

    /// Lists the valid updates that wait for this owner generation.
    pub(crate) async fn requested_updates(
        &self,
        generation: u64,
        signer: &dyn RelaySigner,
    ) -> Result<Vec<RequestedUpdate>, RelayError> {
        positive(generation)?;
        let (_, mut data) = self
            .send(
                reqwest::Method::POST,
                "/api/v1/relay/updates",
                Some(json_bytes(
                    &serde_json::json!({ "generation": generation }),
                )?),
                &[owner_proof("updates", "Signature", signer)],
                false,
            )
            .await?;
        let wires: Vec<serde_json::Value> = parse(data["updates"].take())?;
        if wires.len() > UPDATE_LIMIT {
            return Err(RelayError::InvalidResponse("updates"));
        }
        let now = now_ms();
        let mut updates = Vec::new();
        for wire in wires {
            let (update, name) = update_from_wire(wire, "machineName")?;
            if update.expires_at <= now {
                continue;
            }
            if update.generation != generation || update.validate(now).is_err() {
                return Err(RelayError::InvalidResponse("update"));
            }
            updates.push(RequestedUpdate {
                update,
                machine_name: parse(name)?,
            });
        }
        Ok(updates)
    }

    /// Sends the owner decision. A signature authorizes the update; none denies it.
    pub(crate) async fn decide_update(
        &self,
        update: &RelayUpdate,
        authorization: Option<&[u8; 64]>,
        signer: &dyn RelaySigner,
    ) -> Result<(), RelayError> {
        update
            .validate(now_ms())
            .map_err(|_| RelayError::InvalidInput("update"))?;
        let decision = if authorization.is_some() {
            "authorized"
        } else {
            "denied"
        };
        let body = json_bytes(&DecisionBody {
            generation: update.generation,
            decision,
            machine_id: &update.machine_id,
            from_version: &update.from_version,
            version: &update.version,
            platform: &update.platform,
            sha256: &update.sha256,
            expires_at: update.expires_at,
            authorization: authorization.map(|signature| URL_SAFE_NO_PAD.encode(signature)),
        })?;
        let (_, data) = self
            .send(
                reqwest::Method::POST,
                &format!("/api/v1/relay/updates/{}/decision", update.id),
                Some(body),
                &[owner_proof("update-decision", "Signature", signer)],
                true,
            )
            .await?;
        if data["id"] != update.id.as_str() || data["state"] != decision {
            return Err(RelayError::Unconfirmed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
