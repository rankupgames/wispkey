//! Owner-controlled catalogs and authenticated, one-use cross-node operations.
mod catalog;
#[cfg(test)]
pub(crate) mod command_fixture;
mod credential_set;
pub(crate) mod environment;
pub(crate) mod helper;
mod identity;
#[cfg(all(test, unix))]
mod live_tests;
mod loopback_http;
pub(crate) mod postgres;
#[cfg(all(test, unix))]
mod process_handoff_destination;
#[cfg(all(test, unix))]
mod process_handoff_tests;
pub(crate) mod relay;
mod relay_audit;
pub(crate) mod runtime;
pub(crate) mod ssh;
mod ssh_profile;
mod transfer;

pub(crate) use identity::read_private_catalog as read_private_identity;

use std::path::Path;

use base64::Engine;
use chrono::{DateTime, Utc};
use serde::Serialize;

pub(crate) use identity::current_principal;

#[derive(Serialize)]
pub(crate) struct CheckReport {
    pub configuration_valid: bool,
    pub checked_operations: usize,
    pub catalog_revision: String,
    pub credential_verified: bool,
    pub live_target_verified: bool,
    pub execution_available: bool,
    pub execution_authorized: bool,
    pub requester_authenticated: bool,
}

pub(crate) fn check(path: &Path, operation: Option<&str>) -> Result<CheckReport, &'static str> {
    let principal = current_principal()?;
    let raw = identity::read_operation_catalog(path)?;
    let catalog = catalog::parse_catalog(&raw)?;
    check_catalog(&catalog, &principal, operation, Utc::now())
}

pub use ssh_profile::SshRequest;

pub(crate) fn check_ssh(
    path: &Path,
    profile: &str,
    request: Option<&SshRequest>,
    grant: Option<&str>,
) -> Result<CheckReport, &'static str> {
    let raw = identity::read_operation_catalog(path)?;
    #[derive(serde::Deserialize)]
    struct Version {
        version: u32,
    }
    let version: Version = toml::from_str(&raw).map_err(|_| "invalid SSH configuration")?;
    if version.version == 3 {
        if grant.is_some() {
            return Err("grant checks require an instance operation catalog");
        }
        return ssh_profile::check(&raw, profile, request);
    }
    if request.is_some() {
        return Err("request checks require a version 3 SSH profile");
    }
    let catalog = catalog::parse_catalog(&raw)?;
    validate_ssh_profile(&catalog, profile)?;
    if let Some(id) = grant {
        let (_, binding) = runtime::bind_operation(&catalog, profile)?;
        crate::core::operation_grants::check_pending_grant(id, &binding)?;
    }
    check_catalog(&catalog, &current_principal()?, Some(profile), Utc::now())
}

fn validate_ssh_profile(catalog: &catalog::Catalog, profile: &str) -> Result<(), &'static str> {
    use catalog::OperationKind;
    if catalog.version != 2 {
        return Err("SSH profiles require a version 2 operation catalog");
    }
    let entry = catalog
        .operations
        .iter()
        .find(|op| op.id == profile)
        .ok_or("SSH profile not found")?;
    let target = match &entry.kind {
        OperationKind::SshHelper(target)
        | OperationKind::SshCommand(target, _)
        | OperationKind::Sftp(target, _) => target,
        OperationKind::SshCredentialSet(set) => &set.ssh,
        _ => return Err("operation is not an SSH profile"),
    };
    if target.identity_credential_id.is_none() || target.identity_file.is_some() {
        return Err("SSH profile requires a vault identity");
    }
    ssh_profile::bind_transfer(entry)?;
    ssh_profile::bind_command(entry)?;
    Ok(())
}

fn check_catalog(
    catalog: &catalog::Catalog,
    principal: &str,
    selected: Option<&str>,
    now: DateTime<Utc>,
) -> Result<CheckReport, &'static str> {
    let mut checked_operations = 0;
    for entry in &catalog.operations {
        if selected.is_some_and(|id| entry.id != id) {
            continue;
        }
        if catalog.version == 1 && entry.requester_principal != principal {
            return Err("requester does not match current OS account");
        }
        if entry.expires_at <= now {
            return Err("operation authorization window expired");
        }
        checked_operations += 1;
    }
    if checked_operations == 0 {
        return Err("operation not found");
    }
    // Hash the validated, canonical metadata rather than raw TOML. Comments,
    // formatting and field order do not change this review reference. This
    // reference is not a grant, a signature, or proof of destination identity.
    let snapshot = serde_json::to_vec(catalog).map_err(|_| "cannot encode catalog metadata")?;
    let digest = ring::digest::digest(&ring::digest::SHA256, &snapshot);
    let catalog_revision = base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest.as_ref());
    Ok(CheckReport {
        configuration_valid: true,
        checked_operations,
        catalog_revision,
        credential_verified: false,
        live_target_verified: false,
        execution_available: catalog.version == 2,
        execution_authorized: false,
        requester_authenticated: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use catalog::{Catalog, Operation, OperationKind, SshTarget};

    fn fixture() -> Catalog {
        Catalog {
            version: 1,
            operations: vec![Operation {
                id: "maintenance".into(),
                project_id: "default".into(),
                credential_id: "5af05c13-1c0a-4394-a7a3-7f457ff74a40".into(),
                requester_principal: "unix-uid:1000".into(),
                environment_id: "preview".into(),
                target_id: "worker".into(),
                expires_at: "2030-01-01T00:00:00Z".parse().unwrap(),
                max_grant_seconds: 300,
                max_runtime_seconds: 60,
                connect_timeout_seconds: 10,
                max_concurrency: 1,
                kind: OperationKind::SshHelper(SshTarget {
                    address: "192.0.2.1".parse().unwrap(),
                    port: 22,
                    account: "maintenance".into(),
                    host_key_algorithm: "ssh-ed25519".into(),
                    host_key_sha256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                    helper_path: Some("/usr/local/libexec/maintenance".into()),
                    identity_file: Some("/private/restricted-key".into()),
                    identity_credential_id: None,
                }),
            }],
        }
    }

    #[test]
    fn checks_principal_selection_and_exact_expiry_without_claiming_authorization() {
        let catalog = fixture();
        let now = "2029-12-31T23:59:59Z".parse().unwrap();
        let report = check_catalog(&catalog, "unix-uid:1000", None, now).unwrap();
        assert_eq!(report.checked_operations, 1);
        assert!(!report.credential_verified);
        assert!(!report.live_target_verified);
        assert!(!report.execution_available);
        assert!(check_catalog(&catalog, "unix-uid:1001", None, now).is_err());
        assert!(check_catalog(&catalog, "unix-uid:1000", Some("missing"), now).is_err());
        assert!(
            check_catalog(
                &catalog,
                "unix-uid:1000",
                None,
                catalog.operations[0].expires_at
            )
            .is_err()
        );
    }

    #[test]
    fn ssh_profile_requires_a_named_vault_identity_in_a_runtime_catalog() {
        let mut catalog = fixture();
        let name = "maintenance";
        assert!(validate_ssh_profile(&catalog, name).is_err());
        catalog.version = 2;
        catalog.operations[0].requester_principal =
            "instance:00000000-0000-4000-8000-000000000001".into();
        assert!(validate_ssh_profile(&catalog, name).is_err());
        let OperationKind::SshHelper(target) = &mut catalog.operations[0].kind else {
            unreachable!()
        };
        target.identity_file = None;
        target.identity_credential_id = Some("00000000-0000-4000-8000-000000000009".into());
        assert!(validate_ssh_profile(&catalog, "missing").is_err());
        assert_eq!(validate_ssh_profile(&catalog, name), Ok(()));
    }

    #[test]
    fn revision_binds_validated_target_metadata() {
        let mut catalog = fixture();
        let now = "2029-01-01T00:00:00Z".parse().unwrap();
        let before = check_catalog(&catalog, "unix-uid:1000", None, now).unwrap();
        let OperationKind::SshHelper(target) = &mut catalog.operations[0].kind else {
            unreachable!()
        };
        target.port = 2222;
        let after = check_catalog(&catalog, "unix-uid:1000", None, now).unwrap();
        assert_ne!(before.catalog_revision, after.catalog_revision);
    }
}
