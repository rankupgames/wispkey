/*
 * Author: Miguel A. Lopez
 * Company: RankUp Games LLC
 * Project: WispKey
 * Description: Atomic vault backup restore, conflict detection, and merge planning.
 * Created: 2026-08-26
 * Last Modified: 2026-08-26
 */

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use serde_json::{Map, Value};
use uuid::Uuid;

use super::{
    BackupCounts, BackupScope, SIDECAR_ACTIVE_PROJECT, SIDECAR_AUDIT_FINGERPRINT, SIDECAR_CLOUD,
    SIDECAR_CLOUD_MANIFESTS, SIDECAR_POLICIES, TABLE_ACCESS_REQUESTS, TABLE_AUDIT_LOG,
    TABLE_AUTH_BUNDLES, TABLE_AUTH_REGISTRY, TABLE_BOOTSTRAP_TOKENS, TABLE_CREDENTIALS,
    TABLE_INSTANCE_SCOPES, TABLE_INSTANCES, TABLE_ITEM_REVISIONS, TABLE_OPERATION_AUDIT,
    TABLE_PARTITIONS, TABLE_PROJECTS, TABLE_SIGNUP_PROFILES, TABLE_VAULT_META, VaultBackupPayload,
    dest_has_vault, insert_row, inspect_payload, read_payload, recovery_limits,
    restore_sidecar_paths, schema_compatibility, string_field, verify_payload, write_optional_b64,
    write_optional_text,
};
use crate::core::{
    Result, Vault, VaultError, prepare_restored_instance_secrets,
    revoke_bootstrap_tokens_after_restore,
};
use crate::secure_files;

/// How restore treats rows that already exist in the destination vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictPolicy {
    /// Abort restore when any non-identical conflict is found.
    Fail,
    /// Leave destination rows in place and skip conflicting backup rows.
    Skip,
}

/// Restore destination, dry-run, replace, and conflict behavior.
pub struct RestoreOptions<'a> {
    pub target_dir: &'a Path,
    pub dry_run: bool,
    pub replace: bool,
    pub on_conflict: ConflictPolicy,
}

/// One destination conflict that would require an explicit decision.
#[derive(Debug, Clone, Serialize)]
pub struct RestoreConflict {
    pub entity: String,
    pub identity: String,
    pub reason: String,
}

/// Result of a restore or dry-run. Contains no secret values.
#[derive(Debug, Clone, Serialize)]
pub struct RestoreReport {
    pub dry_run: bool,
    pub mode: String,
    pub target: String,
    pub imported: BackupCounts,
    pub skipped: BackupCounts,
    pub conflicts: Vec<RestoreConflict>,
    pub instances_needing_reenrollment: Vec<String>,
    pub bootstrap_tokens_revoked: usize,
    pub warnings: Vec<String>,
    pub recovery_limits: Vec<String>,
}

#[derive(Debug)]
enum RestoreFailure {
    Clean(VaultError),
    RecoveryRequired(VaultError),
}

impl From<VaultError> for RestoreFailure {
    fn from(error: VaultError) -> Self {
        Self::Clean(error)
    }
}

type RestoreResult<T> = std::result::Result<T, RestoreFailure>;

/// Own one exclusive stage and remove it only when no recovery files are needed.
fn with_restore_staging<T>(
    target: &Path,
    restore: impl FnOnce(&Path) -> RestoreResult<T>,
) -> Result<T> {
    let staging = target.join(format!(".wk-restore-{}", Uuid::new_v4()));
    fs::create_dir(&staging)?;
    let result = match restore(&staging) {
        Err(RestoreFailure::RecoveryRequired(error)) => return Err(error),
        Err(RestoreFailure::Clean(error)) => Err(error),
        Ok(value) => Ok(value),
    };
    if let Err(cleanup_error) = fs::remove_dir_all(&staging) {
        let outcome = match &result {
            Ok(_) => "restore completed".to_string(),
            Err(error) => error.to_string(),
        };
        return Err(VaultError::Backup(format!(
            "{outcome}; staging cleanup failed at {}: {cleanup_error}",
            staging.display()
        )));
    }
    result
}

/// A crash after this point must block future opens until owner recovery.
/// The marker lives with the existing rollback files, outside restored payload.
fn mark_restore_in_progress(staging: &Path) -> Result<()> {
    let marker = staging.join("restore-in-progress");
    if !secure_files::create_private_in_existing_directory(&marker, b"")? {
        return Err(VaultError::Backup("restore marker already exists".into()));
    }
    fs::OpenOptions::new()
        .write(true)
        .open(marker)?
        .sync_all()?;
    #[cfg(unix)]
    {
        fs::File::open(staging)?.sync_all()?;
        if let Some(target) = staging.parent() {
            fs::File::open(target)?.sync_all()?;
        }
    }
    Ok(())
}

/// Restores an encrypted vault backup into `options.target_dir`.
pub fn restore_backup(
    path: &str,
    passphrase: &str,
    options: RestoreOptions<'_>,
) -> Result<RestoreReport> {
    let payload = read_payload(path, passphrase)?;
    let verified = verify_payload(&payload);
    if !verified.ok {
        return Err(VaultError::Backup(format!(
            "backup verification failed: {}",
            verified.errors.join("; ")
        )));
    }
    schema_compatibility(&payload.source_schema_version)?;

    let target = options.target_dir;
    Vault::check_dev_directory(target)?;
    let _lifecycle_lease = crate::core::restore_lifecycle_lease(target, options.dry_run)?;
    let existing = dest_has_vault(target);
    let replace = options.replace || !existing;
    if existing && !options.replace && password_hash_mismatch(target, &payload)? {
        return Err(VaultError::Backup(
            "backup master-password hash does not match the destination vault; restore to an empty --target path or pass --replace".into(),
        ));
    }

    let dry_run = options.dry_run;
    let report = if replace {
        restore_replace(&payload, options)
    } else {
        restore_merge(&payload, options)
    }?;
    // Keep the existing best-effort completion event inside admission so a
    // second restore cannot replace the database before this write finishes.
    if !dry_run && let Ok(db) = Connection::open(target.join("vault.db")) {
        crate::audit::log_event(
            &db,
            "VaultBackupRestored",
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            None,
            None,
        );
    }
    Ok(report)
}

fn restore_replace(
    payload: &VaultBackupPayload,
    options: RestoreOptions<'_>,
) -> Result<RestoreReport> {
    validate_replace_target(options.target_dir, payload)?;
    let inspect = inspect_payload(payload);
    let instance_names: Vec<String> = inspect
        .instances
        .iter()
        .filter(|row| row.status == "active")
        .map(|row| row.name.clone())
        .collect();
    let bootstrap_count = payload
        .contents
        .bootstrap_tokens
        .iter()
        .filter(|row| string_field(row, "status").as_deref() == Some("active"))
        .count();
    let report = RestoreReport {
        dry_run: options.dry_run,
        mode: "replace".into(),
        target: options.target_dir.display().to_string(),
        imported: inspect.counts.clone(),
        skipped: BackupCounts::default(),
        conflicts: Vec::new(),
        instances_needing_reenrollment: instance_names,
        bootstrap_tokens_revoked: bootstrap_count,
        warnings: payload.warnings.clone(),
        recovery_limits: recovery_limits(),
    };
    if options.dry_run {
        return Ok(report);
    }

    secure_files::ensure_private_directory(options.target_dir)?;
    with_restore_staging(options.target_dir, |staging| {
        restore_replace_into_staging(payload, staging)?;
        commit_restored_files(staging, options.target_dir)?;
        Ok(report)
    })
}

fn restore_replace_into_staging(payload: &VaultBackupPayload, staging: &Path) -> Result<()> {
    validate_operation_audits(&payload.contents.operation_audit)?;
    secure_files::ensure_private_directory(staging)?;
    let db_path = staging.join("vault.db");
    let db = Vault::initialize_database_file(&db_path)?;
    db.execute_batch("PRAGMA foreign_keys = ON; BEGIN IMMEDIATE TRANSACTION")?;
    let instance_ids = row_ids(&payload.contents.instances);
    let bootstrap_ids = row_ids(&payload.contents.bootstrap_tokens);
    let insert_result = insert_payload_tables(&db, payload, &SkipSet::default());
    match insert_result {
        Ok(()) => {
            if payload.scope.instances {
                prepare_restored_instance_secrets(&db, &instance_ids)?;
            }
            if payload.scope.bootstrap {
                revoke_bootstrap_tokens_after_restore(&db, &bootstrap_ids)?;
            }
            db.execute_batch("COMMIT")?;
        }
        Err(error) => {
            let _ = db.execute_batch("ROLLBACK");
            return Err(error);
        }
    }
    write_sidecars(staging, &payload.scope, &payload.sidecars)?;
    Ok(())
}

fn restore_merge(
    payload: &VaultBackupPayload,
    options: RestoreOptions<'_>,
) -> Result<RestoreReport> {
    let db_path = options.target_dir.join("vault.db");
    if options.dry_run {
        let planning_db = open_merge_planning_db(&db_path)?;
        let plan = plan_merge(&planning_db, options.target_dir, payload)?;
        return Ok(merge_report(payload, &options, &plan));
    }

    with_restore_staging(options.target_dir, |staging| {
        restore_merge_from_staging(payload, &options, staging)
    })
}

fn restore_merge_from_staging(
    payload: &VaultBackupPayload,
    options: &RestoreOptions<'_>,
    staging: &Path,
) -> RestoreResult<RestoreReport> {
    stage_merge_sidecars(staging, payload)?;
    mark_restore_in_progress(staging)?;

    let db = Connection::open(options.target_dir.join("vault.db")).map_err(VaultError::from)?;
    db.execute_batch("PRAGMA foreign_keys = ON; BEGIN IMMEDIATE TRANSACTION")
        .map_err(VaultError::from)?;
    let mut created_sidecars = Vec::new();
    let result = (|| {
        Vault::migrate_schema(&db)?;
        let plan = plan_merge(&db, options.target_dir, payload)?;
        if options.on_conflict == ConflictPolicy::Fail && !plan.conflicts.is_empty() {
            return Err(VaultError::Backup(format!(
                "{} restore conflict(s); pass --on-conflict skip, choose --replace, or restore to an empty --target. First conflict: {} {}",
                plan.conflicts.len(),
                plan.conflicts[0].entity,
                plan.conflicts[0].identity
            )));
        }

        let report = merge_report(payload, options, &plan);
        let instance_ids = inserted_row_ids(&payload.contents.instances, &plan.skip.instances);
        let bootstrap_ids =
            inserted_row_ids(&payload.contents.bootstrap_tokens, &plan.skip.bootstrap);
        insert_payload_tables(&db, payload, &plan.skip)?;
        apply_staged_sidecars(
            options.target_dir,
            staging,
            options.on_conflict,
            &mut created_sidecars,
        )?;
        if payload.scope.instances {
            prepare_restored_instance_secrets(&db, &instance_ids)?;
        }
        if payload.scope.bootstrap {
            revoke_bootstrap_tokens_after_restore(&db, &bootstrap_ids)?;
        }
        db.execute_batch("COMMIT")?;
        Ok(report)
    })();

    match result {
        Ok(report) => Ok(report),
        Err(error) => {
            let db_rollback = db.execute_batch("ROLLBACK");
            let sidecar_rollback = remove_created_sidecars(&created_sidecars);
            if db_rollback.is_err() || sidecar_rollback.is_err() {
                return Err(RestoreFailure::RecoveryRequired(VaultError::Backup(
                    format!(
                        "merge failed and rollback was incomplete; recovery files retained at {}",
                        staging.display()
                    ),
                )));
            }
            Err(RestoreFailure::Clean(error))
        }
    }
}

fn merge_report(
    payload: &VaultBackupPayload,
    options: &RestoreOptions<'_>,
    plan: &MergePlan,
) -> RestoreReport {
    let instance_names = if payload.scope.instances {
        payload
            .contents
            .instances
            .iter()
            .filter(|row| {
                string_field(row, "status").as_deref() == Some("active")
                    && string_field(row, "id").is_some_and(|id| !plan.skip.instances.contains(&id))
            })
            .filter_map(|row| string_field(row, "name"))
            .collect()
    } else {
        Vec::new()
    };
    let bootstrap_revoked = payload
        .contents
        .bootstrap_tokens
        .iter()
        .filter(|row| string_field(row, "status").as_deref() == Some("active"))
        .filter(|row| string_field(row, "id").is_some_and(|id| !plan.skip.bootstrap.contains(&id)))
        .count();

    RestoreReport {
        dry_run: options.dry_run,
        mode: "merge".into(),
        target: options.target_dir.display().to_string(),
        imported: plan.imported.clone(),
        skipped: plan.skipped.clone(),
        conflicts: plan.conflicts.clone(),
        instances_needing_reenrollment: instance_names,
        bootstrap_tokens_revoked: bootstrap_revoked,
        warnings: payload.warnings.clone(),
        recovery_limits: recovery_limits(),
    }
}

#[derive(Default)]
struct SkipSet {
    vault_meta: HashSet<String>,
    projects: HashSet<String>,
    partitions: HashSet<String>,
    credentials: HashSet<String>,
    signup_profiles: HashSet<String>,
    item_revisions: HashSet<String>,
    auth_records: HashSet<String>,
    auth_bundles: HashSet<(String, String)>,
    audits: HashSet<String>,
    operation_audits: HashSet<usize>,
    instances: HashSet<String>,
    scopes: HashSet<String>,
    access_requests: HashSet<String>,
    bootstrap: HashSet<String>,
}

struct MergePlan {
    imported: BackupCounts,
    skipped: BackupCounts,
    conflicts: Vec<RestoreConflict>,
    skip: SkipSet,
}

const OPERATION_AUDIT_FIELDS: [&str; 8] = [
    "timestamp",
    "requester",
    "operation",
    "target",
    "environment",
    "credential_ref",
    "expires_at",
    "result",
];

fn validate_operation_audits(rows: &[Map<String, Value>]) -> Result<()> {
    for row in rows {
        if row.len() != OPERATION_AUDIT_FIELDS.len()
            || OPERATION_AUDIT_FIELDS.iter().any(|field| {
                !row.contains_key(*field)
                    || (row[*field].as_str().is_none()
                        && !(*field == "credential_ref" && row[*field].is_null()))
            })
        {
            return Err(VaultError::Backup(
                "operation audit backup row has an invalid shape".into(),
            ));
        }
    }
    Ok(())
}

fn classify_operation_audits(
    source: &[Map<String, Value>],
    destination: &[Map<String, Value>],
    imported: &mut usize,
    skipped: &mut usize,
) -> Result<HashSet<usize>> {
    let mut present = HashMap::<String, usize>::new();
    for row in destination {
        let key = serde_json::to_string(row)
            .map_err(|_| VaultError::Backup("operation audit backup row is invalid".into()))?;
        *present.entry(key).or_default() += 1;
    }
    let mut skip = HashSet::new();
    for (index, row) in source.iter().enumerate() {
        let key = serde_json::to_string(row)
            .map_err(|_| VaultError::Backup("operation audit backup row is invalid".into()))?;
        let count = present.entry(key).or_default();
        if *count > 0 {
            *count -= 1;
            skip.insert(index);
            *skipped += 1;
        } else {
            *imported += 1;
        }
    }
    Ok(skip)
}

fn plan_merge(db: &Connection, target: &Path, payload: &VaultBackupPayload) -> Result<MergePlan> {
    validate_payload_graph(payload)?;
    let dest_projects = load_table_index(db, TABLE_PROJECTS, "id")?;
    let dest_project_names = load_table_index(db, TABLE_PROJECTS, "name")?;
    let dest_partitions = load_table_index(db, TABLE_PARTITIONS, "id")?;
    let dest_credentials = load_table_index(db, TABLE_CREDENTIALS, "id")?;
    let dest_tokens = load_table_index(db, TABLE_CREDENTIALS, "wisp_token")?;
    let dest_instances = load_table_index(db, TABLE_INSTANCES, "id")?;
    let dest_instance_names = load_table_index(db, TABLE_INSTANCES, "name")?;
    let dest_scopes = load_table_index(db, TABLE_INSTANCE_SCOPES, "id")?;
    let dest_requests = load_table_index(db, TABLE_ACCESS_REQUESTS, "id")?;
    let dest_bootstrap = load_table_index(db, TABLE_BOOTSTRAP_TOKENS, "id")?;
    let dest_audit = load_table_index(db, TABLE_AUDIT_LOG, "id")?;
    let dest_meta = load_meta_map(db)?;
    let dest_partition_names = load_partition_name_index(db)?;
    let dest_credential_names = load_credential_name_index(db)?;

    let mut skip = SkipSet::default();
    let mut conflicts = Vec::new();
    let mut skipped = BackupCounts::default();
    let mut imported = BackupCounts::default();

    for row in &payload.contents.vault_meta {
        let Some(key) = string_field(row, "key") else {
            continue;
        };
        match dest_meta.get(&key) {
            Some(existing) if meta_values_equal(existing, row) => {
                skip.vault_meta.insert(key);
                skipped.vault_meta += 1;
            }
            Some(_) if key == "password_hash" => {
                skip.vault_meta.insert(key.clone());
                skipped.vault_meta += 1;
                conflicts.push(RestoreConflict {
                    entity: "vault_meta".into(),
                    identity: key,
                    reason: "master-password material differs".into(),
                });
            }
            Some(_) if key == "version" || key == "created_at" => {
                skip.vault_meta.insert(key);
                skipped.vault_meta += 1;
            }
            Some(_) => {
                skip.vault_meta.insert(key.clone());
                skipped.vault_meta += 1;
                conflicts.push(RestoreConflict {
                    entity: "vault_meta".into(),
                    identity: key,
                    reason: "key already exists with different value".into(),
                });
            }
            None => imported.vault_meta += 1,
        }
    }

    classify_rows(
        &payload.contents.projects,
        "id",
        &dest_projects,
        Some(("name", &dest_project_names)),
        "project",
        &mut skip.projects,
        &mut imported.projects,
        &mut skipped.projects,
        &mut conflicts,
    );
    let available_projects =
        available_reference_ids(&payload.contents.projects, &dest_projects, &skip.projects);
    classify_partition_rows(
        &payload.contents.partitions,
        &dest_partitions,
        &dest_partition_names,
        &available_projects,
        &mut skip,
        &mut imported.partitions,
        &mut skipped.partitions,
        &mut conflicts,
    );
    let mut available_partitions = available_reference_ids(
        &payload.contents.partitions,
        &dest_partitions,
        &skip.partitions,
    );
    for row in &payload.contents.partitions {
        let Some(id) = string_field(row, "id") else {
            continue;
        };
        let project_id = string_field(row, "project_id").unwrap_or_default();
        if !available_projects.contains(&project_id) {
            available_partitions.remove(&id);
        }
    }
    classify_credential_rows(
        &payload.contents.credentials,
        &dest_credentials,
        &dest_tokens,
        &dest_credential_names,
        &payload.contents.partitions,
        &dest_partitions,
        &available_partitions,
        &mut skip,
        &mut imported.credentials,
        &mut skipped.credentials,
        &mut conflicts,
    );
    let mut available_credentials = available_reference_ids(
        &payload.contents.credentials,
        &dest_credentials,
        &skip.credentials,
    );
    for row in &payload.contents.credentials {
        let Some(id) = string_field(row, "id") else {
            continue;
        };
        let partition_id = string_field(row, "partition_id").unwrap_or_default();
        if !available_partitions.contains(&partition_id) {
            available_credentials.remove(&id);
        }
    }
    classify_auth_rows(db, payload, &mut skip, &mut imported, &mut skipped)?;
    classify_rows(
        &payload.contents.instances,
        "id",
        &dest_instances,
        Some(("name", &dest_instance_names)),
        "instance",
        &mut skip.instances,
        &mut imported.instances,
        &mut skipped.instances,
        &mut conflicts,
    );
    let available_instances = available_reference_ids(
        &payload.contents.instances,
        &dest_instances,
        &skip.instances,
    );
    classify_rows(
        &payload.contents.instance_scopes,
        "id",
        &dest_scopes,
        None,
        "instance_scope",
        &mut skip.scopes,
        &mut imported.scopes,
        &mut skipped.scopes,
        &mut conflicts,
    );
    classify_rows(
        &payload.contents.access_requests,
        "id",
        &dest_requests,
        None,
        "access_request",
        &mut skip.access_requests,
        &mut imported.access_requests,
        &mut skipped.access_requests,
        &mut conflicts,
    );
    propagate_instance_dependencies(
        &payload.contents.instance_scopes,
        &payload.contents.access_requests,
        &available_instances,
        &available_credentials,
        &mut skip,
        &mut imported,
        &mut skipped,
        &mut conflicts,
    );
    classify_rows(
        &payload.contents.bootstrap_tokens,
        "id",
        &dest_bootstrap,
        None,
        "bootstrap_token",
        &mut skip.bootstrap,
        &mut imported.bootstrap,
        &mut skipped.bootstrap,
        &mut conflicts,
    );
    classify_rows(
        &payload.contents.audit_log,
        "id",
        &dest_audit,
        None,
        "audit",
        &mut skip.audits,
        &mut imported.audits,
        &mut skipped.audits,
        &mut conflicts,
    );
    let existing_operation_audits = super::dump_table(db, TABLE_OPERATION_AUDIT)?;
    skip.operation_audits = classify_operation_audits(
        &payload.contents.operation_audit,
        &existing_operation_audits,
        &mut imported.operation_audits,
        &mut skipped.operation_audits,
    )?;

    append_sidecar_conflicts(target, payload, &mut conflicts)?;

    Ok(MergePlan {
        imported,
        skipped,
        conflicts,
        skip,
    })
}

/// Auth restrictions must never be dropped by the ordinary skip-conflicts policy.
/// Only byte-identical registry/bundle rows can be treated as already restored.
fn classify_auth_rows(
    db: &Connection,
    payload: &VaultBackupPayload,
    skip: &mut SkipSet,
    imported: &mut BackupCounts,
    skipped: &mut BackupCounts,
) -> Result<()> {
    // Never append an older history on merge or silently recover a removed item.
    // A replacement restore into an empty vault preserves the complete timeline.
    if payload.scope.credentials {
        let existing = load_table_index(db, TABLE_ITEM_REVISIONS, "id")?;
        if existing.len() != payload.contents.item_revisions.len()
            || payload
                .contents
                .item_revisions
                .iter()
                .any(|row| string_field(row, "id").and_then(|id| existing.get(&id)) != Some(row))
        {
            return Err(VaultError::Backup(
                "local item history differs. Restore to a new vault".into(),
            ));
        }
        skipped.item_revisions = existing.len();
        skip.item_revisions.extend(existing.into_keys());
    }
    let profiles = load_table_index(db, TABLE_SIGNUP_PROFILES, "id")?;
    let profile_partitions = load_table_index(db, TABLE_PARTITIONS, "id")?;
    let profile_projects = load_table_index(db, TABLE_PROJECTS, "id")?;
    for row in &payload.contents.signup_profiles {
        let id = string_field(row, "id").unwrap_or_default();
        let partition_id = string_field(row, "partition_id").unwrap_or_default();
        require_unchanged_auth_partition(
            payload,
            &partition_id,
            &profile_partitions,
            &profile_projects,
            skip,
        )?;
        if let Some(existing) = profiles.get(&id) {
            if existing != row {
                return Err(auth_restore_conflict("signup profile differs"));
            }
            skip.signup_profiles.insert(id);
            skipped.signup_profiles += 1;
        } else {
            if profiles.values().any(|p| {
                p.get("partition_id") == row.get("partition_id") && p.get("name") == row.get("name")
            }) {
                return Err(auth_restore_conflict("signup profile name conflict"));
            }
            imported.signup_profiles += 1;
        }
    }
    let registry = load_table_index(db, TABLE_AUTH_REGISTRY, "credential_id")?;
    let auth_ids = load_table_index(db, TABLE_AUTH_REGISTRY, "auth_id")?;
    let credentials = load_table_index(db, TABLE_CREDENTIALS, "id")?;
    let partitions = load_table_index(db, TABLE_PARTITIONS, "id")?;
    let projects = load_table_index(db, TABLE_PROJECTS, "id")?;
    let bundles = super::dump_table(db, TABLE_AUTH_BUNDLES)?
        .into_iter()
        .map(|row| Ok((auth_bundle_identity(&row)?, row)))
        .collect::<Result<HashMap<_, _>>>()?;

    for row in &payload.contents.auth_registry {
        let credential_id = string_field(row, "credential_id").unwrap_or_default();
        let auth_id = string_field(row, "auth_id").unwrap_or_default();
        if let Some(existing) = registry.get(&credential_id) {
            if existing != row {
                return Err(auth_restore_conflict(
                    "credential registry metadata differs",
                ));
            }
            skip.auth_records.insert(credential_id.clone());
            skipped.auth_records += 1;
        } else {
            if auth_ids.contains_key(&auth_id) {
                return Err(auth_restore_conflict(
                    "auth identity belongs to another credential",
                ));
            }
            imported.auth_records += 1;
        }
        let credential = payload
            .contents
            .credentials
            .iter()
            .find(|item| string_field(item, "id").as_deref() == Some(&credential_id))
            .ok_or_else(|| auth_restore_conflict("registered credential is missing"))?;
        if skip.credentials.contains(&credential_id)
            && !credentials
                .get(&credential_id)
                .is_some_and(|existing| rows_equivalent(existing, credential))
        {
            return Err(auth_restore_conflict(
                "registered credential cannot be restored unchanged",
            ));
        }
        let partition_id = string_field(credential, "partition_id").unwrap_or_default();
        require_unchanged_auth_partition(payload, &partition_id, &partitions, &projects, skip)?;
    }
    for row in &payload.contents.auth_bundles {
        let identity = auth_bundle_identity(row)?;
        require_unchanged_auth_partition(payload, &identity.0, &partitions, &projects, skip)?;
        match bundles.get(&identity) {
            Some(existing) if existing == row => {
                skip.auth_bundles.insert(identity);
                skipped.auth_bundles += 1;
            }
            Some(_) => return Err(auth_restore_conflict("auth bundle metadata differs")),
            None => imported.auth_bundles += 1,
        }
    }
    Ok(())
}

fn require_unchanged_auth_partition(
    payload: &VaultBackupPayload,
    partition_id: &str,
    partitions: &RowIndex,
    projects: &RowIndex,
    skip: &SkipSet,
) -> Result<()> {
    let partition = payload
        .contents
        .partitions
        .iter()
        .find(|item| string_field(item, "id").as_deref() == Some(partition_id))
        .ok_or_else(|| auth_restore_conflict("auth partition is missing"))?;
    if skip.partitions.contains(partition_id)
        && !partitions
            .get(partition_id)
            .is_some_and(|existing| rows_equivalent(existing, partition))
    {
        return Err(auth_restore_conflict(
            "auth partition cannot be restored unchanged",
        ));
    }
    let project_id = string_field(partition, "project_id").unwrap_or_default();
    let project = payload
        .contents
        .projects
        .iter()
        .find(|item| string_field(item, "id").as_deref() == Some(&project_id))
        .ok_or_else(|| auth_restore_conflict("auth project is missing"))?;
    if skip.projects.contains(&project_id)
        && !projects
            .get(&project_id)
            .is_some_and(|existing| rows_equivalent(existing, project))
    {
        return Err(auth_restore_conflict(
            "auth project cannot be restored unchanged",
        ));
    }
    Ok(())
}

fn auth_bundle_identity(row: &Map<String, Value>) -> Result<(String, String)> {
    let partition = row.get("partition_id").and_then(Value::as_str);
    let name = row.get("name").and_then(Value::as_str);
    match (partition, name) {
        (Some(partition), Some(name)) => Ok((partition.into(), name.into())),
        _ => Err(auth_restore_conflict("auth bundle identity is invalid")),
    }
}

fn auth_restore_conflict(reason: &str) -> VaultError {
    VaultError::Backup(format!(
        "auth restore conflict: {reason}; metadata cannot be skipped; use --replace or an empty --target"
    ))
}

type RowIndex = HashMap<String, Map<String, Value>>;

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn classify_rows(
    rows: &[Map<String, Value>],
    id_key: &str,
    dest_by_id: &RowIndex,
    dest_by_alt: Option<(&str, &RowIndex)>,
    entity: &str,
    skip: &mut HashSet<String>,
    imported: &mut usize,
    skipped_count: &mut usize,
    conflicts: &mut Vec<RestoreConflict>,
) {
    for row in rows {
        let Some(id) = string_field(row, id_key) else {
            continue;
        };
        if let Some(existing) = dest_by_id.get(&id) {
            if rows_equivalent(existing, row) {
                skip.insert(id);
                *skipped_count += 1;
            } else {
                skip.insert(id.clone());
                *skipped_count += 1;
                conflicts.push(RestoreConflict {
                    entity: entity.into(),
                    identity: id,
                    reason: "id already exists with different data".into(),
                });
            }
            continue;
        }
        if let Some((alt_key, dest_alt)) = dest_by_alt
            && let Some(alt) = string_field(row, alt_key)
            && dest_alt.contains_key(&alt)
        {
            skip.insert(id.clone());
            *skipped_count += 1;
            conflicts.push(RestoreConflict {
                entity: entity.into(),
                identity: alt,
                reason: format!("{alt_key} already exists with a different id"),
            });
            continue;
        }
        *imported += 1;
    }
}

#[allow(clippy::too_many_arguments)]
fn classify_partition_rows(
    rows: &[Map<String, Value>],
    dest_by_id: &HashMap<String, Map<String, Value>>,
    dest_by_project_name: &HashMap<(String, String), Map<String, Value>>,
    available_projects: &HashSet<String>,
    skip: &mut SkipSet,
    imported: &mut usize,
    skipped_count: &mut usize,
    conflicts: &mut Vec<RestoreConflict>,
) {
    for row in rows {
        let Some(id) = string_field(row, "id") else {
            continue;
        };
        if let Some(existing) = dest_by_id.get(&id) {
            if rows_equivalent(existing, row) {
                skip.partitions.insert(id);
                *skipped_count += 1;
            } else {
                skip.partitions.insert(id.clone());
                *skipped_count += 1;
                conflicts.push(RestoreConflict {
                    entity: "partition".into(),
                    identity: id,
                    reason: "id already exists with different data".into(),
                });
            }
            continue;
        }
        let project_id = string_field(row, "project_id").unwrap_or_default();
        let name = string_field(row, "name").unwrap_or_default();
        if !available_projects.contains(&project_id) {
            skip_with_dependency_conflict(
                id,
                "partition",
                format!("referenced project '{project_id}' was not available"),
                &mut skip.partitions,
                skipped_count,
                conflicts,
            );
            continue;
        }
        if dest_by_project_name.contains_key(&(project_id.clone(), name.clone())) {
            skip.partitions.insert(id);
            *skipped_count += 1;
            conflicts.push(RestoreConflict {
                entity: "partition".into(),
                identity: format!("{project_id}/{name}"),
                reason: "project already has a partition with this name".into(),
            });
            continue;
        }
        *imported += 1;
    }
}

#[allow(clippy::too_many_arguments)]
fn classify_credential_rows(
    rows: &[Map<String, Value>],
    dest_by_id: &HashMap<String, Map<String, Value>>,
    dest_by_token: &HashMap<String, Map<String, Value>>,
    dest_by_project_name: &HashMap<(String, String), Map<String, Value>>,
    partitions: &[Map<String, Value>],
    dest_partitions: &HashMap<String, Map<String, Value>>,
    available_partitions: &HashSet<String>,
    skip: &mut SkipSet,
    imported: &mut usize,
    skipped_count: &mut usize,
    conflicts: &mut Vec<RestoreConflict>,
) {
    let partitions_by_id = partitions
        .iter()
        .filter_map(|row| string_field(row, "id").map(|id| (id, row)))
        .collect::<HashMap<_, _>>();
    for row in rows {
        let Some(id) = string_field(row, "id") else {
            continue;
        };
        if let Some(existing) = dest_by_id.get(&id) {
            if rows_equivalent(existing, row) {
                skip.credentials.insert(id);
                *skipped_count += 1;
            } else {
                skip.credentials.insert(id.clone());
                *skipped_count += 1;
                conflicts.push(RestoreConflict {
                    entity: "credential".into(),
                    identity: id,
                    reason: "id already exists with different data".into(),
                });
            }
            continue;
        }
        if let Some(token) = string_field(row, "wisp_token")
            && dest_by_token.contains_key(&token)
        {
            skip.credentials.insert(id.clone());
            *skipped_count += 1;
            conflicts.push(RestoreConflict {
                entity: "credential".into(),
                identity: string_field(row, "name").unwrap_or(id),
                reason: "wisp token already exists".into(),
            });
            continue;
        }
        let partition_id = string_field(row, "partition_id").unwrap_or_default();
        if !available_partitions.contains(&partition_id) {
            skip_with_dependency_conflict(
                id,
                "credential",
                format!("referenced partition '{partition_id}' was not available"),
                &mut skip.credentials,
                skipped_count,
                conflicts,
            );
            continue;
        }
        let project_id = partitions_by_id
            .get(&partition_id)
            .and_then(|partition| string_field(partition, "project_id"))
            .or_else(|| {
                dest_partitions
                    .get(&partition_id)
                    .and_then(|partition| string_field(partition, "project_id"))
            })
            .unwrap_or_default();
        let name = string_field(row, "name").unwrap_or_default();
        if dest_by_project_name.contains_key(&(project_id.clone(), name.clone())) {
            skip.credentials.insert(id);
            *skipped_count += 1;
            conflicts.push(RestoreConflict {
                entity: "credential".into(),
                identity: format!("{project_id}/{name}"),
                reason: "project already has a credential with this name".into(),
            });
            continue;
        }
        *imported += 1;
    }
}

fn available_reference_ids(
    rows: &[Map<String, Value>],
    dest_by_id: &RowIndex,
    skipped: &HashSet<String>,
) -> HashSet<String> {
    let mut available = dest_by_id.keys().cloned().collect::<HashSet<_>>();
    for row in rows {
        let Some(id) = string_field(row, "id") else {
            continue;
        };
        if skipped.contains(&id) {
            if dest_by_id
                .get(&id)
                .is_some_and(|existing| rows_equivalent(existing, row))
            {
                available.insert(id);
            } else {
                available.remove(&id);
            }
        } else {
            available.insert(id);
        }
    }
    available
}

fn skip_with_dependency_conflict(
    id: String,
    entity: &str,
    reason: String,
    skip: &mut HashSet<String>,
    skipped_count: &mut usize,
    conflicts: &mut Vec<RestoreConflict>,
) -> bool {
    if skip.insert(id.clone()) {
        *skipped_count += 1;
        conflicts.push(RestoreConflict {
            entity: entity.into(),
            identity: id,
            reason,
        });
        true
    } else {
        false
    }
}

#[allow(clippy::too_many_arguments)]
fn propagate_instance_dependencies(
    scopes: &[Map<String, Value>],
    requests: &[Map<String, Value>],
    available_instances: &HashSet<String>,
    available_credentials: &HashSet<String>,
    skip: &mut SkipSet,
    imported: &mut BackupCounts,
    skipped: &mut BackupCounts,
    conflicts: &mut Vec<RestoreConflict>,
) {
    for row in scopes {
        let Some(id) = string_field(row, "id") else {
            continue;
        };
        if skip.scopes.contains(&id) {
            continue;
        }
        let instance_id = string_field(row, "instance_id").unwrap_or_default();
        if !available_instances.contains(&instance_id) {
            if skip_with_dependency_conflict(
                id,
                "instance_scope",
                format!("referenced instance '{instance_id}' was not available"),
                &mut skip.scopes,
                &mut skipped.scopes,
                conflicts,
            ) {
                imported.scopes -= 1;
            }
            continue;
        }
        if string_field(row, "scope_type").as_deref() == Some("credential") {
            let Some(credential_id) = string_field(row, "credential_id") else {
                if skip_with_dependency_conflict(
                    id,
                    "instance_scope",
                    "credential scope has no stable credential id".into(),
                    &mut skip.scopes,
                    &mut skipped.scopes,
                    conflicts,
                ) {
                    imported.scopes -= 1;
                }
                continue;
            };
            if !available_credentials.contains(&credential_id)
                && skip_with_dependency_conflict(
                    id,
                    "instance_scope",
                    format!("referenced credential '{credential_id}' was not available"),
                    &mut skip.scopes,
                    &mut skipped.scopes,
                    conflicts,
                )
            {
                imported.scopes -= 1;
            }
        }
    }

    for row in requests {
        let Some(id) = string_field(row, "id") else {
            continue;
        };
        if skip.access_requests.contains(&id) {
            continue;
        }
        let instance_id = string_field(row, "instance_id").unwrap_or_default();
        if !available_instances.contains(&instance_id) {
            if skip_with_dependency_conflict(
                id,
                "access_request",
                format!("referenced instance '{instance_id}' was not available"),
                &mut skip.access_requests,
                &mut skipped.access_requests,
                conflicts,
            ) {
                imported.access_requests -= 1;
            }
            continue;
        }
        let Some(credential_id) = string_field(row, "credential_id") else {
            if skip_with_dependency_conflict(
                id,
                "access_request",
                "access request has no stable credential id".into(),
                &mut skip.access_requests,
                &mut skipped.access_requests,
                conflicts,
            ) {
                imported.access_requests -= 1;
            }
            continue;
        };
        if !available_credentials.contains(&credential_id)
            && skip_with_dependency_conflict(
                id,
                "access_request",
                format!("referenced credential '{credential_id}' was not available"),
                &mut skip.access_requests,
                &mut skipped.access_requests,
                conflicts,
            )
        {
            imported.access_requests -= 1;
        }
    }
}

fn validate_payload_graph(payload: &VaultBackupPayload) -> Result<()> {
    validate_unique_ids(&payload.contents.projects, TABLE_PROJECTS)?;
    validate_unique_ids(&payload.contents.partitions, TABLE_PARTITIONS)?;
    validate_unique_ids(&payload.contents.credentials, TABLE_CREDENTIALS)?;
    validate_unique_ids(&payload.contents.item_revisions, TABLE_ITEM_REVISIONS)?;
    validate_unique_ids(&payload.contents.instances, TABLE_INSTANCES)?;
    validate_unique_ids(&payload.contents.instance_scopes, TABLE_INSTANCE_SCOPES)?;
    validate_unique_ids(&payload.contents.access_requests, TABLE_ACCESS_REQUESTS)?;
    validate_unique_ids(&payload.contents.bootstrap_tokens, TABLE_BOOTSTRAP_TOKENS)?;
    validate_unique_ids(&payload.contents.audit_log, TABLE_AUDIT_LOG)?;
    validate_operation_audits(&payload.contents.operation_audit)?;

    for (table, rows, required) in [
        (
            TABLE_PROJECTS,
            &payload.contents.projects,
            ["id"].as_slice(),
        ),
        (
            TABLE_PARTITIONS,
            &payload.contents.partitions,
            ["id", "project_id"].as_slice(),
        ),
        (
            TABLE_CREDENTIALS,
            &payload.contents.credentials,
            ["id", "partition_id"].as_slice(),
        ),
        (
            TABLE_INSTANCES,
            &payload.contents.instances,
            ["id"].as_slice(),
        ),
        (
            TABLE_INSTANCE_SCOPES,
            &payload.contents.instance_scopes,
            ["id", "instance_id"].as_slice(),
        ),
        (
            TABLE_ACCESS_REQUESTS,
            &payload.contents.access_requests,
            ["id", "instance_id"].as_slice(),
        ),
        (
            TABLE_BOOTSTRAP_TOKENS,
            &payload.contents.bootstrap_tokens,
            ["id"].as_slice(),
        ),
        (
            TABLE_AUDIT_LOG,
            &payload.contents.audit_log,
            ["id"].as_slice(),
        ),
    ] {
        for row in rows {
            if required.iter().any(|key| string_field(row, key).is_none()) {
                return Err(VaultError::Backup(format!(
                    "backup reference graph is invalid: {table} row is missing a required identity"
                )));
            }
        }
    }
    Ok(())
}

fn validate_unique_ids(rows: &[Map<String, Value>], table: &str) -> Result<()> {
    let mut ids = HashSet::new();
    for row in rows {
        if let Some(id) = string_field(row, "id")
            && !ids.insert(id.clone())
        {
            return Err(VaultError::Backup(format!(
                "backup reference graph is invalid: duplicate {table} id '{id}'"
            )));
        }
    }
    Ok(())
}

fn append_sidecar_conflicts(
    target: &Path,
    payload: &VaultBackupPayload,
    conflicts: &mut Vec<RestoreConflict>,
) -> Result<()> {
    for (included, name, contents) in merge_sidecar_candidates(payload) {
        if included && contents.is_some() && path_entry_exists(&target.join(name))? {
            conflicts.push(RestoreConflict {
                entity: "sidecar".into(),
                identity: name.into(),
                reason: "sidecar already exists".into(),
            });
        }
    }
    Ok(())
}

fn insert_payload_tables(
    db: &Connection,
    payload: &VaultBackupPayload,
    skip: &SkipSet,
) -> Result<()> {
    insert_table(
        db,
        TABLE_VAULT_META,
        &payload.contents.vault_meta,
        &skip.vault_meta,
        "key",
    )?;
    insert_table(
        db,
        TABLE_PROJECTS,
        &payload.contents.projects,
        &skip.projects,
        "id",
    )?;
    insert_table(
        db,
        TABLE_PARTITIONS,
        &payload.contents.partitions,
        &skip.partitions,
        "id",
    )?;
    insert_table(
        db,
        TABLE_CREDENTIALS,
        &payload.contents.credentials,
        &skip.credentials,
        "id",
    )?;
    insert_table(
        db,
        TABLE_ITEM_REVISIONS,
        &payload.contents.item_revisions,
        &skip.item_revisions,
        "id",
    )?;
    insert_table(
        db,
        TABLE_SIGNUP_PROFILES,
        &payload.contents.signup_profiles,
        &skip.signup_profiles,
        "id",
    )?;
    insert_table(
        db,
        TABLE_AUTH_REGISTRY,
        &payload.contents.auth_registry,
        &skip.auth_records,
        "credential_id",
    )?;
    for row in &payload.contents.auth_bundles {
        let identity = auth_bundle_identity(row)?;
        if !skip.auth_bundles.contains(&identity) {
            insert_row(db, TABLE_AUTH_BUNDLES, row)?;
        }
    }
    insert_table(
        db,
        TABLE_INSTANCES,
        &payload.contents.instances,
        &skip.instances,
        "id",
    )?;
    insert_table(
        db,
        TABLE_INSTANCE_SCOPES,
        &payload.contents.instance_scopes,
        &skip.scopes,
        "id",
    )?;
    insert_table(
        db,
        TABLE_ACCESS_REQUESTS,
        &payload.contents.access_requests,
        &skip.access_requests,
        "id",
    )?;
    insert_table(
        db,
        TABLE_BOOTSTRAP_TOKENS,
        &payload.contents.bootstrap_tokens,
        &skip.bootstrap,
        "id",
    )?;
    insert_table(
        db,
        TABLE_AUDIT_LOG,
        &payload.contents.audit_log,
        &skip.audits,
        "id",
    )?;
    for (index, row) in payload.contents.operation_audit.iter().enumerate() {
        if !skip.operation_audits.contains(&index) {
            insert_row(db, TABLE_OPERATION_AUDIT, row)?;
        }
    }
    Ok(())
}

fn insert_table(
    db: &Connection,
    table: &str,
    rows: &[Map<String, Value>],
    skip: &HashSet<String>,
    id_key: &str,
) -> Result<()> {
    for row in rows {
        if let Some(id) = string_field(row, id_key)
            && skip.contains(&id)
        {
            continue;
        }
        insert_row(db, table, row)?;
    }
    Ok(())
}

fn write_sidecars(dir: &Path, scope: &BackupScope, sidecars: &super::BackupSidecars) -> Result<()> {
    if scope.policies {
        write_optional_text(
            &dir.join(SIDECAR_POLICIES),
            sidecars.policies_toml.as_deref(),
        )?;
    }
    if scope.cloud {
        write_optional_text(&dir.join(SIDECAR_CLOUD), sidecars.cloud_json.as_deref())?;
        write_optional_text(
            &dir.join(SIDECAR_CLOUD_MANIFESTS),
            sidecars.cloud_manifests_json.as_deref(),
        )?;
    }
    if scope.active_project {
        write_optional_text(
            &dir.join(SIDECAR_ACTIVE_PROJECT),
            sidecars.active_project.as_deref(),
        )?;
    }
    if scope.audits {
        write_optional_b64(
            &dir.join(SIDECAR_AUDIT_FINGERPRINT),
            sidecars.audit_fingerprint_key_b64.as_deref(),
        )?;
    }
    Ok(())
}

fn merge_sidecar_candidates(
    payload: &VaultBackupPayload,
) -> [(bool, &'static str, Option<&str>); 5] {
    [
        (
            payload.scope.policies,
            SIDECAR_POLICIES,
            payload.sidecars.policies_toml.as_deref(),
        ),
        (
            payload.scope.cloud,
            SIDECAR_CLOUD,
            payload.sidecars.cloud_json.as_deref(),
        ),
        (
            payload.scope.cloud,
            SIDECAR_CLOUD_MANIFESTS,
            payload.sidecars.cloud_manifests_json.as_deref(),
        ),
        (
            payload.scope.active_project,
            SIDECAR_ACTIVE_PROJECT,
            payload.sidecars.active_project.as_deref(),
        ),
        (
            payload.scope.audits,
            SIDECAR_AUDIT_FINGERPRINT,
            payload.sidecars.audit_fingerprint_key_b64.as_deref(),
        ),
    ]
}

fn stage_merge_sidecars(staging: &Path, payload: &VaultBackupPayload) -> Result<()> {
    secure_files::ensure_private_directory(staging)?;
    write_sidecars(staging, &payload.scope, &payload.sidecars)
}

fn apply_staged_sidecars(
    target: &Path,
    staging: &Path,
    policy: ConflictPolicy,
    created: &mut Vec<PathBuf>,
) -> Result<()> {
    for path in restore_sidecar_paths(staging) {
        if !path_entry_exists(&path)? {
            continue;
        }
        let name = path
            .file_name()
            .ok_or_else(|| VaultError::Backup("invalid staged sidecar name".into()))?;
        let dest = target.join(name);
        if path_entry_exists(&dest)? {
            if policy == ConflictPolicy::Fail {
                return Err(VaultError::Backup(format!(
                    "sidecar '{}' appeared during merge; no files were replaced",
                    name.to_string_lossy()
                )));
            }
            continue;
        }
        let contents = fs::read(&path)?;
        match secure_files::create_private(&dest, &contents) {
            Ok(true) => {
                created.push(dest.clone());
                fs::OpenOptions::new().write(true).open(&dest)?.sync_all()?;
            }
            Ok(false) if policy == ConflictPolicy::Skip => {}
            Ok(false) => {
                return Err(VaultError::Backup(format!(
                    "sidecar '{}' appeared during merge; no files were replaced",
                    name.to_string_lossy()
                )));
            }
            Err(error) => {
                if path_entry_exists(&dest)? {
                    created.push(dest);
                }
                return Err(error);
            }
        }
    }
    #[cfg(unix)]
    fs::File::open(target)?.sync_all()?;
    Ok(())
}

fn remove_created_sidecars(created: &[PathBuf]) -> Result<()> {
    let mut failures = Vec::new();
    for path in created.iter().rev() {
        if let Err(error) = fs::remove_file(path)
            && error.kind() != ErrorKind::NotFound
        {
            failures.push(format!("{}: {error}", path.display()));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(VaultError::Backup(format!(
            "sidecar rollback failed: {}",
            failures.join(", ")
        )))
    }
}

fn open_merge_planning_db(path: &Path) -> Result<Connection> {
    let source = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut planning = Connection::open_in_memory()?;
    {
        let backup = rusqlite::backup::Backup::new(&source, &mut planning)?;
        backup.run_to_completion(100, Duration::from_millis(0), None)?;
    }
    Vault::migrate_schema(&planning)?;
    Ok(planning)
}

fn validate_replace_target(target: &Path, payload: &VaultBackupPayload) -> Result<()> {
    // A database restored over an earlier copy of the same vault could
    // otherwise match a still-live device key, consent and receipt.
    for name in [
        crate::cloud::AUTO_CONSENT_FILE,
        crate::cloud::AUTO_CHECKPOINT_FILE,
    ] {
        if path_entry_exists(&target.join(name))? {
            return Err(VaultError::Backup(
                "restore into a separate directory to preserve the existing sync device".into(),
            ));
        }
    }
    for name in [
        "session",
        "session-protector",
        "touch-id",
        "approval-unlock",
        "vault.db-wal",
        "vault.db-shm",
        "vault.db-journal",
        "proxy.pid",
        "proxy.json",
        "owner.sock",
        "owner.json",
    ] {
        if path_entry_exists(&target.join(name))? {
            return Err(VaultError::Backup(format!(
                "replace refused while target contains live or journal file '{name}'; stop WispKey and remove stale excluded state first"
            )));
        }
    }
    if target == Vault::vault_dir() && Vault::checked_protector_status()?.available {
        return Err(VaultError::Backup(
            "replace refused while a remembered unlock protector is available for the target; run `wispkey lock --forget` first".into(),
        ));
    }
    for (included, name, contents) in merge_sidecar_candidates(payload) {
        if (!included || contents.is_none()) && path_entry_exists(&target.join(name))? {
            return Err(VaultError::Backup(format!(
                "replace refused because backup does not contain target sidecar '{name}'; use a full backup or remove the stale sidecar first"
            )));
        }
    }
    Ok(())
}

fn path_entry_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn row_ids(rows: &[Map<String, Value>]) -> Vec<String> {
    rows.iter()
        .filter_map(|row| string_field(row, "id"))
        .collect()
}

fn inserted_row_ids(rows: &[Map<String, Value>], skipped: &HashSet<String>) -> Vec<String> {
    rows.iter()
        .filter_map(|row| string_field(row, "id"))
        .filter(|id| !skipped.contains(id))
        .collect()
}

fn commit_restored_files(staging: &Path, target: &Path) -> RestoreResult<()> {
    secure_files::ensure_private_directory(target)?;
    mark_restore_in_progress(staging)?;
    let backup_dir = staging.join("replaced");
    fs::create_dir_all(&backup_dir).map_err(VaultError::from)?;
    let mut swapped: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    for path in restore_sidecar_paths(staging) {
        let result = (|| {
            if !path_entry_exists(&path)? {
                return Ok(());
            }
            let name = path
                .file_name()
                .ok_or_else(|| VaultError::Backup("invalid restored file name".into()))?;
            let dest = target.join(name);
            let replaced = if path_entry_exists(&dest)? {
                let backup = backup_dir.join(name);
                fs::rename(&dest, &backup)?;
                Some(backup)
            } else {
                None
            };
            swapped.push((dest.clone(), replaced));
            fs::rename(&path, &dest)?;
            fs::OpenOptions::new().write(true).open(&dest)?.sync_all()?;
            Ok(())
        })();
        if let Err(error) = result {
            return rollback_commit_error(error, staging, &swapped);
        }
    }
    #[cfg(unix)]
    if let Err(error) = fs::File::open(target).and_then(|directory| directory.sync_all()) {
        return rollback_commit_error(error.into(), staging, &swapped);
    }
    Ok(())
}

fn rollback_commit_error(
    error: VaultError,
    staging: &Path,
    swapped: &[(PathBuf, Option<PathBuf>)],
) -> RestoreResult<()> {
    if let Err(rollback_error) = rollback_swaps(swapped) {
        return Err(RestoreFailure::RecoveryRequired(VaultError::Backup(
            format!(
                "restore commit failed: {error}; rollback failed: {rollback_error}; recovery files retained at {}",
                staging.display()
            ),
        )));
    }
    Err(RestoreFailure::Clean(error))
}

fn rollback_swaps(swapped: &[(PathBuf, Option<PathBuf>)]) -> Result<()> {
    let mut failures = Vec::new();
    for (dest, replaced) in swapped.iter().rev() {
        if let Err(error) = fs::remove_file(dest)
            && error.kind() != ErrorKind::NotFound
        {
            failures.push(format!("{}: {error}", dest.display()));
            continue;
        }
        if let Some(backup) = replaced
            && let Err(error) = fs::rename(backup, dest)
        {
            failures.push(format!("{}: {error}", dest.display()));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(VaultError::Backup(format!(
            "restore rollback failed; replacement backups were retained: {}",
            failures.join(", ")
        )))
    }
}

fn password_hash_mismatch(target: &Path, payload: &VaultBackupPayload) -> Result<bool> {
    let db =
        Connection::open_with_flags(target.join("vault.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let dest_hash: Option<String> = db
        .query_row(
            "SELECT value FROM vault_meta WHERE key = 'password_hash'",
            [],
            |row| row.get(0),
        )
        .ok();
    let backup_hash = payload.contents.vault_meta.iter().find_map(|row| {
        if string_field(row, "key").as_deref() == Some("password_hash") {
            string_field(row, "value")
        } else {
            None
        }
    });
    Ok(match (dest_hash, backup_hash) {
        (Some(dest), Some(backup)) => dest != backup,
        _ => true,
    })
}

fn load_table_index(
    db: &Connection,
    table: &str,
    key: &str,
) -> Result<HashMap<String, Map<String, Value>>> {
    let rows = super::dump_table(db, table)?;
    Ok(rows
        .into_iter()
        .filter_map(|row| string_field(&row, key).map(|id| (id, row)))
        .collect())
}

fn load_meta_map(db: &Connection) -> Result<HashMap<String, Map<String, Value>>> {
    load_table_index(db, TABLE_VAULT_META, "key")
}

fn load_partition_name_index(
    db: &Connection,
) -> Result<HashMap<(String, String), Map<String, Value>>> {
    let rows = super::dump_table(db, TABLE_PARTITIONS)?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let project_id = string_field(&row, "project_id")?;
            let name = string_field(&row, "name")?;
            Some(((project_id, name), row))
        })
        .collect())
}

fn load_credential_name_index(
    db: &Connection,
) -> Result<HashMap<(String, String), Map<String, Value>>> {
    let partitions = super::dump_table(db, TABLE_PARTITIONS)?;
    let projects_by_partition = partitions
        .iter()
        .filter_map(|row| {
            let id = string_field(row, "id")?;
            let project_id = string_field(row, "project_id")?;
            Some((id, project_id))
        })
        .collect::<HashMap<_, _>>();
    let credentials = super::dump_table(db, TABLE_CREDENTIALS)?;
    Ok(credentials
        .into_iter()
        .filter_map(|row| {
            let name = string_field(&row, "name")?;
            let partition_id = string_field(&row, "partition_id")?;
            let project_id = projects_by_partition.get(&partition_id)?.clone();
            Some(((project_id, name), row))
        })
        .collect())
}

fn rows_equivalent(left: &Map<String, Value>, right: &Map<String, Value>) -> bool {
    comparable_row(left) == comparable_row(right)
}

fn comparable_row(row: &Map<String, Value>) -> Map<String, Value> {
    row.iter()
        .filter(|(key, _)| !matches!(key.as_str(), "updated_at" | "last_used_at" | "last_seen_at"))
        // Schema 17 adds NULL for an unclassified legacy credential.
        // An explicit classification must still compare exactly.
        .filter(|(key, value)| key.as_str() != "access_ring" || !value.is_null())
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

fn meta_values_equal(left: &Map<String, Value>, right: &Map<String, Value>) -> bool {
    string_field(left, "value") == string_field(right, "value")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paired_sync_cannot_reuse_device_consent_on_replace() {
        let payload = super::super::tests::auth_payload();
        for file in ["cloud-auto.json", "cloud-auto-checkpoint.json"] {
            let target = tempfile::tempdir().unwrap();
            validate_replace_target(target.path(), &payload).unwrap();
            fs::write(target.path().join(file), "synthetic").unwrap();
            assert!(validate_replace_target(target.path(), &payload).is_err());
        }
    }

    #[test]
    fn passphrase_unlock_record_blocks_replace() {
        let payload = super::super::tests::auth_payload();
        let target = tempfile::tempdir().unwrap();
        fs::write(target.path().join("approval-unlock"), "synthetic").unwrap();
        assert!(validate_replace_target(target.path(), &payload).is_err());
    }

    // Independent schema15 DDL, with existing ciphertext/IDs/tokens, registry,
    // profile, audit and browser metadata. No current schema builder is called.
    fn populated_schema15(target: &Path) -> (Connection, VaultBackupPayload) {
        let db = Connection::open(target.join("vault.db")).unwrap();
        db.execute_batch(include_str!("../../core/fixtures/schema15.sql"))
            .unwrap();
        let mut payload = super::super::tests::auth_payload();
        payload.source_schema_version = "15".into();
        for row in &mut payload.contents.vault_meta {
            if string_field(row, "key").as_deref() == Some("version") {
                row.insert("value".into(), Value::String("15".into()));
            }
        }
        insert_payload_tables(&db, &payload, &SkipSet::default()).unwrap();
        db.execute_batch("INSERT INTO signup_profiles VALUES('d24f6a3c-9e62-4ce7-b453-d2957a393202','profile','2e711d62-77d9-476f-9499-6ef5a3b245a3','personal','QUFBQQ==');
            INSERT INTO audit_log(timestamp,event_type,credential_name) VALUES('2026-10-03T00:00:00Z','SyntheticExisting','auth-key');
            INSERT INTO browser_fill_requests VALUES('request','auth-key','default','https://synthetic.invalid','owner','synthetic','pending',0,'credential-auth','revision');").unwrap();
        for (id, name, token) in [
            ("incoming-one", "incoming-one", "wk_synthetic_one"),
            ("incoming-two", "incoming-two", "wk_synthetic_two"),
        ] {
            let mut row = payload.contents.credentials[0].clone();
            for (key, value) in [
                ("id", id),
                ("name", name),
                ("wisp_token", token),
                ("encrypted_value", "synthetic-ciphertext"),
            ] {
                row.insert(key.into(), Value::String(value.into()));
            }
            payload.contents.credentials.push(row);
        }
        payload.sidecars.policies_toml = Some("# synthetic merged policy\n".into());
        payload.integrity = super::super::compute_integrity(&payload).unwrap();
        assert!(verify_payload(&payload).ok);
        (db, payload)
    }

    fn schema15_archive(payload: &VaultBackupPayload, path: &Path) {
        crate::bundle::write_encrypted_payload_with_limit(
            super::super::VAULT_BACKUP_MAGIC,
            payload,
            "synthetic-backup-passphrase",
            path.to_str().unwrap(),
            super::super::MAX_VAULT_BACKUP_BYTES,
        )
        .unwrap();
    }

    fn snapshot_schema_and_rows(db: &Connection) -> Value {
        let mut result = serde_json::Map::new();
        let mut stmt = db
            .prepare("SELECT name,sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name")
            .unwrap();
        let schema: Vec<(String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        result.insert("schema".into(), serde_json::to_value(schema).unwrap());
        for table in [
            TABLE_VAULT_META,
            TABLE_PROJECTS,
            TABLE_PARTITIONS,
            TABLE_CREDENTIALS,
            TABLE_AUTH_REGISTRY,
            TABLE_AUTH_BUNDLES,
            TABLE_SIGNUP_PROFILES,
            TABLE_AUDIT_LOG,
            "browser_fill_requests",
        ] {
            let mut rows = super::super::dump_table(db, table).unwrap();
            rows.sort_by_key(|r| serde_json::to_string(r).unwrap());
            result.insert(table.into(), serde_json::to_value(rows).unwrap());
        }
        Value::Object(result)
    }

    #[test]
    fn schema15_backup_merge_migrates_populated_destination_and_preserves_existing_rows() {
        let target = tempfile::tempdir().unwrap();
        let (db, payload) = populated_schema15(target.path());
        let bundle = tempfile::tempdir().unwrap();
        let archive = bundle.path().join("synthetic.wkbackup");
        schema15_archive(&payload, &archive);
        let before = snapshot_schema_and_rows(&db);
        let options = |dry_run| RestoreOptions {
            target_dir: target.path(),
            dry_run,
            replace: false,
            on_conflict: ConflictPolicy::Fail,
        };
        let preview = restore_backup(
            archive.to_str().unwrap(),
            "synthetic-backup-passphrase",
            options(true),
        )
        .unwrap();
        assert_eq!(preview.imported.credentials, 2);
        assert!(
            snapshot_schema_and_rows(&db) == before,
            "dry-run must not upgrade the destination"
        );
        let report = restore_backup(
            archive.to_str().unwrap(),
            "synthetic-backup-passphrase",
            options(false),
        )
        .unwrap();
        assert_eq!(report.imported.credentials, 2);
        let after = snapshot_schema_and_rows(&db);
        for table in [
            TABLE_PROJECTS,
            TABLE_PARTITIONS,
            TABLE_AUTH_REGISTRY,
            TABLE_AUTH_BUNDLES,
            TABLE_SIGNUP_PROFILES,
        ] {
            assert!(
                after[table] == before[table],
                "existing rows changed in {table}"
            );
        }
        let audit_rows = after[TABLE_AUDIT_LOG].as_array().unwrap();
        let existing_audits: Vec<_> = audit_rows
            .iter()
            .filter(|row| row["event_type"] != "VaultBackupRestored")
            .cloned()
            .collect();
        assert_eq!(
            &existing_audits,
            before[TABLE_AUDIT_LOG].as_array().unwrap()
        );
        assert_eq!(
            audit_rows
                .iter()
                .filter(|row| row["event_type"] == "VaultBackupRestored")
                .count(),
            1
        );
        let existing = after[TABLE_CREDENTIALS]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "credential-auth")
            .unwrap();
        let mut existing = existing.as_object().unwrap().clone();
        assert_eq!(existing.remove("access_ring"), Some(Value::Null));
        assert!(
            Value::Object(existing) == before[TABLE_CREDENTIALS][0],
            "existing credential changed"
        );
        let mut request = after["browser_fill_requests"][0]
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(request.remove("receiver_binding"), Some(Value::Null));
        assert!(
            Value::Object(request) == before["browser_fill_requests"][0],
            "existing browser request changed"
        );
        let version: String = db
            .query_row(
                "SELECT value FROM vault_meta WHERE key='version'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(version, crate::core::CURRENT_SCHEMA_VERSION);
        let guards: i64 = db.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name GLOB 'receiver_*'", [], |r| r.get(0)).unwrap();
        assert_eq!(guards, 15);
        assert!(target.path().join(SIDECAR_POLICIES).exists());
    }

    #[test]
    fn schema15_backup_merge_failure_rolls_back_migration_and_partial_import() {
        let target = tempfile::tempdir().unwrap();
        let (db, payload) = populated_schema15(target.path());
        db.execute_batch("CREATE TRIGGER reject_second_import BEFORE INSERT ON credentials WHEN NEW.id='incoming-two' BEGIN SELECT RAISE(ABORT,'synthetic import failure'); END;").unwrap();
        let bundle = tempfile::tempdir().unwrap();
        let archive = bundle.path().join("synthetic.wkbackup");
        schema15_archive(&payload, &archive);
        let before = snapshot_schema_and_rows(&db);
        let result = restore_backup(
            archive.to_str().unwrap(),
            "synthetic-backup-passphrase",
            RestoreOptions {
                target_dir: target.path(),
                dry_run: false,
                replace: false,
                on_conflict: ConflictPolicy::Fail,
            },
        );
        assert!(result.is_err());
        assert!(
            snapshot_schema_and_rows(&db) == before,
            "outer rollback must restore schema15 and all original rows"
        );
        assert!(!target.path().join(SIDECAR_POLICIES).exists());
    }

    #[test]
    fn empty_auth_partition_history_marker_survives_backup_snapshot_and_restore() {
        let mut payload = super::super::tests::auth_payload();
        payload.format_version = super::super::BACKUP_FORMAT_VERSION;
        payload.contents.credentials.clear();
        payload.contents.auth_registry.clear();
        payload.contents.auth_bundles.clear();
        let marker = serde_json::json!({"key": "auth_partition_v1:personal", "value": "1"})
            .as_object()
            .unwrap()
            .clone();
        payload.contents.vault_meta.push(marker.clone());
        payload.integrity = super::super::compute_integrity(&payload).unwrap();
        assert!(verify_payload(&payload).ok);
        let target = tempfile::tempdir().unwrap();
        let staging = target.path().join("restore");
        restore_replace_into_staging(&payload, &staging).unwrap();
        let db = Connection::open(staging.join("vault.db")).unwrap();
        let (schema, _, contents) =
            super::super::snapshot_database(&db, &BackupScope::all_included()).unwrap();
        assert_eq!(schema, crate::core::CURRENT_SCHEMA_VERSION);
        assert!(contents.auth_registry.is_empty());
        assert!(contents.auth_bundles.is_empty());
        assert!(contents.vault_meta.contains(&marker));
        let plan = plan_merge(&db, &staging, &payload).unwrap();
        assert!(plan.skip.vault_meta.contains("auth_partition_v1:personal"));
    }

    #[test]
    fn auth_merge_rejects_metadata_and_bundle_conflicts_instead_of_skipping() {
        let payload = super::super::tests::auth_payload();
        let target = tempfile::tempdir().unwrap();
        let db = Vault::initialize_database_file(&target.path().join("vault.db")).unwrap();
        insert_payload_tables(&db, &payload, &SkipSet::default()).unwrap();
        let plan = plan_merge(&db, target.path(), &payload).unwrap();
        assert_eq!(plan.skipped.auth_records, 1);
        assert_eq!(plan.skipped.auth_bundles, 1);
        for ring in ["routine", "restricted", "critical"] {
            db.execute("UPDATE credentials SET access_ring=?1", [ring])
                .unwrap();
            assert!(plan_merge(&db, target.path(), &payload).is_err());
        }
        db.execute("UPDATE credentials SET access_ring=NULL", [])
            .unwrap();
        let original_metadata = &payload.contents.auth_registry[0]["metadata_json"];
        db.execute("UPDATE auth_registry SET metadata_json = '{}'", [])
            .unwrap();
        let error = plan_merge(&db, target.path(), &payload).err().unwrap();
        assert!(error.to_string().contains("auth restore conflict"));
        db.execute(
            "UPDATE auth_registry SET metadata_json = ?1",
            [original_metadata.as_str().unwrap()],
        )
        .unwrap();
        db.execute("UPDATE auth_bundles SET bundle_json = '{}'", [])
            .unwrap();
        let error = plan_merge(&db, target.path(), &payload).err().unwrap();
        assert!(error.to_string().contains("auth bundle metadata differs"));
    }

    #[test]
    fn auth_merge_rejects_skipped_credential_or_partition_dependencies() {
        let payload = super::super::tests::auth_payload();
        let target = tempfile::tempdir().unwrap();
        let db = Vault::initialize_database_file(&target.path().join("vault.db")).unwrap();
        insert_payload_tables(&db, &payload, &SkipSet::default()).unwrap();
        db.execute(
            "UPDATE credentials SET encrypted_value = 'wka1:different'",
            [],
        )
        .unwrap();
        let error = plan_merge(&db, target.path(), &payload).err().unwrap();
        assert!(
            error
                .to_string()
                .contains("registered credential cannot be restored unchanged")
        );
        db.execute("UPDATE credentials SET encrypted_value = 'wka1:AAAA'", [])
            .unwrap();
        db.execute("UPDATE partitions SET name = 'different'", [])
            .unwrap();
        let error = plan_merge(&db, target.path(), &payload).err().unwrap();
        assert!(
            error
                .to_string()
                .contains("auth partition cannot be restored unchanged")
        );
    }

    fn operation_audit_row(result: &str) -> Map<String, Value> {
        let mut row = Map::new();
        for (key, value) in [
            ("timestamp", "2026-09-24T00:00:00Z"),
            ("requester", "instance-1"),
            ("operation", "rotate-db"),
            ("target", "db-1"),
            ("environment", "test"),
            ("credential_ref", "credential-1"),
            ("expires_at", "2026-09-24T00:05:00Z"),
            ("result", result),
        ] {
            row.insert(key.into(), Value::String(value.into()));
        }
        row
    }

    #[test]
    fn operation_audit_merge_preserves_event_multiplicity_without_reimporting() {
        let row = operation_audit_row("started");
        let source = vec![row.clone(), row.clone(), operation_audit_row("succeeded")];
        validate_operation_audits(&source).unwrap();
        let mut imported = 0;
        let mut skipped = 0;
        let skip = classify_operation_audits(&source, &[row], &mut imported, &mut skipped).unwrap();
        assert_eq!((imported, skipped), (2, 1));
        assert_eq!(skip.len(), 1);
        let mut invalid = source[0].clone();
        invalid.insert("plaintext".into(), Value::String("synthetic-canary".into()));
        assert!(validate_operation_audits(&[invalid]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn commit_replaces_dangling_destination_without_following_it() {
        let target = tempfile::tempdir().expect("target");
        let staging = tempfile::tempdir().expect("staging");
        fs::write(target.path().join("vault.db"), b"OLD").expect("old vault");
        fs::write(staging.path().join("vault.db"), b"NEW").expect("new vault");
        fs::write(staging.path().join(SIDECAR_POLICIES), b"[policy]").expect("policies");
        fs::create_dir_all(target.path().join("blocked")).expect("blocked dir");
        let policies_dest = target.path().join(SIDECAR_POLICIES);
        std::os::unix::fs::symlink(
            target.path().join("blocked").join("missing"),
            &policies_dest,
        )
        .expect("dangling dest symlink");
        commit_restored_files(staging.path(), target.path()).expect("replace dangling destination");
        assert_eq!(fs::read(target.path().join("vault.db")).unwrap(), b"NEW");
        assert!(fs::symlink_metadata(&policies_dest).unwrap().is_file());
        assert_eq!(fs::read(&policies_dest).unwrap(), b"[policy]");
        assert!(!target.path().join("blocked").join("missing").exists());
    }

    #[test]
    fn failed_sidecar_staging_removes_only_the_owned_restore_stage() {
        for replace in [false, true] {
            let target = tempfile::tempdir().unwrap();
            let foreign = target.path().join(".wk-restore-foreign-fixture");
            fs::create_dir(&foreign).unwrap();
            fs::write(foreign.join("recovery"), b"FOREIGN").unwrap();
            let mut payload = super::super::tests::auth_payload();
            payload.scope.policies = true;
            payload.scope.audits = true;
            payload.sidecars.policies_toml = Some("# staged private policy\n".into());
            payload.sidecars.audit_fingerprint_key_b64 = Some("invalid-base64!".into());
            let options = RestoreOptions {
                target_dir: target.path(),
                dry_run: false,
                replace,
                on_conflict: ConflictPolicy::Fail,
            };
            let result = if replace {
                restore_replace(&payload, options)
            } else {
                restore_merge(&payload, options)
            };
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("invalid sidecar encoding")
            );
            let entries = fs::read_dir(target.path()).unwrap().collect::<Vec<_>>();
            assert_eq!(
                entries.len(),
                1,
                "failed staging left operation-owned files"
            );
            assert_eq!(fs::read(foreign.join("recovery")).unwrap(), b"FOREIGN");
        }
    }

    #[test]
    fn incomplete_commit_rollback_retains_owned_recovery_stage() {
        let target = tempfile::tempdir().unwrap();
        let result = with_restore_staging(target.path(), |staging| {
            mark_restore_in_progress(staging)?;
            let backup = staging.join("replaced").join("vault.db");
            fs::create_dir_all(backup.parent().unwrap()).map_err(VaultError::from)?;
            fs::write(&backup, b"RECOVERY").map_err(VaultError::from)?;
            let blocked = target.path().join("blocked");
            fs::create_dir(&blocked).map_err(VaultError::from)?;
            rollback_commit_error(
                VaultError::Backup("synthetic commit failure".into()),
                staging,
                &[(blocked, Some(backup))],
            )
        });
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("recovery files retained")
        );
        let stages = fs::read_dir(target.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(".wk-restore-")
            })
            .collect::<Vec<_>>();
        assert_eq!(stages.len(), 1);
        assert!(stages[0].join("restore-in-progress").exists());
        assert_eq!(
            fs::read(stages[0].join("replaced").join("vault.db")).unwrap(),
            b"RECOVERY"
        );
    }

    #[test]
    fn staging_cleanup_failure_reports_the_original_restore_failure() {
        let target = tempfile::tempdir().unwrap();
        let result = with_restore_staging::<()>(target.path(), |staging| {
            fs::remove_dir(staging).map_err(VaultError::from)?;
            Err(VaultError::Backup("synthetic restore failure".into()).into())
        });
        let error = result.unwrap_err().to_string();
        assert!(error.contains("synthetic restore failure"));
        assert!(error.contains("staging cleanup failed"));
    }

    #[test]
    fn rollback_restores_current_swap_and_retains_backup_on_failure() {
        let target = tempfile::tempdir().expect("target");
        let staging = tempfile::tempdir().expect("staging");
        let destination = target.path().join("vault.db");
        let backup = staging.path().join("replaced").join("vault.db");
        fs::create_dir_all(backup.parent().expect("backup parent")).expect("backup directory");
        fs::write(&destination, b"NEW").expect("new destination");
        fs::write(&backup, b"OLD").expect("old backup");

        rollback_swaps(&[(destination.clone(), Some(backup.clone()))]).expect("rollback");
        assert_eq!(
            fs::read(&destination).expect("restored destination"),
            b"OLD"
        );
        assert!(!backup.exists());

        let failed_target = target.path().join("blocked");
        let failed_backup = staging.path().join("replaced").join("blocked");
        fs::create_dir_all(&failed_target).expect("blocked destination");
        fs::write(&failed_backup, b"RECOVERY").expect("recovery backup");
        let rollback = rollback_swaps(&[(failed_target, Some(failed_backup.clone()))]);
        assert!(rollback.is_err());
        assert!(
            failed_backup.exists(),
            "failed rollback must retain its backup"
        );
    }

    #[test]
    fn failed_second_destination_backup_move_rolls_back_previous_swap() {
        let target = tempfile::tempdir().expect("target");
        let staging = tempfile::tempdir().expect("staging");
        fs::write(target.path().join("vault.db"), b"OLD VAULT").expect("old vault");
        fs::write(target.path().join(SIDECAR_POLICIES), b"OLD POLICIES").expect("old policies");
        fs::write(staging.path().join("vault.db"), b"NEW VAULT").expect("new vault");
        fs::write(staging.path().join(SIDECAR_POLICIES), b"NEW POLICIES").expect("new policies");
        let blocked_backup = staging.path().join("replaced").join(SIDECAR_POLICIES);
        fs::create_dir_all(&blocked_backup).expect("blocked backup directory");

        let result = commit_restored_files(staging.path(), target.path());

        assert!(result.is_err(), "second destination backup move must fail");
        assert_eq!(
            fs::read(target.path().join("vault.db")).expect("restored vault"),
            b"OLD VAULT"
        );
        assert_eq!(
            fs::read(target.path().join(SIDECAR_POLICIES)).expect("original policies"),
            b"OLD POLICIES"
        );
        assert!(
            blocked_backup.is_dir(),
            "failed backup move must retain recovery state"
        );
    }
}
