use crate::audit;
use crate::core::access_ring::AccessRing;
use crate::core::{self, AddCredentialRequest, CredentialType, Vault};
use crate::migrate;

use super::exec::open_unlocked_vault;
use super::shared::{credential_json, json_output, print_json, prompt_password_confirm};

pub struct AddCredentialArgs<'a> {
    pub name: &'a str,
    pub type_str: &'a str,
    pub description: Option<&'a str>,
    pub value: Option<&'a str>,
    pub hosts: Option<&'a str>,
    pub tags: Option<&'a str>,
    pub header_name: Option<&'a str>,
    pub param_name: Option<&'a str>,
    pub partition: Option<&'a str>,
    pub project: Option<&'a str>,
    pub ring: Option<&'a str>,
}

fn parse_ring_or_exit(value: &str) -> AccessRing {
    AccessRing::parse(value).unwrap_or_else(|| {
        eprintln!("Error: access ring must be routine, restricted or critical");
        crate::cli::exit(1);
    })
}

pub async fn handle_add(args: AddCredentialArgs<'_>) {
    let vault = open_unlocked_vault();

    let credential_type = match CredentialType::from_str_with_params(
        args.type_str,
        args.header_name,
        args.param_name,
    ) {
        Ok(CredentialType::WebsiteLogin) => {
            eprintln!(
                "Error: website_login credentials must be created with `wispkey login generate`"
            );
            crate::cli::exit(1);
        }
        Ok(t) => t,
        Err(e) => {
            eprintln!("Error: {}", e);
            crate::cli::exit(1);
        }
    };

    let ring = args.ring.map(parse_ring_or_exit);

    let resolved_value = match args.value {
        Some(v) => v.to_string(),
        None => {
            let entered = prompt_password_confirm("Enter secret value: ", "Confirm secret value: ");
            match entered {
                Some(v) => v,
                None => {
                    eprintln!("Error: values did not match");
                    crate::cli::exit(1);
                }
            }
        }
    };

    let active_project = args
        .project
        .map(String::from)
        .unwrap_or_else(core::resolve_active_project);

    let added = vault.add_classified_credential(
        AddCredentialRequest {
            name: args.name,
            credential_type,
            value: &resolved_value,
            description: args.description,
            hosts: args.hosts,
            tags: args.tags,
            partition: args.partition,
            project: Some(&active_project),
            origin: None,
            lifecycle_state: None,
            review_at: None,
        },
        ring,
    );
    match added {
        Ok(cred) => {
            audit::log_event(
                vault.db(),
                "CredentialAdded",
                Some(args.name),
                Some(&cred.wisp_token),
                None,
                None,
                None,
                None,
                false,
                None,
                Some(&active_project),
            );
            if json_output() {
                print_json(serde_json::json!({
                    "ok": true,
                    "credential": credential_json(&cred),
                    "project": active_project,
                }));
                return;
            }
            println!("Credential '{}' added.", args.name);
            if ring == Some(AccessRing::Critical) {
                println!(
                    "The critical ring blocks local export and proxy substitution. Use an approved HTTPS relay request or a named SSH operation."
                );
                return;
            }
            println!("Wisp token: {}", cred.wisp_token);
            println!();
            println!(
                "Use this token in API calls. The proxy will swap it for the real credential."
            );
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            crate::cli::exit(1);
        }
    }
}

/// Lists credentials for a partition, the active or named project, or all projects.
pub async fn handle_list(partition: Option<&str>, project: Option<&str>, all_projects: bool) {
    handle_list_page(partition, project, all_projects, 0, 50).await
}

pub async fn handle_list_page(
    partition: Option<&str>,
    project: Option<&str>,
    all_projects: bool,
    offset: usize,
    limit: usize,
) {
    let vault = match Vault::open_with_session() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Error: {}", e);
            crate::cli::exit(1);
        }
    };

    let list_result = if let Some(partition_name) = partition {
        let active = project
            .map(String::from)
            .unwrap_or_else(core::resolve_active_project);
        vault.list_credentials_in_partition_for_project(&active, partition_name)
    } else if all_projects {
        vault.list_credentials()
    } else {
        let active = project
            .map(String::from)
            .unwrap_or_else(core::resolve_active_project);
        vault.list_credentials_in_project(&active)
    };

    match list_result {
        Ok(credentials) => {
            let total = credentials.len();
            let end = offset.saturating_add(limit).min(total);
            let credentials = &credentials[offset.min(total)..end];
            if json_output() {
                let active = project
                    .map(String::from)
                    .unwrap_or_else(core::resolve_active_project);
                let list: Vec<serde_json::Value> =
                    credentials.iter().map(credential_json).collect();
                print_json(serde_json::json!({
                    "credentials": list,
                    "total": total,
                    "next_offset": (end<total).then_some(end),
                    "project": if all_projects { serde_json::Value::String("*".to_string()) } else { serde_json::Value::String(active) },
                    "all_projects": all_projects,
                    "partition": partition,
                }));
                return;
            }
            if end < total {
                eprintln!(
                    "Showing {} of {total}. Continue with --offset {end}",
                    credentials.len()
                );
            }
            if offset > 0 && credentials.is_empty() {
                println!("No more credentials.");
                return;
            }
            if credentials.is_empty() {
                let active = core::resolve_active_project();
                if !all_projects {
                    println!(
                        "No credentials in project '{}'. Use --all-projects to see all.",
                        active
                    );
                } else {
                    println!("No credentials stored.");
                }
                println!(
                    "Add one with: wispkey add \"name\" --type bearer_token --value \"secret\""
                );
                return;
            }

            println!(
                "{:<24} {:<16} {:<30} {:<20} TAGS",
                "NAME", "TYPE", "DESCRIPTION", "CREATED"
            );
            println!("{}", "-".repeat(102));
            for cred in credentials {
                let tags = if cred.tags.is_empty() {
                    String::new()
                } else {
                    cred.tags.join(", ")
                };
                let desc = if let Some((end, _)) = cred.description.char_indices().nth(28) {
                    format!("{}..", &cred.description[..end])
                } else {
                    cred.description.clone()
                };
                println!(
                    "{:<24} {:<16} {:<30} {:<20} {}",
                    cred.name,
                    cred.credential_type.display_name(),
                    desc,
                    cred.created_at.format("%Y-%m-%d %H:%M"),
                    tags
                );
            }
            println!();
            println!("{} credential(s)", credentials.len());
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            crate::cli::exit(1);
        }
    }
}

/// Prints metadata for a credential, optionally including its wisp token.
pub async fn handle_get(name: &str, show_token: bool) {
    let vault = open_unlocked_vault();

    match vault.get_credential(name) {
        Ok(cred) => {
            if json_output() {
                let mut value = credential_json(&cred);
                if !show_token && let Some(object) = value.as_object_mut() {
                    object.remove("wisp_token");
                }
                print_json(serde_json::json!({ "credential": value }));
                return;
            }
            println!("Name:       {}", cred.name);
            if !cred.description.is_empty() {
                println!("Desc:       {}", cred.description);
            }
            println!("Type:       {}", cred.credential_type.display_name());
            if show_token {
                println!("Wisp Token: {}", cred.wisp_token);
            }
            if !cred.hosts.is_empty() {
                println!("Hosts:      {}", cred.hosts.join(", "));
            }
            if !cred.tags.is_empty() {
                println!("Tags:       {}", cred.tags.join(", "));
            }
            if !cred.origin.is_empty() {
                println!("Origin:     {}", cred.origin);
            }
            if cred.credential_type == crate::core::CredentialType::WebsiteLogin {
                println!("Lifecycle:  {}", cred.lifecycle_state);
                if let Some(review_at) = cred.review_at {
                    println!("Review at:  {}", review_at.format("%Y-%m-%d %H:%M:%S UTC"));
                }
            }
            println!(
                "Created:    {}",
                cred.created_at.format("%Y-%m-%d %H:%M:%S UTC")
            );
            println!(
                "Updated:    {}",
                cred.updated_at.format("%Y-%m-%d %H:%M:%S UTC")
            );
            if let Some(last_used) = cred.last_used_at {
                println!("Last Used:  {}", last_used.format("%Y-%m-%d %H:%M:%S UTC"));
            }
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            crate::cli::exit(1);
        }
    }
}

/// Removes a credential from the vault by name.
pub async fn handle_remove(name: &str) {
    let vault = open_unlocked_vault();

    match vault.remove_credential(name) {
        Ok(()) => {
            if json_output() {
                print_json(serde_json::json!({
                    "ok": true,
                    "deleted": name,
                }));
                return;
            }
            println!("Credential '{}' removed.", name);
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            crate::cli::exit(1);
        }
    }
}

/// Rotates the wisp token for the named credential.
pub async fn handle_rotate(name: &str) {
    let vault = open_unlocked_vault();

    match vault.rotate_wisp_token(name) {
        Ok(new_token) => {
            audit::log_event(
                vault.db(),
                "CredentialRotated",
                Some(name),
                Some(&new_token),
                None,
                None,
                None,
                None,
                false,
                None,
                None,
            );
            if json_output() {
                print_json(serde_json::json!({
                    "ok": true,
                    "credential": name,
                    "wisp_token": new_token,
                }));
                return;
            }
            println!("Wisp token rotated for '{}'.", name);
            println!("New token: {}", new_token);
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            crate::cli::exit(1);
        }
    }
}

/// Shows or sets an access ring. Broadening needs the owner password typed at an
/// interactive terminal; `WISPKEY_PASSWORD` and a cached unlock never count.
pub fn handle_ring(name: &str, project: Option<&str>, set: Option<&str>) {
    let vault = open_unlocked_vault();
    let project = project
        .map(String::from)
        .unwrap_or_else(core::resolve_active_project);
    let Some(requested) = set.map(parse_ring_or_exit) else {
        let current = vault
            .access_ring_in_project(&project, name)
            .unwrap_or_else(|e| {
                eprintln!("Error: {}", e);
                crate::cli::exit(1);
            });
        if json_output() {
            print_json(serde_json::json!({
                "credential": name,
                "project": project,
                "access_ring": current.as_str(),
            }));
        } else {
            println!("{}", current.as_str());
        }
        return;
    };
    let review = vault
        .review_access_ring(&project, name)
        .unwrap_or_else(|e| {
            eprintln!("Error: {}", e);
            crate::cli::exit(1);
        });
    let password = if requested < review.effective_ring() {
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
            eprintln!("Error: broadening an access ring requires an interactive terminal");
            crate::cli::exit(1);
        }
        let entered = rpassword::prompt_password("Owner approval - enter vault password: ")
            .unwrap_or_else(|_| {
                eprintln!("Error: owner approval unavailable");
                crate::cli::exit(1);
            });
        Some(zeroize::Zeroizing::new(entered))
    } else {
        None
    };
    let previous = vault
        .set_reviewed_access_ring(&review, requested, password.as_deref().map(String::as_str))
        .unwrap_or_else(|e| {
            eprintln!("Error: {}", e);
            crate::cli::exit(1);
        });
    if json_output() {
        print_json(serde_json::json!({
            "ok": true,
            "credential": name,
            "project": project,
            "access_ring": requested.as_str(),
            "previous": previous.as_str(),
        }));
        return;
    }
    println!(
        "Access ring for '{}' in project '{}': {} (was {}).",
        name,
        project,
        requested.as_str(),
        previous.as_str()
    );
}

pub async fn handle_import(
    path: &str,
    prefix: Option<&str>,
    partition: Option<&str>,
    project: Option<&str>,
) {
    let vault = open_unlocked_vault();

    match migrate::import_env_file(&vault, path, prefix, partition, project) {
        Ok(results) => {
            if json_output() {
                print_json(serde_json::json!({
                    "imported": results.imported,
                    "skipped": results.skipped,
                    "errors": results.errors,
                    "output_path": results.output_path,
                    "project": project,
                    "partition": partition,
                }));
                return;
            }
            println!("Import complete:");
            println!("  Imported:  {}", results.imported);
            println!("  Skipped:   {}", results.skipped);
            if results.errors > 0 {
                println!("  Errors:    {}", results.errors);
            }
            if !results.output_path.is_empty() {
                println!();
                println!("Wisp token .env written to: {}", results.output_path);
            }
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            crate::cli::exit(1);
        }
    }
}
