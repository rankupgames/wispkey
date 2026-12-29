//! Optional, bounded environment expressions. Only the owner command can grant
//! a cross-project import. A manifest or worktree setting cannot grant access.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::worktree::{self, Manifest};
use crate::core::{CredentialType, LIFECYCLE_ACTIVE, Vault, access_ring::AccessRing};

const MAX_DEPTH: usize = 16;
const MAX_PARTS: usize = 4096;
const MAX_METADATA: usize = 1024 * 1024;
const MAX_OUTPUT: usize = 64 * 1024;
const UNAVAILABLE: &str = "environment dependency unavailable or denied";
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Paths {
    project: String,
    environment: String,
    items: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    imports: BTreeMap<String, String>,
    #[serde(default)]
    overrides: BTreeMap<String, Vec<String>>,
}

fn segment(s: &str) -> bool {
    !matches!(s, "" | "." | "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn source(value: &str) -> Result<(&str, &str, &str)> {
    let mut parts = value.split('/');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(p), Some(e), Some(n), None) if segment(p) && segment(e) && segment(n) => {
            Ok((p, e, n))
        }
        _ => Err("invalid environment import source"),
    }
}

impl Paths {
    fn validate(&self, vault: &Vault, project: &str, bound: Option<&str>) -> Result<()> {
        if self.project != project
            || !segment(project)
            || !segment(&self.environment)
            || self.items.is_empty()
            || self.items.iter().any(|(p, terms)| {
                !p.split('/').all(segment) || p.split('/').count() > MAX_DEPTH || terms.is_empty()
            })
            || self
                .overrides
                .iter()
                .any(|(p, terms)| !self.items.contains_key(p) || terms.is_empty())
        {
            return Err("invalid project, environment, path or override");
        }
        let partition = vault
            .get_partition_in_project(project, &self.environment)
            .map_err(|_| UNAVAILABLE)?;
        if bound.is_some_and(|id| id != partition.id) {
            return Err("path manifest is outside the bound environment");
        }
        for (alias, value) in &self.imports {
            let (p, e, _) = source(value)?;
            if !segment(alias) || (bound.is_some() && (p != project || e != self.environment)) {
                return Err("invalid or out-of-scope environment import");
            }
        }
        Ok(())
    }
}

#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct Dependency {
    variable: String,
    path: Vec<String>,
    project: String,
    environment: String,
    credential: String,
    #[serde(skip)]
    id: String,
}

pub(super) struct Resolution {
    pub values: BTreeMap<String, Zeroizing<String>>,
    dependencies: BTreeSet<Dependency>,
}

impl Resolution {
    pub fn names(&self, qualified: bool) -> Vec<String> {
        self.dependencies
            .iter()
            .map(|d| {
                if qualified {
                    format!("{}/{}/{}", d.project, d.environment, d.credential)
                } else {
                    d.credential.clone()
                }
            })
            .collect()
    }

    pub fn recheck(&self, vault: &Vault) -> Result<()> {
        for d in &self.dependencies {
            vault
                .ensure_auth_usable(&d.id, false, None)
                .map_err(|_| UNAVAILABLE)?;
        }
        Ok(())
    }
}

struct Resolver<'a> {
    vault: &'a Vault,
    paths: Option<&'a Paths>,
    bound: Option<&'a str>,
    grants: BTreeSet<&'a str>,
    used: BTreeSet<String>,
    inspect: bool,
    remaining: usize,
    metadata: usize,
    parts: usize,
    dependencies: BTreeSet<Dependency>,
}

impl<'a> Resolver<'a> {
    fn append(&mut self, out: &mut String, text: &str) -> Result<()> {
        if text.contains('\0') {
            return Err("invalid environment value");
        }
        if self.paths.is_some() {
            self.remaining = self
                .remaining
                .checked_sub(text.len())
                .ok_or("environment expansion exceeds 64 KiB")?;
        }
        if !self.inspect {
            out.push_str(text);
        }
        Ok(())
    }

    fn credential(
        &mut self,
        variable: &str,
        stack: &[&str],
        source: (&str, &str, &str),
        out: &mut String,
    ) -> Result<()> {
        let (project, environment, name) = source;
        if self.paths.is_some() {
            let cost = variable.len()
                + project.len()
                + environment.len()
                + name.len()
                + stack.iter().map(|s| s.len()).sum::<usize>();
            self.metadata = self
                .metadata
                .checked_sub(cost)
                .ok_or("dependency metadata exceeds 1 MiB")?;
        }
        let vault = self.vault;
        let item = vault
            .get_credential_in_project(project, name)
            .map_err(|_| UNAVAILABLE)?;
        if self
            .bound
            .is_some_and(|id| item.partition_id.as_deref() != Some(id))
        {
            return Err("credential is outside the bound development environment");
        }
        if let Some(paths) = self.paths {
            if !segment(name)
                || item.lifecycle_state != LIFECYCLE_ACTIVE
                || matches!(item.credential_type, CredentialType::WebsiteLogin)
                || vault
                    .transport_access_ring(&item.id)
                    .map_err(|_| UNAVAILABLE)?
                    != AccessRing::Routine
                || item.partition_id
                    != Some(
                        vault
                            .get_partition_in_project(project, environment)
                            .map_err(|_| UNAVAILABLE)?
                            .id,
                    )
            {
                return Err(UNAVAILABLE);
            }
            if project != paths.project {
                let grant = format!("{project}/{environment}/{name}@{}", item.id);
                if !self.grants.contains(grant.as_str()) {
                    return Err(UNAVAILABLE);
                }
                self.used.insert(grant);
            }
        }
        vault
            .ensure_auth_usable(&item.id, false, None)
            .map_err(|_| UNAVAILABLE)?;
        if !self.inspect {
            let secret = Zeroizing::new(
                vault
                    .decrypt_credential_for_owner_egress(project, name)
                    .map_err(|_| UNAVAILABLE)?,
            );
            if self.paths.is_some() && secret.is_empty() {
                return Err(UNAVAILABLE);
            }
            self.append(out, &secret)?;
        }
        self.dependencies.insert(Dependency {
            variable: variable.to_owned(),
            path: stack.iter().map(|s| s.to_string()).collect(),
            project: project.into(),
            environment: environment.into(),
            credential: name.into(),
            id: item.id,
        });
        Ok(())
    }

    fn expand(
        &mut self,
        variable: &str,
        path: &'a str,
        stack: &mut Vec<&'a str>,
        out: &mut String,
    ) -> Result<()> {
        let paths = self.paths.ok_or("missing path configuration")?;
        if stack.len() >= MAX_DEPTH || stack.contains(&path) {
            return Err("cyclic or excessively deep environment path");
        }
        let terms = paths
            .overrides
            .get(path)
            .or_else(|| paths.items.get(path))
            .ok_or("missing environment path")?;
        stack.push(path);
        for term in terms {
            self.parts = self
                .parts
                .checked_sub(1)
                .ok_or("too many environment terms")?;
            match term.split_once(':') {
                Some(("path", key)) => self.expand(variable, key, stack, out)?,
                Some(("text", value)) => self.append(out, value)?,
                Some(("cred", name)) => self.credential(
                    variable,
                    stack,
                    (&paths.project, &paths.environment, name),
                    out,
                )?,
                Some(("import", alias)) => {
                    let value = paths
                        .imports
                        .get(alias)
                        .ok_or("missing environment import")?;
                    self.credential(variable, stack, source(value)?, out)?;
                }
                _ => return Err("invalid environment path term"),
            }
        }
        stack.pop();
        Ok(())
    }
}

pub(super) fn resolve(
    vault: &Vault,
    project: &str,
    manifest: &Manifest,
    bound: Option<&str>,
    grants: &[String],
    inspect: bool,
) -> Result<Resolution> {
    let paths = manifest.paths.as_ref();
    if let Some(paths) = paths {
        paths.validate(vault, project, bound)?;
    } else if inspect || !grants.is_empty() {
        return Err("a [paths] manifest is required");
    }
    let mut resolver = Resolver {
        vault,
        paths,
        bound,
        grants: grants.iter().map(String::as_str).collect(),
        used: BTreeSet::new(),
        inspect,
        remaining: MAX_OUTPUT,
        metadata: MAX_METADATA,
        parts: MAX_PARTS,
        dependencies: BTreeSet::new(),
    };
    let mut values = BTreeMap::new();
    for (variable, value) in &manifest.env {
        let mut out = Zeroizing::new(String::new());
        if let Some(name) = value.strip_prefix("cred:") {
            resolver.credential(
                variable,
                &[],
                (project, paths.map_or("", |p| &p.environment), name),
                &mut out,
            )?;
        } else if paths.is_some()
            && let Some(key) = value.strip_prefix("path:")
        {
            resolver.expand(variable, key, &mut Vec::new(), &mut out)?;
        } else {
            resolver.append(&mut out, value)?;
        }
        values.insert(variable.clone(), out);
    }
    if grants.len() != resolver.used.len() {
        return Err("unused or duplicate import grant");
    }
    Ok(Resolution {
        values,
        dependencies: resolver.dependencies,
    })
}

pub fn handle_env_inspect(manifest: Option<&str>, project: Option<&str>, grants: &[String]) {
    let inspect = || -> Result<_> {
        let manual = worktree::manual_manifest(manifest, &[], &[])?;
        let vault = super::exec::open_unlocked_vault();
        let tx = vault
            .db()
            .unchecked_transaction()
            .map_err(|_| UNAVAILABLE)?;
        let selection = worktree::select(&vault, manual, project, &[])?;
        let resolved = resolve(
            &vault,
            &selection.project,
            &selection.manifest,
            selection.partition_id.as_deref(),
            grants,
            true,
        )?;
        let _pin = vault.pin_loaded_session().map_err(|_| UNAVAILABLE)?;
        resolved.recheck(&vault)?;
        tx.commit().map_err(|_| UNAVAILABLE)?;
        Ok(resolved.dependencies)
    };
    let deps = inspect().unwrap_or_else(|error| {
        eprintln!("Error: {error}");
        crate::cli::exit(1)
    });
    if super::shared::json_output() {
        super::shared::print_json(serde_json::json!({"dependencies": deps}));
    } else {
        for d in deps {
            println!(
                "{} <- {}/{}/{}",
                d.variable, d.project, d.environment, d.credential
            );
        }
    }
}
