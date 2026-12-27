//! Destination side of one fixed credential set. The private helper
//! configuration names every input file, its digest and one environment
//! variable for each credential. The caller can select none of them.

use std::collections::HashSet;
use std::io::Read;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use zeroize::Zeroizing;

use super::{ChildInput, MAX_SECRET, absolute_file};
use crate::core::relay::valid_operation_id;
use crate::operations::credential_set::{BindingType, sha256_hex, valid_bindings, valid_sha256};

const MAX_PINNED_FILES: usize = 16;
const MAX_PINNED_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CredentialSet {
    pub(super) operation: String,
    stdin_file: Option<String>,
    pinned_file: Vec<PinnedFile>,
    binding: Vec<Binding>,
    /// Digest of the complete configuration file, set after it is read.
    #[serde(skip)]
    pub(super) config_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PinnedFile {
    pub(super) path: String,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    name: String,
    #[serde(rename = "type")]
    binding_type: BindingType,
    env: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delivery {
    version: u8,
    attempt_id: String,
    phase: String,
    credentials: Vec<DeliveredCredential>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeliveredCredential {
    name: String,
    #[serde(rename = "type")]
    binding_type: BindingType,
    credential_b64: String,
}

impl CredentialSet {
    /// The program, the standard input file and each argument that names an
    /// absolute file must be pinned.
    pub(super) fn valid(&self, version: u8, program: &str, args: &[String]) -> bool {
        let mut pinned = HashSet::new();
        let mut variables = HashSet::new();
        valid_operation_id(&self.operation)
            && self.pinned_file.len() <= MAX_PINNED_FILES
            && self.pinned_file.iter().all(|file| {
                absolute_file(&file.path)
                    && valid_sha256(&file.sha256)
                    && pinned.insert(file.path.as_str())
            })
            && pinned.contains(program)
            && self
                .stdin_file
                .as_deref()
                .is_none_or(|path| pinned.contains(path))
            && args
                .iter()
                .all(|arg| !std::path::Path::new(arg).is_absolute() || pinned.contains(&**arg))
            && valid_bindings(
                version,
                self.binding
                    .iter()
                    .map(|binding| (binding.name.as_str(), binding.binding_type)),
            )
            && self
                .binding
                .iter()
                .all(|binding| valid_variable(&binding.env) && variables.insert(&binding.env))
    }

    pub(super) fn pinned_files(&self) -> &[PinnedFile] {
        &self.pinned_file
    }

    /// Checks every pinned file and returns the verified standard input bytes.
    pub(super) fn verified_stdin(&self) -> Result<Zeroizing<Vec<u8>>, ()> {
        let mut stdin = Zeroizing::new(Vec::new());
        for file in &self.pinned_file {
            let mut bytes = Vec::new();
            std::fs::File::open(&file.path)
                .map_err(|_| ())?
                .take(MAX_PINNED_BYTES + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| ())?;
            if bytes.len() as u64 > MAX_PINNED_BYTES || sha256_hex(&bytes) != file.sha256 {
                return Err(());
            }
            if self.stdin_file.as_ref() == Some(&file.path) {
                if bytes.len() > MAX_SECRET {
                    return Err(());
                }
                stdin = Zeroizing::new(bytes);
            }
        }
        Ok(stdin)
    }

    /// Accepts only the configured credentials, in order, for this attempt.
    pub(super) fn child_input(
        &self,
        version: u8,
        attempt_id: &str,
        raw: &[u8],
        stdin: Zeroizing<Vec<u8>>,
    ) -> Result<ChildInput<'_>, ()> {
        let delivery: Delivery = serde_json::from_slice(raw).map_err(|_| ())?;
        let released: Vec<_> = delivery
            .credentials
            .into_iter()
            .map(|credential| {
                (
                    credential.name,
                    credential.binding_type,
                    Zeroizing::new(credential.credential_b64),
                )
            })
            .collect();
        if delivery.version != version
            || delivery.phase != "deliver"
            || delivery.attempt_id != attempt_id
            || released.len() != self.binding.len()
        {
            return Err(());
        }
        let mut environment = Vec::new();
        for (binding, (name, binding_type, encoded)) in self.binding.iter().zip(&released) {
            if *name != binding.name || *binding_type != binding.binding_type {
                return Err(());
            }
            let value = STANDARD.decode(encoded.as_bytes()).map_err(|_| ())?;
            environment.push((
                binding.env.as_str(),
                binding.binding_type.accept(value).ok_or(())?,
            ));
        }
        Ok(ChildInput { stdin, environment })
    }
}

/// Rejects names that change how the fixed program starts or finds its files.
fn valid_variable(name: &str) -> bool {
    const RESERVED: [&str; 8] = [
        "PATH",
        "HOME",
        "SHELL",
        "IFS",
        "ENV",
        "TEMP",
        "TMP",
        "SYSTEMROOT",
    ];
    const RESERVED_PREFIXES: [&str; 4] = ["LD_", "DYLD_", "BASH", "PYTHON"];
    name.len() <= 64
        && name.starts_with(|first: char| first.is_ascii_uppercase())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
        && !RESERVED.contains(&name)
        && !RESERVED_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

#[cfg(all(test, unix))]
#[path = "helper_credential_set_tests.rs"]
mod tests;

#[test]
fn token_protocol_keeps_independent_variables_and_stdin() {
    use serde_json::json;
    let program = if cfg!(windows) {
        "C:/fixture/child.exe"
    } else {
        "/fixture/child"
    };
    let mut set: CredentialSet = serde_json::from_value(json!({
        "operation":"fixture",
        "pinned_file":[{"path":program,"sha256":"a".repeat(64)}],
        "binding":[
            {"name":"build","type":"bearer_token","env":"BUILD_TOKEN"},
            {"name":"read","type":"bearer_token","env":"READ_TOKEN"},
            {"name":"source","type":"bearer_token","env":"SOURCE_TOKEN"}
        ]
    }))
    .unwrap();
    assert!(set.valid(3, program, &[]));
    let mut message = json!({"version":3,"phase":"deliver","attempt_id":"fixture-attempt",
    "credentials":(["build","read","source"]).map(|name|json!({
        "name":name,"type":"bearer_token","credential_b64":STANDARD.encode(name)
    }))});
    let stdin = Zeroizing::new(b"synthetic workload".to_vec());
    let decode = |message: &serde_json::Value| {
        set.child_input(
            3,
            "fixture-attempt",
            message.to_string().as_bytes(),
            stdin.clone(),
        )
    };
    let input = decode(&message).unwrap();
    assert!(input.stdin == stdin);
    assert_eq!(input.environment.len(), 3);
    for ((name, value), (expected, synthetic)) in input.environment.iter().zip([
        ("BUILD_TOKEN", "build"),
        ("READ_TOKEN", "read"),
        ("SOURCE_TOKEN", "source"),
    ]) {
        assert_eq!(*name, expected);
        assert!(value.as_str() == synthetic);
    }
    message["credentials"][1]["name"] = "source".into();
    assert!(decode(&message).is_err());
    message["credentials"].as_array_mut().unwrap().pop();
    assert!(decode(&message).is_err());
    set.binding[1].env = "BUILD_TOKEN".into();
    assert!(!set.valid(3, program, &[]));
}
