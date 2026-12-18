//! Fixed credential bindings shared by the owner catalog, the SSH transport and
//! the destination helper. Binding names and types are metadata, never values.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::core::CredentialType;
use crate::core::relay::valid_operation_id as valid_slug;

pub(super) const LOGIN_PROTOCOL: u8 = 2;
pub(super) const TOKEN_PROTOCOL: u8 = 3;
const MAX_CREDENTIAL_BYTES: usize = 8 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingType {
    BearerToken,
    BasicAuth,
}

impl BindingType {
    pub(crate) fn credential_type(self) -> CredentialType {
        match self {
            Self::BearerToken => CredentialType::BearerToken,
            Self::BasicAuth => CredentialType::BasicAuth,
        }
    }

    /// Accepts one printable value that an environment variable can carry.
    pub(super) fn accept(self, value: Vec<u8>) -> Option<Zeroizing<String>> {
        let value = match String::from_utf8(value) {
            Ok(value) => Zeroizing::new(value),
            Err(error) => {
                drop(Zeroizing::new(error.into_bytes()));
                return None;
            }
        };
        let shape = match self {
            Self::BearerToken => !value.is_empty(),
            Self::BasicAuth => value
                .split_once(':')
                .is_some_and(|(user, password)| !user.is_empty() && !password.is_empty()),
        };
        (shape && value.len() <= MAX_CREDENTIAL_BYTES && !value.chars().any(char::is_control))
            .then_some(value)
    }
}

/// Version 2 requires a login. Version 3 accepts only independent bearer tokens.
pub(super) fn valid_bindings<'a>(
    version: u8,
    bindings: impl ExactSizeIterator<Item = (&'a str, BindingType)>,
) -> bool {
    if !(1..=3).contains(&bindings.len()) {
        return false;
    }
    let mut names = HashSet::new();
    let mut basic_logins = 0;
    for (name, binding_type) in bindings {
        if !valid_slug(name) || !names.insert(name) {
            return false;
        }
        basic_logins += usize::from(binding_type == BindingType::BasicAuth);
    }
    match version {
        LOGIN_PROTOCOL => basic_logins == 1,
        TOKEN_PROTOCOL => basic_logins == 0,
        _ => false,
    }
}

pub(super) fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The JSON tuple preserves argument boundaries, including empty arguments.
pub(super) fn command_digest(program: &str, args: &[String]) -> String {
    sha256_hex(&serde_json::to_vec(&(program, args)).expect("strings serialize to JSON"))
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
