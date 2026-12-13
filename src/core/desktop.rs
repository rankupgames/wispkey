//! Local preferences shared by the tray and requester processes.
use super::{Result, Vault, VaultError, secure_files};
use serde::{Deserialize, Serialize};

#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct DesktopPreferences {
    pub start_at_login: bool,
    // Bound to this public signing key so a fresh pairing starts enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paused_requester: Option<[u8; 32]>,
}

impl DesktopPreferences {
    pub fn read() -> Result<Self> {
        match secure_files::read_private_string(&Vault::vault_dir().join("tray.json"), 4096) {
            Ok(raw) => serde_json::from_str(&raw)
                .map_err(|error| VaultError::InvalidBundle(error.to_string())),
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(Self::default())
            }
            Err(error) => Err(error),
        }
    }

    pub fn save(&self) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|error| VaultError::InvalidBundle(error.to_string()))?;
        secure_files::write_private(&Vault::vault_dir().join("tray.json"), &bytes)
    }
}
