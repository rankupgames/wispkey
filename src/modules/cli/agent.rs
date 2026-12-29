//! Foreground, same-user signing with a single purpose and identity per approval.
mod wire;
use super::shared::{json_output, print_json};
use crate::core::{self, Vault, VaultError, audit};
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use std::{
    io::{IsTerminal, Read},
    os::unix::fs::MetadataExt,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};
use zeroize::Zeroizing;

#[derive(clap::Subcommand)]
pub enum AgentCommand {
    /// Create a device-local Ed25519 key and print its public key
    Generate { name: String },
    /// Read one unencrypted OpenSSH Ed25519 key from a private stdin pipe
    Import { name: String },
    /// Print an OpenSSH public key for the active project
    Public { name: String },
    /// Permanently delete a signing key after owner confirmation
    Revoke { name: String },
    /// Approve one key for auth or Git signing and serve in the foreground
    Serve {
        name: String,
        #[arg(long, value_enum)]
        purpose: Purpose,
        #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u64).range(1..=300))]
        seconds: u64,
    },
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum Purpose {
    Auth,
    Git,
}

type Result<T> = std::result::Result<T, &'static str>;
const INVALID: &str = "expected an unencrypted OpenSSH Ed25519 key";
const DENIED: &str = "key or session unavailable for signing";
/// Do not distinguish a missing name from a credential in the vault.
const KEY_UNAVAILABLE: &str = concat!(
    "key or session unavailable for signing. The agent uses only device-local signing keys. ",
    "For a vault SSH key, use a named SSH operation with a pinned host key ",
    "from a paired requester (wispkey ssh exec) or an approved instance (wispkey operation execute)."
);

fn generate() -> Result<PrivateKey> {
    PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519)
        .map_err(|_| "key generation failed")
}

fn parse(data: &[u8]) -> Result<PrivateKey> {
    let mut key = PrivateKey::from_openssh(data).map_err(|_| INVALID)?;
    if key.algorithm() != Algorithm::Ed25519 || key.is_encrypted() {
        return Err(INVALID);
    }
    key.set_comment("");
    Ok(key)
}

fn confirm(prompt: &str) -> Option<Zeroizing<String>> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return None;
    }
    rpassword::prompt_password(prompt).ok().map(Zeroizing::new)
}

pub async fn agent(command: AgentCommand) -> Result<()> {
    let project = core::resolve_active_project();
    let vault = Vault::open_with_session().map_err(|_| DENIED)?;
    let key = match command {
        AgentCommand::Generate { name } => {
            let key = generate()?;
            vault
                .store_signing_key(&project, &name, &key)
                .map_err(|_| "could not create signing key")?;
            key
        }
        AgentCommand::Import { name } => {
            if std::io::stdin().is_terminal() {
                return Err("use a private pipe");
            }
            let mut bytes = Zeroizing::new(Vec::with_capacity(16385));
            std::io::stdin()
                .take(16385)
                .read_to_end(&mut bytes)
                .map_err(|_| INVALID)?;
            if bytes.len() > 16384 {
                return Err(INVALID);
            }
            let key = parse(&bytes)?;
            vault
                .store_signing_key(&project, &name, &key)
                .map_err(|_| "could not create signing key")?;
            key
        }
        AgentCommand::Public { name } => {
            vault
                .signing_key(&project, &name)
                .map_err(|_| KEY_UNAVAILABLE)?
                .0
        }
        AgentCommand::Revoke { name } => {
            let session = vault.import_session_revision().map_err(|_| DENIED)?;
            let (key, id) = vault
                .signing_key(&project, &name)
                .map_err(|_| KEY_UNAVAILABLE)?;
            let fingerprint = key.public_key().fingerprint(HashAlg::Sha256);
            drop(key);
            let phrase=confirm(&format!("Permanently remove {project:?}/{name:?} ({fingerprint})? Enter owner approval passphrase: ")).ok_or(DENIED)?;
            let approval = vault
                .relay_verify_critical_passphrase(&phrase)
                .map_err(|_| DENIED)?;
            vault
                .revoke_signing_key(&project, &name, &id, &session, &approval)
                .map_err(|_| DENIED)?;
            if json_output() {
                print_json(serde_json::json!({"revoked":true}));
            }
            return Ok(());
        }
        AgentCommand::Serve {
            name,
            purpose,
            seconds,
        } => {
            let grant = Grant::approve(&vault, project, name, purpose, seconds, confirm)?;
            drop(vault);
            return serve(grant).await;
        }
    };
    let public = key.public_key().to_openssh().map_err(|_| INVALID)?;
    if json_output() {
        print_json(serde_json::json!({"public_key": public}));
    } else {
        println!("{public}");
    }
    Ok(())
}

struct Grant {
    project: String,
    name: String,
    purpose: Purpose,
    public: Vec<u8>,
    revision: String,
    session: String,
    approval: String,
    deadline: Instant,
}

impl Grant {
    fn approve(
        v: &Vault,
        project: String,
        name: String,
        purpose: Purpose,
        seconds: u64,
        confirm: impl FnOnce(&str) -> Option<Zeroizing<String>>,
    ) -> Result<Self> {
        if !(1..=300).contains(&seconds) {
            return Err("approval must last 1 to 300 seconds");
        }
        let session = v.import_session_revision().map_err(|_| DENIED)?;
        let (key, revision) = v
            .signing_key(&project, &name)
            .map_err(|_| KEY_UNAVAILABLE)?;
        let public = key.public_key().to_bytes().map_err(|_| INVALID)?;
        let fingerprint = key.public_key().fingerprint(HashAlg::Sha256);
        drop(key);
        let prompt = format!(
            "Allow {purpose:?} signing for {project:?}/{name:?} ({fingerprint}) for {seconds}s for local processes? Enter owner approval passphrase (not vault password): "
        );
        let approval = confirm(&prompt)
            .and_then(|p| v.relay_verify_critical_passphrase(&p).ok())
            .ok_or("owner approval denied")?;
        Ok(Self {
            project,
            name,
            purpose,
            public,
            revision,
            session,
            approval,
            deadline: Instant::now() + Duration::from_secs(seconds),
        })
    }

    fn respond(&self, request: &[u8]) -> Result<Vec<u8>> {
        let v = Vault::open_with_session().map_err(|_| DENIED)?;
        let result = v.with_current_import_session(&self.session, || {
            v.relay_critical_passphrase_unchanged(&self.approval)?;
            let (key, revision) = v.signing_key(&self.project, &self.name)?;
            if revision != self.revision
                || key
                    .public_key()
                    .to_bytes()
                    .map_err(|_| VaultError::AuthRejected(DENIED))?
                    != self.public
                || Instant::now() >= self.deadline
            {
                return Err(VaultError::AuthRejected(DENIED));
            }
            let response = wire::reply(request, self.purpose, &self.public, &key);
            let event = match (request, self.purpose) {
                ([11], _) => "SshAgentList",
                ([13, ..], Purpose::Auth) => "SshAgentAuth",
                ([13, ..], Purpose::Git) => "SshAgentGit",
                _ => "SshAgentUnsupported",
            };
            audit::try_log_event(
                v.db(),
                event,
                Some(&self.name),
                None,
                None,
                None,
                None,
                None,
                response.is_none(),
                response.is_none().then_some("request denied"),
                Some(&self.project),
            )?;
            Ok(response.unwrap_or_else(|| vec![wire::FAILURE]))
        });
        result.map_err(|_| DENIED)
    }
}

async fn connection(mut stream: UnixStream, grant: &Grant) -> std::io::Result<()> {
    loop {
        let len = stream.read_u32().await?;
        if !(1..=262144).contains(&len) {
            return Ok(());
        }
        let mut frame = Zeroizing::new(vec![0; len as usize]);
        stream.read_exact(&mut frame).await?;
        if wire::forwarded(&frame) {
            return Ok(());
        }
        let Ok(reply) = grant.respond(&frame) else {
            return Ok(());
        };
        if Instant::now() >= grant.deadline {
            return Ok(());
        }
        stream.write_u32(reply.len() as u32).await?;
        stream.write_all(&reply).await?;
    }
}

async fn serve(grant: Grant) -> Result<()> {
    let dir = Vault::vault_dir();
    core::secure_files::inspect_private_directory(&dir)
        .map_err(|_| "private vault directory required")?;
    let uid = std::fs::symlink_metadata(&dir).map_err(|_| DENIED)?.uid();
    if dir.is_symlink() || uid != unsafe { libc::geteuid() } {
        return Err(DENIED);
    }
    let path = dir.join("agent.sock");
    let listener = UnixListener::bind(&path).map_err(|_| "cannot bind private agent socket")?;
    let original = std::fs::symlink_metadata(&path).map_err(|_| DENIED)?;
    if json_output() {
        print_json(serde_json::json!({"socket": path}));
    } else {
        println!("{}", path.display());
    }
    let result = listen(listener, uid, grant).await;
    let current = std::fs::symlink_metadata(&path).map_err(|_| "socket changed")?;
    if (current.dev(), current.ino()) != (original.dev(), original.ino()) {
        return Err("socket changed");
    }
    std::fs::remove_file(path).map_err(|_| "socket cleanup failed")?;
    result
}

async fn listen(listener: UnixListener, uid: u32, grant: Grant) -> Result<()> {
    let serving = async {
        loop {
            let (stream, _) = listener.accept().await.map_err(|_| "socket unavailable")?;
            if stream.peer_cred().is_ok_and(|peer| peer.uid() == uid) {
                let _ =
                    tokio::time::timeout(Duration::from_secs(10), connection(stream, &grant)).await;
            }
        }
    };
    tokio::select! {
        r=serving=>r,
        _=tokio::time::sleep_until(grant.deadline.into())=>Ok(()),
        _=tokio::signal::ctrl_c()=>Ok(()),
    }
}

#[cfg(test)]
mod tests;
