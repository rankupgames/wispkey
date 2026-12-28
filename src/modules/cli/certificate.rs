use super::shared::{json_output, print_json};
use crate::core::{
    Result, Vault, VaultError,
    certificates::{IssuedLeaf, LeafScope},
};
use std::io::Read;

#[derive(clap::Subcommand)]
pub enum CertificateCommand {
    /// List issued leaf identities for this owner and project.
    List {
        #[arg(long)]
        project: String,
    },
    /// Permanently revoke one recorded fingerprint on this owner device.
    Revoke {
        #[arg(long)]
        project: String,
        #[arg(long)]
        owner_id: String,
        #[arg(long)]
        fingerprint: String,
    },
    /// Replace a current leaf with a fresh CSR from stdin and revoke the original.
    Rotate {
        #[arg(long)]
        project: String,
        #[arg(long)]
        partition: String,
        #[arg(long)]
        ca_credential: String,
        #[arg(long)]
        owner_id: String,
    },
    /// Check one public leaf PEM from stdin against the local issuer and owner.
    Check {
        #[arg(long)]
        project: String,
        #[arg(long)]
        partition: String,
        #[arg(long)]
        ca_credential: String,
        #[arg(long)]
        owner_id: String,
    },
}

pub fn handle_certificate(command: CertificateCommand) {
    if let Err(error) = run(command) {
        eprintln!("Certificate unavailable: {error}");
        crate::cli::exit(1);
    }
}

fn read_request(limit: u64) -> Result<String> {
    let mut value = String::new();
    std::io::stdin()
        .lock()
        .take(limit + 1)
        .read_to_string(&mut value)
        .map_err(|_| VaultError::AuthRejected("cannot read certificate input"))?;
    if value.len() as u64 > limit {
        return Err(VaultError::AuthRejected("certificate input too large"));
    }
    Ok(value)
}

fn run(command: CertificateCommand) -> Result<()> {
    let vault = Vault::open_with_session()?;
    match command {
        CertificateCommand::List { project } => {
            let leaves = vault.certificate_inventory(&project)?;
            if json_output() {
                print_json(serde_json::json!({"project":project,"certificates":leaves}));
            } else {
                if leaves.is_empty() {
                    println!("No certificates recorded for this project.");
                }
                for leaf in leaves {
                    print_leaf(&leaf);
                }
            }
        }
        CertificateCommand::Revoke {
            project,
            owner_id,
            fingerprint,
        } => {
            let at = vault.revoke_leaf(&project, &owner_id, &fingerprint)?;
            if json_output() {
                print_json(
                    serde_json::json!({"fingerprint":fingerprint,"state":"revoked","revoked_at":at}),
                );
            } else {
                println!("Revoked {fingerprint} at {at} (Unix seconds).");
            }
        }
        CertificateCommand::Rotate {
            project,
            partition,
            ca_credential,
            owner_id,
        } => {
            let input = read_request(256 * 1024)?;
            let request: crate::core::certificates::Rotation = serde_json::from_str(&input)
                .map_err(|_| VaultError::AuthRejected("expected a rotation request on stdin"))?;
            let replacement = vault.rotate_leaf(
                LeafScope {
                    project: &project,
                    partition: &partition,
                    ca_credential: &ca_credential,
                },
                &owner_id,
                request,
            )?;
            if json_output() {
                print_json(serde_json::json!(replacement));
            } else {
                print!("{}", replacement.certificate_pem);
            }
        }
        CertificateCommand::Check {
            project,
            partition,
            ca_credential,
            owner_id,
        } => {
            let pem = read_request(64 * 1024)?;
            let leaf = vault.check_issued_leaf(
                LeafScope {
                    project: &project,
                    partition: &partition,
                    ca_credential: &ca_credential,
                },
                &owner_id,
                &pem,
            )?;
            if json_output() {
                print_json(serde_json::json!({"verified":true,"certificate":leaf}));
            } else {
                println!("Local issuer and owner verified.");
                print_leaf(&leaf);
            }
        }
    }
    Ok(())
}

fn print_leaf(leaf: &IssuedLeaf) {
    println!(
        "{}  {}  serial {}",
        leaf.identity.fingerprint, leaf.state, leaf.identity.serial
    );
    println!(
        "  owner {}  partition {}  issuer {}",
        leaf.authority.owner_id, leaf.authority.partition_id, leaf.authority.issuer_id
    );
    println!(
        "  request {}  issued {}  valid {} to {} (Unix seconds)",
        leaf.request_id, leaf.issued_at, leaf.identity.not_before, leaf.identity.not_after
    );
}
