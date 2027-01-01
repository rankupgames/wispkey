/*
 * Author: Miguel A. Lopez
 * Company: RankUp Games LLC
 * Project: WispKey
 * Description: Entry point -- CLI argument parsing and subcommand dispatch.
 * Created: 2026-04-07
 * Last Modified: 2026-08-26
 */

#![deny(clippy::correctness)]
#![warn(clippy::suspicious, clippy::style, clippy::perf, clippy::complexity)]

use std::io::Read;

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use wispkey::{cli, cloud};

#[derive(Parser)]
#[command(name = "wispkey")]
#[command(about = "Credential firewall for AI agents with wisp token proxy")]
#[command(version = wispkey::BUILD_VERSION)]
struct Cli {
    /// Output format for machine consumers such as WispKey Desktop
    #[arg(long = "format", global = true, value_enum, default_value_t = OutputFormat::Text)]
    output_format: OutputFormat,
    /// Allow verbose inventory output beyond 64 KiB (pagination still applies)
    #[arg(long, global = true)]
    full_output: bool,
    /// Preview command syntax without executing (restore performs its native preflight)
    #[arg(long, global = true)]
    dry_run: bool,
    /// Deadline for finite commands in seconds
    #[arg(long, global = true, default_value_t = 360, value_parser = clap::value_parser!(u64).range(1..=86400))]
    timeout_seconds: u64,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

// Keep argument-heavy commands in separate Args implementations so clap does
// not accumulate every builder temporary in one debug-build stack frame.
#[derive(Args)]
struct AddArgs {
    /// Human-readable credential name
    name: String,

    /// Credential type (bearer_token, api_key, basic_auth, custom_header, query_param)
    #[arg(long, default_value = "bearer_token")]
    r#type: String,

    /// Short human-readable description of what this credential is for
    #[arg(long)]
    description: Option<String>,

    /// The secret value to store; exposed in shell history and process listings
    #[arg(long)]
    value: Option<String>,

    /// Read the secret value from a file, or '-' for stdin
    #[arg(long, conflicts_with = "value")]
    value_file: Option<String>,

    /// Allowed target hosts (comma-separated, glob patterns)
    #[arg(long)]
    hosts: Option<String>,

    /// Tags (comma-separated)
    #[arg(long)]
    tags: Option<String>,

    /// Custom header name (required for custom_header type)
    #[arg(long)]
    header_name: Option<String>,

    /// Query parameter name (required for query_param type)
    #[arg(long)]
    param_name: Option<String>,

    /// Partition to add to (default: personal)
    #[arg(long)]
    partition: Option<String>,

    /// Project override (default: active project)
    #[arg(long)]
    project: Option<String>,

    /// Access ring for the new credential (default: unclassified, which is restricted)
    #[arg(long, value_parser = ["routine", "restricted", "critical"])]
    ring: Option<String>,
}

#[derive(Args)]
struct RingArgs {
    /// Credential name
    name: String,
    /// Project override (default: active project)
    #[arg(long)]
    project: Option<String>,
    /// New ring
    #[arg(long, value_parser = ["routine", "restricted", "critical"])]
    set: Option<String>,
}

#[derive(Args)]
struct ServeArgs {
    /// Port to listen on (ignored when --random-port is set)
    #[arg(long, default_value_t = if wispkey::IS_DEV { 0 } else { 7700 })]
    port: u16,

    /// Let the OS pick a random available port (written to proxy.json for discovery)
    #[arg(long)]
    random_port: bool,

    /// Run as a background daemon
    #[arg(long)]
    daemon: bool,

    /// Allow credentials from all projects (default: active project only)
    #[arg(long)]
    all_projects: bool,

    /// Add a listener: TCP, Unix socket, Linux vsock, or Firecracker UDS-backed vsock
    #[arg(long = "listen")]
    listen: Vec<String>,

    /// Require per-request instance identity on all listeners
    #[arg(long, conflicts_with = "no_require_identity")]
    require_identity: bool,

    /// Do not require per-request instance identity on any listener
    #[arg(long, conflicts_with = "require_identity")]
    no_require_identity: bool,

    /// Remote-only mode: request API through the paired relay; no local vault
    #[arg(long, conflicts_with_all = ["all_projects", "listen", "require_identity", "no_require_identity"])]
    relay: bool,
}

#[derive(Args)]
struct ExecArgs {
    /// Credential name
    #[arg(long)]
    credential: String,

    /// Project override (default: active project)
    #[arg(long)]
    project: Option<String>,

    /// Write the secret plus a newline to the child's stdin, then close stdin
    #[arg(long = "stdin", required_unless_present_any = ["env_vars", "askpass"])]
    stdin_channel: bool,

    /// Set a child-only environment variable to the secret value
    #[arg(long = "env")]
    env_vars: Vec<String>,

    /// Configure SUDO_ASKPASS, SSH_ASKPASS, and GIT_ASKPASS for the child
    #[arg(long)]
    askpass: bool,

    /// Child command and arguments after --
    #[arg(required = true, trailing_var_arg = true)]
    command: Vec<String>,
}

#[derive(Args)]
struct UnlockArgs {
    /// Session timeout in minutes (default: 30, 0 = no expiry)
    #[arg(long)]
    timeout: Option<i64>,

    /// Remember this unlock in the OS protector (Keychain/Credential Manager/Secret Service) or a local file protector
    #[arg(long)]
    remember: bool,

    /// Remembered-protector timeout in minutes (default: 480, 0 = until `lock --forget`)
    #[arg(long)]
    protector_timeout: Option<i64>,

    /// Read the master password from a file, or '-' for stdin. Never pass the password as a CLI argument.
    #[arg(long)]
    password_file: Option<String>,
}

#[derive(Args)]
struct ReplaceValueArgs {
    name: String,
    /// Exact project (required; active project is never inferred)
    #[arg(long)]
    project: String,
    /// Exact existing partition (required)
    #[arg(long)]
    partition: String,
    /// Read exact UTF-8 bytes from stdin instead of a hidden confirmed prompt
    #[arg(long)]
    stdin: bool,
}

#[derive(Args)]
struct RunArgs {
    /// Allow one declared cross-project import for this launch (PROJECT/ENV/NAME@CREDENTIAL_ID)
    #[arg(long = "allow-import", requires = "manifest")]
    imports: Vec<String>,
    /// Override a declared worktree setting (NAME=VALUE); repeat as needed
    #[arg(long = "env")]
    overrides: Vec<String>,
    /// Inject a credential without a manifest (NAME=CREDENTIAL); repeat as needed
    #[arg(long = "credential", conflicts_with_all = ["overrides", "manifest"])]
    credentials: Vec<String>,
    /// Explicit manifest; otherwise discover the repository binding (or local manifest outside Git)
    #[arg(long)]
    manifest: Option<String>,

    /// Project (must match binding; explicit manifests default to active project)
    #[arg(long)]
    project: Option<String>,

    /// Child command and arguments after --
    #[arg(required = true, trailing_var_arg = true)]
    command: Vec<String>,
}

#[derive(Args)]
struct InjectArgs {
    /// Template input file, or '-' for stdin
    #[arg(short = 'i', long)]
    input: String,

    /// Rendered output file, written owner-only
    #[arg(short = 'o', long)]
    output: Option<String>,

    /// Project override (default: active project)
    #[arg(long)]
    project: Option<String>,

    /// Write rendered plaintext to stdout instead of an owner-only file
    #[arg(long, conflicts_with = "output", required_unless_present = "output")]
    stdout: bool,
}

#[derive(Args)]
struct ListArgs {
    /// Filter by partition
    #[arg(long)]
    partition: Option<String>,

    /// Filter by project (default: active project)
    #[arg(long)]
    project: Option<String>,

    /// Show credentials across all projects
    #[arg(long, conflicts_with_all = ["project", "partition"])]
    all_projects: bool,
    #[arg(long, default_value_t = 0)]
    offset: usize,
    #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u64).range(1..=1000))]
    limit: u64,
}

#[derive(Args)]
struct ImportArgs {
    /// Path to the .env file
    path: String,

    /// Prefix for imported credential names
    #[arg(long)]
    prefix: Option<String>,

    /// Partition to import into (default: personal)
    #[arg(long)]
    partition: Option<String>,

    /// Project to import into (default: active project)
    #[arg(long)]
    project: Option<String>,
}

#[derive(Args)]
struct LogArgs {
    /// Number of recent entries to show
    #[arg(long, default_value = "50")]
    last: usize,

    /// Filter by credential name
    #[arg(long)]
    credential: Option<String>,

    /// Filter entries since this date (YYYY-MM-DD)
    #[arg(long)]
    since: Option<String>,
}

#[derive(Args)]
struct IntegrateArgs {
    /// Target client: cursor, codex, claude-code, or generic-mcp
    client: IntegrateClient,

    /// Print the generated config without writing
    #[arg(long)]
    print: bool,

    /// Override the destination config path
    #[arg(long)]
    path: Option<String>,
}

#[derive(Subcommand)]
enum Commands {
    /// Share a random installation ID, vault creation and daily credential use with PostHog
    Analytics {
        #[arg(value_enum)]
        action: cli::AnalyticsAction,
    },

    /// Create a new vault with a master password
    Init,

    /// Unlock the vault for the current session
    Unlock(UnlockArgs),

    /// Lock the current session and optionally forget a remembered unlock
    Lock {
        /// Also remove the remembered unlock, Touch ID and approval-passphrase unlock
        #[arg(long)]
        forget: bool,
    },

    /// Start the owner IPC server and optional tray UI
    Tray {
        /// Serve authenticated owner IPC without opening the tray UI
        #[arg(long)]
        ipc_only: bool,
    },

    /// Add a credential to the vault
    Add(AddArgs),

    /// Replace an existing whole value, preserving identity and metadata
    ReplaceValue(ReplaceValueArgs),

    /// Review, restore or purge encrypted local item history
    #[command(subcommand)]
    History(cli::HistoryCommand),

    /// Inspect and verify locally issued leaf certificates
    #[command(subcommand)]
    Certificate(cli::CertificateCommand),

    /// List all credentials (names only, never values)
    List(ListArgs),

    /// Get details for a credential
    Get {
        /// Credential name
        name: String,

        /// Show the wisp token for this credential
        #[arg(long)]
        show_token: bool,
    },

    /// Remove a credential
    Remove {
        /// Credential name
        name: String,
    },

    /// Regenerate the wisp token for a credential
    Rotate {
        /// Credential name
        name: String,
    },

    /// Show or set a credential's access ring; broadening asks for the owner password
    Ring(RingArgs),

    /// Run a child process with a credential injected through controlled channels
    Exec(ExecArgs),

    /// Check SSH profiles or request a named SSH operation
    Ssh {
        #[command(subcommand)]
        command: SshCommands,
    },

    /// Inspect local runner identity and validate a private cross-node operation catalog
    Operation {
        #[command(subcommand)]
        command: OperationCommands,
    },

    /// Run a child process with manifest-defined child-only environment variables
    Run(RunArgs),

    /// Render a template with credential references
    Inject(InjectArgs),

    /// Internal askpass helper
    #[command(hide = true)]
    Askpass,

    /// Start the wisp token proxy
    Serve(ServeArgs),

    /// Import credentials from a .env file
    Import(ImportArgs),

    /// Discover and attach .env files to WispKey projects and environments
    Env {
        #[command(subcommand)]
        command: EnvCommands,
    },

    /// Show vault and proxy status
    Status,

    /// Check local files or the selected vault project without contacting providers
    Risk {
        #[command(subcommand)]
        command: cli::RiskCommand,
    },

    /// Run secret-safe diagnostics
    Doctor,

    /// Generate or write MCP client configuration
    Integrate(IntegrateArgs),

    /// Manage the local WispKey proxy control plane
    Proxy {
        #[command(subcommand)]
        command: ProxyCommands,
    },

    /// Query the audit log
    Log(LogArgs),

    /// Export or stream audit events for SIEM egress
    Audit {
        #[command(subcommand)]
        command: AuditCommands,
    },

    /// Create, inspect, verify, or restore an encrypted full-vault backup
    Backup {
        #[command(subcommand)]
        command: BackupCommands,
    },

    /// Manage key partitions
    Partition {
        #[command(subcommand)]
        command: PartitionCommands,
    },

    /// Manage projects (credential isolation by team/project)
    Project {
        #[command(subcommand)]
        command: ProjectCommands,
    },

    /// Share or import a single credential bundle
    Credential {
        #[command(subcommand)]
        command: CredentialCommands,
    },

    /// Owner-managed encrypted signup identities (metadata-only output)
    SignupProfile {
        #[command(subcommand)]
        command: SignupProfileCommands,
    },

    /// Generate and manage website logins without exposing passwords
    Login {
        #[command(subcommand)]
        command: LoginCommands,
    },

    /// Opt in credentials to an exact-origin auth registry and reusable bundles
    Auth {
        #[command(subcommand)]
        command: AuthCommands,
    },

    /// Manage access policies
    Policy {
        #[command(subcommand)]
        command: PolicyCommands,
    },

    /// Manage enrolled instance identities and access requests
    Instance {
        #[command(subcommand)]
        command: InstanceCommands,
    },

    /// Cloud sync (WispKey Cloud)
    Cloud {
        #[command(subcommand)]
        command: CloudCommands,
    },

    /// Run as an MCP server
    Mcp {
        #[command(subcommand)]
        command: McpCommands,
    },

    /// Run native plugin guards
    Guard {
        #[command(subcommand)]
        command: GuardCommands,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum AuditOutputFormat {
    Jsonl,
    Json,
}

#[derive(clap::Args)]
struct NamedOperation {
    /// Owner-defined ID from wispkey_relay_list, never a host or command
    operation: String,
    #[arg(long)]
    project: String,
    /// Credential listed with this operation for this requester
    #[arg(long)]
    credential: String,
}
#[derive(clap::Args)]
struct NamedTransfer {
    #[command(flatten)]
    request: NamedOperation,
    #[arg(long)]
    overwrite: bool,
}

#[derive(Subcommand)]
enum SshCommands {
    /// Manage a local Ed25519 signing agent (does not affect relay operations)
    #[cfg(unix)]
    Agent {
        #[command(subcommand)]
        command: cli::AgentCommand,
    },
    /// Request one fixed SSH command or helper through the paired relay proxy
    Exec(NamedOperation),
    /// Send the owner's approved files to the pinned server
    Upload(NamedTransfer),
    /// Receive approved files into the owner's private directory
    Download(NamedTransfer),
    /// Validate a named SSH profile without connecting or requesting approval
    Check {
        profile: String,
        /// Inspect a one-use owner grant without consuming it
        #[arg(long)]
        grant: Option<String>,
        #[arg(long)]
        config: Option<std::path::PathBuf>,
        /// Check an exact command or remote path against the profile
        #[command(subcommand)]
        request: Option<cli::SshRequest>,
    },
}

#[derive(Subcommand)]
enum OperationCommands {
    /// Request one fixed HTTP call to a service on the owner device through the paired relay proxy
    Http(NamedOperation),
    /// Approve one instance-bound operation with fresh interactive owner confirmation
    Authorize {
        operation: String,
        #[arg(long, default_value_t = 300)]
        seconds: u32,
    },
    /// Execute an existing grant through the authenticated requester API
    Execute {
        #[arg(long)]
        grant: String,
        #[arg(long)]
        identity_file: std::path::PathBuf,
        #[arg(long)]
        proxy: Option<String>,
    },
    /// Inspect one grant or attempt as the local owner
    Status {
        #[arg(long, conflicts_with = "attempt", required_unless_present = "attempt")]
        grant: Option<String>,
        #[arg(long)]
        attempt: Option<String>,
    },
    /// Cancel a pending grant or request cancellation of an active attempt
    Cancel {
        #[arg(long, conflicts_with = "attempt", required_unless_present = "attempt")]
        grant: Option<String>,
        #[arg(long)]
        attempt: Option<String>,
    },
    /// Mark an expired interrupted attempt uncertain after checking the remote target
    Reconcile {
        #[arg(long)]
        attempt: String,
    },
    /// Read the eight-field operation audit as the local owner
    Audit {
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Show the current OS account principal (not an agent identity or authorization)
    Identity,
    /// Check an installed helper configuration and print the digest that the owner catalog pins
    HelperCheck {
        /// The helper.toml file on this destination
        config: std::path::PathBuf,
    },
    /// Read-only validation; does not contact targets, unlock a vault, or authorize execution
    Check {
        /// Owner-private catalog (default: the vault directory's operations.toml)
        #[arg(long)]
        config: Option<std::path::PathBuf>,
        /// Check one named entry instead of every entry in this runner's catalog
        #[arg(long)]
        operation: Option<String>,
    },
}

#[derive(Subcommand)]
enum EnvCommands {
    /// Check a path manifest and list its dependencies without reading secret values
    Inspect {
        #[arg(long)]
        manifest: Option<String>,
        #[arg(long)]
        project: Option<String>,
        /// Explicit cross-project grant (PROJECT/ENV/NAME@CREDENTIAL_ID)
        #[arg(long = "allow-import", requires = "manifest")]
        imports: Vec<String>,
    },
    /// Bind this Git repository and all registered worktrees to a development environment
    Bind {
        #[arg(long)]
        project: String,
        /// Existing development partition (development, dev, local, or test)
        #[arg(long)]
        environment: String,
        /// Manifest containing credential references, nonsecret defaults and override allowlist
        #[arg(long)]
        manifest: String,
        /// Explicitly replace an existing binding
        #[arg(long)]
        replace: bool,
    },
    /// Recursively list attachable .env files without reading their contents
    List {
        /// Directory to scan (default: current directory)
        #[arg(default_value = ".")]
        directory: String,
    },
    /// Import selected secrets and replace them with WispKey tokens in-place
    Attach {
        /// Path to the .env file
        path: String,
        /// WispKey project to create or use
        #[arg(long)]
        project: String,
        /// Environment/partition name (default: derived from the file name)
        #[arg(long)]
        environment: Option<String>,
        /// Environment variable to attach; repeat for each secret
        #[arg(long, required = true)]
        key: Vec<String>,
        /// Allowed target hosts for new credentials (comma-separated, glob patterns)
        #[arg(long)]
        hosts: Option<String>,
    },
}

impl From<AuditOutputFormat> for cli::AuditExportFormat {
    fn from(value: AuditOutputFormat) -> Self {
        match value {
            AuditOutputFormat::Jsonl => Self::Jsonl,
            AuditOutputFormat::Json => Self::Json,
        }
    }
}

fn read_bootstrap_token_source(
    bootstrap_token: Option<String>,
    token_file: Option<String>,
) -> String {
    match (bootstrap_token, token_file) {
        (Some(_), Some(_)) => {
            eprintln!("Error: cannot use both <bootstrap-token> and --token-file");
            cli::exit(1);
        }
        (Some(token), None) => {
            eprintln!(
                "Warning: positional bootstrap tokens can expose secrets in shell history and process listings; use --token-file instead."
            );
            token
        }
        (None, Some(path)) => {
            let content = if path == "-" {
                let mut content = String::new();
                match std::io::stdin().read_to_string(&mut content) {
                    Ok(_) => Ok(content),
                    Err(e) => Err(e),
                }
            } else {
                std::fs::read_to_string(&path)
            };
            match content {
                Ok(content) => content.trim().to_string(),
                Err(e) => {
                    eprintln!("Error reading {}: {}", path, e);
                    cli::exit(1);
                }
            }
        }
        (None, None) => {
            eprintln!("Error: provide <bootstrap-token> or --token-file");
            cli::exit(1);
        }
    }
}

#[derive(Subcommand)]
enum AuditCommands {
    /// Write a protected sanitized copy of an offline legacy fallback JSONL file
    RemediateFallback {
        /// Owner-only source snapshot (preserved unchanged; maximum 16 MiB)
        #[arg(long)]
        input: std::path::PathBuf,
        /// New output file in an existing owner-only directory (never overwritten)
        #[arg(long)]
        output: std::path::PathBuf,
    },
    /// Export all matching audit events
    Export {
        /// Include events at or after this timestamp or date
        #[arg(long)]
        since: Option<String>,
        /// Include events at or before this timestamp or date
        #[arg(long)]
        until: Option<String>,
        /// Filter by credential name
        #[arg(long)]
        credential: Option<String>,
        /// Export encoding
        #[arg(long = "encoding", value_enum, default_value_t = AuditOutputFormat::Jsonl)]
        format: AuditOutputFormat,
        /// Write to a file instead of stdout
        #[arg(short = 'o', long)]
        output: Option<String>,
    },
    /// Print newest audit events as JSONL, optionally following for new rows
    Tail {
        /// Continue polling for new events
        #[arg(long)]
        follow: bool,
        /// Filter by credential name
        #[arg(long)]
        credential: Option<String>,
    },
}

#[derive(Subcommand)]
enum BackupCommands {
    /// Write an encrypted full-vault backup
    Create {
        /// Output file path
        #[arg(long, short)]
        output: String,
        /// Comma-separated items to omit: credentials,projects,partitions,policies,audits,instances,scopes,access-requests,bootstrap,cloud,active-project
        #[arg(long)]
        exclude: Option<String>,
        /// Read the backup passphrase from a protected file
        #[arg(long)]
        bundle_passphrase_file: Option<String>,
    },
    /// Show backup metadata without secret values
    Inspect {
        /// Path to a .wkbackup file
        path: String,
        /// Read the backup passphrase from a protected file
        #[arg(long)]
        bundle_passphrase_file: Option<String>,
    },
    /// Check backup integrity and schema compatibility
    Verify {
        /// Path to a .wkbackup file
        path: String,
        /// Read the backup passphrase from a protected file
        #[arg(long)]
        bundle_passphrase_file: Option<String>,
    },
    /// Restore a vault backup, optionally as a dry run
    Restore {
        /// Path to a .wkbackup file
        path: String,
        /// Restore into this vault directory instead of WISPKEY_VAULT_PATH
        #[arg(long)]
        target: Option<String>,
        /// Replace an existing destination vault atomically
        #[arg(long)]
        replace: bool,
        /// Conflict handling for merge restores: fail or skip
        #[arg(long, default_value = "fail")]
        on_conflict: String,
        /// Read the backup passphrase from a protected file
        #[arg(long)]
        bundle_passphrase_file: Option<String>,
    },
}

#[derive(Subcommand)]
enum PartitionCommands {
    /// Create a new partition
    Create {
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        /// Project to create partition in (default: active project)
        #[arg(long)]
        project: Option<String>,
    },
    /// List all partitions
    List {
        /// Show partitions across all projects
        #[arg(long)]
        all_projects: bool,
    },
    /// Delete a partition (moves credentials to 'personal')
    Delete { name: String },
    /// Assign a credential to a partition
    Assign {
        /// Credential name
        credential: String,
        /// Target partition name
        #[arg(long)]
        to: String,
    },
    /// Export a partition as an encrypted .wkbundle file
    Export {
        /// Partition name
        name: String,
        /// Output file path
        #[arg(long, short)]
        output: String,
        /// Read the bundle passphrase from a protected file
        #[arg(long)]
        bundle_passphrase_file: Option<String>,
    },
    /// Import credentials from an encrypted .wkbundle file
    Import {
        /// Path to .wkbundle file
        path: String,
        /// Read the bundle passphrase from a protected file
        #[arg(long)]
        bundle_passphrase_file: Option<String>,
    },
}

#[derive(Subcommand)]
enum ProjectCommands {
    /// Create a new project
    Create {
        name: String,
        /// Project description
        #[arg(long, default_value = "")]
        description: String,
    },
    /// List all projects
    List,
    /// Delete a project (moves partitions to 'default')
    Delete { name: String },
    /// Set the active project for this machine
    Use { name: String },
    /// Show the currently active project
    Current,
    /// Export a whole project as an encrypted .wkbundle file
    Export {
        /// Project name
        name: String,
        /// Output file path
        #[arg(long, short)]
        output: String,
        /// Read the bundle passphrase from a protected file
        #[arg(long)]
        bundle_passphrase_file: Option<String>,
    },
    /// Import a whole project from an encrypted .wkbundle file
    Import {
        /// Path to .wkbundle file
        path: String,
        /// Read the bundle passphrase from a protected file
        #[arg(long)]
        bundle_passphrase_file: Option<String>,
    },
}

#[derive(Subcommand)]
enum CredentialCommands {
    /// Export one credential as an encrypted .wkcred file
    Export {
        /// Credential name
        name: String,
        /// Output file path
        #[arg(long, short)]
        output: String,
        /// Read the bundle passphrase from a protected file
        #[arg(long)]
        bundle_passphrase_file: Option<String>,
    },
    /// Import one credential from an encrypted .wkcred file
    Import {
        /// Path to .wkcred file
        path: String,
        /// Read the bundle passphrase from a protected file
        #[arg(long)]
        bundle_passphrase_file: Option<String>,
        /// Destination project override
        #[arg(long)]
        project: Option<String>,
        /// Destination partition override
        #[arg(long)]
        partition: Option<String>,
    },
}

#[derive(Subcommand)]
enum AuthCommands {
    /// Register metadata for an existing credential (never reads its secret)
    Register {
        /// Existing credential name
        credential: String,
        /// Exact project containing the credential
        #[arg(long)]
        project: String,
        /// Provider label, such as github or example-api
        #[arg(long)]
        provider: String,
        /// Explicit provider account identity
        #[arg(long)]
        account: String,
        /// Exact HTTPS origin; repeat for each allowed origin
        #[arg(long = "origin", required = true)]
        origins: Vec<String>,
        /// unknown, non-expiring, or an RFC3339 timestamp with timezone
        #[arg(long)]
        provider_expiry: String,
        /// Local use deadline in RFC3339; required for unknown expiry and bundle resolution
        #[arg(long)]
        use_until: Option<String>,
    },
    /// Inventory metadata only, including unregistered credentials; never emits tokens
    List {
        /// Filter by project (default: active project)
        #[arg(long)]
        project: Option<String>,
    },
    /// Revoke registry eligibility without deleting the underlying credential
    Revoke {
        credential: String,
        #[arg(long)]
        project: String,
    },
    /// Store and resolve metadata-only bundles with explicit alternative selection
    Bundle {
        #[command(subcommand)]
        command: AuthBundleCommands,
    },
}

#[derive(Subcommand)]
enum AuthBundleCommands {
    /// Create or replace a bundle from an explicit metadata-only JSON file
    Set {
        /// JSON: name, project, partition, account, alternatives [{name, members [{auth_id, revision, role}]}]
        #[arg(long)]
        file: String,
    },
    /// List bundle metadata and pinned member revisions; never emits tokens
    List {
        #[arg(long)]
        project: String,
        #[arg(long)]
        partition: String,
    },
    /// Emit opaque tokens only if every member of the chosen alternative is eligible
    Resolve {
        name: String,
        #[arg(long)]
        project: String,
        #[arg(long)]
        partition: String,
        #[arg(long)]
        account: String,
        /// Required explicit choice; never tries another alternative on failure
        #[arg(long)]
        alternative: String,
        /// Exact HTTPS destination origin for all required-together members
        #[arg(long)]
        origin: String,
    },
}

#[derive(clap::Args)]
struct SignupScope {
    #[arg(long)]
    project: String,
    #[arg(long)]
    partition: String,
}
#[derive(Subcommand)]
enum SignupProfileCommands {
    /// Read metadata only; identity is never returned
    List {
        #[command(flatten)]
        scope: SignupScope,
    },
    /// Read {"email": "...", "username": null} from a file or stdin (-)
    Create {
        name: String,
        #[command(flatten)]
        scope: SignupScope,
        #[arg(long)]
        identity_file: String,
    },
    /// Replace identity only when the selected revision is current
    Update {
        id: String,
        #[arg(long)]
        revision: String,
        #[command(flatten)]
        scope: SignupScope,
        #[arg(long)]
        identity_file: String,
    },
    /// Remove profile; existing logins remain recoverable
    Remove {
        id: String,
        #[arg(long)]
        revision: String,
        #[command(flatten)]
        scope: SignupScope,
    },
}

#[derive(Args)]
struct ExistingLoginArgs {
    name: String,
    /// Existing project; never inferred or created
    #[arg(long)]
    project: String,
    /// Existing partition; never inferred or created
    #[arg(long)]
    partition: String,
    /// Exact HTTPS origin, without path, query or userinfo
    #[arg(long)]
    origin: String,
    /// Read a bounded username/password JSON object from a pipe instead of hidden prompts
    #[arg(long)]
    stdin: bool,
}

#[derive(Subcommand)]
enum LoginCommands {
    /// Store an existing account using hidden owner input; refuses duplicates
    AddExisting(ExistingLoginArgs),
    /// Replace both login fields using hidden owner input; preserves identity and metadata
    UpdateExisting(ExistingLoginArgs),
    /// Generate a unique website login and store it encrypted
    Generate {
        /// Credential name
        name: String,
        /// Username or email for the site
        #[arg(long, conflicts_with = "profile", required_unless_present = "profile")]
        username: Option<String>,
        /// Explicit profile ID from signup-profile list
        #[arg(long, requires_all = ["profile_revision", "project", "partition"])]
        profile: Option<String>,
        #[arg(long, requires = "profile")]
        profile_revision: Option<String>,
        /// Select the optional username instead of the email identity
        #[arg(long, requires = "profile")]
        profile_username: bool,
        /// Website URL (https only; stored as an exact origin)
        #[arg(long)]
        url: String,
        /// Project override (default: active project)
        #[arg(long)]
        project: Option<String>,
        /// Partition to add to (default: personal)
        #[arg(long)]
        partition: Option<String>,
        /// Review interval such as 180d, or 'none'
        #[arg(long, default_value = "180d")]
        review_after: String,
        /// Password length (must keep at least 128 bits of entropy)
        #[arg(long)]
        length: Option<usize>,
        /// Omit symbols for site compatibility (length still must meet 128 bits)
        #[arg(long)]
        no_symbols: bool,
    },
    /// List website logins (metadata only)
    List {
        /// Filter by project (default: active project)
        #[arg(long)]
        project: Option<String>,
        /// Show logins across all projects
        #[arg(long, conflicts_with = "project")]
        all_projects: bool,
        /// Show only logins whose review date is due (never deletes)
        #[arg(long)]
        due: bool,
    },
    /// Archive a website login without deleting it
    Archive {
        name: String,
        #[arg(long)]
        project: Option<String>,
    },
    /// Restore an archived website login to pending
    Restore {
        name: String,
        #[arg(long)]
        project: Option<String>,
    },
    /// Mark a pending website login as active
    Activate {
        name: String,
        #[arg(long)]
        project: Option<String>,
    },
}

#[derive(Args)]
struct PolicyRequestOptions {
    /// Credential name or glob target to evaluate
    #[arg(long)]
    credential: Option<String>,

    /// Target host name
    #[arg(long)]
    host: Option<String>,

    /// Target request path
    #[arg(long)]
    path: Option<String>,

    /// HTTP method
    #[arg(long)]
    method: Option<String>,

    /// Agent label used only as untrusted what-if input
    #[arg(long)]
    agent: Option<String>,
}

#[derive(Subcommand)]
enum PolicyCommands {
    /// List all policies
    List,
    /// Show the policies file path (create if missing)
    Init,
    /// Validate the policies file
    Check,
    /// Evaluate one request or a versioned JSON fixture
    Test {
        #[command(flatten)]
        request: PolicyRequestOptions,
        /// Evaluate a candidate TOML file instead of the installed policy file; use '-' for stdin
        #[arg(long)]
        policy_file: Option<String>,
        /// RFC3339 timestamp used for local time-window evaluation
        #[arg(long)]
        at: Option<String>,
        /// Versioned JSON fixture path; use '-' for stdin
        #[arg(long, conflicts_with_all = ["credential","host","path","method","agent"])]
        cases: Option<String>,
    },
    /// Explain one request against the installed or candidate policy file
    Explain {
        #[command(flatten)]
        request: PolicyRequestOptions,
        /// Evaluate a candidate TOML file instead of the installed policy file; use '-' for stdin
        #[arg(long)]
        policy_file: Option<String>,
        /// RFC3339 timestamp used for local time-window evaluation
        #[arg(long)]
        at: Option<String>,
    },
}

#[derive(Subcommand)]
enum InstanceCommands {
    /// Manage a runner's finite, owner-approved grants
    Session {
        #[command(subcommand)]
        command: cli::SessionCommand,
    },
    /// Enroll a new instance and print its one-time secret
    Enroll {
        name: String,
        /// Require a per-run capability for every proxied request
        #[arg(long)]
        session_only: bool,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long)]
        partition: Vec<String>,
        #[arg(long)]
        project: Vec<String>,
        #[arg(long)]
        credential: Vec<String>,
        #[arg(long)]
        tag: Vec<String>,
    },
    /// List enrolled instances
    List,
    /// Show full instance details
    Show { name: String },
    /// Add or remove instance scopes
    Scope {
        #[command(subcommand)]
        command: InstanceScopeCommands,
    },
    /// Manage scoped bootstrap tokens for fleet self-enrollment
    Bootstrap {
        #[command(subcommand)]
        command: InstanceBootstrapCommands,
    },
    /// Redeem a bootstrap token and create a new instance identity
    Join {
        /// Plaintext bootstrap token (prefer --token-file)
        bootstrap_token: Option<String>,
        /// Read the bootstrap token from a file, or '-' for stdin
        #[arg(
            long,
            conflicts_with = "bootstrap_token",
            required_unless_present = "bootstrap_token"
        )]
        token_file: Option<String>,
        /// Instance name to create
        #[arg(long)]
        name: String,
    },
    /// Revoke an instance without deleting audit history
    Revoke { name: String },
    /// Rotate an instance bearer secret, optionally only when it is old enough
    RotateSecret {
        name: String,
        /// Rotate only when the current secret is at least this old, for example 30d
        #[arg(long)]
        if_older_than: Option<String>,
        /// Keep the previous secret valid during rollout, or until the new secret first succeeds
        #[arg(long, default_value = "10m")]
        grace: String,
    },
    /// List access requests
    Requests {
        #[arg(long)]
        instance: Option<String>,
        #[arg(long)]
        pending: bool,
    },
    /// Approve an access request
    Approve { request_id: String },
    /// Deny an access request
    Deny { request_id: String },
}

#[derive(Subcommand)]
enum InstanceBootstrapCommands {
    /// Create a reusable or TTL-limited bootstrap token
    Create {
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long)]
        partition: Vec<String>,
        #[arg(long)]
        project: Vec<String>,
        #[arg(long)]
        credential: Vec<String>,
        #[arg(long)]
        tag: Vec<String>,
        /// Token time to live, for example 30m, 1h, or 7d
        #[arg(long)]
        ttl: Option<String>,
        /// Maximum number of successful joins
        #[arg(long)]
        uses: Option<i64>,
    },
    /// List bootstrap token metadata
    List,
    /// Revoke a bootstrap token
    Revoke { id: String },
}

#[derive(Subcommand)]
enum InstanceScopeCommands {
    /// Add one or more scope selectors
    #[command(group(clap::ArgGroup::new("scope").required(true).args(["partition","project","credential","tag"])))]
    Add {
        name: String,
        #[arg(long, num_args = 1..)]
        partition: Vec<String>,
        #[arg(long, num_args = 1..)]
        project: Vec<String>,
        #[arg(long, num_args = 1..)]
        credential: Vec<String>,
        #[arg(long, num_args = 1..)]
        tag: Vec<String>,
    },
    /// Remove one or more scope selectors
    #[command(group(clap::ArgGroup::new("scope").required(true).args(["partition","project","credential","tag"])))]
    Remove {
        name: String,
        #[arg(long, num_args = 1..)]
        partition: Vec<String>,
        #[arg(long, num_args = 1..)]
        project: Vec<String>,
        #[arg(long, num_args = 1..)]
        credential: Vec<String>,
        #[arg(long, num_args = 1..)]
        tag: Vec<String>,
    },
}

#[derive(Args)]
struct RelayUploadArgs {
    #[arg(long)]
    project: String,
    #[arg(long)]
    credential: String,
    #[arg(long, default_value = "post", value_parser = ["post", "put", "patch"])]
    method: String,
    #[arg(long)]
    url: String,
    #[arg(long)]
    content_type: String,
    /// File to upload, or `-` for stdin
    #[arg(long)]
    file: std::path::PathBuf,
    /// JSON pointer to one public scalar in a 2xx response
    #[arg(long)]
    select: Option<String>,
}

#[derive(Args)]
struct RelayRequestArgs {
    #[arg(long)]
    project: String,
    #[arg(long)]
    credential: String,
    #[arg(long, default_value = "get", value_parser = ["get", "head"])]
    method: String,
    #[arg(long)]
    url: String,
}

#[derive(Subcommand)]
enum CloudRelayCommands {
    /// Sign in with only the `wispkey:relay` scope
    Login {
        /// Also initialize this device's requester keys for the signed-in account
        #[arg(long)]
        requester: bool,
    },
    /// Show relay sign-in metadata
    Status,
    /// Send this device's version, health and activity to Cloud, and receive approved updates
    Reports {
        #[arg(value_parser = ["on", "off", "status"])]
        state: String,
        /// Also create the projects that you assign to this device in Cloud
        #[arg(long)]
        create_projects: bool,
    },
    /// Offer one local action to a hosted OAuth client
    DotOffer {
        action: String,
        /// Exact OAuth client ID that Cloud allows. Omit it for the default Dot client
        #[arg(long, value_parser = clap::builder::NonEmptyStringValueParser::new())]
        client_id: Option<String>,
    },
    /// Report the outcome of a claimed Dot action
    DotFinish {
        id: uuid::Uuid,
        #[arg(value_parser = ["completed", "denied", "unconfirmed"])]
        state: String,
    },
    /// Write a private one-use invitation from the owner device
    Invite {
        #[arg(long)]
        project: String,
        #[arg(long)]
        output: std::path::PathBuf,
    },
    /// Request enrollment from the owner tray without a local browser
    Enroll {
        #[arg(long)]
        invite_file: std::path::PathBuf,
        #[arg(long)]
        label: String,
        /// Renew this profile with a fresh invite and the same device key
        #[arg(long)]
        renew: bool,
    },
    /// Revoke a headless device or unused invite from the owner device
    RevokeEnrollment {
        #[arg(long)]
        invite_file: std::path::PathBuf,
    },
    /// Pair this requester device with the owner tray for one project
    Pair {
        #[arg(long)]
        project: String,
        #[arg(long)]
        label: String,
    },
    /// Offer selected .env keys to the owner tray using this device's saved enrollment
    Import {
        #[arg(long)]
        env_file: std::path::PathBuf,
        #[arg(long = "key", required = true)]
        keys: Vec<String>,
    },
    /// Submit a one-use HTTPS API request from JSON on stdin through the relay proxy
    Api,
    /// Upload a file once through the relay proxy after owner review of its size and digest
    Upload(RelayUploadArgs),
    /// Request an HTTPS read and return its status
    Request(RelayRequestArgs),
    /// Clear the local relay grant, then try remote revocation
    Logout,
}

#[derive(Args)]
struct PullArgs {
    partition: String,
    #[arg(long, conflicts_with = "download_to")]
    bundle_passphrase_file: Option<String>,
    /// Save the verified encrypted snapshot to this new file; no vault, decryption or import
    #[arg(long, requires = "project")]
    download_to: Option<String>,
    /// Project of the snapshot to download (required with --download-to)
    #[arg(long, requires = "download_to")]
    project: Option<String>,
    /// Fail unless the remote snapshot has this revision
    #[arg(long, requires = "download_to")]
    expected_revision: Option<String>,
}

#[derive(Args)]
struct ResolveArgs {
    partition: String,
    #[arg(long, value_parser = ["local", "remote"])]
    keep: String,
    #[arg(long)]
    remote_revision: String,
    #[arg(long)]
    bundle_passphrase_file: Option<String>,
}

#[derive(Subcommand)]
enum CloudCommands {
    /// Schedule owner-approved encrypted reconciliation
    #[cfg(feature = "experimental-background-sync")]
    Background {
        #[command(subcommand)]
        command: cli::BackgroundCommand,
    },
    /// Review device enrollment and per-credential permissions
    #[cfg(feature = "trusted-devices")]
    Devices {
        #[command(subcommand)]
        command: cli::DeviceCommand,
    },
    /// Manage the automatic sync preview for one approved pair of owner vaults
    #[cfg(feature = "experimental-sync")]
    Auto {
        #[command(subcommand)]
        command: cli::AutoCommand,
    },
    /// Automatically sync explicitly selected, already paired partitions while signed in
    #[cfg(feature = "experimental-sync")]
    Watch {
        #[arg(required = true, num_args = 1..=10, value_name = "PARTITION")]
        partitions: Vec<String>,
        #[arg(long)]
        bundle_passphrase_file: String,
        /// Limit the run further than the current vault and Cloud sessions
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=3600))]
        for_seconds: Option<u64>,
    },
    /// Show local sync state; --remote also checks the authenticated backend
    Status {
        #[arg(long)]
        remote: bool,
    },
    Login,
    Logout,
    /// Separate owner-relay sign-in; it never uses or replaces the sync sign-in
    Relay {
        #[command(subcommand)]
        command: CloudRelayCommands,
    },
    /// Encrypt and conditionally upload a partition
    Push {
        partition: String,
        #[arg(long)]
        bundle_passphrase_file: Option<String>,
    },
    /// Authenticate and atomically import a partition
    Pull(PullArgs),
    /// Sync tracked partitions in the active project
    Sync {
        #[arg(long)]
        bundle_passphrase_file: Option<String>,
    },
    /// Resolve a conflict explicitly, preserving an encrypted recovery copy
    Resolve(ResolveArgs),
    /// Restore an encrypted sync recovery file into the active project
    Recover {
        path: String,
        #[arg(long)]
        bundle_passphrase_file: Option<String>,
    },
}

#[derive(Subcommand)]
enum ProxyCommands {
    /// Show local proxy lifecycle status
    Status,
    /// Stop the owned local proxy
    Stop,
    /// Remove stale proxy discovery files
    Cleanup,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum IntegrateClient {
    Cursor,
    Codex,
    #[value(name = "claude-code")]
    ClaudeCode,
    #[value(name = "generic-mcp")]
    GenericMcp,
}

impl From<IntegrateClient> for wispkey::integrate::IntegrateClient {
    fn from(value: IntegrateClient) -> Self {
        match value {
            IntegrateClient::Cursor => Self::Cursor,
            IntegrateClient::Codex => Self::Codex,
            IntegrateClient::ClaudeCode => Self::ClaudeCode,
            IntegrateClient::GenericMcp => Self::GenericMcp,
        }
    }
}

#[derive(Subcommand)]
enum McpCommands {
    /// Start MCP server (stdio transport)
    Serve {
        /// Expose only remote request tools through the paired relay requester
        #[arg(long)]
        relay: bool,
    },
}

#[derive(Subcommand)]
enum GuardCommands {
    /// Inspect a beforeShellExecution hook payload from stdin
    Shell,
}

#[tokio::main]
async fn main() {
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("Failed to install rustls ring CryptoProvider");

    use tracing_subscriber::prelude::*;
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_filter(
                    tracing_subscriber::EnvFilter::from_default_env().add_directive(
                        "wispkey=info".parse().expect("static directive must parse"),
                    ),
                )
                .with_filter(tracing_subscriber::filter::filter_fn(|metadata| {
                    // Transport dependencies can debug-print channels, headers or payloads.
                    // This filter is independent of user RUST_LOG specificity.
                    ![
                        "russh",
                        "ssh_key",
                        "reqwest",
                        "hyper",
                        "h2",
                        "rustls",
                        "tokio_postgres",
                        "postgres_protocol",
                    ]
                    .iter()
                    .any(|prefix| metadata.target().starts_with(prefix))
                })),
        )
        .init();

    let parsed = match Cli::command().try_get_matches() {
        Ok(mut matches) => {
            let path = cli::command_path(&matches);
            if matches.get_flag("dry_run") && path != "backup restore" {
                if matches!(
                    matches.get_one::<OutputFormat>("output_format"),
                    Some(OutputFormat::Json)
                ) {
                    println!(
                        "{}",
                        serde_json::json!({"dry_run":true,"command":path,"executed":false})
                    );
                } else {
                    println!("Dry run: wispkey {path} (arguments parsed only, no action taken)");
                }
                return;
            }
            // Arm the timer before opening the audit store or reading any input.
            let follow = matches
                .subcommand_matches("audit")
                .and_then(|audit| audit.subcommand_matches("tail"))
                .is_some_and(|tail| tail.get_flag("follow"));
            if !follow
                && !matches!(
                    path.as_str(),
                    "serve"
                        | "tray"
                        | "mcp serve"
                        | "cloud watch"
                        | "cloud background run"
                        | "cloud auto run"
                        | "cloud devices serve"
                        | "ssh agent serve"
                )
            {
                cli::start_deadline(
                    *matches
                        .get_one::<u64>("timeout_seconds")
                        .expect("default timeout"),
                );
            }
            cli::begin_command(&matches);
            Cli::from_arg_matches_mut(&mut matches).unwrap_or_else(|error| {
                eprintln!("Error: invalid command arguments");
                cli::exit(error.exit_code())
            })
        }
        Err(error)
            if cli::askpass_mode_enabled()
                && !matches!(
                    error.kind(),
                    clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
                ) =>
        {
            cli::handle_askpass().await;
            return;
        }
        Err(error) if error.use_stderr() => {
            let reason = match error.kind() {
                clap::error::ErrorKind::InvalidValue => {
                    if error.to_string().contains("value is required") {
                        "a value is required"
                    } else {
                        "invalid value"
                    }
                }
                kind => kind.as_str().unwrap_or("invalid arguments"),
            };
            // Only print known command names. Arguments can contain credentials.
            let root = Cli::command();
            let mut command = &root;
            let mut recovery = String::from("wispkey");
            for word in std::env::args_os().skip(1) {
                let Some(next) = word.to_str().and_then(|arg| command.find_subcommand(arg)) else {
                    break;
                };
                recovery.push(' ');
                recovery.push_str(next.get_name());
                command = next;
            }
            eprintln!("Error: {reason}\nRecovery: {recovery} --help");
            std::process::exit(error.exit_code());
        }
        Err(error) => error.exit(),
    };
    cli::set_json_output(matches!(parsed.output_format, OutputFormat::Json));

    count_usage(&parsed.command);
    dispatch(parsed.command, parsed.dry_run).await;
    cli::finish_command(0);
}

// Counts the command group only, before handlers that can exit the process.
fn count_usage(command: &Commands) {
    use wispkey::usage::{Feature, count};
    match command {
        Commands::Doctor => count(Feature::CliDiagnostics),
        Commands::Env {
            command: EnvCommands::List { .. },
        } => count(Feature::CliEnvironment),
        Commands::Integrate(_) => count(Feature::CliIntegration),
        Commands::Project {
            command:
                ProjectCommands::List
                | ProjectCommands::Current
                | ProjectCommands::Create { .. }
                | ProjectCommands::Delete { .. }
                | ProjectCommands::Use { .. },
        } => count(Feature::CliProject),
        _ => {}
    }
}

async fn dispatch(command: Commands, dry_run: bool) {
    match command {
        Commands::Analytics { action } => cli::handle_analytics(action),
        Commands::Init => {
            cli::handle_init().await;
        }
        Commands::Unlock(UnlockArgs {
            timeout,
            remember,
            protector_timeout,
            password_file,
        }) => {
            cli::handle_unlock(timeout, remember, protector_timeout, password_file).await;
        }
        Commands::Lock { forget } => {
            cli::handle_lock(forget).await;
        }
        Commands::Tray { ipc_only } => {
            Box::pin(cli::handle_tray(ipc_only)).await;
        }
        Commands::Add(AddArgs {
            name,
            r#type,
            description,
            value,
            value_file,
            hosts,
            tags,
            header_name,
            param_name,
            partition,
            project,
            ring,
        }) => {
            let resolved_value = match (&value, &value_file) {
                (Some(_), Some(_)) => {
                    eprintln!("Error: cannot use both --value and --value-file");
                    cli::exit(1);
                }
                (_, Some(path)) => {
                    let content = if path == "-" {
                        let mut content = String::new();
                        match std::io::stdin().read_to_string(&mut content) {
                            Ok(_) => Ok(content),
                            Err(e) => Err(e),
                        }
                    } else {
                        std::fs::read_to_string(path)
                    };
                    match content {
                        Ok(content) => Some(content),
                        Err(e) => {
                            eprintln!("Error reading {}: {}", path, e);
                            cli::exit(1);
                        }
                    }
                }
                (Some(v), None) => {
                    eprintln!(
                        "Warning: --value can expose secrets in shell history and process listings; use the hidden prompt or --value-file instead."
                    );
                    Some(v.clone())
                }
                (None, None) => None,
            };
            cli::handle_add(cli::AddCredentialArgs {
                name: &name,
                type_str: &r#type,
                description: description.as_deref(),
                value: resolved_value.as_deref(),
                hosts: hosts.as_deref(),
                tags: tags.as_deref(),
                header_name: header_name.as_deref(),
                param_name: param_name.as_deref(),
                partition: partition.as_deref(),
                project: project.as_deref(),
                ring: ring.as_deref(),
            })
            .await;
        }
        Commands::ReplaceValue(ReplaceValueArgs {
            name,
            project,
            partition,
            stdin,
        }) => {
            cli::handle_replace_value(&name, &project, &partition, stdin);
        }
        Commands::History(command) => cli::handle_history(command),
        Commands::Certificate(command) => cli::handle_certificate(command),
        Commands::List(ListArgs {
            partition,
            project,
            all_projects,
            offset,
            limit,
        }) => {
            cli::handle_list_page(
                partition.as_deref(),
                project.as_deref(),
                all_projects,
                offset,
                limit as usize,
            )
            .await;
        }
        Commands::Get { name, show_token } => {
            cli::handle_get(&name, show_token).await;
        }
        Commands::Remove { name } => {
            cli::handle_remove(&name).await;
        }
        Commands::Rotate { name } => {
            cli::handle_rotate(&name).await;
        }
        Commands::Ring(RingArgs { name, project, set }) => {
            cli::handle_ring(&name, project.as_deref(), set.as_deref());
        }
        Commands::Exec(ExecArgs {
            credential,
            project,
            stdin_channel,
            env_vars,
            askpass,
            command,
        }) => {
            cli::handle_exec(cli::ExecArgs {
                credential: &credential,
                project: project.as_deref(),
                stdin: stdin_channel,
                env: &env_vars,
                askpass,
                command: &command,
            })
            .await;
        }
        #[cfg(unix)]
        Commands::Ssh {
            command: SshCommands::Agent { command },
        } => {
            if let Err(reason) = cli::agent(command).await {
                eprintln!("SSH agent: {reason}");
                cli::exit(1);
            }
        }
        Commands::Ssh {
            command: SshCommands::Exec(req),
        } => {
            cli::handle_operation_request(
                req.operation,
                req.project,
                req.credential,
                cli::OperationAction::Exec,
            )
            .await
        }
        Commands::Ssh {
            command:
                SshCommands::Upload(NamedTransfer {
                    request: req,
                    overwrite,
                }),
        } => {
            cli::handle_operation_request(
                req.operation,
                req.project,
                req.credential,
                if overwrite {
                    cli::OperationAction::UploadOverwrite
                } else {
                    cli::OperationAction::Upload
                },
            )
            .await
        }
        Commands::Ssh {
            command:
                SshCommands::Download(NamedTransfer {
                    request: req,
                    overwrite,
                }),
        } => {
            cli::handle_operation_request(
                req.operation,
                req.project,
                req.credential,
                if overwrite {
                    cli::OperationAction::DownloadOverwrite
                } else {
                    cli::OperationAction::Download
                },
            )
            .await
        }
        Commands::Ssh {
            command:
                SshCommands::Check {
                    profile,
                    grant,
                    config,
                    request,
                },
        } => cli::handle_ssh_check(
            config.as_deref(),
            &profile,
            request.as_ref(),
            grant.as_deref(),
        ),
        Commands::Operation { command } => match command {
            OperationCommands::Http(req) => {
                cli::handle_operation_request(
                    req.operation,
                    req.project,
                    req.credential,
                    cli::OperationAction::Http,
                )
                .await
            }
            OperationCommands::Authorize { operation, seconds } => {
                cli::handle_operation_authorize(&operation, seconds)
            }
            OperationCommands::Execute {
                grant,
                identity_file,
                proxy,
            } => {
                Box::pin(cli::handle_operation_execute(
                    &grant,
                    &identity_file,
                    proxy.as_deref(),
                ))
                .await
            }
            OperationCommands::Status { grant, attempt } => {
                cli::handle_operation_status(grant.as_deref(), attempt.as_deref())
            }
            OperationCommands::Cancel { grant, attempt } => {
                cli::handle_operation_cancel(grant.as_deref(), attempt.as_deref())
            }
            OperationCommands::Reconcile { attempt } => cli::handle_operation_reconcile(&attempt),
            OperationCommands::Audit { limit } => cli::handle_operation_audit(limit),
            OperationCommands::Identity => cli::handle_operation_identity(),
            OperationCommands::HelperCheck { config } => {
                cli::handle_operation_helper_check(&config);
            }
            OperationCommands::Check { config, operation } => {
                cli::handle_operation_check(config.as_deref(), operation.as_deref());
            }
        },
        Commands::Run(RunArgs {
            imports,
            overrides,
            credentials,
            manifest,
            project,
            command,
        }) => {
            cli::handle_run_with_imports(
                cli::RunArgs {
                    overrides: &overrides,
                    credentials: &credentials,
                    manifest: manifest.as_deref(),
                    project: project.as_deref(),
                    command: &command,
                },
                &imports,
            )
            .await;
        }
        Commands::Inject(InjectArgs {
            input,
            output,
            project,
            stdout,
        }) => {
            cli::handle_inject(cli::InjectArgs {
                input: &input,
                output: output.as_deref(),
                project: project.as_deref(),
                stdout,
            })
            .await;
        }
        Commands::Askpass => {
            cli::handle_askpass().await;
        }
        Commands::Serve(ServeArgs {
            port,
            random_port,
            daemon,
            all_projects,
            listen,
            require_identity,
            no_require_identity,
            relay,
        }) => {
            let effective_port = if random_port { 0 } else { port };
            if relay {
                cli::handle_relay_serve(effective_port, daemon).await;
            } else {
                Box::pin(cli::handle_serve(
                    effective_port,
                    daemon,
                    all_projects,
                    listen,
                    require_identity,
                    no_require_identity,
                ))
                .await;
            }
        }
        Commands::Import(ImportArgs {
            path,
            prefix,
            partition,
            project,
        }) => {
            cli::handle_import(
                &path,
                prefix.as_deref(),
                partition.as_deref(),
                project.as_deref(),
            )
            .await;
        }
        Commands::Env { command } => match command {
            EnvCommands::Inspect {
                manifest,
                project,
                imports,
            } => {
                cli::handle_env_inspect(manifest.as_deref(), project.as_deref(), &imports);
            }
            EnvCommands::Bind {
                project,
                environment,
                manifest,
                replace,
            } => {
                cli::handle_env_bind(&project, &environment, &manifest, replace);
            }
            EnvCommands::List { directory } => cli::handle_env_list(&directory).await,
            EnvCommands::Attach {
                path,
                project,
                environment,
                key,
                hosts,
            } => {
                cli::handle_env_attach(
                    &path,
                    &key,
                    &project,
                    environment.as_deref(),
                    hosts.as_deref(),
                )
                .await;
            }
        },
        Commands::Status => {
            cli::handle_status().await;
        }
        Commands::Risk { command } => cli::handle_risk(command),
        Commands::Doctor => {
            Box::pin(cli::handle_doctor()).await;
        }
        Commands::Integrate(IntegrateArgs {
            client,
            print,
            path,
        }) => {
            cli::handle_integrate(client.into(), print, path).await;
        }
        Commands::Proxy { command } => match command {
            ProxyCommands::Status => cli::handle_proxy_status().await,
            ProxyCommands::Stop => cli::handle_proxy_stop().await,
            ProxyCommands::Cleanup => cli::handle_proxy_cleanup().await,
        },
        Commands::Log(LogArgs {
            last,
            credential,
            since,
        }) => {
            cli::handle_log(last, credential.as_deref(), since.as_deref()).await;
        }
        Commands::Audit { command } => match command {
            AuditCommands::RemediateFallback { input, output } => {
                match wispkey::audit::remediation::remediate_fallback(&input, &output) {
                    Ok(report) => println!(
                        "{}",
                        serde_json::to_string(&report).expect("report serialization")
                    ),
                    Err(error) => {
                        eprintln!("Error: {error}");
                        cli::exit(1);
                    }
                }
            }
            AuditCommands::Export {
                since,
                until,
                credential,
                format,
                output,
            } => {
                cli::handle_audit_export(
                    since.as_deref(),
                    until.as_deref(),
                    credential.as_deref(),
                    format.into(),
                    output.as_deref(),
                )
                .await
            }
            AuditCommands::Tail { follow, credential } => {
                cli::handle_audit_tail(follow, credential.as_deref()).await
            }
        },
        Commands::Backup { command } => match command {
            BackupCommands::Create {
                output,
                exclude,
                bundle_passphrase_file,
            } => {
                cli::handle_backup_create(
                    &output,
                    exclude.as_deref(),
                    bundle_passphrase_file.as_deref(),
                )
                .await
            }
            BackupCommands::Inspect {
                path,
                bundle_passphrase_file,
            } => cli::handle_backup_inspect(&path, bundle_passphrase_file.as_deref()).await,
            BackupCommands::Verify {
                path,
                bundle_passphrase_file,
            } => cli::handle_backup_verify(&path, bundle_passphrase_file.as_deref()).await,
            BackupCommands::Restore {
                path,
                target,
                replace,
                on_conflict,
                bundle_passphrase_file,
            } => {
                cli::handle_backup_restore(
                    &path,
                    dry_run,
                    target.as_deref(),
                    replace,
                    &on_conflict,
                    bundle_passphrase_file.as_deref(),
                )
                .await
            }
        },
        Commands::Partition { command } => match command {
            PartitionCommands::Create {
                name,
                description,
                project,
            } => cli::handle_partition_create(&name, &description, project.as_deref()).await,
            PartitionCommands::List { all_projects } => {
                cli::handle_partition_list(all_projects).await
            }
            PartitionCommands::Delete { name } => cli::handle_partition_delete(&name).await,
            PartitionCommands::Assign { credential, to } => {
                cli::handle_partition_assign(&credential, &to).await
            }
            PartitionCommands::Export {
                name,
                output,
                bundle_passphrase_file,
            } => {
                cli::handle_partition_export(&name, &output, bundle_passphrase_file.as_deref())
                    .await
            }
            PartitionCommands::Import {
                path,
                bundle_passphrase_file,
            } => cli::handle_partition_import(&path, bundle_passphrase_file.as_deref()).await,
        },
        Commands::Project { command } => match command {
            ProjectCommands::Create { name, description } => {
                cli::handle_project_create(&name, &description).await
            }
            ProjectCommands::List => cli::handle_project_list().await,
            ProjectCommands::Delete { name } => cli::handle_project_delete(&name).await,
            ProjectCommands::Use { name } => cli::handle_project_use(&name).await,
            ProjectCommands::Current => cli::handle_project_current().await,
            ProjectCommands::Export {
                name,
                output,
                bundle_passphrase_file,
            } => {
                cli::handle_project_export(&name, &output, bundle_passphrase_file.as_deref()).await
            }
            ProjectCommands::Import {
                path,
                bundle_passphrase_file,
            } => cli::handle_project_import(&path, bundle_passphrase_file.as_deref()).await,
        },
        Commands::Credential { command } => match command {
            CredentialCommands::Export {
                name,
                output,
                bundle_passphrase_file,
            } => {
                cli::handle_credential_export(&name, &output, bundle_passphrase_file.as_deref())
                    .await
            }
            CredentialCommands::Import {
                path,
                bundle_passphrase_file,
                project,
                partition,
            } => {
                cli::handle_credential_import(
                    &path,
                    project.as_deref(),
                    partition.as_deref(),
                    bundle_passphrase_file.as_deref(),
                )
                .await
            }
        },
        Commands::Auth { command } => match command {
            AuthCommands::Register {
                credential,
                project,
                provider,
                account,
                origins,
                provider_expiry,
                use_until,
            } => cli::handle_auth_register(cli::AuthRegisterArgs {
                name: &credential,
                project: &project,
                provider: &provider,
                account: &account,
                origins,
                provider_expiry: &provider_expiry,
                use_until: use_until.as_deref(),
            }),
            AuthCommands::List { project } => cli::handle_auth_list(project.as_deref()),
            AuthCommands::Revoke {
                credential,
                project,
            } => cli::handle_auth_revoke(&credential, &project),
            AuthCommands::Bundle { command } => match command {
                AuthBundleCommands::Set { file } => cli::handle_auth_bundle_set(&file),
                AuthBundleCommands::List { project, partition } => {
                    cli::handle_auth_bundle_list(&project, &partition)
                }
                AuthBundleCommands::Resolve {
                    name,
                    project,
                    partition,
                    account,
                    alternative,
                    origin,
                } => cli::handle_auth_bundle_resolve(
                    &name,
                    &project,
                    &partition,
                    &account,
                    &alternative,
                    &origin,
                ),
            },
        },
        Commands::SignupProfile { command } => match command {
            SignupProfileCommands::List { scope } => cli::handle_signup(
                "list",
                &scope.project,
                &scope.partition,
                None,
                None,
                None,
                None,
            ),
            SignupProfileCommands::Create {
                name,
                scope,
                identity_file,
            } => cli::handle_signup(
                "create",
                &scope.project,
                &scope.partition,
                Some(&name),
                None,
                None,
                Some(&identity_file),
            ),
            SignupProfileCommands::Update {
                id,
                revision,
                scope,
                identity_file,
            } => cli::handle_signup(
                "update",
                &scope.project,
                &scope.partition,
                None,
                Some(&id),
                Some(&revision),
                Some(&identity_file),
            ),
            SignupProfileCommands::Remove {
                id,
                revision,
                scope,
            } => cli::handle_signup(
                "remove",
                &scope.project,
                &scope.partition,
                None,
                Some(&id),
                Some(&revision),
                None,
            ),
        },
        Commands::Login { command } => match command {
            LoginCommands::AddExisting(args) => cli::handle_existing_login(
                &args.name,
                &args.project,
                &args.partition,
                &args.origin,
                args.stdin,
                wispkey::core::ExistingLoginMode::Create,
            ),
            LoginCommands::UpdateExisting(args) => cli::handle_existing_login(
                &args.name,
                &args.project,
                &args.partition,
                &args.origin,
                args.stdin,
                wispkey::core::ExistingLoginMode::Update,
            ),
            LoginCommands::Generate {
                name,
                username,
                profile,
                profile_revision,
                profile_username,
                url,
                project,
                partition,
                review_after,
                length,
                no_symbols,
            } => {
                cli::handle_generate(cli::GenerateLoginArgs {
                    name: &name,
                    username: username.as_deref(),
                    profile: profile.as_deref(),
                    profile_revision: profile_revision.as_deref(),
                    profile_username,
                    url: &url,
                    project: project.as_deref(),
                    partition: partition.as_deref(),
                    review_after: Some(review_after.as_str()),
                    length,
                    no_symbols,
                })
                .await
            }
            LoginCommands::List {
                project,
                all_projects,
                due,
            } => cli::handle_login_list(project.as_deref(), all_projects, due).await,
            LoginCommands::Archive { name, project } => {
                cli::handle_archive(&name, project.as_deref()).await
            }
            LoginCommands::Restore { name, project } => {
                cli::handle_restore(&name, project.as_deref()).await
            }
            LoginCommands::Activate { name, project } => {
                cli::handle_activate(&name, project.as_deref()).await
            }
        },
        Commands::Policy { command } => match command {
            PolicyCommands::List => cli::handle_policy_list().await,
            PolicyCommands::Init => cli::handle_policy_init().await,
            PolicyCommands::Check => cli::handle_policy_check().await,
            PolicyCommands::Test {
                request,
                policy_file,
                at,
                cases,
            } => {
                cli::handle_policy_test(cli::PolicyTestArgs {
                    credential: request.credential.as_deref(),
                    host: request.host.as_deref(),
                    path: request.path.as_deref(),
                    method: request.method.as_deref(),
                    agent: request.agent.as_deref(),
                    policy_file: policy_file.as_deref(),
                    at: at.as_deref(),
                    cases: cases.as_deref(),
                })
                .await
            }
            PolicyCommands::Explain {
                request,
                policy_file,
                at,
            } => {
                cli::handle_policy_explain(cli::PolicyTestArgs {
                    credential: request.credential.as_deref(),
                    host: request.host.as_deref(),
                    path: request.path.as_deref(),
                    method: request.method.as_deref(),
                    agent: request.agent.as_deref(),
                    policy_file: policy_file.as_deref(),
                    at: at.as_deref(),
                    cases: None,
                })
                .await
            }
        },
        Commands::Instance { command } => match command {
            InstanceCommands::Session { command } => cli::handle_session(command).await,
            InstanceCommands::Enroll {
                session_only,
                name,
                description,
                partition,
                project,
                credential,
                tag,
            } => {
                cli::handle_instance_enroll(
                    session_only,
                    &name,
                    &description,
                    &partition,
                    &project,
                    &credential,
                    &tag,
                )
                .await
            }
            InstanceCommands::List => cli::handle_instance_list().await,
            InstanceCommands::Show { name } => cli::handle_instance_show(&name).await,
            InstanceCommands::Scope { command } => match command {
                InstanceScopeCommands::Add {
                    name,
                    partition,
                    project,
                    credential,
                    tag,
                } => {
                    cli::handle_instance_scope_add(&name, &partition, &project, &credential, &tag)
                        .await
                }
                InstanceScopeCommands::Remove {
                    name,
                    partition,
                    project,
                    credential,
                    tag,
                } => {
                    cli::handle_instance_scope_remove(
                        &name,
                        &partition,
                        &project,
                        &credential,
                        &tag,
                    )
                    .await
                }
            },
            InstanceCommands::Bootstrap { command } => match command {
                InstanceBootstrapCommands::Create {
                    description,
                    partition,
                    project,
                    credential,
                    tag,
                    ttl,
                    uses,
                } => {
                    cli::handle_instance_bootstrap_create(
                        &description,
                        &partition,
                        &project,
                        &credential,
                        &tag,
                        ttl.as_deref(),
                        uses,
                    )
                    .await
                }
                InstanceBootstrapCommands::List => cli::handle_instance_bootstrap_list().await,
                InstanceBootstrapCommands::Revoke { id } => {
                    cli::handle_instance_bootstrap_revoke(&id).await
                }
            },
            InstanceCommands::Join {
                bootstrap_token,
                token_file,
                name,
            } => {
                let bootstrap_token = read_bootstrap_token_source(bootstrap_token, token_file);
                cli::handle_instance_join(&bootstrap_token, &name).await
            }
            InstanceCommands::Revoke { name } => cli::handle_instance_revoke(&name).await,
            InstanceCommands::RotateSecret {
                name,
                if_older_than,
                grace,
            } => cli::handle_instance_rotate_secret(&name, if_older_than.as_deref(), &grace).await,
            InstanceCommands::Requests { instance, pending } => {
                cli::handle_instance_requests(instance.as_deref(), pending).await
            }
            InstanceCommands::Approve { request_id } => {
                cli::handle_instance_approve(&request_id).await
            }
            InstanceCommands::Deny { request_id } => cli::handle_instance_deny(&request_id).await,
        },
        Commands::Cloud { command } => Box::pin(dispatch_cloud(command)).await,
        Commands::Mcp { command } => match command {
            McpCommands::Serve { relay: true } => cli::handle_relay_mcp_serve().await,
            McpCommands::Serve { relay: false } => cli::handle_mcp_serve().await,
        },
        Commands::Guard { command } => match command {
            GuardCommands::Shell => cli::handle_guard_shell().await,
        },
    }
}

async fn dispatch_cloud(command: CloudCommands) {
    match command {
        #[cfg(feature = "experimental-background-sync")]
        CloudCommands::Background { command } => {
            Box::pin(cli::handle_cloud_background(command)).await
        }
        #[cfg(feature = "trusted-devices")]
        CloudCommands::Devices { command } => Box::pin(cli::handle_devices(command)).await,
        #[cfg(feature = "experimental-sync")]
        CloudCommands::Auto { command } => Box::pin(cli::handle_cloud_auto(command)).await,
        #[cfg(feature = "experimental-sync")]
        CloudCommands::Watch {
            partitions,
            bundle_passphrase_file,
            for_seconds,
        } => {
            Box::pin(cli::handle_cloud_watch(
                &partitions,
                &bundle_passphrase_file,
                for_seconds,
            ))
            .await
        }
        CloudCommands::Recover {
            path,
            bundle_passphrase_file,
        } => cli::handle_cloud_recover(&path, bundle_passphrase_file.as_deref()),
        CloudCommands::Status { remote } => Box::pin(cli::handle_cloud_status(remote)).await,
        CloudCommands::Login => cli::handle_cloud_login().await,
        CloudCommands::Logout => cli::handle_cloud_logout().await,
        CloudCommands::Relay { command } => match command {
            CloudRelayCommands::Login { requester } => {
                cli::handle_cloud_relay_login(requester).await
            }
            CloudRelayCommands::Status => cli::handle_cloud_relay_status(),
            CloudRelayCommands::Reports {
                state,
                create_projects,
            } => cli::handle_cloud_relay_reports(&state, create_projects),
            CloudRelayCommands::DotOffer { action, client_id } => {
                cli::handle_dot_offer(&action, client_id.as_deref()).await
            }
            CloudRelayCommands::DotFinish { id, state } => cli::handle_dot_finish(id, &state).await,
            CloudRelayCommands::Invite { project, output } => {
                Box::pin(cli::handle_cloud_relay_invite(&project, &output)).await
            }
            CloudRelayCommands::Enroll {
                invite_file,
                label,
                renew,
            } => Box::pin(cli::handle_cloud_relay_enroll(&invite_file, &label, renew)).await,
            CloudRelayCommands::RevokeEnrollment { invite_file } => {
                Box::pin(cli::handle_cloud_relay_revoke_enrollment(&invite_file)).await
            }
            CloudRelayCommands::Pair { project, label } => {
                cli::handle_cloud_relay_pair(&project, &label).await
            }
            CloudRelayCommands::Import { env_file, keys } => {
                Box::pin(cli::handle_cloud_relay_import(&env_file, &keys)).await
            }
            CloudRelayCommands::Api => cli::handle_cloud_relay_api().await,
            CloudRelayCommands::Upload(RelayUploadArgs {
                project,
                credential,
                method,
                url,
                content_type,
                file,
                select,
            }) => {
                cli::handle_cloud_relay_upload(cli::RelayUploadArgs {
                    project,
                    credential,
                    method,
                    url,
                    content_type,
                    file,
                    select,
                })
                .await
            }
            CloudRelayCommands::Request(RelayRequestArgs {
                project,
                credential,
                method,
                url,
            }) => cli::handle_cloud_relay_request(&project, &credential, &method, &url).await,
            CloudRelayCommands::Logout => cli::handle_cloud_relay_logout().await,
        },
        CloudCommands::Push {
            partition,
            bundle_passphrase_file,
        } => {
            Box::pin(cli::handle_cloud_transfer(
                Some(&partition),
                cloud::SyncMode::Push,
                bundle_passphrase_file.as_deref(),
                None,
            ))
            .await
        }
        CloudCommands::Pull(PullArgs {
            partition,
            download_to: Some(destination),
            project: Some(project),
            expected_revision,
            ..
        }) => {
            cli::handle_cloud_download(
                &project,
                &partition,
                expected_revision.as_deref(),
                &destination,
            )
            .await
        }
        CloudCommands::Pull(PullArgs {
            partition,
            bundle_passphrase_file,
            ..
        }) => {
            Box::pin(cli::handle_cloud_transfer(
                Some(&partition),
                cloud::SyncMode::Pull,
                bundle_passphrase_file.as_deref(),
                None,
            ))
            .await
        }
        CloudCommands::Sync {
            bundle_passphrase_file,
        } => {
            Box::pin(cli::handle_cloud_transfer(
                None,
                cloud::SyncMode::Sync,
                bundle_passphrase_file.as_deref(),
                None,
            ))
            .await
        }
        CloudCommands::Resolve(ResolveArgs {
            partition,
            keep,
            remote_revision,
            bundle_passphrase_file,
        }) => {
            Box::pin(cli::handle_cloud_transfer(
                Some(&partition),
                cloud::SyncMode::Sync,
                bundle_passphrase_file.as_deref(),
                Some((&keep, &remote_revision)),
            ))
            .await
        }
    }
}
