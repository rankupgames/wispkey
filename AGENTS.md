# WispKey -- Agent Reference

> Local-first credential firewall for AI agents with wisp token proxy.
> Agents get opaque `wk_*` tokens; the proxy swaps them for real secrets at the network boundary.

## Development isolation

For agent testing, use WispKey Dev only. Verify the paired source CLI reports
`-dev` before testing. Use a disposable synthetic vault and test account.
Never launch an installed, staged or published production build for testing.
A temporary vault does not turn a release into Dev. If a check requires a
release build, leave it for the release owner and report it as unverified.
Never start a second tray of the same build type. Explicit permission for
each Dev tray action is still required. Leave any existing tray alone.

Never use a local build for owner credentials, including when a release reports an
unsupported schema. Keep the installed tray and owner vault untouched. See
[Development identity](CONTRIBUTING.md#development-identity).

## Quick Start (New User)

```bash
# 1. Check the installed release (no -dev suffix)
wispkey --version

# 2. Initialize vault (prompts for master password)
wispkey init

# 3. Add credentials
printf '%s' "$OPENAI_API_KEY" | wispkey add "openai-key" --ring routine --type bearer_token --value-file - --hosts "api.openai.com"
printf '%s' "$BASIC_AUTH_VALUE" | wispkey add "db-creds" --type basic_auth --value-file - --tags "database"
wispkey add "ssh-key" --type api_key --value-file ~/.ssh/my_key --partition "ssh-keys"

# 4. Start proxy
wispkey serve

# 5. Use as a forward proxy for inspectable HTTP traffic
export HTTP_PROXY=http://localhost:7700
```

`HTTPS_PROXY` uses blind CONNECT tunneling and cannot substitute tokens inside TLS. Send HTTPS requests that contain `wk_*` tokens to reverse proxy mode at `http://localhost:7700` with `X-Target-Url`, or use `exec`/`run`/`inject` for non-HTTP consumers.

## Who needs the credential?

- **An agent helping a person.** Keep reusable credentials in the owner vault. Use the proxy, a [paired requester](USAGE.md#paired-remote-requests), or direct injection into an approved process. Give the agent only the reference or result it needs. Never put secret values in prompts, command arguments, logs or tool responses.
- **A paired machine.** Use its saved project enrollment. Preserve it through upgrades. If the owner must unlock or approve, use the native owner tray. A locked requester vault does not require a local unlock for relay.
- **A CI job or deployed service.** Use infrastructure-managed credentials. An operator may use WispKey to provision a binding or diagnose a job. The job must run independently of WispKey, the owner device and tray approvals. See [CI credential ownership](CONTRIBUTING.md#ci-credential-ownership).

## Project Scoping

Credentials are isolated by project. Each project contains partitions, which contain credentials.
By default all commands scope to the active project.
Credential names are unique within a project, not vault-wide. The same name can exist in different projects. CLI name lookups such as `get`, `remove`, and `rotate` resolve in the active project; API lookups can use an explicit `?project=` scope. Existing vaults migrate to `CURRENT_SCHEMA_VERSION` automatically. Local item history and trash are included in encrypted credential backups. Enroll with `--session-only` for per-run proxy grants. See [worker instances](USAGE.md#worker-instances-and-scoped-operations). Device-local SSH signing keys have a dedicated encrypted table and are excluded from generic credentials, sync, and backups. Encrypted signup profiles have explicit project/partition scope; see [usage guide](USAGE.md#desktop-and-browser-handoff). Browser fill requests are short-lived metadata, omitted from encrypted backups.

```bash
# Create a project
wispkey project create "client-alpha" --description "Client Alpha credentials"

# Set active project (persists across sessions)
wispkey project use "client-alpha"

# Override per-terminal
export WISPKEY_PROJECT=client-alpha

# View active project
wispkey project current

# List all projects
wispkey project list

# List credentials across all projects
wispkey list --all-projects

# Start proxy scoped to active project (default)
wispkey serve

# Start proxy allowing all projects
wispkey serve --all-projects
```

For local `.env` workflows, organization/account scope remains external, a WispKey project represents the source project, and each attached `.env*` maps to an environment partition. `.env` maps to `default`; `.env.production` maps to `production`. Credential names are environment-prefixed so the same variable name can be attached in multiple environments.

```bash
# Discover files without reading their contents
wispkey env list .
wispkey env list . --format json

# Auto-create project "client-alpha" and environment partition "production"
# Only selected keys are imported and replaced; PORT and other settings stay intact.
wispkey env attach .env.production \
  --project client-alpha \
  --key OPENAI_API_KEY \
  --hosts api.openai.com
wispkey project use client-alpha
```

Attachment rewrites the same file atomically with owner-only permissions. Re-attaching matching values or tokens is idempotent. A credential with a different stored value or environment fails closed without changing the `.env` file.

Attach only values consumed through a WispKey token-substitution request path. A tokenized database URL, port, filesystem path, or other non-HTTP value is not automatically converted back to plaintext when an application reads its environment; use `wispkey run`, `exec`, or `inject` for those values.

The proxy and MCP default to the active project. After attaching to another project, run `wispkey project use <project>` before starting them, or start the proxy with `--all-projects` when cross-project token resolution is intentional.

`env attach` cannot infer target hosts. New credentials require `--hosts` with a meaningful hostname or bounded glob; empty or wildcard-only scopes such as `*` are rejected. A matching provisioned credential is reusable only when it already has a meaningful host restriction, and attachment never broadens that stored restriction.

## Multi-Instance Access

The default `wispkey serve` listener remains loopback TCP with no instance identity requirement for the original trusted-local workflow. For untrusted ephemeral VMs or worker instances, enroll an instance and use identity-required listeners such as Unix domain sockets, non-loopback TCP, feature-gated Linux AF_VSOCK, or Firecracker's UDS-backed vsock bridge:

```bash
wispkey instance enroll "worker-acme-001" --credential openai-key --tag company:acme
wispkey serve --listen unix:/run/wispkey/proxy.sock
wispkey serve --listen firecracker-vsock:/run/wispkey/worker.vsock:7700
```

Instances authenticate every proxied request with `x-wispkey-instance-id` and `x-wispkey-instance-secret`. Credential selectors and approvals bind to the resolved credential ID, so same-named credentials in other projects remain out of scope. For a noncritical credential that passes lifecycle checks, out-of-scope vault-token use returns `403 out_of_scope`, queues or reuses an access request, and requires host approval with `wispkey instance approve <request-id>` before retry. Env-sideload credentials have no enrollable credential ID and are denied for instance-authenticated requests.

Rotate instance secrets from a protected scheduler path with `wispkey --format json instance rotate-secret <name> --if-older-than 30d --grace 15m`. Treat stdout as a one-time secret channel. The old secret remains valid only for the grace window and is retired early after the new secret first authenticates.

For fleets, mint scoped bootstrap tokens and redeem them with `--token-file` so the token does not appear in argv:
```bash
wispkey instance bootstrap create --tag company:acme --ttl 1h --uses 50
printf '%s' "$BOOTSTRAP_TOKEN" | wispkey instance join --token-file - --name worker-acme-001
```

Bootstrap redemption is atomic and race-safe; TTL and max-use limits are enforced under concurrent joins. The proxy management API also exposes `POST /api/instances/join` for first-contact self-enrollment authenticated only by the bootstrap token.

## Access Rings

Each credential has an owner ring: `routine`, `restricted` or `critical`. Unclassified credentials use the restricted ring. Routine and restricted credentials follow the same release rules while the vault is unlocked. Every remote credential use requires its own owner approval, including routine HTTPS reads. Critical credentials require an approved Cloud relay request to an allowed HTTPS destination or named operation. Each such operation needs the owner to confirm with Touch ID or the approval passphrase. A critical SSH key can authenticate an approved named operation; it never leaves the owner process. Browser fill, one-use operations, owner recovery, and encrypted transfer have their own approval and access rules. See [access rings](USAGE.md#policy-and-lifecycle).

## Secret Injection

`wispkey exec`, `wispkey run`, and `wispkey inject` are audited, owner-only plaintext-egress tools for non-HTTP consumers that cannot use the token proxy.

```bash
wispkey exec --credential laptop-password --stdin -- sudo -S -p "" whoami
wispkey exec --credential laptop-password --askpass -- sudo -A whoami
wispkey run --manifest ./secrets/wispkey.toml -- npm test
wispkey run --credential API_TOKEN=deploy-token --credential ACCOUNT_ID=account-id -- ./deploy.sh
wispkey inject -i .env.template -o .env.local
```

`exec --askpass` creates a per-exec owner-only handoff capability file and passes it with `WISPKEY_ASKPASS_HANDOFF`; the hidden `wispkey askpass` helper refuses to run without a valid handoff from that child launch. The old `WISPKEY_ASKPASS_CRED` path is not supported.

## CLI Reference

| Command | Purpose |
|---------|---------|
| `wispkey init` | Create vault + master password |
| `wispkey unlock [--timeout N] [--remember] [--password-file PATH]` | Unlock vault (30 min session); `--remember` stores a password-free protector |
| `wispkey lock [--forget]` | Revoke the current session; `--forget` also deletes the remembered protector |
| `wispkey tray [--ipc-only]` | Start authenticated owner IPC; optionally spawn the tray GUI |
| `wispkey add <name> [--type TYPE] [--value VAL] [--value-file PATH|-] [--hosts H] [--tags T] [--partition P] [--project P] [--ring R]` | Store credential; `--ring` classifies it (default unclassified, which is restricted) |
| `wispkey list [--partition P] [--project P] [--all-projects]` | List credentials (names only) |
| `wispkey get <name> [--show-token]` | Credential details + wisp token |
| `wispkey replace-value <name> --project P --partition P [--stdin]` | Owner whole-value replacement with hidden input and stale-change checks; see [usage guide](USAGE.md#vault-and-recovery) |
| `wispkey remove <name>` | Invalidate the credential and move it to local trash |
| `wispkey history list/trash/restore/purge` | Owner review and recovery of encrypted local revisions. See [vault and recovery](USAGE.md#local-history-and-trash). |
| `wispkey rotate <name>` | Regenerate wisp token |
| `wispkey ring <name> [--project P] [--set routine|restricted|critical]` | Show or set the access ring; broadening asks for the owner password at a terminal |
| `wispkey signup-profile create/list/update/remove` | Manage encrypted reusable identities; owner input from file/stdin, metadata-only output |
| `wispkey login generate <name> --username U --url HTTPS [--project P] [--partition P] [--review-after 180d]` | Generate and store a unique website login (password never printed) |
| `wispkey login add-existing/update-existing <name> --project P --partition P --origin HTTPS [--stdin]` | Owner typed existing-login input; see [usage guide](USAGE.md#desktop-and-browser-handoff) |
| `wispkey login list/archive/restore/activate` | Website-login metadata and lifecycle; review dates never auto-delete |
| `wispkey exec --credential <name> [--project P] [--stdin] [--env VAR]... [--askpass] -- <command> [args...]` | Audited child-process secret injection |
| `wispkey run [--manifest PATH] [--credential NAME=CRED]... [--project P] -- <command> [args...]` | Child-only environment injection from a manifest or inline credential bindings |
| `wispkey inject -i <infile|-> [-o <outfile>] [--project P] [--stdout]` | Render `{{ cred:<name> }}` references to owner-only file output or explicit stdout |
| `wispkey serve [--port 7700] [--random-port] [--listen SPEC]... [--require-identity|--no-require-identity] [--all-projects] [--daemon]` | Start proxy; `SPEC` supports TCP, Unix sockets, feature-gated Linux AF_VSOCK, and Firecracker UDS-backed vsock |
| `wispkey proxy status/stop/cleanup` | Inspect and manage local proxy lifecycle state |
| `wispkey env bind --project P --environment development --manifest PATH [--replace]` | Bind a repository and registered worktrees to a runtime development environment; see [usage guide](USAGE.md#worktree-environments) |
| `wispkey env list [directory]` | Discover attachable `.env*` files; supports global `--format json` output |
| `wispkey env attach <path> --project P --key NAME... [--environment E]` | Attach selected secrets to a project/environment and tokenize them in-place |
| `wispkey import <path> [--prefix P] [--partition P] [--project P]` | Legacy whole-file import that writes `.env.wispkey` |
| `wispkey status` | Vault + session + proxy status |
| `wispkey risk scan <files>\|--staged\|--history` / `risk vault` | Offline redacted checks of files, Git content and vault logins; see [usage guide](USAGE.md#offline-risk-checks) |
| `wispkey doctor` | Secret-safe diagnostics (version, permissions, session, proxy, policy, audit, MCP, substitution) |
| `wispkey operation http` | Request a named owner-loopback HTTP operation through the paired proxy |
| `wispkey operation identity/check/helper-check/authorize/execute/status/cancel/reconcile/audit` | Owner-approved one-use SSH, Kubernetes Secret and PostgreSQL operations (see [usage guide](USAGE.md#worker-instances-and-scoped-operations)) |
| `wispkey integrate <client> [--print] [--path FILE]` | Generate or write MCP client config (`cursor`, `codex`, `claude-code`, `generic-mcp`) |
| `wispkey log [--last N] [--credential C] [--since DATE]` | Audit log |
| `wispkey audit export [--since TS] [--until TS] [--credential C] [--encoding jsonl|json] [-o FILE]` | Export matching audit events |
| `wispkey audit tail [--follow] [--credential C]` | Stream newest audit events with a forward cursor when following |
| `wispkey policy list/init/check` | List, initialize, or validate access policies |
| `wispkey partition create/list/delete/assign/export/import` | Partition management |
| `wispkey project create/list/delete/use/current/export/import` | Project management and encrypted project bundles |
| `wispkey credential export/import` | Encrypted single-credential sharing bundles |
| `wispkey backup create/inspect/verify/restore` | Encrypted full-vault backup, inspection, verification, and atomic restore |
| `wispkey instance enroll/list/show/scope/bootstrap/join/revoke/requests/approve/deny` | Manage instance identities, bootstrap self-enrollment, scopes, and access requests |
| `wispkey instance rotate-secret <name> [--if-older-than AGE] [--grace AGE]` | Due-aware instance-secret rotation for protected automation |
| `wispkey cloud status/login/logout` | Public OAuth + S256 PKCE; see [usage guide](USAGE.md#cloud-sign-in-and-encrypted-sync) |
| `wispkey cloud push/pull/sync` | [Pair vaults](USAGE.md#cloud-sign-in-and-encrypted-sync) with a named push and pull using a separate bundle passphrase. Sync checks revisions and retries pending uploads in the active project. |
| `wispkey cloud resolve/recover` | Explicit conflict choice with encrypted recovery copies, and atomic local recovery |
| `wispkey cloud relay upload --project P --credential C --url URL --content-type T --file PATH|- [--method post|put|patch] [--select PTR]` | One owner-approved upload of at most 32 MiB; the owner reviews destination, method, type, size and SHA-256 |
| `wispkey cloud relay reports on\|off\|status [--create-projects]` | Opt-in machine reports for the current account; see [usage guide](USAGE.md#paired-remote-requests) |
| `wispkey mcp serve [--relay]` | Start owner-local MCP over stdio. Use `--relay` on a paired Cloud requester. |

## Credential Types

| Type | `--type` value | Use case |
|------|---------------|----------|
| Bearer Token | `bearer_token` | `Authorization: Bearer <value>` |
| API Key | `api_key` | Generic secret value |
| Basic Auth | `basic_auth` | `user:pass` format |
| Custom Header | `custom_header` | Requires `--header-name` |
| Query Param | `query_param` | Requires `--param-name` |
| Website Login | `website_login` | Generated via `login generate` or entered by owner via `login add-existing`; username+password encrypted together |

WispKey stores arbitrary encrypted secret values, not only API keys. Use `api_key` as the generic opaque type for passwords, database URLs, SSH/private-key files via `--value-file`, webhook secrets, OAuth tokens, service-account JSON, and other secret material. The credential type controls proxy injection behavior, not what can be stored.

The proxy scans and replaces wisp tokens in three locations: **headers**, **request body** (text/json/form only), and **URL query parameters**. In reverse-proxy mode, this includes wisp tokens in the `X-Target-Url` query string.

Agent-scoped policies fail closed when the requester's agent identity is unavailable. Instance-authenticated proxy requests use the stable `instance:<UUID>` principal for agent-scoped policies. Unauthenticated local requests still fail closed for agent-scoped policies; caller-supplied labels never establish identity. Cross-node operations additionally require a fresh owner-issued one-use grant.

## Encrypted Export Bundles

Partition, project, and single-credential exports are passphrase-protected encrypted bundles:
```bash
wispkey project export "client-alpha" --output client-alpha.wkbundle
wispkey partition export "infrastructure" --output infrastructure.wkbundle
wispkey credential export "openai-key" --output openai-key.wkcred
```

Bundle passphrases are separate from the vault master password. `WISPKEY_PASSWORD` unlocks the vault only; it is not used for bundle export/import. For non-interactive bundle operations, set `WISPKEY_BUNDLE_PASSPHRASE` or use `--bundle-passphrase-file`:
```bash
export WISPKEY_BUNDLE_PASSPHRASE='a-long-export-passphrase'
wispkey project import client-alpha.wkbundle

wispkey credential import openai-key.wkcred \
  --bundle-passphrase-file ~/.wispkey/openai-key.bundle-passphrase
```

New exports require a 12+ character bundle passphrase. Share the encrypted bundle and passphrase through different channels.

## Vault Backup

Full-vault backups are a different format from sharing bundles. They include credentials, projects, partitions, policies, audits, instances, scopes, access requests, bootstrap metadata, and cloud sidecars. Credential blobs stay encrypted with the original master key.

```bash
wispkey backup create --output vault.wkbackup
wispkey backup inspect vault.wkbackup
wispkey backup verify vault.wkbackup
wispkey backup restore vault.wkbackup --dry-run
wispkey backup restore vault.wkbackup --target /tmp/wispkey-restore-test
```

Use `WISPKEY_BUNDLE_PASSPHRASE` or `--bundle-passphrase-file`. After restore, unlock with the original master password. Instance secrets cannot be restored; restored instances are marked `needs_reenrollment`. See [usage guide](USAGE.md#vault-and-recovery).

## MCP Tools (for IDE agents)

Configure local tools on the vault owner device. Keep `command` as `wispkey` so clients use the installed binary from `PATH`. Use the owner's unlocked session. Never give an MCP client the vault password.
```json
{
  "mcpServers": {
    "wispkey": {
      "command": "wispkey",
      "args": ["mcp", "serve"]
    }
  }
}
```

For locked-vault MCP use, pass env sideloads instead of the master password. In Codex, use `env_vars` to forward a variable from the Codex process environment:
```toml
[mcp_servers.wispkey]
command = "wispkey"
args = ["mcp", "serve"]
env_vars = ["WISPKEY_SIDELOAD_OPENAI"]
```

`WISPKEY_SIDELOAD_<SLUG>` values are exposed to agents only as deterministic `wk_env_<slug>` tokens. The raw env value must never be printed or logged.

For JSON MCP configs that do not support `env_vars`, set the sideload variable in the client process environment or in the server `env` block. Treat `env` blocks as plaintext client config and prefer process environment forwarding or an OS credential manager when available.

Do not add legacy aliases for replaced config surfaces. If a name changes, document the migration to the current name and remove the old path. `WISPKEY_FALLBACK_<SLUG>` is not supported; use `WISPKEY_SIDELOAD_<SLUG>`.

Available tools:
- **`wispkey_list`** -- List credentials (filter by `tag`, `project`; defaults to active project, `"*"` for all)
- **`wispkey_get_token`** -- Get wisp token for a credential by `name`
- **`wispkey_proxy_status`** -- Check vault/session/proxy state
- **`wispkey_project_list`** -- List all projects with partition counts and active indicator
- **`wispkey_set`** -- Create or update a credential (`name`, `value` required; `type`, `description`, `hosts`, `tags`, `project`, `header_name`, `param_name` optional). Refuses to overwrite unless `overwrite: true`. On update, the wisp token is preserved. Refuses `website_login`; use `wispkey_generate_login`.
- **`wispkey_signup_profile_list`** -- List profile IDs, revisions, labels and scope only; explicit `project` and `partition` required.
- **`wispkey_generate_login`** -- Generate a unique website login (`name` and `url` required). Accepts either legacy `username` or an explicit `profile` ID with `profile_revision`, `project`, and `partition`. Returns metadata only—never identity or password.
- **`wispkey_request_browser_fill`** -- Queue a five-minute one-use request (`name`, `origin`, `requester`, `reason`; optional `project`). Returns only a request ID. Requires human approval in a separate browser profile and Windows Hello or macOS Touch ID; see `extensions/browser-extension/browser-handoff.md`.
- **`wispkey_browser_fill_status`** -- Read request status by `request_id`; metadata only. Completed means fields were filled, not submitted.
- **`wispkey_delete`** -- Delete a credential by `name` (optional `project` scope)
- **`wispkey_issue_cert`** -- Issue an X.509 leaf certificate with a CA private key held in the vault (`ca_credential` required). Generates an `ec-p256` keypair by default or signs a PEM `csr`. Returns the leaf certificate and, when generated, the leaf private key. The CA private key never leaves the vault. Optional: `common_name`, `san`, `validity_days` (default 365, max 3650), `key_type` (`ec-p256`, `ec-p384`, `rsa-2048`, `rsa-4096`), `ca_cert` when the credential is key-only, `project`.

On a paired Cloud requester, use `wispkey mcp serve --relay`. A local vault lock applies only to that vault. Check requester sign-in or saved headless enrollment with `wispkey cloud relay status`. Confirm project pairing and the exact capability with the owner. Ask for approval in the owner tray when the request requires it.

- **`wispkey_relay_list`** lists the paired project’s HTTPS credential names and named operations. Omit `project` for headless enrollment. Each delivery still requires live authorization.
- **`wispkey_relay_http_request`** accepts `project`, `credential`, `method` (`GET` or `HEAD`), and a canonical HTTPS `url`. It returns a request ID, outcome, and HTTP status only.
- **`wispkey_relay_operation_request`** accepts `project`, `credential`, and an owner-cataloged `operation`. Use `action: "http"` for a named loopback request. Check for a running relay proxy with `wispkey proxy status`. Each request requires one owner approval and returns a request ID and outcome only.
- **`wispkey_relay_status`** takes no arguments. It returns the saved requester state, enrolled project, owner availability and relay proxy state.
- **`wispkey_relay_api_request`** accepts `credential`, `method` (`GET`, `POST`, `PUT`, `PATCH` or `DELETE`), `url`, and optional `project`, `json` and `select`. It matches `wispkey cloud relay api`.
- **`wispkey_relay_upload_request`** accepts `credential`, `method` (`POST`, `PUT` or `PATCH`), `url`, `content_type`, one of `body_text` or `body_base64`, and optional `project` and `select`. The body limit is 64 KiB. It accepts no file paths.

API calls and uploads need a running relay proxy and one owner approval each. Omit `project` for headless enrollment. A different project returns `project_not_enrolled`. Never put secret values in the arguments. The tools return a request ID, outcome, HTTP status and an optional selected boolean, integer or UUID. If denied, stop.

For native Jenkins console reads, use an approved owner-side route unless a scoped response-body capability is available. See [paired remote requests](USAGE.md#paired-remote-requests).

## HTTPS Proxy (Reverse Proxy Mode)

CONNECT tunneling is blind and cannot swap `wk_*` tokens inside TLS. For HTTPS token substitution, send the request to WispKey's reverse proxy mode with the `X-Target-Url` header:
```bash
curl http://localhost:7700 \
  -H "X-Target-Url: https://api.openai.com/v1/chat/completions" \
  -H "Authorization: Bearer wk_openai_prod_a7x9m2k4" \
  -d '{"model": "gpt-4", "messages": [...]}'
```

The proxy terminates TLS upstream, swaps wisp tokens, and forwards. The agent never sees the real credential.

Management API tokens are compared in constant time.

## Proxy Management API

When the proxy is running (`wispkey serve`):

Inventory routes default to 50 rows. Pass `limit` (1–1000) and `offset` to page through results.

| Endpoint | Returns |
|----------|---------|
| `GET /api/status` | Vault info, credential count, session state |
| `GET /api/version` | Authenticated running proxy name, package version, and PID; available while locked |
| `GET /api/credentials` | Credential page with tokens (no plaintext values); honors `?project=` |
| `GET /api/credentials/{name}` | Single credential by name; honors `?project=` |
| `DELETE /api/credentials/{name}` | Delete credential by name; honors `?project=` |
| `GET /api/partitions` | Partition page with credential counts |
| `DELETE /api/partitions/{name}` | Delete partition by name; honors `?project=` |
| `GET /api/projects` | Project page with partition counts and active flag |
| `GET /api/projects/{name}` | Single project details |
| `POST /api/instances/join` | Redeem a bootstrap token for first-contact instance self-enrollment |

## Key Paths

| Path | Purpose |
|------|---------|
| `~/.wispkey/vault.db` | Encrypted credential database (owner-only permissions on Unix) |
| `~/.wispkey/session` | Session key (30 min TTL; owner-only permissions on Unix, restricted ACL on Windows) |
| `~/.wispkey/session-protector` | Optional machine-bound remembered unlock (used when the OS credential store is unavailable) |
| `~/.wispkey/proxy.pid` | Proxy PID (written on `serve`) |
| `~/.wispkey/proxy.json` | Proxy discovery file with management token (owner-only permissions/ACL) |
| `~/.wispkey/active_project` | Persistent active project (set by `project use`) |
| `.env.wispkey` | Generated import output with wisp tokens (owner-only permissions on Unix) |
| `.env*` attached with `wispkey env attach` | Existing environment file with selected values replaced by tokens (owner-only permissions/ACL) |
| `WISPKEY_VAULT_PATH` | Override vault directory |
| `WISPKEY_PROJECT` | Override active project per-terminal |
| `WISPKEY_SESSION_TIMEOUT` | Unlocked session lifetime in minutes (default 30; `0` means no expiry) |
| `WISPKEY_PROTECTOR` | Session protector backend: `auto` (default), `os`, or `file` |
| `WISPKEY_PROTECTOR_TIMEOUT` | Remembered-protector lifetime in minutes (default 480; `0` means until `lock --forget`) |
| `WISPKEY_BUNDLE_PASSPHRASE` | Non-interactive passphrase for encrypted bundle export/import and vault backup |
| `WISPKEY_SIDELOAD_<SLUG>` | Env-sideload credential value for MCP/proxy use; never print the value |

## Conventions

- Credential names: lowercase, hyphen-separated (e.g. `cloudflare-api-token`)
- Tags: comma-separated on `--tags` (e.g. `--tags "cloudflare,production"`)
- Hosts: comma-separated globs on `--hosts` (e.g. `--hosts "api.cloudflare.com,*.workers.dev"`)
- Partitions: environments or other logical groups inside a project (e.g. `production`, `infrastructure`, `ci-cd`)
- Projects: team/project isolation (e.g. `client-alpha`, `internal-tools`)
- Values starting with `-`: use `--value='-1abc...'` (equals syntax), though `--value-file` is preferred for secret material

## Release setup

Read the [desktop release checks](CONTRIBUTING.md#desktop-releases-from-publish) before changing CI or promotion. Verify the release writer and the checks on the exact source commit before promotion.

## Cursor Cloud specific instructions

Workspace crate with an optional `wispkey-tray` GUI member. Default `cargo test` / `cargo clippy` build the CLI only (`default-members = ["."]`). SQLite is bundled via `rusqlite`. Standard dev commands live in `CONTRIBUTING.md` (`cargo build`, `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`) with Linux checks in [InstaBox CI](.github/workflows/instabox.yml) and [native Windows and macOS checks](.github/workflows/ci.yml).

- Toolchain: the base image's default Rust is too old to compile this crate (`edition = "2024"` needs Rust ≥ 1.85; the project targets 1.94+). The startup update script installs and defaults the `stable` toolchain (currently 1.98) with `clippy`/`rustfmt`, so just use `cargo`/`clippy`/`fmt` normally. If a session ever lands on old Rust, run `rustup default stable`.
- `cargo test` compiles and boots real loopback TCP proxies; the full suite takes ~2-3 min. This is expected, not a hang.
- For unattended WispKey tests, set `WISPKEY_VAULT_PATH` to a fresh, private scratch directory and use only synthetic credentials and a disposable `WISPKEY_PASSWORD`. Never use an owner's vault or password.
- `wispkey serve` is a long-running foreground process — run it in a tmux session (or `serve --daemon`). Forward-proxy (`HTTP_PROXY`) token swapping only works for plain HTTP; HTTPS requires reverse-proxy mode via the `X-Target-Url` header (see "HTTPS Proxy" above).
- `wispkey tray --ipc-only` is a long-running owner IPC server. The optional GUI crate needs extra system libraries (`libgtk-3-dev`, `libwebkit2gtk-4.1-dev`, `libayatana-appindicator3-dev` on Debian/Ubuntu); see [usage guide](USAGE.md#desktop-and-browser-handoff).

## Auth registry foundation

Use `wispkey auth register/list/revoke` and `auth bundle set/list/resolve` for opt-in lifecycle-managed credential references. The registry inventory never returns secret values or wisp tokens; explicit bundle resolution returns opaque capabilities. Read [usage guide](USAGE.md#policy-and-lifecycle) before changing policy or transfer code. All use paths must honor registered expiry/revocation and delegated local deadlines; only encrypted recovery helpers may bypass eligibility. Keep ciphertext markers, portable auth identities and policy data together atomically. This is not OAuth refresh, browser-session capture, or cloud execution.

## Experimental browser receiver

The default-off `experimental-browser-receiver` feature provides a local metadata bridge only. See `extensions/browser-extension/browser-receiver.md`. No shipping transport, enrollment or CLI activation exists; never implement authentication by parsing caller-supplied identity or a verification boolean. Receiver requests still require the existing native owner approval. Schema16 prevents older clients ignoring the new release guard.

## Legacy fallback audit remediation

Use `wispkey audit remediate-fallback --input PATH --output PATH` only on an offline
snapshot. It creates a new owner-only sanitized copy and preserves the source;
never describe it as erasure or revocation. See [usage guide](USAGE.md#policy-and-lifecycle) for
platform limits, strict permissions, and separate operator retention/rotation steps.
