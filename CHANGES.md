# Changes

## Unreleased

- Inventory queries default to 50 rows. Use limit and offset for more.
- Finite CLI commands default to 360 seconds and exit 124 on timeout.
  Use --timeout-seconds to change the deadline.
- Preview mutations with --dry-run or dry_run. MCP tools reject unknown
  fields and invalid argument types. Omit unused optional fields.

## 1.0.0

- Approve one agent run from the desktop. Add `--request-approval` to
  `wispkey instance session start` for a session-only runner. Check the bundle,
  project, runner, method, HTTPS origin and expiry. Use Touch ID or the approval
  passphrase. Only the requesting CLI receives the grant. The existing direct
  start command still works without this flag.
- Open **Settings → Vault → Agent runs** to review pending requests, inspect
  active runs or revoke one run. Other runs keep their own grants.
- Verify the Rust dependencies of the CLI and tray with the signed desktop
  inventory, `wispkey-desktop.cyclonedx.json`.
- `wispkey cloud watch` syncs up to ten previously synced partitions in the
  foreground. It stops when you lock the vault, the session expires or the
  account or project changes.
- Cloud sync stays in the selected project. If both copies changed, WispKey
  verifies matching contents before it acknowledges the remote revision.
  You still choose which copy to keep when the contents differ.
- A failed first `cloud pull` still shows an error in status. It no longer
  causes `cloud sync` to upload a local partition with the same name. Pending
  uploads still retry with the original encrypted data after you reopen the vault.
- Machine reports are off by default. In an installed release, run
  `wispkey cloud relay reports on` to send this device's version, platform,
  health checks and basic activity to Cloud. On the owner, add
  `--create-projects` to create assigned Cloud projects locally.
- A paired machine verifies the owner's authorization for a specific update,
  the publisher attestation and the file digest. It does not install the update.
- When the local signing agent cannot use a key, the CLI explains how to use a
  vault SSH key through a named operation with a pinned host key.

## 0.9.0

- On macOS, the installed desktop starts at login by default after you first
  run `wispkey tray` with the default vault. Search for **WispKey** in Spotlight
  to start the tray or show its existing panel under the menu bar icon. Turn off
  **Settings → Startup → Start at login** to keep startup manual.
- `wispkey ssh check` distinguishes a missing `operations.toml` from a catalog
  it cannot read or parse. You can renew a paired requester without a named
  transfer operation. Use a separate private invite and `--renew` for each
  Windows or WSL profile to keep its device key.
- The offline recovery guide explains how to restore an encrypted backup on
  another machine. Keep the backup passphrase and the original master password
  separately. Replacing a backup does not revoke old copies.
- Development builds can send opt-in CLI and tray counts to a local collector.
  Installed releases send no usage counts.

## 0.8.16

- WispKey opens vaults that use schema 19 and upgrades schema 18 on first open.
  Update the CLI and tray together. Version 0.8.15 cannot open the upgraded vault.

- To open your existing vault, install the `wispkey-with-tray` bundle from
  the `desktop-v0.8.16` release. Source builds and desktop artifacts from
  `main` use a separate WispKey Dev vault, proxy port and tray identity.
  They cannot change the installed tray’s login settings.

- Every remote credential use needs a fresh owner decision. This removes
  automatic routine reads and the 24-hour approval option.
- Owners can register named loopback HTTP operations. Upgrade paired
  requesters before adding these operations to their catalog.

- On macOS, **Settings → Startup → Start at login** starts the installed tray
  when you sign in to the Mac. If the vault is locked, the tray shows the unlock
  and starts Touch ID when it is on. The setting is off by default.

- Use `cloud relay dot-offer --client-id` to offer an action to one allowed OAuth client.

- The relay MCP server adds `wispkey_relay_status`, `wispkey_relay_api_request`
  and `wispkey_relay_upload_request`. API calls and uploads use the running relay
  proxy and need one owner approval each. MCP uploads take inline data up to
  64 KiB and never read files.

## 0.8.8

- Paired devices can discover project references through `wispkey_relay_list`.
  The requester saves an encrypted reply and checks it with the owner on each
  lookup. The owner applies current policy and credentials on every delivery.
- Relay tools distinguish a locked owner from an offline owner or expired
  Cloud sign-in. Local status shows the relay login and renewal state.
- Rust features and desktop extensions have separate directories. Local and
  CI checks use disposable vaults and synthetic credentials.

## 0.8.4

- The tray shows the installed version in Settings. When a newer desktop release
  is available, the header update icon downloads and verifies the bundle before
  you choose **Install and restart**.
- Headless devices can enroll in one project through Cloud Relay. The owner
  approves the device in the tray. The requester can enroll without a browser.
- Paired requesters can submit named SSH helper operations through the loopback
  proxy. The owner approves each operation once, and the fixed destination
  process receives the credential on stdin.

## 0.8.2

- Restricted credentials now follow the routine release rules while the vault
  is unlocked. `exec --approve` and the per-command tray approval are removed.
- Critical credentials still require owner approval for each Cloud relay
  request, or an active 24-hour relay approval. See [access rings](USAGE.md#policy-and-lifecycle).
- The tray, icons and logo use the new white, near-black and blue palette.
- Stopping the proxy handles a process that already exited without printing a
  stale PID warning.

## 0.8.1

- Unlock the tray once to allow 24 hours of local command decisions. Each
  restricted credential use still needs a separate approval.
- The tray checks that the running owner service came from the same build.
- Desktop release archives include the CLI and tray for macOS and Windows.

## 0.8.0

### Owner tray and Cloud relay

- Pair a remote installation with one project in the owner tray. On the
  requester, the CLI, MCP and loopback proxy can submit destination-bound HTTPS
  GET and HEAD requests without unlocking a local vault. They return a verified
  HTTP status. The relay requires the matching WispKey Cloud deployment.
- Routine requests from paired devices need no further approval. Restricted
  requests can be approved once or for up to 24 hours. Critical requests
  require the approval passphrase each time.
- Signed owner transfer requires both installations. A vault backup restores
  credentials and omits relay ownership keys. See [recovery limits](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/vault-backup.md#recovery-limits).
- The tray can change the vault master password while keeping the approval and
  bundle passphrases. See [vault password changes](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/master-password-change.md).
- Cloud sync can download the encrypted snapshot while the vault is locked.
  Decrypting and applying the snapshot still requires an unlocked vault.

### Policy reload

- The owner relay reads current policy before each credential use and preserves
  quota history across window changes. Rules with the same name have separate quotas.
- Blank and whitespace-only policy files now deny credential use. Set
  `policy = []` for an explicit empty policy set. See [policy testing](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/policy-testing.md).

### Local access rings

- Added routine, restricted and critical classifications. Schema 17 treats existing
  credentials as restricted; unattended release requires explicit owner
  classification with `wispkey ring <name> --set routine`.
- Nonempty encrypted bundles and Cloud snapshots use version 4. Upgrade peers
  together; older readers reject these restrictions. Overlapping names now reject
  a whole project or partition import instead of being skipped.
- Upgrading changes nonempty partition hashes and can produce a sync conflict.
  Inspect both devices before explicit resolution; see [`docs/cloud-sync.md`](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/cloud-sync.md).
- Owner-local recovery, encrypted export and Cloud push remain available for all
  rings.

### Development environment inheritance across Git worktrees

- Added explicit `env bind` repository/project/development-partition bindings, discovered through registered Git worktrees and local common-directory identity. Independent repositories cannot inherit by remote URL, copied marker or reused checkout path.
- Runtime `run` resolves fresh vault values with partition/lifecycle checks. Nonsecret worktree and CLI overrides follow a bound allowlist; relative SQLite paths remain isolated unless shared storage is explicitly enabled.
- Inside Git, implicit `run` now requires a binding; use `--manifest wispkey.toml` for the previous manual behavior. Production selection, plaintext export and database copying remain explicit separate workflows. See [`docs/worktree-environments.md`](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/worktree-environments.md).

### Protected legacy audit remediation (RUG-10)

- Added `audit remediate-fallback --input PATH --output PATH` for non-destructive,
  protected migration of offline legacy fallback JSONL snapshots.
- Added bounded, fail-closed input validation, private output creation, metadata-only
  reporting, and explicit evidence-retention/capability-rotation guidance.
- Tightened audit readers to reject malformed fingerprint strings, redact timestamp
  capabilities, and avoid echoing secret-bearing JSON parser diagnostics.

### Windows protected fallback audit remediation

- Added Windows support for offline `audit remediate-fallback`: verified private source/parent handles, pinned non-reparse local paths, bounded reading, and owner-only exclusive output creation. Existing ACLs and source contents remain unchanged.
- Added synthetic Windows ACL, junction, hard-link, malformed-input and concurrent rename/creation tests. Unsupported namespaces and filesystems fail closed; see [`docs/audit-remediation.md`](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/audit-remediation.md) for platform limits.

### macOS native browser approval preview

- Added in-process biometric-only LocalAuthentication with a fresh context, zero device-unlock reuse, bounded cancellation and no password/button fallback. Missing, unenrolled or locked-out Touch ID fails closed.
- Added an explicit per-user macOS native-host manifest installer for Chrome, Edge and Firefox; it defaults to a read-only plan and refuses broad IDs, insecure paths and overwrites.
- Bound approval to unchanged request expiry as well as origin, credential revision and existing request metadata. Added cancellation, mutation, audit-redaction and installer regressions plus a reusable native-host suite.
- Actual Touch ID and installed-browser acceptance remain user-assisted gates. See [`docs/macos-browser-approval.md`](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/macos-browser-approval.md).

### Opt-in auth registry and reusable bundles

- Added schema-v14 metadata-only auth inventory with explicit provider expiry, separate local deadlines, exact HTTPS origins and terminal local revocation. Unknown expiry requires a bounded local deadline; legacy unregistered credentials retain their existing behavior.
- Added `auth register/list/revoke` and explicit project/account/alternative bundle selection with pinned portable member references and all-or-nothing resolution.
- Enforced registered policy at proxy, owner process, approved browser, MCP certificate and one-use operation release boundaries. Registered ciphertext fails closed in older readers; imports/sync/backup preserve restrictions atomically.
- Added synthetic expiry, revision, scope, redaction and encrypted recovery coverage. OAuth refresh, browser-session reuse and cloud credential execution are not included; see [`docs/auth-registry.md`](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/auth-registry.md).

### Conservative signup form mapping

- Browser handoff recognizes explicitly declared username/email purposes, including supported section/contact prefixes, and form-associated controls outside the form element.
- Unrelated profile/OTP fields and consent controls stay untouched. Ambiguous identity mappings and unsupported password purposes are refused; two explicit new-password fields still receive the same saved password.
- Changed form targets, purposes, and submission destinations during approval require a fresh request. Added Node and browser-engine fixtures.

### Local diagnostics and owner IPC reliability

- Doctor now reports PATH shadowing with `binary.path` and compares the running proxy's authenticated package version with `proxy.version`. It reports older or unavailable version endpoints as unknown, without executing another installation or restarting services.
- Added authenticated `GET /api/version` diagnostics that remain available while the vault is locked. Checks bound response size and duration, reject redirects, and verify the responding process ID.
- Owner IPC integration tests continuously drain bounded server-log captures so a full stderr pipe cannot stall requests. Regression coverage includes log pressure and concurrent clients; Windows timeout errors identify connection, request-write, and response-read phases without payloads.

### Encrypted full-vault backup

- Added `wispkey backup create/inspect/verify/restore` for a versioned, authenticated AES-256-GCM vault archive (`.wkbackup`, magic `WKVB`). The backup passphrase is separate from the master password.
- Backups record an explicit include/exclude scope covering credentials, projects, partitions, policies, audits, instances, scopes, access requests, bootstrap state, and cloud sidecars. Session, protector, proxy, and owner IPC files are excluded.
- Inspect, verify, and `restore --dry-run` decrypt the archive without printing secret values. Restore validates integrity and schema compatibility before writing, stages files, and commits with rollback of `vault.db` on failure.
- Restore to an empty `--target` path or `--replace` is a full replace. Merge into an existing vault never overwrites; conflicts require `--on-conflict skip` or `--replace`.
- Restored instances are marked `needs_reenrollment` because bearer secrets are never stored. `instance rotate-secret` mints a new secret and returns the instance to `active`. Restored bootstrap tokens are revoked.
- Documented recovery limits for lost passwords, lost device material, corrupt databases, and partial backups in [`docs/vault-backup.md`](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/vault-backup.md).

### Doctor checks and MCP client setup

- Added `wispkey doctor` and `wispkey doctor --format json` for secret-safe diagnostics with stable check IDs and remediation text.
- Doctor verifies binary version, vault permissions, session state, proxy ownership/readiness, policy validity, audit writability, MCP stdio initialization, supported transport, and a synthetic token-substitution probe that uses generated test material rather than a vault credential.
- Added `wispkey integrate cursor|codex|claude-code|generic-mcp [--print] [--path FILE]`. Generated commands use `wispkey` from PATH, contain no secret values, warn before JSON formats that need plaintext `env` blocks, and merge idempotently without dropping unrelated client settings.

### Signed multi-platform releases

- Version tags now build native Linux x64/ARM64, macOS x64/ARM64, and Windows x64 archives that include `LICENSE`, `README.md`, and a `VERSION` file.
- Release assets are checksummed (`SHA256SUMS.txt`), signed with Sigstore, attested with GitHub build provenance, and accompanied by a CycloneDX SBOM.
- Publication is fail-closed through the pre-publication gates and `CARGO_REGISTRY_TOKEN` preflight; external publication remains sequential, with partial-publication recovery documented.
- Documented the Homebrew temporary-tap install flow and `cargo install wispkey --locked` paths, including checksum, signature, and registry-install verification, in [`docs/install.md`](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/install.md).

### Native .env discovery and attachment

- Added `wispkey env list [directory]` to recursively discover attachable `.env*` files without opening them. Global `--format json` output returns absolute paths and explicit traversal warnings for agent automation.
- Added `wispkey env attach <path> --project <project> --key <name>... [--environment <environment>]`. It imports only explicitly selected values, auto-creates the project and environment partition, preserves ordinary settings and comments, and atomically replaces selected plaintext values with `wk_*` tokens in the same file.
- `.env` maps to the `default` environment and `.env.<name>` maps to `<name>`. Credential names receive the environment prefix so identical variable names can coexist across environment partitions despite project-wide credential-name uniqueness.
- Attachment is idempotent for matching stored values and existing tokens. Missing keys, unknown tokens, cross-environment credentials, and value conflicts fail without rewriting the source file.
- Attachment serializes concurrent rewrites with an owner-only sibling lock file, inserts each selected credential batch in one vault transaction, and does not repeat token capabilities in human-readable output.

### Optional secure tray GUI

- Added `wispkey lock` to clear the current session and drop the in-memory master key.
- Added `wispkey tray [--ipc-only]` for authenticated, current-user-only owner IPC (Unix socket with same-UID `SO_PEERCRED`, Windows named pipe).
- Added optional `wispkey-tray` desktop crate with tray-icon plus a Svelte 5 webview for single-credential and atomic OVH API template entry. Closing a dialog does not quit the tray.
- `add_credential` now rejects empty names and values. Compound saves use `add_credentials_atomic` so a duplicate or invalid later row rolls back the whole batch.
- Owner IPC responses and logs never include plaintext secret values or reusable wisp tokens; known secret fields are redacted before tracing.
- Owner IPC uses a single-owner lifecycle lease, validates live discovery before the tray connects, and requires explicit destination confirmation for credential writes. Windows named pipes grant access only to the current user SID and retry transient pipe replacement gaps.
- Default `cargo test` still skips the GUI crate. Documented the tray boundary in [`docs/tray.md`](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/tray.md) and [`docs/security-model.md`](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/security-model.md).

### PKI-aware certificate issuance

- Added the `wispkey_issue_cert` MCP tool so a CA private key can stay in the vault while agents request leaf identities. The tool either generates an EC P-256/P-384 or RSA 2048/4096 keypair or signs a PEM CSR. RSA generation uses rcgen's aws-lc-rs backend so WispKey does not depend on the unfixed `rsa` crate advisory.
- The CA credential must be PEM. A bundled CA certificate is preferred; `ca_cert` supplies the issuer certificate when the credential is key-only. Issuance fails closed unless the certificate is a currently valid CA with certificate-signing key usage when that extension is present, and the requested leaf lifetime cannot extend past the CA expiration.
- Returned material is the leaf certificate PEM and, for generated keys, the leaf private key PEM. The CA private key is never included in the MCP response, audit log, or error text.
- Successful issuance writes a `CertificateIssued` audit event with the CA credential name, leaf CN, SAN/key/validity/serial metadata, and project. Audit rows do not store PEM or key material.
- Leaf certificates are X.509 v3 end-entity certs with Digital Signature plus RSA Key Encipherment or EC Key Agreement, and Extended Key Usage for TLS server and client authentication.

### Website login generation

- Added `wispkey login generate` as the canonical generate-and-store path for unique website logins. Passwords come from the OS CSPRNG with a default policy of at least 128 bits of entropy and are stored with the username in encrypted credential material.
- Added schema v11 `origin`, `lifecycle_state`, and `review_at` columns. Existing credentials migrate to `active` with an empty origin. Review dates never auto-delete; `login list --due` only reports them.
- CLI and MCP (`wispkey_generate_login`) return metadata only. `wispkey add --type website_login` and `wispkey_set` refuse this type so agents cannot supply or retrieve the generated password.
- Lifecycle commands `login archive`, `login restore`, and `login activate` are audited without secret values. Browser fill remains a follow-up slice.

### Safer headless unlock

- Added `wispkey unlock --remember` to store the derived vault key (never the master password) in macOS Keychain or Windows Credential Manager, with a machine-bound `session-protector` file fallback on Linux and when the OS store is unavailable.
- Added `wispkey lock [--forget]`, `--password-file` unlock input, protector/session timeouts, and fail-closed errors for locked, expired, and forgotten sessions.
- Unlock, lock, remember, forget, and session-expiry paths emit audit events without passwords or raw credential values.
- Documented host-side Boring Computer smoke-test authorization and recovery in [`docs/headless-unlock.md`](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/headless-unlock.md).

### Audit capability redaction

- Audit records now store an HMAC-SHA-256 fingerprint for within-sink wisp-token correlation instead of the reusable token. Log, management API, export, and tail JSON use `token_fingerprint` and never return the capability or the fingerprint key.
- Opening an existing vault converts legacy SQLite token fields to keyed fingerprints and redacts token copies from free-text audit fields. Legacy fallback JSONL token fields are omitted when read; existing fallback files created by older releases must still be handled as sensitive local data.

### Cross-machine and Firecracker instance access

- Added `firecracker-vsock:/absolute/base.sock:<port>` listeners for Firecracker's actual guest-to-host transport. WispKey binds Firecracker's required `<base>_<port>` Unix socket while preserving the existing feature-gated `vsock://<cid>:<port>` listener for Linux environments that expose host AF_VSOCK directly.
- Non-loopback TCP listeners now require instance identity by default. The legacy `wispkey serve` loopback listener remains unchanged, and an explicit `--no-require-identity` override on non-loopback TCP prints a warning.
- Added an operating-system-neutral TCP integration test for missing, invalid, scoped, out-of-scope, approved, and revoked instance identities so the flow can run natively on Windows as well as Linux and macOS.
- Documented SSH-tunneled TCP as the encrypted cross-machine path for Windows and other servers; per-instance authentication is not transport encryption.
- Closed a revocation time-of-check/time-of-use race: successful Argon2 verification now updates `last_seen_at` only while the instance is still active, so a revoke that lands during password hashing makes the in-flight authentication fail closed.
- Added due-aware `instance rotate-secret` automation. Rotation atomically replaces the 48-character CSPRNG bearer secret, can skip secrets younger than `--if-older-than`, and keeps the previous secret for a bounded `--grace` window. The first successful use of the new secret retires the previous one early.
- Migrated vaults to schema v9 with secret-rotation timestamps and bounded previous-secret metadata. Secret hashes remain Argon2id-protected; plaintext rotation output is shown only once.
- Migrated vaults to schema v10 so credential selectors and access requests persist the exact credential ID. Unambiguous legacy name-only rows are backfilled; ambiguous same-name rows remain unbound and fail closed.
- Denied env-sideload tokens for identity-authenticated instance requests because sideloads have no persisted credential ID that can be enrolled or approved.
- Documented fail-closed hybrid post-quantum SSH key exchange for cross-machine tunnels. Instance-secret rotation limits exposure time but does not substitute for quantum-resistant transport key exchange.

## 0.4.0 (2026-07-08)

### Secret injection for subprocesses

- Added `wispkey exec --credential <name> [--project <p>] [--stdin] [--env <VAR>] [--askpass] -- <command> [args...]` for audited subprocess secret injection outside the HTTP proxy.
- Added `wispkey run [--manifest <path>] [--project <p>] -- <command> [args...]` for manifest-based multi-secret child environment injection. Manifests use `[env]` entries where `cred:<name>` resolves a credential and plain strings pass through literally.
- Added `wispkey inject -i <infile|-> [-o <outfile>] [--project <p>] [--stdout]` for rendering `{{ cred:<name> }}` template references to owner-only output files, with explicit `--stdout` for caller-visible plaintext.
- Added the hidden internal `wispkey askpass` helper for `SUDO_ASKPASS`, `SSH_ASKPASS`, and `GIT_ASKPASS` flows. `exec --askpass` now creates a per-exec owner-only handoff capability file exposed to the child with `WISPKEY_ASKPASS_HANDOFF`; the helper refuses to run without a valid handoff and is not a standalone plaintext oracle.
- `exec`, `run`, and `inject` resolve credentials within the active or explicit project, fail closed when the vault is locked or a referenced credential is missing, and never interpolate secrets into child argv, parent environment, WispKey stdout/stderr except explicit `inject --stdout`, tracing logs, or audit value fields.
- Added `CredentialExec`, `CredentialRun`, and `CredentialInject` audit events containing credential names, command or output metadata, project, and exit status where applicable, with no plaintext secret values.
- Documented `exec`, `run`, and `inject` usage, security boundaries, and the stdin/stdout limitations for intentional plaintext egress.
- Added integration tests for exec env, stdin, askpass, missing credential, missing channel, run manifest injection, inject rendering, owner-only output files, fail-closed behavior, and audit behavior.

### Instance bootstrap tokens

- Added schema v8 `bootstrap_tokens` storage with Argon2id-hashed bootstrap token material, scope JSON, optional TTL, optional max-use count, use count, and revocation status. The v7-to-v8 migration is additive and preserves existing credential, instance, scope, and access-request rows.
- Added `wispkey instance bootstrap create/list/revoke` for host-minted scoped bootstrap tokens and `wispkey instance join [<bootstrap-token>] [--token-file <path|->] --name <instance-name>` for local self-enrollment tests and host-side automation. Positional bootstrap tokens still work but warn about argv exposure; examples prefer `--token-file -`.
- Added unauthenticated first-contact `POST /api/instances/join` on the proxy management API. The endpoint is authenticated only by the bootstrap token, remains reachable on identity-required listeners, returns a new per-instance id and one-time secret on success, and emits `InstanceJoined` audit events without logging bootstrap tokens or instance secrets.
- Bootstrap redemption is atomic/race-safe, fails closed for invalid, expired, exhausted, and revoked tokens, strictly enforces max-use counts under concurrent joins, and copies the bootstrap token's partition/project/credential/tag selectors onto the new instance.
- Added unit and integration tests for single-use redemption, copied tag scope, expired/revoked failures, additive v7-to-v8 migration, and the Unix-socket join endpoint path that requires sockets.

### Audit export and streaming

- Added `wispkey audit export [--since <ts>] [--until <ts>] [--credential <name>] [--encoding jsonl|json] [-o <file>]` for bulk SIEM egress from the combined vault-backed and sideload-fallback audit sinks.
- Added `wispkey audit tail [--follow] [--credential <name>]` to print newest audit events as JSONL and optionally poll for new events with a forward `(timestamp,id)` cursor that does not skip same-timestamp rows, for piping into tools such as `logger`, Vector, or Fluent Bit.
- Extended audit queries with unbounded range export while preserving the existing `wispkey log --last` behavior.
- Added integration tests for JSONL export, JSON file export, date-range filtering, tail output, and absence of plaintext secret values in audit export output.

### Fixes

- Stored-timestamp parsing now accepts both RFC 3339 and the SQLite space-separated `YYYY-MM-DD HH:MM:SS[.f]` form (assumed UTC). A single row written through raw SQL or `CURRENT_TIMESTAMP` previously made `list`, `mcp` listing, and other reads fail with `Conversion error from type Text at index: 8, premature end of input`; one legacy row can no longer break a whole listing.

## 0.3.0 (2026-07-08)

### Multi-instance access

- Added host-managed instance enrollment for ephemeral VMs and workers with `wispkey instance enroll <name>`, one-time 48-character secrets, Argon2id-hashed instance secrets at rest, and scope selectors for partitions, projects, credentials, and tags.
- Added instance lifecycle and escalation commands: `instance list`, `show`, `scope add`, `scope remove`, `revoke`, `requests`, `approve`, and `deny`.
- Added schema v7 tables for `instances`, `instance_scopes`, and `access_requests`.
- Added repeatable proxy listeners with `wispkey serve --listen <spec>` for TCP, Unix domain sockets, and feature-gated Linux vsock. The default `wispkey serve` loopback TCP behavior remains unchanged.
- Added per-request instance authentication with `x-wispkey-instance-id` and `x-wispkey-instance-secret`. UDS and vsock listeners require identity by default; TCP listeners do not unless `--require-identity` is set.
- Added instance scope enforcement at token injection. Out-of-scope use returns HTTP 403 `out_of_scope`, queues an idempotent pending access request, and requires host approval before retry.
- Added public multi-instance deployment documentation in [`docs/multi-instance-deployment.md`](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/multi-instance-deployment.md) and updated the security model for authenticated, scoped, untrusted instance clients.

## 0.2.0 (2026-07-07)

### Project scoping and proxy hardening

- `src/core/schema.rs` and `src/core/mod.rs`: migrated vault schema to v6 and made credential names unique per project instead of vault-wide. Name-based credential operations now resolve within the active project or the explicit project scope used by the caller.
- `src/main.rs`: `wispkey add --value` now warns on stderr about shell-history and process-list exposure; `--value-file <path>` and `--value-file -` are the preferred non-interactive secret input paths.
- `src/policy/mod.rs`: agent-scoped policies now fail closed when the requester agent identity is unavailable, which is the proxy's current state because it has no trusted agent identity source.
- `src/proxy/mod.rs`: reverse-proxy mode now substitutes wisp tokens in the `X-Target-Url` query string before forwarding upstream.
- `src/proxy/management.rs`: `GET`/`DELETE /api/credentials/{name}` and `DELETE /api/partitions/{name}` honor the `?project=` scope.
- `src/core/schema.rs` and `src/migrate/mod.rs`: `vault.db` and generated `.env.wispkey` files are written with owner-only permissions on Unix.
- `src/proxy/mod.rs`: management token checks use constant-time comparison for both the management-token header and bearer-token form.

### Session hardening follow-up

- `src/core/session.rs` and `src/core/session_store.rs`: replaced the default raw base64 session key file with a private `SessionStore` abstraction and v2 machine-bound encrypted session payloads. Legacy plaintext sessions remain readable for migration and are rewritten as v2 after a successful load.
- `src/cli/status.rs`: reports the configured session-at-rest protection backend as `session_protection` in JSON output and `Protection` in text output.
- `README.md` and ignored local `_docs/*` planning docs: updated the session boundary language to state the new machine-bound behavior and its remaining same-user limitations.

### Audit log surfaces

- `src/audit/mod.rs` and `src/cli/log.rs`: merge vault-backed SQLite audit rows with vault-less `sideload-audit.jsonl` fallback rows, including `--credential`/`--since` filtering, exact-midnight UTC filtering, and JSON `source` markers.
- `tests/env_sideload.rs`: verifies `wispkey --format json log --credential openai` can read a vault-less `SideloadUsed` fallback event without exposing the sideloaded env secret.

### Correctness fixes

- `src/proxy/tokens.rs`: replaced token-by-token global `String::replace` with a single left-to-right replacement pass. The resolver now accepts the longest valid known token prefix inside a broad `wk_*` match, so a real token adjacent to lowercase or underscore text resolves instead of being over-matched.
- `src/proxy/tokens.rs`: preserves explicit env-sideload policy denials when a vault is unlocked instead of collapsing them into a later token-not-found error.
- `src/proxy/mod.rs`: strips `transfer-encoding` when recalculating `content-length` for buffered forwarded requests.
- `src/audit/mod.rs` and `src/secure_files.rs`: added owner-only fallback JSONL audit logging for env-sideload proxy use when no unlocked vault database is available.
- `src/proxy/tokens.rs`: records env-sideload policy denials to the vault audit DB when available, or to the fallback JSONL sink otherwise.
- `src/policy/mod.rs`: prunes expired rate-limit entries across buckets and evicts empty stale buckets during rate-limit evaluation.

### Regression tests

- `tests/proxy.rs`: added coverage for valid tokens followed immediately by lowercase/underscore text.
- `tests/proxy.rs`: added coverage proving inserted secret values are not rescanned and corrupted when they contain another wisp token string.
- `src/proxy/tests.rs`: added coverage that forwarded headers cannot keep both `transfer-encoding` and a recomputed `content-length`.
- `tests/env_sideload.rs`: added coverage that vault-less env sideload proxy use writes an audit row without logging the raw secret.
- `tests/env_sideload.rs`: added coverage that env-sideload policy denials with an unlocked vault return the policy denial rather than a misleading token-not-found error.

### Documentation

- `README.md`: updated the category wording to "credential firewall for AI agents", documented fallback sideload audit behavior, added a concise comparison section, and linked the internal threat model.

### Verification

- `cargo fmt -- --check`
- `cargo test`
- `cargo clippy --all-targets --all-features -- -D warnings -W clippy::suspicious -W clippy::style -W clippy::perf -W clippy::complexity`
- `git diff --check`

## 0.1.0

- Initial local-first WispKey CLI release with encrypted vault storage, wisp tokens, HTTP proxy mode, MCP tools, partitions, policies, audit logging, and encrypted bundle import/export.
