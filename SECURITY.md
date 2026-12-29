# WispKey Security Model

WispKey is a credential firewall for AI agents. Its main boundary is between a prompt-injectable agent process and plaintext credentials. Agents receive opaque `wk_*` tokens; WispKey substitutes approved tokens for real credentials at the proxy boundary and keeps plaintext secrets out of normal agent-visible CLI and MCP outputs.

## Report a vulnerability

Email [security@rankupgames.com](mailto:security@rankupgames.com) with the affected version and sanitized evidence. Keep credential material and vulnerability details out of public issues.

## Defended Cases

- Prompt-injected or compromised agents reading plaintext credentials through normal WispKey CLI or MCP surfaces. `wispkey_get_token` returns wisp tokens, not raw values.
- Agents accidentally or intentionally sending vault-backed credentials before the proxy boundary. The proxy replaces valid wisp tokens in headers, supported text bodies, and URL query parameters.
- Credential use outside configured boundaries when host restrictions or TOML policies are configured. Policies can restrict hosts, paths, methods, time windows, and rate limits.
- Untrusted VM or worker instances using credentials outside their enrolled scope when served over identity-required transports. Instance requests must authenticate with an enrollment secret, scope checks fail closed, and out-of-scope use is denied before forwarding.
- VM fleet first-contact enrollment. Bootstrap tokens are scoped, optional-TTL-limited, optional-use-limited, revocable bearer tokens stored only as Argon2id hashes. The join endpoint is authenticated only by the bootstrap token and returns a per-instance identity.
- Silent privilege escalation by enrolled instances. Out-of-scope use of a noncritical credential that passes lifecycle checks creates a pending access request that requires host approval. Critical credentials require an approved relay path. See [access rings](USAGE.md#policy-and-lifecycle).
- Revocation racing an in-flight instance authentication. WispKey conditionally commits successful Argon2 verification only if the instance is still active, so a concurrent revoke fails the request closed.
- Brittle instance-secret rollout. Due-aware rotation atomically installs a new secret and can retain the previous hash for a bounded grace window. Successful authentication with the new secret clears the previous hash early.
- Silent vault-backed credential use. WispKey writes use and denial events to the SQLite audit log. Env-sideload-only proxy use without an unlocked vault writes fallback JSONL audit events.
- Audit token disclosure. New audit records store only an HMAC-SHA-256 fingerprint of a wisp token for correlation within each audit sink. The HMAC key stays in vault-only metadata or an owner-only local key file. Audit queries and exports redact token-like values from free-text fields and do not return reusable token capabilities or the fingerprint key.
- Owner-approved plaintext egress. `wispkey exec` records `CredentialExec` audit events when it injects a credential into a child process through stdin, a child-only environment variable, or askpass. `wispkey run` records `CredentialRun` events for manifest-based child environment injection, and `wispkey inject` records `CredentialInject` events for template rendering.
- Shell hook leak detection. The Cursor plugin invokes `wispkey guard shell` through `PATH`; the bounded native guard combines known plaintext-secret and protected-environment-variable checks, returns the existing hook decision JSON, and does not require vault access or a password.
- Accidental env-sideload disclosure. `WISPKEY_SIDELOAD_<SLUG>` values are exposed to agents as deterministic `wk_env_<slug>` tokens; the raw env value is not printed or logged.
- Plaintext `.env` persistence after successful attachment. `wispkey env attach` imports only explicitly selected keys, requires a meaningful host allowlist for new credentials, and atomically replaces those values in the existing file with owner-only `wk_*` tokens while preserving unselected settings.
- Timing disclosure of proxy management tokens through direct string comparison. Management API tokens are compared in constant time.
- CA private keys used for `wispkey_issue_cert`. The MCP tool decrypts the CA material in-process, signs a generated keypair or CSR, and returns only the leaf certificate and (when generated) the leaf private key. Env-sideload values cannot be used as CA material.
- Agent-visible website-login generation. `wispkey login generate` and `wispkey_generate_login` create a unique password with the OS CSPRNG, store username and password together in encrypted credential material, and return only non-secret metadata. CLI `add` and MCP `wispkey_set` cannot create `website_login` credentials.

## Explicit Limits

- HTTPS CONNECT is a blind TCP tunnel. WispKey cannot substitute tokens inside CONNECT traffic. Use reverse proxy mode with `X-Target-Url` when HTTPS requests need token substitution.
- Default loopback TCP clients are trusted by design for backward compatibility. Explicit non-loopback TCP listeners require instance identity by default; `--no-require-identity` is an intentional override that prints a warning.
- Instance identities are bearer credentials. Protect `x-wispkey-instance-id` and `x-wispkey-instance-secret` in the VM environment or metadata channel. Rotate with `wispkey instance rotate-secret`; treat its one-time output like enrollment output.
- A compromised instance can use credentials that are already in its scope. Scope limits reduce blast radius; they do not make an in-scope credential safe after the instance is compromised.
- Transport security for untrusted instances depends on the channel. Bind UDS listeners to host-only socket paths, keep socket permissions tight, and use vsock only for the intended host/guest boundary. Instance authentication does not encrypt TCP; use an SSH tunnel or another authenticated encrypted host-only channel for cross-machine access. Do not expose identity-required listeners on networks where the instance secret can be intercepted.
- WispKey instance secrets and vault encryption use high-entropy symmetric material, but that does not make a classical SSH key exchange post-quantum. Cross-machine tunnels must negotiate a hybrid post-quantum key exchange such as ML-KEM/X25519 or NTRU Prime/X25519 when store-now-decrypt-later protection is required.
- WispKey does not defend against a same-OS-user local process that can read all local WispKey files, read the device seed, reconstruct machine inputs, call local OS APIs available to that user, attach a debugger, or inspect process memory.
- Root, Administrator, kernel-level compromise, malware with equivalent local privileges, or a malicious WispKey binary are out of scope.
- Body substitution is limited to text-like content types such as JSON, text, form-urlencoded, and XML. Binary or opaque body rewriting is intentionally not supported.
- The [local browser handoff preview](extensions/browser-extension/browser-handoff.md) uses a separate human-controlled browser profile, exact HTTPS origin checks, short-lived one-use requests, and per-fill Windows Hello or macOS biometric-only LocalAuthentication verification. MCP and owner IPC never return the login payload; the dedicated native host sends it through the browser's private native-messaging pipe after approval. macOS uses a fresh LAContext, zero unlock reuse and no password/button fallback; unavailable biometrics refuse fills. Linux has no approval backend and refuses fills. The destination page necessarily sees the password. A separate profile is not isolation from code running as the same OS owner, and the existing owner plaintext-egress tools still apply. Generated logins are saved before filling so a failed signup cannot strand an unknown password. Review dates never auto-delete credentials.
- Secrets are no longer protected by WispKey after they are intentionally sent upstream. The upstream service, SDKs, logs, and process memory are outside WispKey's boundary.
- `wispkey doctor` verifies owner-only file metadata on Unix. On platforms without metadata inspection support, including the current Windows path, the vault-permissions check is skipped rather than claiming verification; file writes still use the platform protection path available to WispKey.
- `wispkey exec`, `wispkey run`, and `wispkey inject` are deliberate plaintext-egress paths for owner-run non-HTTP tools, similar in trust level to `op run` or `aws-vault exec`. A compromised owner shell can still run these commands or use the child process or rendered file to misuse the credential.
- `wispkey_issue_cert` returns a newly generated leaf private key only to its caller. Prefer a CSR if the key must stay on another device. Core binds each leaf to a device-local owner ID, project and partition IDs, and the CA credential ID and revision. The inventory records the SHA-256 digest of the signed DER, serial, times, request ID and issuance mode. A vault-key seal authenticates the record.
- The Core certificate module owns the inventory schema and identity checks. Issuance, its audit event and the record commit together. Release and `certificate check` require the same owner and current issuer. Core checks the signed UTC validity window at issuance and at every use, including after an audit wait. It never caches an allow result. Relying services still need their own chain validation, time and revocation checks and proof of private key possession.
- Core owns the device-local revocation log and its schema 22 head. Every local use checks both in the owner transaction. Failure to read a complete, consistent history denies use. The control cannot recall a private key or detect a rollback of the entire device. External relying services enforce their own revocation policy.
- Owner CLI rotation accepts a signed request for a different key and the same signed profile. It checks ownership, issuer, validity and revocation in the same transaction that replaces the old leaf. It cannot update the external service or recall the old key.
- Plaintext secrets stored in external client configuration, shell startup files, or MCP `env` blocks are outside the vault. Prefer process environment forwarding or an OS credential manager when available.
- The shell guard is a best-effort pattern detector, not a shell parser or general command sandbox. It cannot detect every secret, shell transformation, indirect disclosure, or process behavior. Invalid, empty, oversized, or unrecognized hook input fails closed, and `wispkey` must be available on the plugin process `PATH`.
- Wisp tokens are capabilities, not harmless identifiers. Without a credential host allowlist or a restrictive policy, a prompt-injected agent can direct a substitution-capable request to an unintended host and cause WispKey to send the plaintext credential there. `env attach` cannot infer host allowlists, so new credentials require `--hosts` with a meaningful hostname or bounded glob. Existing matching credentials must already have a meaningful stored allowlist; empty or wildcard-only scopes such as `*` are rejected, and attachment never broadens existing restrictions.
- A `wk_*` value in `.env` is an opaque placeholder, not automatic plaintext environment injection. It works only when the consuming request passes through a substitution-capable WispKey path. HTTPS CONNECT is blind, and database URLs, ports, paths, and other non-HTTP values should use `run`, `exec`, or `inject` instead of `env attach`.
- `.env` replacement and vault insertion are not one cross-resource transaction. Host and credential conflicts are preflighted before project, partition, credential, or file changes and do not rewrite the file, but a final filesystem failure can leave newly imported credentials in the vault while the original `.env` remains unchanged. Fix the filesystem error and re-run attachment; matching stored values are idempotently reused.
- Fallback JSONL audit files created by releases before token fingerprinting can contain reusable `wk_*` values. Keep those owner-only files private and remove or archive them through a protected channel after upgrading.

## Session Boundary

The default unlocked session file is machine-bound and encrypted. WispKey derives a local wrapping key from an owner-only device seed, machine identity inputs, and the OS username, then encrypts the session payload.

This prevents a simple read of `~/.wispkey/session` from recovering the vault key. It is not a same-user security boundary. A same-user process with broad local file access or memory inspection can still recover or use unlocked credentials.

`wispkey unlock --remember` stores the derived vault key (never the master password) in the platform credential store when available: macOS Keychain or Windows Credential Manager. Linux and other hosts fall back to a machine-bound `session-protector` file with its own timeout so WispKey stays free of D-Bus/libsecret build dependencies. `wispkey lock` revokes the short-lived session; `wispkey lock --forget` also deletes the protector. Headless callers should use `--password-file` rather than a CLI password argument. See [Headless unlock and recovery](USAGE.md#vault-and-recovery) for recovery and the Boring Computer smoke-test sequence.

On macOS, status checks query only the presence of the login Keychain item. They cannot verify its expiry. WispKey disables interactive Keychain access for the remembered protector. The separate **Unlock with Touch ID** action requires a fresh biometric check. A Secure Enclave key restricted to the current fingerprints protects the derived vault key in the owner-only `touch-id` file. WispKey excludes this file from vault exports. Changing the vault password, disabling Touch ID or running `wispkey lock --forget` removes the enrollment. A successful scan starts the same 24-hour session as a tray password unlock. Enabling Touch ID does not revoke an existing headless protector. When Touch ID is on, the tray also uses it to approve critical relay requests. The owner process shows the prompt and binds one scan to one exact request. A cancelled scan, vault lock or request change stops the approval. The approval passphrase stays available.

`WISPKEY_SESSION_PLAINTEXT=1` writes the legacy plaintext session format for explicit debugging or rollback. It is not the default and is reported as plaintext protection in `wispkey --format json status`.

## Owner IPC And Tray Boundary

The optional tray is a desktop extension of the CLI, not a second credential store. `wispkey tray` serves an owner-only local endpoint; `wispkey-tray` talks to that endpoint from a native webview. There is no unauthenticated localhost HTTP form.

On Unix the endpoint is `owner.sock` under the vault directory, mode `0600`, with same-UID `SO_PEERCRED` checks. On Windows it is a per-user named pipe. The `owner.json` discovery file stores pid, protocol version, and endpoint only.

Secrets in IPC requests are resolved in-process and never returned in responses, written to tracing logs, put on argv, or shown in notifications. Known secret JSON fields are redacted before log formatting. List and add responses include names, types, tags, hosts, and project/partition metadata only.

Compound OVH API saves insert three `api_key` credentials in one transaction. Any empty field, duplicate name, or insert failure rolls back all three. A locked vault, unauthorized peer, missing endpoint, or malformed request fails closed. `wispkey lock` clears the session file and the in-memory master key.

Closing a tray dialog must not stop the background process. Quit or the `shutdown` IPC method stops it. Start-at-login writes a user autostart desktop file on Linux; it does not change permissions on `~/.config/autostart`. On macOS it writes `com.rankupgames.wispkey.tray.plist` in the user's `~/Library/LaunchAgents`, with no secrets and only for the default vault. WispKey refuses to change a file there that it did not write, that another user owns, or that others can write.

The tray does not add a same-OS-user security boundary. A process running as the vault owner can still attach to the socket, inspect memory, or read local files.

## Exec, Run, And Inject Boundary

`wispkey exec` exists for non-HTTP consumers that cannot use the token-substituting proxy. It requires an unlocked vault session, resolves the credential inside the WispKey process, and injects the value only into the child through selected channels:

- `--stdin` writes one secret line to child stdin and closes it.
- `--env <VAR>` sets `VAR=<secret>` only on the child `Command`.
- `--askpass` configures `SUDO_ASKPASS`, `SSH_ASKPASS`, and `GIT_ASKPASS` to an internal helper. `SSH_ASKPASS_REQUIRE=force` is set for SSH askpass flows, and sudo commands should use `sudo -A`.

The askpass channel uses a per-exec owner-only handoff capability file. `exec --askpass` writes a small handoff under WispKey's private vault directory and passes the path to the spawned child as `WISPKEY_ASKPASS_HANDOFF`. The hidden helper reads and consumes that handoff, resolves only the named credential for that launch, and refuses to run without a valid handoff. The removed `WISPKEY_ASKPASS_CRED` environment path is not supported, so `wispkey askpass` is no longer a standalone plaintext oracle.

The plaintext value must not transit child argv, parent environment variables other than child-only askpass handoff metadata, WispKey stdout/stderr, tracing logs, or audit fields. Audit rows store the credential name, child program name only, channel summary, project, and exit status. They do not store the value or full child argument list.

`wispkey run` uses the same unlocked-vault resolution boundary for `[env]` manifest entries. Values of the form `cred:<name>` are resolved in-process and set only through `Command::env` on the child. Plain string manifest values are passed through unchanged. Run audit rows store credential names, the child program name only, project, and exit status.

`wispkey inject` renders `{{ cred:<name> }}` template references in-process. File output uses WispKey's owner-only writer, which is 0600 on Unix and restricted with Windows ACLs where available. `--stdout` is an explicit plaintext disclosure to the caller. Inject audit rows store credential names, the output destination path or `stdout`, and project.

## Agent-Scoped Policies

Instance-authenticated proxy requests use the stable `instance:<UUID>` principal for agent-scoped policy evaluation. The UUID comes from a successfully authenticated enrolled instance, not its mutable display name or caller-supplied requester headers. Missing identity still fails closed for agent-scoped policies on the trusted-local proxy path.

Cross-node operations additionally require a fresh, interactive owner approval and an exact, one-use grant. Instance substitution scopes alone cannot authorize an operation. Operation authentication rejects rotated secrets even during their ordinary proxy grace period, and every release rechecks the current instance, finite session, catalog and credential revision. See the [operation runtime boundary and operating procedure](USAGE.md#worker-instances-and-scoped-operations). Agents sharing the vault owner's OS account remain within that trusted owner boundary.

## Instance Boundary

Multi-instance access adds an authenticated untrusted-client boundary for ephemeral VMs and worker instances. Each instance enrolls on the host with a unique id and one-time secret. The secret is Argon2id-hashed at rest and must be presented on every proxied request with `x-wispkey-instance-id` and `x-wispkey-instance-secret`.

Fleet self-enrollment uses bootstrap tokens for first contact. A host mints a bootstrap token with partition, project, credential, or tag scopes plus optional TTL and use limits. The plaintext bootstrap token is shown once, stored only as an Argon2id hash, and can be revoked. Redemption is atomic/race-safe, so max-use limits are strictly enforced under concurrent joins. `POST /api/instances/join` intentionally does not require a management token or existing instance identity; possession of a valid bootstrap token is the authenticator for that endpoint. On success, WispKey returns a new instance id and one-time instance secret, then future proxy requests must use that per-instance identity.

Unix domain socket, Linux AF_VSOCK, Firecracker UDS-backed vsock, and non-loopback TCP listeners require instance identity by default. Loopback TCP keeps the original no-identity default unless `--require-identity` is set. Missing, invalid, or revoked instance identity returns HTTP 401.

After authentication, WispKey checks instance scope before injecting a vault credential. Scope selectors can match by partition, project, credential name, or exact tag, but credential selectors and approved requests persist and compare the resolved credential ID. A same-named credential in another project does not inherit that authorization. If a noncritical vault token passes lifecycle checks but is out of scope, WispKey returns HTTP 403 with `error: "out_of_scope"`, queues or reuses a pending access request, audits the denial, and does not forward the upstream request. Host approval makes only that credential ID available to the instance on retry. Env-sideload tokens have no persisted credential ID, so identity-authenticated requests cannot use or request approval for them.

Each instance secret is 48 uniformly generated mixed-alphanumeric characters, approximately 286 bits of entropy, and only an Argon2id hash is stored. `instance rotate-secret` supports `--if-older-than` for idempotent periodic jobs and `--grace` for rollout overlap. A request authenticated with the new secret clears the previous hash immediately; otherwise the previous hash expires at the recorded deadline. Revocation and rotation races use conditional active-state/hash updates and fail closed. After a vault restore, instances are marked `needs_reenrollment` because plaintext secrets were never stored; `rotate-secret` mints a new secret and returns the instance to `active`.

## Cloud Ciphertext Boundary

The sync CLI encrypts vault snapshots locally with a separate bundle passphrase.
Cloud receives encrypted bytes and non-secret account/partition/revision metadata;
it does not need the vault master key or bundle passphrase. OAuth bearers and
service authentication keys remain separate credentials and must stay out of
application data, responses and logs.

The private [independent ciphertext proof](https://github.com/rankupgames/wispkey-cloud/pull/23)
runs the real CLI against disposable service handlers and D1/R2, scanning accepted
bodies, application tables/objects, errors and encrypted conflict recovery for
synthetic canaries. It verifies recovered local values by digest. This supports
the compliant client boundary; server framing checks cannot determine whether an
arbitrary caller actually encrypted bytes or placed a secret in visible metadata.
Production Clerk/TLS, infrastructure logs, provider-internal tables and
administrative exports remain outside the proof. They require separate acceptance;
the runtime proof does not establish production readiness or total key custody.

## Vault Backup Boundary

`wispkey backup` writes a versioned, authenticated AES-256-GCM archive (`WKVB`) encrypted with a dedicated backup passphrase, not the vault master password. The archive contains vault tables and selected sidecars. Credential values remain encrypted under the original master key. Inspect, verify, and dry-run output omit plaintext secrets, encrypted blobs, password hashes, instance secret hashes, bootstrap token hashes, wisp tokens, and cloud session tokens.

Session files and remembered protectors are excluded and will not unlock a restored vault on another machine. Instance bearer secrets and bootstrap tokens cannot be restored; workers must receive newly minted secrets. A lost master password or lost backup passphrase is unrecoverable. See [Vault backup and restore](USAGE.md#vault-and-recovery).

## Legacy fallback audit remediation

`wispkey audit remediate-fallback` writes a bounded, owner-only sanitized copy of
an offline legacy JSONL snapshot without modifying its source. It rejects unsafe
file types, links, broad permissions, malformed records, and existing output
paths; unsupported private-file verification fails closed. It removes legacy
token fields and unknown fields and never echoes input diagnostics. Original
files remain sensitive evidence; this is not erasure or capability revocation.
See [operator guidance](USAGE.md#policy-and-lifecycle) for retention and rotation steps.
