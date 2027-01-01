# WispKey usage

Start with the [README](README.md) and [security model](SECURITY.md). Run `wispkey <command> --help` for the options in your installed build. The detailed guides below are pinned to the source revision that preceded this consolidation.

## Automation limits and previews

| Interface | Preview | Failure guidance |
| --- | --- | --- |
| CLI | `wispkey --dry-run remove example` | One recovery command on stderr |
| MCP | Set `dry_run` to `true` in a supported tool's `arguments` | Read `result.recovery` or `error.data.recovery` |
| Local HTTP API | Append `?dry_run=true` to a supported mutation | Read the `X-WispKey-Recovery` response header |

Put CLI options before the child command separator (`--`). A preview checks argument shape. It does not guarantee a target exists, a session is unlocked or the owner will approve. Backup restore keeps its existing preflight. The local API supports previews for credential and partition deletion, instance join, shutdown, relay submission and operation execution or cancellation. Operation previews check requester access without consuming the grant. Authentication and audit rules still apply. Never send a preview flag to an older server that may ignore it.

Credential lists default to 50 rows. Use `wispkey list --limit 50 --offset 50` for the second page. MCP credential, project, relay and profile lists and HTTP inventory routes accept `limit` (1–1000) and `offset`. Use `next_offset` when present and non-null. For HTTP logs use `last` (default 50, maximum 1000).

Large query results have a 64 KiB budget. Human-readable CLI queries also stop after 200 lines. Narrow the query or request fewer rows if a complete JSON response cannot fit. CLI `--full-output` removes the byte limit and keeps pagination. File exports, child stdout, secret delivery and forwarded traffic retain their original data.

Finite CLI commands default to 360 seconds. Set `--timeout-seconds` to 1–86400. A timeout exits with 124 and allows up to one extra second for cleanup. Servers, watchers and follow mode keep their own lifetimes. Cloud auto runs, device serving and SSH agent serving use their command-specific time limits. MCP tools and local API requests have a separate 360-second deadline. Queued MCP calls use the time left since receipt. A timeout does not roll back a write. Check its outcome before retrying.

Use `python3 ci/verify.py --suite cli --dry-run` to inspect a suite. Each step defaults to 3600 seconds and shows the last 200 lines within 64 KiB. Override with `--timeout-seconds` and `--full-output`.

## Offline risk checks

```bash
wispkey risk scan app.env config.txt   # named files below this directory
wispkey risk scan --staged             # staged version of each changed file
wispkey risk scan --history            # each file version in commit history
```

Named files must be regular UTF-8 files at relative paths. The scan rejects links and parent traversal. Git scans read local objects only. They do not edit the repository, run hooks or fetch missing objects. `--history` covers commits that a ref or worktree `HEAD` can reach. It does not cover commit messages, submodules or unreachable commits. Archives and encoded content are not unpacked.

Each finding has an ID, a pattern name and a line number. It also has the file argument number or commit, and the path. The scan never prints the matching text. A path that contains a match is omitted. The built-in patterns are the same ones the shell guard uses, and the first match per line is reported.

Use `--rules risk.toml` to add detectors or accept a reviewed finding. The file must be below the current directory:

```toml
[[detector]]
id = "private-key"
pattern = '-----BEGIN [A-Z ]*PRIVATE KEY-----'

[[suppress]]
id = "leak:<uuid from the report>"
reason = "Synthetic test fixture"
```

A suppression applies to one pattern at one path and line, and to one commit in a history scan. Findings with a hidden path cannot be suppressed. Custom detectors check the text on each side of an opaque WispKey reference separately. A file finding keeps its ID while its path and line stay the same, so review the suppression again if that line changes.

A file larger than 1 MiB is not evaluated. Raise the limit with `--max-file-mib`, up to 64. `--history` reads the newest 10,000 commits. Change that with `--max-commits`. When this limit excludes older commits, the scan checks the full tree at each selected commit with no selected parent. It compares later commits only with their selected parents. A scan stops at 10,000 findings, 200,000 file versions or 1 GiB of Git content. Reaching a limit makes the result incomplete.

To block a commit with a supported finding, add this to an executable `.git/hooks/pre-commit`:

```sh
#!/bin/sh
exec wispkey risk scan --staged
```

Use `--sarif` for SARIF 2.1.0 output. If a JSON or SARIF report exceeds 64 KiB, the command exits with code 2 and leaves stdout empty. Use `--full-output` when a report consumer needs all results. Scan limits still apply.

If a finding is a real credential, revoke it at the provider first. Removing it from the latest commit does not remove it from history.

Run `wispkey risk vault --project default` in an unlocked owner session. The check flags passed provider and local-use deadlines, eligible website passwords shorter than 12 characters or consisting of one repeated character, and password reuse within the selected project. It omits login fields and comparison tags. Archived or denied logins are unevaluated.

Both commands return JSON by default. Exit 0 means no unsuppressed supported finding, 1 means findings, and 2 means incomplete evaluation. A clean result covers only the checks above. Breach feeds are never queried. Fix the source or update the login, then rerun the same command.

## Vault and recovery

Use `wispkey unlock` for a bounded local session. On a trusted headless host, `wispkey unlock --remember --password-file <path>` can save a machine-bound unlock protector. Use `wispkey lock --forget` to end the session and remove remembered unlock, Touch ID and local approval-passphrase unlock. [Headless unlock and recovery](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/headless-unlock.md)

Use `wispkey replace-value` with the explicit project and partition to replace one credential without changing its identity. Use the tray's master password change to re-encrypt the vault. Verify that you can recover the vault before starting. [Replace a value](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/replace-value.md) · [Change the master password](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/master-password-change.md)

### Local history and trash

Whole-value replacements, login edits and reviewed replacements keep the prior value as an encrypted local revision. In **Credentials**, open an item's history to review dates and actions. **Trash** lists removed items by project. Only the local owner can review, restore or purge. No value, token or field diff is shown.

```sh
wispkey history list --project demo --name build-key
wispkey history trash --project demo
wispkey history restore --project demo --item ITEM --review REVIEW --revision REVISION
wispkey history purge --project demo --item ITEM --review REVIEW --confirm
```

Copy the identifiers from a fresh listing in the same unlock session. A restore records the current value before replacing it. Moving an item or changing its identity, access ring or registered authority can prevent restore. A removed item must first be recovered from its newest trash entry, with the original name free. It gets a new credential ID and token. No instance permissions or execution grants are restored. Revoked and expired provider records stay unusable.

Revisions stay on this device until you purge the item's whole history. Purge keeps a live credential and permanently discards a removed item. Purge local history before deleting its project or partition. Purge does not erase external copies, existing backups or hosted recovery data. It does not revoke a value at its provider.

Schema 20 keeps these revisions outside Cloud sync and sharing bundles. Encrypted vault backups that include credentials also include history and trash. Backups with history use format 4. Restore to a new vault if the two histories differ. Merge rejects different histories, even when skipping conflicts.

### Offline recovery

Run `wispkey backup create --output vault.wkbackup`, then `wispkey backup verify vault.wkbackup`. Keep the encrypted archive and a verified WispKey installer on offline media. Store the backup passphrase and the master password from the backup date separately from each other and from the archive. Both are required. Keep passwords and keys out of printed instructions, PDFs and agent prompts.

On a replacement machine, install WispKey. With an empty default vault directory, run each command only if the previous one succeeded.

```bash
wispkey backup verify vault.wkbackup
wispkey backup restore vault.wkbackup --dry-run
wispkey backup restore vault.wkbackup
wispkey unlock
```

Use the backup passphrase for verification and restore. Use the original master password for unlock. Re-enroll restored instances and recreate relay pairings.

**Old archives cannot be revoked.** Changing the master password does not protect an earlier archive. Create and verify a replacement before retiring old copies. If someone else could open an archive, rotate the affected credentials at their providers and revoke exposed sessions. [Backup and restore](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/vault-backup.md)

## Policy and lifecycle

| Ring | Release paths |
| --- | --- |
| `routine` and `restricted` (default) | Token proxy, credential tools, and local injection while unlocked. Browser fill and one-use operations require their own owner approval. |
| `critical` | Each remote use needs a fresh owner decision, including HTTPS reads. Paired Relay requires [fresh owner confirmation](#desktop-and-browser-handoff). An SSH identity stays in the owner process. The optional [trusted-device flow](#trusted-devices-in-a-local-test) runs a scoped GET on the owner and returns only the HTTP status. |

All release paths apply their scope and policy checks. Unknown rings and unsupported policy versions deny release. Broadening a ring requires a finite session and a fresh vault master password. On macOS, select the current ring in **Credentials**, choose the new ring, and confirm in the native dialog. The CLI prompts at an interactive terminal. Owner recovery and encrypted transfer use separate access rules. [Access rings](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/access-rings.md)

Use `wispkey policy check` to test host, path, method, identity, time, and rate rules. Use `wispkey auth register` for provider expiry and local use deadlines, `auth revoke` for local revocation, and `auth bundle` for scoped alternative credential references. [Policy tests](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/policy-testing.md) · [Auth registry and bundles](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/auth-registry.md)

Use `wispkey audit export` for JSON or JSONL, or `audit tail --follow` for a local stream. For old fallback logs, `audit remediate-fallback` sanitizes an offline snapshot into a new owner-only file. Rotate affected capabilities separately. [Legacy audit remediation](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/audit-remediation.md)

### Device and plugin permissions in the local executor

`experimental-device-access` is a default-off library. Its grants are separate
from [trusted devices in the tray](#trusted-devices-in-a-local-test). It adds no
Cloud route, automatic unlock, plugin registration or background service. The embedding pins
the signed-in account, API resource, issuer, CLI client, trusted owner key,
vault, project, partition, epoch and policy revision. Withdraw the live channel
on any change. A session expires after 30 seconds even if the channel stays open.

On the enrolling device, generate separate signing and recipient keys. Compare
the full request fingerprint on both devices through an independent channel.
Review the device label, requested rights and partition. The owner signs a
challenge and verifies both key proofs. Approval requires the separate owner
approval passphrase. Complete the exchange within five minutes.

| Permission | Owner limit |
| --- | --- |
| Discover | Show capability flags, effective ring, policy revision and deadline |
| Replicate | Wrap only selected active routine records for the recipient |
| Request | Ask to use this credential at its reviewed destination |
| Use | Check one approved HTTPS status operation. Restricted use also needs fresh owner confirmation |

Each permission needs its own signed proof. A separate plugin consent pins its
public key, client and resource and permits only discovery and requests.
Unclassified records stay restricted. This adapter denies replication and use
of critical credentials. Local owner recovery and export keep their own
rules. The proxy, browser, CLI and MCP credential lookups cannot read replicas.

Recipient keys and replicas are sealed inside the local vault, outside ordinary
credentials, sharing and backups. This gives no hardware key guarantee.
Restore, lost keys or master-key replacement require new enrollment. Revoke a
lost device before provisioning a replacement. Withdrawal stops new deliveries
and use at the next live check. It cannot erase previously copied data or keys.
The desktop, live identity adapter and platform custody review remain activation
requirements.

For synthetic verification, run `cargo test --locked --features experimental-device-access --lib core::relay::tests::access`.
The isolated recipient helper runs only as a child of the round-trip test.

### Review tool use locally

Run this on the device that handled the call. Use the same `WISPKEY_VAULT_PATH` as the CLI, MCP server or proxy. The existing private JSONL audit file stores local events with source `local-tools`. Each path contains a surface (`cli`, `mcp`, `relay` or `proxy`), a registered command or route, and a new call UUID. Unknown MCP tools share the label `unknown`. These events exclude arguments, caller IDs, URLs, credentials, headers, returned content and raw errors.

To count calls by tool, step and status, run

```sh
wispkey audit export --encoding jsonl | jq -n '
  [inputs | select(.source == "local-tools")]
  | group_by([(.target_path | split("/")[0:2]), .event_type, .response_status])[]
  | {tool: (.[0].target_path | split("/")[0:2] | join("/")),
     step: .[0].event_type, status: .[0].response_status,
     calls: (unique_by(.target_path) | length)}'
```

For one call, filter the export by its full `target_path`. Each step shares that ID. Count distinct IDs when measuring usage.

| Surface | How to interpret the result |
| --- | --- |
| CLI | `ToolSucceeded` or `ToolFailed` records the command exit and its numeric code when it fits in 16 bits. Child commands also record spawn progress. Audit and log reads record completion after reading. |
| MCP | The tool result and the write to standard output are separate. `ToolReplyWritten` can deliver an error. A successful queue request only means the request was queued. |
| Proxy | `ToolResponseReady` records the HTTP status prepared for the client. Check forwarding, upstream, body read and tunnel events for transport failures. |
| Relay | Check the remote outcome and upstream status independently of the local proxy HTTP status. A released HTTPS request can return a non-2xx status. |

For `wispkey exec`, the last recorded step shows how far a failed call got. Events are best effort, so a missing event does not prove that a step did not happen.

| Last steps after `ToolStarted` | Where the call stopped |
| --- | --- |
| `ToolFailed`, with no `CredentialExecAttempted` | Before launch: session, credential lookup, policy, audit write or a session signal. These share one result. |
| `ToolChildStarting`, then `ToolFailed` | The child program did not start, or a session signal stopped `exec` just before launch. The vault audit has `CredentialExecAttempted` and no `CredentialExec`. |
| `ToolChildStarted`, then `ToolFailed` or `ToolSucceeded` | The child started. The vault audit `CredentialExec` holds the same status: the child exit code, 128 plus the signal number, or 1 when a `--stdin` write did not finish. A started child does not prove that a `--stdin` or askpass secret was read. |

Records are best effort in an existing local directory. Help, parse errors before dispatch and protocol notifications do not start calls. A missing terminal event can indicate an interrupted process, a running service or an unavailable audit sink. Check the destination before retrying. The file grows with use. The audit log is never uploaded by analytics.

### Optional product analytics

Run `wispkey analytics status` to check sharing. It starts off. In a configured distribution build, run `wispkey analytics on` before `init` to include vault creation, or later to count only future use. Run `wispkey analytics off` to remove the random installation ID and stop future reports.

PostHog in the US receives the ID and a fixed event for vault creation or successful credential use. WispKey counts the first successful report per UTC day for a vault-backed proxy response (HTTP 2xx) or a successful `exec` or `run` child with injected credentials. A zero exit code does not prove a child consumed the credential. Askpass is excluded. Reports omit account, command, destination, credential and vault contents. No website ID is sent.

Development builds, custom vault paths, CI and SSH sessions do not send these events. Set `WISPKEY_INTERNAL=1` for internal use or `DO_NOT_TRACK=1` to pause reporting.

### Dot requester

Use a separate project invitation and a fresh Dot profile for each machine. Use a CLI build with both `cloud relay dot-offer` and `cloud relay import` on PATH.

Run these commands from [`Plugin/skills/codex/wispkey`](Plugin/skills/codex/wispkey) with Python 3.10 or later. Transfer the private invite through a trusted provisioning channel. Compare the code on the Mac and approve a regular requester. Never reuse another agent's invitation.

```sh
python scripts/dot.py enroll INVITE_PATH
python scripts/dot.py status
python scripts/dot.py list
python scripts/dot.py --offer check-build http head CREDENTIAL HTTPS_URL
```

The last command waits for one hosted request. The operator sets the action and arguments. Hosted MCP shows the action name, ticket, state, machine name and expiry. The existing encrypted relay carries the actual request to the owner. The ticket ends as `completed`, `denied` when owner policy or the owner refused the request, or `unconfirmed` for any other failure or unknown result. Reconcile an `unconfirmed` action before you repeat it. If the operator closes the command, check status before offering it again. Revoke the enrollment with the original invite on the Mac.

Omit `--client-id` to target the default Dot client. For another client, use `python scripts/dot.py --offer check-build --client-id CLIENT_ID http head CREDENTIAL HTTPS_URL`. The device signs the exact OAuth client ID. Cloud must already allow that ID. If the offer fails, check its state before trying again and keep the same client.

To submit selected keys, run `python scripts/dot.py import ENV_FILE KEY` or put `--offer save-keys` before `import` for a hosted request. Create the `dots` partition on the owner first if required. Review the project and choose `dots` or `default` in the owner tray. Imported keys do not grant HTTP access. For SSH and SFTP run `python scripts/dot.py serve` in the Dot profile first.

### Request a local HTTP operation

Use `wispkey_relay_operation_request` with `action` set to `http` and an owner-defined operation ID. The owner catalog fixes the loopback IP address, port, method and path in an `http-loopback` operation. The requester cannot specify a URL. The owner reviews each request. The proxy skips environment proxies and refuses redirects. Only the outcome and request ID return to the requester.

Use only a trusted service that controls the configured port. Another process that takes the port could receive the credential. Bind the credential to the exact loopback IP. The service can receive bearer, basic or custom-header authentication. GET, HEAD and POST send no body or query. Only a 2xx response counts as success.

Upgrade requesters before exposing loopback operations in their inventory. Older requesters cannot parse those entries.

### Review named SSH and HTTP operations locally

The owner records SSH and loopback HTTP relay steps in the existing vault audit log. Group events by `target_path` (operation ID and request UUID) and read them in time order. To list steps without printing other audit data, run

```sh
wispkey audit export --encoding jsonl | jq -c 'select(.event_type | startswith("RelaySsh") or startswith("RelayHttp")) | {timestamp,target_path,event_type,deny_reason}'
```

HTTP steps use the `RelayHttp` prefix. For SSH, `RelaySshSucceeded` confirms execution. `RelaySshReplyConfirmed` means Cloud acknowledged the result, which can also be a failure. It does not prove the requester read the reply. Check the last step and the fixed reason on `RelaySshFailed` when troubleshooting. If a reply is missing or the outcome is unknown, verify the destination before retrying. Local diagnostic writes are best effort. They include no credential values, command arguments, remote paths or output.

To count distinct requests per step and failure code, add a date range to limit the local export as needed.

```sh
wispkey audit export --encoding jsonl | jq -n '
  [inputs | select(.event_type | startswith("RelaySsh") or startswith("RelayHttp"))]
  | group_by([(.target_path | split("/")[0]), .event_type, .deny_reason])[]
  | {operation: (.[0].target_path | split("/")[0]), step: .[0].event_type,
     reason: .[0].deny_reason, requests: (unique_by(.target_path) | length)}'
```

## Issued certificates

The owner vault assigns each leaf a fingerprint, request ID and owner ID. `wispkey_issue_cert` accepts an optional nonzero `request_id` UUID. Persist it before sending if a retry is possible. A duplicate is rejected without returning a key. Check the inventory after a lost reply. A generated key cannot be retrieved a second time.

```sh
wispkey --format json certificate list --project demo
wispkey certificate check --project demo --partition personal --ca-credential signing-ca --owner-id OWNER_ID < leaf.pem
```

Use the expected owner ID from issuance and one public PEM leaf. The check compares the signed DER fingerprint, serial, scope and live CA revision. A missing owner, moved or replaced CA, unavailable audit or changed registration prevents acceptance. Match the fingerprint with `CertificateIssued`, `CertificateChecked` and `CertificateDenied` events. An inventory entry alone grants no use.

The schema 21 inventory belongs to this owner vault. It survives restarts and master password changes. Sync and backup restore do not transfer certificate authority. A new or restored vault cannot validate the previous owner's leaves. Reissue with the intended owner and reconfigure relying services.

### Validity checks

The issuer backdates the signed start by one minute. The local check uses the signed UTC seconds without another clock allowance. It accepts the exact start and rejects the exact end. An inventory entry or an earlier successful check cannot extend the window. An early or expired leaf produces a `CertificateDenied` event with a fixed reason. Check the owner's UTC clock and the signed dates. Wait until the recorded start or request a replacement after expiry. Do not change the clock to extend validity.

### Revoke a leaf

Use the issuing owner vault, project, owner ID and exact fingerprint from the inventory.

```sh
wispkey certificate revoke --project demo --owner-id OWNER_ID --fingerprint SHA256
```

The local decision changes when the transaction commits. Every subsequent check reads the owner's current revision and authenticated events. A repeated request returns the original time and records a confirmation. Removal of the CA does not prevent revocation. Revocation is permanent. Issue a new leaf if the owner still needs access.

A missing, stale or inconsistent status, including an older leaf without a status at issuance, blocks use. Reconcile the inventory against the owner's audit log. Keep use disabled and issue a replacement if the original state cannot be established. There is no cached approval, external revocation service or automatic update to relying systems. Apply their revocation controls separately.

### Rotate a leaf

Before expiry, generate a fresh key and a signed CSR on the machine that will keep the key. Keep the subject, alternative names, key algorithm and usage profile unchanged. On the owner, send one JSON object of at most 256 KiB to the following command.

```sh
wispkey --format json certificate rotate --project demo --partition personal \
  --owner-id OWNER_ID --ca-credential ca < rotation.json
```

Supply a new nonzero UUID in `request_id`, the current public leaf in `certificate_pem`, the PEM signing request in `csr` and a positive `validity_days` within the issuer's lifetime. Add `ca_cert` if the issuer credential holds only the key. Never supply a private key. The response contains the predecessor fingerprint, new public PEM and inventory metadata.

A single local transaction records the new leaf, revokes the old one and logs both fingerprints in `CertificateRotated`. There is no overlap. Plan the service cutover before issuing the command. Install the new leaf and enforce revocation at the relying service. If the result is lost, check the request ID in `certificate list` before retrying. The vault cannot recover a lost PEM. Revoke an undelivered replacement and issue again. A rejected, expired or revoked predecessor requires a fresh issuance.

## Local SSH and Git signing

On macOS and Linux, use a dedicated Ed25519 key in the active project. Schema 18 stores signing keys in a separate encrypted table. These device-local keys do not enter the credential list, token proxy, Cloud sync, exports or vault backups. Keep an independent recovery method for your accounts. Existing credentials, including critical keys, are never imported automatically.

```sh
wispkey ssh agent generate work > work.pub
wispkey ssh agent public work
wispkey ssh agent serve work --purpose auth --seconds 120
```

To import instead, pipe one unencrypted OpenSSH Ed25519 key from a trusted private producer into `wispkey ssh agent import work` (16 KiB maximum). Only the public key is printed. Keep the private key out of arguments, files and shell history.

Use an unlocked session. Check the project, key fingerprint, purpose and time in the terminal. Enter the separate owner approval passphrase configured for relay approvals. Never enter the vault password here. Approval lasts 1–300 seconds (default 120). Any process under your OS account with the socket can request signatures for the approved purpose. Use a trusted local account. Lock, session replacement or key revocation stops new signatures. To permanently delete a key, use `wispkey ssh agent revoke work` and confirm its fingerprint. Remove its public key from authorized hosts separately. Ctrl-C stops the foreground server.

In a second terminal, use the printed socket path. Install the public key on the intended server first. Keep normal host key checks enabled.

```sh
export SSH_AUTH_SOCK="$HOME/.wispkey/agent.sock"
ssh-add -L
ssh -F /dev/null -o IdentitiesOnly=yes -o ForwardAgent=no -i work.pub user@host
```

The agent refuses forwarded OpenSSH session bindings. It cannot verify the destination or prevent a local process relaying requests. Never forward the socket. Named relay operations continue to use their own pinned identity.

For Git, stop the auth agent and start `wispkey ssh agent serve work --purpose git`. This authorizes Git-namespace SSH signatures, including tags, without verifying repository or commit contents. Verify independently with an allowed signers file containing the trusted public key.

```sh
git -c gpg.format=ssh -c user.signingkey="$PWD/work.pub" commit -S
git -c gpg.ssh.allowedSignersFile="$PWD/allowed_signers" verify-commit HEAD
```

Review list and signing events with `wispkey log --credential work`. The agent records operation and outcome without the request payload, key material or signature.

## Worktree environments

Use `wispkey env list .` to find `.env*` files. Use `wispkey env attach .env --project P --key OPENAI_API_KEY --hosts api.openai.com` to store a selected value and replace it in the same file. For HTTP clients, use the substitution path in the [README](README.md#get-started). Use `run`, `exec`, or `inject` for non-HTTP consumers.

Bind a Git repository with `wispkey env bind --project P --environment development --manifest wispkey.toml`. Run `wispkey run -- <command>` inside a registered worktree. The repository supplies the credential binding and manifest. Each worktree can override the allowed local runtime settings. [Binding and precedence](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/worktree-environments.md)

`wispkey run --credential NAME=CREDENTIAL -- <command>` injects one or more credentials without a manifest file or repository binding. Repeat `--credential` for each variable. It cannot be combined with `--manifest` or `--env`.

On Unix, `wispkey exec` stays running until its child ends and records the child exit status. A terminate or hangup sent to `exec`, including a terminal hangup, goes to the child, which is killed if it is still running after 5 seconds. This includes a child that is not reading a `--stdin` secret. A terminal Ctrl-C or quit reaches the child directly. An interrupt or quit that another process sends to `exec`, such as `kill` or `timeout --foreground`, goes to the child. On macOS a terminal key and `kill` report the same sender, so while `exec` is in the terminal foreground it forwards an interrupt or quit only from a process in its own terminal session, or from a sender that has already ended. A process signal to the whole group, such as `kill -INT -PGID`, reaches the child twice. A signal that `exec` inherits as ignored, for example under `nohup`, stays ignored for `exec` and the child. A signal that `exec` receives before its last check before launch stops it without starting the child. A signal after that check is handled as one for the running child. When `exec` receives an interrupt, terminate or hangup and the child ends by a signal or is stopped by `exec`, `exec` records the outcome and then ends by the latest signal it received, so a calling script stops as well. When the latest signal is a quit, `exec` exits with the recorded status instead, such as 131, so it cannot write a core dump that holds the secret. A forced kill of `exec` cannot record an outcome and leaves the child running. Windows does not have this signal handling.

### Nested environment paths

Add `[paths]` to opt in. Select the project and the exact destination partition.
Each item has a slash-separated path. Its parts concatenate in order.

```toml
[env]
SERVICE_URL = "path:apps/web/url"

[paths]
project = "demo"
environment = "dev"

[paths.imports]
shared = "demo/shared/service-host"

[paths.items]
"apps/web/url" = ["text:https://", "import:shared", "path:apps/web/suffix"]
"apps/web/suffix" = ["text:/api/", "cred:version"]

[paths.overrides]
"apps/web/suffix" = ["text:/preview/", "cred:version"]
```

Run `wispkey --format json env inspect --project demo --manifest wispkey.toml` to list the selected dependencies without decrypting them.
Use `wispkey run --project demo --manifest wispkey.toml -- <command>` to resolve current values for the child.
The child receives plaintext. Inspection cannot confirm the size or contents of encrypted values.

- An override replaces one existing item in that environment. Worktree overrides can only change declared literal settings. A binding cannot import from another partition or project.
- Use letters, digits, underscores, periods and hyphens in each path component. Empty components, `.` and `..` are invalid. Paths and references are case-sensitive.
- `cred:` selects a routine, active, non-login credential in the selected partition. `import:` requires an explicit `project/environment/name`. Only an explicit manifest can use a cross-project import. Grant it for one command with `--allow-import SOURCE_PROJECT/ENV/NAME@CREDENTIAL_ID`. Read the ID with `wispkey --format json get NAME` in the source project. Repeat for each source. Recreating the credential invalidates that grant.
- Resolution stops before launch on a missing, cyclic, unauthorized, expired or revoked dependency. Limits are 16 path components, 16 nested references, 4,096 expanded parts, 1 MiB of dependency names and 64 KiB of total value bytes.
- Without `[paths]`, `path:` remains literal. Existing flat `cred:` references retain the owner release rules.

### GitHub HTTPS on the owner

For a trusted checkout, verify the HTTPS destination and use a routine or restricted GitHub token. This example limits injection to the GitHub CLI credential helper. Git and its hooks do not inherit the injected environment variable. Replace the project, credential and repository names. Keep tracing off.

```sh
env -u GH_TOKEN -u GITHUB_TOKEN -u GH_DEBUG -u GIT_TRACE -u GIT_TRACE_CURL -u GIT_CURL_VERBOSE \
  GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 GH_PROMPT_DISABLED=1 \
  git -c credential.helper= \
    -c 'credential.https://github.com.helper=!f() { if test "$1" = get; then wispkey exec --project PROJECT --credential CREDENTIAL --env GH_TOKEN -- gh auth git-credential get; fi; }; f' \
    -c http.followRedirects=false -c http.extraHeader= \
    push --dry-run https://github.com/OWNER/REPO.git HEAD:refs/heads/BRANCH
```

Git consumes the helper response directly. Never run the credential helper by itself. Remove `--dry-run` only for an authorized push.

## Worker instances and scoped operations

Use an identity-required listener and enroll each worker with the credentials it needs. Protect enrollment output as a secret. For cross-machine TCP, use authenticated encrypted transport. Bootstrap enrollment can limit scope, lifetime, and use count. Rotate instance secrets with a bounded rollout window. [Multi-instance deployment](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/multi-instance-deployment.md)

For a runner that must have a finite grant, enroll with `--session-only`. Use a registered bundle with a local deadline for every selected member. The owner runs these commands in a protected terminal. Capture enrollment and start output in the runner's secret store. Both commands return secrets once.

```bash
wispkey instance enroll worker --session-only --credential service-key
wispkey instance session start worker --project default --partition personal \
  --bundle service --alternative api --origin https://api.example.com --method GET --ttl-seconds 900
wispkey instance session inspect <run-id>
wispkey instance session revoke <run-id>
```

For desktop review, add `--request-approval` to the start command. Unlock the local desktop. In **Settings → Vault → Agent runs**, check the runner, project and partition, bundle and alternative, HTTP method, HTTPS origin and expiry. Select **Deny** or **Allow this run**. Allowing a run requires [fresh confirmation in the tray](#desktop-and-browser-handoff).

The CLI waits up to two minutes. The run lifetime starts when you request approval. A lock, a desktop restart or the earlier deadline cancels a pending request. Only the requesting CLI can collect the grant. Without the flag, the owner starts the run directly.

Open **Agent runs** to inspect a run or choose **Revoke run**. Revoked runs remain visible until their original expiry. If the CLI loses the reply, check the run before retrying.

Send the returned `capability` as `X-WispKey-Run` alongside the instance ID and secret on the identity-required reverse proxy. Use a canonical HTTPS origin in `X-Target-Url`. Requests must use a token from the selected alternative. The grant permits one method on that origin, subject to current policy, credential eligibility and runner scope. Use path rules to restrict endpoints. The proxy strips the three authentication headers before forwarding.

Expiry is in Unix seconds. Runs survive a restart. Revocation affects only the selected run. A restored instance retains its session requirement but needs a new secret and fresh grants. Existing ordinary instances retain their enrollment mode.

One-use operations require an owner-reviewed catalog, a finite session, and a fresh grant for the exact request. The supported operation kinds in source cover a [fixed SSH command](#run-one-fixed-ssh-command), SSH helpers with one or more inputs, a Kubernetes Secret adapter, and a scoped PostgreSQL password change. Check the destination before approval and reconcile an uncertain post-dispatch outcome before retrying. [Runtime and recovery](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/operation-runtime.md) · [Catalog preflight](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/operation-preflight.md) · [PostgreSQL issuer](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/postgres-issuer.md)

Webhook verification uses a noncritical credential in the owner vault. The calling receiver owns delivery deduplication. [Webhook verification](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/webhook-verification.md)

### Sign original bytes

Send `POST /api/operations/sign` to the owner proxy over a trusted local transport.
Use the enrolled instance headers `X-WispKey-Instance-Id` and
`X-WispKey-Instance-Secret`, plus `X-WispKey-Project` and
`X-WispKey-Credential`. Use `Content-Type: application/octet-stream` and stream
the original bytes (1 byte to 4 GiB, 210 seconds). Do not send a digest, JSON,
a query string or compressed content.

The instance must have access to the key and must not be session-only. Use a
dedicated critical `api_key` containing an unencrypted P-256 PKCS#8 PEM,
tagged `signing` with no host patterns. Policy checks use the instance principal,
`sign.wispkey.invalid` and `POST /api/operations/sign`. No network request goes to
that host. Every signature requires a new owner decision within 120 seconds,
even for a lower ring. Compare the caller, key, byte count and full SHA-256 in
the desktop review. Confirm with Touch ID when enrolled and available, otherwise
use the master password. A declined scan ends the request.

On HTTP 200, JSON contains `request_id`, `key_id`, `algorithm` (`ECDSA-P256-SHA256`)
and standard Base64 fields `sha256`, `signature_der` and `public_key_spki`.
Verify the DER signature over the original bytes with an independently trusted
public key, for example `crypto.verify('sha256', bytes, publicKey, Buffer.from(result.signature_der, 'base64'))`.
The returned SPKI alone cannot establish trust. On denial or timeout, no
signature is returned. A retry needs a new review.

## Desktop and browser handoff

### Review a password manager export

Choose one UTF-8 CSV or [1PUX v3](https://support.1password.com/1pux-format/) file in the desktop import screen.
Review the project and partition, then select the logins to save. No login is selected by default.
The review shows names, record numbers and HTTPS origins. Usernames, passwords, notes and tags stay out of the preview.
New logins need activation. The source file stays unchanged and may still contain plaintext.

- CSV requires `Title` (or `Name`), `URL` (or `Website`), `Username` and `Password`. Headers ignore case. Use semicolons between optional `Tags`. The optional `Type` must be blank or `login`. Archived rows are skipped.
- 1PUX supports active Login items, the designated username and password or the dedicated password, primary HTTPS origin and simple tags. The origin excludes the URL path, query and fragment. A tag containing a comma cannot be stored exactly and causes that login to be skipped.
- Review the counts for skipped records and omitted fields. WispKey skips attachments, extra URLs, passkeys, one-time passwords, notes, password history and custom fields. No archive entry is extracted to disk.
- Select one record per name. Keep, replace or skip a conflicting login. Replacing changes only its username and password. A different type, origin, tag set, archived state or partition requires skipping the row or changing the destination.
- The import accepts at most 256 records from a file up to 1 MiB. Archives allow 64 entries and 8 MiB expanded. The review lasts up to five minutes. A changed source, session or vault invalidates the review. A failed commit saves no rows. To retry, scan again and keep matching logins.

For provider environment exports, use the existing `.env` or flat JSON string-map import. These create generic credentials. Only eligible HTTP values in environment files can be replaced with tokens.

### Owner desktop

Start owner IPC with `wispkey tray`. Use the native tray for credential entry, local imports, and approval prompts. The CLI remains the vault owner. Password unlock in the tray opens a 24-hour session. Locking the vault ends the session. [Tray setup and diagnostics](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/tray.md)

**Confirm an item.** Each critical Relay use, Agent Run approval, trusted device review, Reveal and Copy needs its own confirmation. Unlocking the vault does not approve an item. The tray offers these methods in order.

1. **Touch ID** starts when enabled and available. Check the action while the tray shows **Waiting for Touch ID**. Cancel the Mac scan to use a password.
2. **Approval passphrase** appears if you set one. Select **Use master password** to skip it.
3. **Master password** is always available. Enter it in the owner tray. WispKey never retries one password as the other.

Cancel the review to stop without approving. A stale review or a changed session requires a new review. Changing a credential to a less restrictive ring still requires the master password.

**Unlock a locked vault.** The same order applies, but the approval passphrase can open the vault only after you enable **Settings → Vault → Unlock with approval passphrase**. This option starts off. Set an approval passphrase first, then confirm both it and the master password to enable the option. The two must differ. **Anyone with the passphrase and the local vault files can then open the entire vault.** Use a strong, unique passphrase.

The private `approval-unlock` file holds the encrypted vault key. WispKey excludes it from sync, backups and exports. Turning the option off, changing either password or running `wispkey lock --forget` removes the file. A normal lock keeps the setting.

On a Mac, select **Enable Touch ID** in the locked tray, enter the master password and scan your finger. After a fingerprint change, unlock with a password, turn **Settings → Vault → Touch ID** off and set it up again.

When a local credential command or MCP tool finds the default vault locked, it opens the tray and waits up to 45 seconds. After unlock, the CLI continues. An MCP tool that changes or issues something asks the agent to send the request again in case the agent cancelled it. After an unfinished unlock, commands wait five minutes before opening the tray again. Status, listing, CI, SSH and relay requests never open it.

Use **Settings → Cloud Sync** to check your account, sign in or sign out. Signing in opens your browser. **View account** opens your Cloud account page there. Manual sync runs only when you start it. Your Cloud Relay session is separate.

On macOS, the first `wispkey tray` start from an installed desktop release with the default vault adds `~/Applications/WispKey.app` and enables **Settings → Startup → Start at login**. Turn this off to start manually. The setting takes effect at the next login. If macOS blocks startup, check **System Settings → General → Login Items & Extensions**.

Press **Command–Space**, type **WispKey**, then press **Return**. The launcher starts the owner and tray if needed, or shows the existing panel under the menu bar icon. If the vault is locked, Spotlight and login show the unlock screen and start Touch ID if enabled. After a manual upgrade, run the new release once to refresh the launcher.

On a paired requester, turn off **Settings → Relay → Send requests to main device** to pause new requests. Existing requests can still be reviewed. Turn it back on to resume with the same pairing. This switch is disabled on the main device. Open **Owner approvals** there to review requests.

Use `wispkey login generate` for a new login, or owner-only `login add-existing` and `login update-existing` for an account with a known password. Encrypted signup profiles supply reusable identity details when generating credentials. [Store an existing login](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/existing-website-login.md) · [Signup profiles](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/signup-profiles.md)

The [browser handoff preview](extensions/browser-extension/browser-handoff.md) binds a one-use fill to the approved HTTPS origin. The owner verifies with Windows Hello or macOS Touch ID in a separate browser profile and submits the form manually.

## Cloud sign-in and encrypted sync

Unlock both vaults. On each client, run `wispkey cloud login` and use the system browser to sign in to the same account on the same Clerk-compatible Cloud deployment. Cloud Relay uses a separate sign-in.

1. Select the same project on both clients. Check it with `wispkey project current`. A terminal's `WISPKEY_PROJECT` overrides the saved selection.
2. On the source, run `wispkey cloud push <partition>`. Use a bundle passphrase of at least 12 characters, separate from the vault password.
3. On the second client, run `wispkey cloud pull <partition>` with the same bundle passphrase. The clients encrypt and decrypt the partition locally.
4. After you reopen and unlock the vault, run `wispkey list --partition <partition>`. Run `wispkey cloud status --remote` and check that the acknowledged and remote revisions match.

After an edit or deletion, run `wispkey cloud sync` on the client you changed, then on the other client. Each run covers manually tracked partitions in the project active when sync starts. If both copies changed, inspect the conflict on both devices before using `cloud resolve`. Use `cloud recover` to restore a saved encrypted recovery copy locally.

If the vault locks, you unlock it again, you switch projects, or your Cloud session changes during a transfer, WispKey stops before applying a download or accepting an upload receipt. A lock cannot recall data already sent. Unlock the vault and select the original project and account to retry. An encrypted download with `--download-to` needs only the original Cloud session.

**Zero tracked partitions** is normal on a new client. Remote status compares Cloud revisions with records in this vault. It does not import partitions. A failed first pull can leave an error in status without enabling uploads. Check the account, project and partition name, then repeat the named pull.

After an interrupted upload, `cloud sync` retries the same encrypted request if the local partition is unchanged. If you edited it, WispKey checks for the original receipt without sending the older contents again. A matching receipt leaves the newer edits pending. Run `cloud sync` again to send them. If Cloud cannot match the write to its current revision, inspect `cloud status --remote` and use `cloud resolve` to choose the version to keep.

If the provider issues a refresh token while the vault is unlocked, WispKey encrypts it under the vault key and binds it to the sync account and deployment. While unlocked, the owner checks once a minute and renews within five minutes of expiry. Remote status, transfers and downloads also check before use. Local status does not contact the provider.

Older sessions need a new login to enable renewal. If the provider rejects the refresh or the exchange outcome is unknown, WispKey does not replay it. Sign in again when the access token expires. Logging out removes local renewal data. [Cloud sign-in](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/cloud-login.md) · [Sync and recovery](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/cloud-sync.md)

Run `wispkey cloud watch personal work --bundle-passphrase-file PATH` to sync one to ten previously synced partitions in the active project. Use an owner-only file containing the separate bundle passphrase shared by those partitions. The foreground process stops on lock, session expiry, account or scope change, or Ctrl+C. Use `--for-seconds 300` to stop sooner (1 to 3600 seconds). Watch does not unlock the vault, renew a session or enroll a device.

When both sides change, bidirectional sync can acknowledge identical snapshots after verifying the encrypted remote copy and rechecking local state. Different contents still require explicit conflict resolution.

### Scheduled owner sync

`experimental-background-sync` is off by default. It needs the private
[trusted-device adapter](https://github.com/rankupgames/wispkey-cloud/pull/115)
and a current owner confirmation channel. There is no public route or automatic
enrollment. A plugin, a selective replica or a Cloud login cannot enable it.

1. Pair the two owner vaults manually. Confirm the same remote revision.
   Select a partition of routine credentials with explicit hosts. Exclude
   signup profiles. The owner is approving the entire partition, including
   future routine items, for an already trusted owner.
2. The trusted host compares the device request on both devices, completes
   enrollment and calls `CloudClient::approve_background` for that exact
   partition. Deliver the signed `SyncTicket` JSON in an owner-only file.
   A separate owner approval is required for each device and partition.
3. In the active project run `wispkey cloud background enable personal --approval PATH`.
   Enter the separate partition passphrase at the hidden prompt. The client
   verifies the acknowledged encrypted snapshot before sealing the passphrase
   locally. The passphrase stays out of arguments, environment, exports and status.
4. Owner IPC runs the scheduler in a feature build. On a headless client without
   owner IPC use `wispkey cloud background run`. Stop that process with Ctrl+C.
   Use `wispkey cloud background disable personal` to remove the local opt-in
   and its sealed passphrase. Disabling cannot recall ciphertext already sent.

Use `wispkey cloud background status` or Settings → Cloud Sync. Last confirmed
is this client's acknowledgement. Pending edits can still be local. A lost
upload response requires reconciliation with the same mutation. Only the
original opt-in can retry it. If that approval is gone, inspect the remote
revision and explicitly resolve the difference. Manual sync never resends
a scheduled mutation. Offline means the last check failed or is too old.
Unlock locally to resume after lock.
Review access after a stale policy, expiry, scope change or withdrawal. Use
`cloud status --remote` and `cloud resolve` for conflicts. Explicit resolution
keeps an encrypted recovery copy. No automatic choice replaces a divergent edit.

The scheduler polls the authenticated partition revision. It coalesces work
to one slot per opt-in, up to ten, with one transfer at a time. Poll every
15 seconds when healthy. After an error retry in 2 to 300 seconds. Reconcile
the saved revision after restart or sleep. A cursor grants no access. Each
operation needs a distinct recipient signature and live owner permit, including
a fresh check before local commit. The full attempt has a 30-second deadline.
The prototype enrollment expires within five minutes and cannot renew itself.
Review the device again before re-enabling. No delegated or high-risk authority
is extended offline. Withdrawal cannot erase plaintext or keys already copied.

For synthetic verification, run `cargo test --locked --features experimental-background-sync --lib sync::background::tests:: -- --nocapture`.
Use the peer test only through its parent. The fixture uses isolated vaults
and a loopback TLS service. Record queue delay separately from transfer time.
For ten samples with real poll intervals use the same command with
`sync::background::tests::polling_latency -- --ignored --nocapture` as its test filter and options.
The one-partition trial target is p95 below 45 seconds on a healthy connection,
including both polls. Require the next authorized check to reject a withdrawn
device within 30 seconds. These targets need separate installed-client proof.

### Local availability adapter

The optional Rust feature `experimental-local-executor` exports `core::relay::local`. It adds no listener or CLI command. Personal use needs no account. Enable only in an isolated embedding with an approved target. Live enrollment and live provider use require a separate decision.

1. The owner pins the active relay device, one existing pairing, the shared delivery ledger and policy engine, and an exact `Scope`. Its entry digest covers the reviewed registry entry. Use the actual relay device ID for `executorId` and credential UUID, UTC revision, ring, policy revision, client, tenant, resource and canonical HTTPS URL for the remaining fields. Reprovision on a change. The policy file must exist, validate and match the loaded rules.
2. Accept only `StatusCall` v1 for `availability`. The paired requester signs and encrypts one `http.get` relay request for the reviewed project, credential name and URL. Set the client request ID from `request_id()` and the expiry to the grant deadline in milliseconds, at most five minutes away. No query, request body, arbitrary headers or redirects are supported. The owner reviews each request through the existing relay, including the separate confirmation for Critical credentials.
3. Call `LocalExecutor::execute` with the opened request and a fresh watch channel from the authenticated authority. Publish the exact current grant on the channel. Withdraw it on revocation, cancellation, stale state or disconnect. Keep one ledger per vault for the whole process. The owner checks the live pairing, policy, credential lifecycle, host restriction, revision, ring and unlocked session before use. Offline or uncertain authority grants no permission.

The request ID is `local1-` plus the unpadded base64url SHA-256 of a compact UTF-8 JSON array in this order.

```text
["wispkey-local-call-v1", jobId, expiresAt, grantDigest, entryDigest, tenant,
 client, executorId, resource, target, credential, credentialRevision, ring, policyRevision]
```

Use Unix seconds for `expiresAt` and lowercase SHA-256 hex for both digests. The owner returns only `jobId`, `status` and a base64url Ed25519 signature over the compact JSON array `["wispkey-local-result-v1", requestId, status]`. Verify the exact request ID, pinned device key and job before trusting a receipt. A 2xx response yields `succeeded`. Other HTTP responses yield `failed`. The owner discards headers and bodies.

Withdrawal before dispatch yields `cancelled`. Interruption after dispatch yields `outcome-unknown`. Treat lost or unverifiable receipts as unknown. Reconcile the same job before any new approval. Never retry automatically. To disable, withdraw the channel and remove the embedding. Revoke the pairing or credential independently. Previously sent requests cannot be recalled.

### Automatic sync for two test vaults

Automatic sync is off by default. The default build includes the `experimental-sync` feature. To test this preview, use a local Worker with device pairing enabled and two disposable owner vaults. Select one project and partition per vault. Every credential in that partition must have the routine ring. Keep signup profiles, restricted and critical credentials elsewhere. This preview has no production enrollment or replacement-device flow.

1. Complete the manual push and pull above. Check that both clients have acknowledged the same revision. Pause edits during pairing.
2. On each client, run `wispkey cloud auto prepare PARTITION --project PROJECT`. Give both signed public requests to the local Worker operator. They expire after five minutes. A request alone does not start sync.
3. After approval, run `wispkey cloud auto on PARTITION --project PROJECT` on each client. Enter the bundle passphrase at the hidden prompt. For a trusted process, use `--bundle-passphrase-stdin`. The command ignores passphrase environment variables.
4. The desktop owner service polls while the vault is unlocked and the selected project and sign-in match. Without the desktop, run `wispkey cloud auto run --for-seconds 300` on each client. The limit is 1 to 3600 seconds. Use `wispkey cloud auto once` for a single check.

Check **Settings → Cloud Sync** or run `wispkey cloud auto status`. The last receipt identifies the revision this vault accepted. Only `peer_fresh: true` confirms a recent receipt from the other device for that revision. The manual list omits protected partitions. A manual push, pull or watch cannot replace the signed checks.

| State | Action |
| --- | --- |
| Pending or offline | Leave both clients running. The next successful check reconciles missed changes. |
| Locked or stale policy | Unlock the original vault and check the project, account, device approval and rings. Refresh both clients. |
| Reconciliation required | Keep the journal. Retry with `cloud auto once`. An interrupted upload may already have committed. |
| Conflict | On the device with the unsent edit, use `wispkey cloud resolve PARTITION --keep local --remote-revision REVISION` or choose `--keep remote`. Use the full `conflict_revision` from status. Keep the encrypted recovery file. A resolution cannot restore revoked access or widen an existing grant. |

If the connection drops during a choice, run `wispkey cloud auto once` and check status. If the same conflict remains, repeat the same choice and revision. WispKey checks the original recovery file and reuses the pending upload if your local data is unchanged.

The healthy target is 95% of changes within 15 seconds. A delegated use needs an unchanged local partition and matching receipts less than 30 seconds old. Earlier credential deadlines still apply. Offline owner use remains subject to local policy. Losing a connection or revoking a pair cannot erase previously decrypted or copied data.

Before you enable sync, choose **Cancel setup** in Settings or run `wispkey cloud auto off` to clear the local selection. You can then prepare another partition. Ask the operator to discard the old request. It can still be approved until it expires. WispKey keeps the encrypted device key for the same Cloud account and deployment so you can return to the original partition if that happens.

After you enable sync, **Turn off** in Settings or `wispkey cloud auto off` stops this device and clears its saved bundle passphrase. Use `on` again to resume the same partition. A master password change also requires fresh consent. The device key and consent are encrypted locally, outside the checkpoint and vault backup. Restore into a separate directory. A checkpoint cannot enroll a replacement device.

Run `wispkey cloud auto revoke` to stop both devices at the Worker. If the response is lost, retry while signed in. Local stop alone does not confirm remote revocation. The partition stays protected after either action. Revocation is final for this test pair.

### Trusted devices in a local test

Trusted devices are off by default. Use synthetic vaults, a build with `trusted-devices` and a local Worker with this feature enabled. Each vault needs a finite unlock, a Cloud Sync sign-in for the same account and the same active project name. The owner must already hold the registered Cloud Relay keys. Terminal confirmations require the approval passphrase. The desktop uses [tray confirmation](#desktop-and-browser-handoff). A sign-in cannot replace that owner.

Open **Settings → Trusted devices → Manage** or run the commands below. A headless requester can use the CLI. Owner confirmation needs an interactive terminal or the desktop. A comparison code authenticates a specific request. It cannot sign anyone in.

1. On the requester, run `wispkey cloud devices enroll --label "Test laptop" --partition personal --allow discover,replicate,request,use`. Select only the permissions you need. Each vault can have one enrollment. The request expires in 4½ minutes.
2. On the owner, run `wispkey cloud devices list`. Check the project, partition and requested permissions. Read the 16 characters directly from the other device or use an independent trusted channel. Cancel an unexpected request with `wispkey cloud devices cancel ID`.
3. On the owner, run `wispkey cloud devices approve ID --compare CODE --grant NAME TARGET discover,request,use --seconds 3600`. Repeat `--grant` for each selected credential, up to 16. Enter the code without spaces. Review the exact target, ring, rights and expiry before entering the approval passphrase. Grants last up to seven days.
4. On the requester, run `wispkey cloud devices status` to fetch the signed selection. Use the grant ID for an operation. Device records stay outside the local credential list, token proxy, MCP, exports and backups. Plugins need separate consent.

| Permission | What the device can do |
| --- | --- |
| `discover` | See the credential name and exact target. |
| `replicate` | Store an encrypted copy. Each use still needs a fresh owner response. |
| `request` | Ask for a change with `cloud devices request GRANT TARGET`. Add `--browser` for a login. A request alone releases nothing. |
| `use` | Ask for one operation at the approved destination. Restricted credentials also require `request` and fresh owner confirmation each time. |

For an API credential, run `wispkey cloud devices get GRANT URL`. It sends one HTTPS GET to the approved URL without a query or redirects and returns only the HTTP status. For a website login, run `wispkey cloud devices fill GRANT ORIGIN` and approve the browser fill on the requesting device. Use the exact HTTPS origin. A headless client cannot confirm browser fills.

Check `cloud devices list` on the owner. Run `cloud devices respond ID --sequence N` or `cloud devices deny ID --sequence N`. For routine credentials only, an unlocked owner can run `wispkey cloud devices serve --for-seconds 300` in the foreground. This does not approve new grants. Unclassified credentials count as restricted. A matching rate limit prevents use because separate clients cannot share the local counter.

**Critical use.** Grant `request,use` for an exact HTTPS URL. Add `discover` to show the name and target. Leave `replicate` off. The owner reviews the device, account, credential and URL and confirms each GET in the tray or with the approval passphrase in the terminal. The owner sends the authenticated request to the approved provider. The requester gets only the HTTP status. It receives no credential, response body, headers or decryption key. Browser fills and unattended use are unavailable for critical credentials. After a timeout, check the provider before starting a new request.

**Reveal or copy on the owner Mac.** In the opt-in desktop build, open **Credentials** and choose Reveal or Copy for an active critical credential. Check the action, project and name in the native window. Confirm each action separately with [Touch ID, the approval passphrase or the master password](#desktop-and-browser-handoff). For a website login, both actions use the saved password.

Reveal closes after 20 seconds, on loss of focus or when the vault locks. Copy puts text on the Mac clipboard. Other apps can read it. WispKey clears its own unchanged copy after 20 seconds or when the session ends while the tray is running. A clipboard manager may retain a copy. The CLI, agent tools and webview receive no revealed value. **Copy token** on other credentials copies a `wk_*` reference.

**Changes and revocation.** A changed credential, ring, policy or registered identity needs a new review. On the owner, run `cloud devices rotate ID --grant NAME TARGET RIGHTS` with the complete replacement selection. This changes record keys and keeps the expiry. If an approval or rotation was interrupted, check `list` and use `resume ID` for an unconfirmed update. Revoke the device if the saved update no longer matches. A requester can repeat the same unconfirmed enrollment or check `status`.

Run `wispkey cloud devices revoke ID` on the owner. Check the result with `list` and retry a lost revocation receipt. `cloud devices forget` only removes this vault's local keys and copies. A locked, offline or stale client cannot get a new release. A signed response lasts at most 25 seconds within a 30-second freshness limit. Revocation cannot erase values or keys already obtained. Rotate the provider credential if a device may have copied it. Offline use of the owner's local credentials follows the usual vault policy.

**Data-only recovery.** Before loss, export selected credentials with `wispkey credential export NAME --output FILE.wkcred`. Keep the encrypted files and their separate passphrase apart. Use current exports with explicit ring metadata. After loss, set `WISPKEY_VAULT_PATH` to a new, absolute directory, run `wispkey init` and leave the vault disconnected. Run `wispkey cloud devices recover FILE.wkcred` before adding accounts, projects or credentials. Supply up to 16 files with the same bundle passphrase. Check each export date, scope, hosts, ring and auth limits. Enter the replacement vault password at the terminal to import the complete selection atomically.

Recovery preserves the restrictions saved at export. Check provider state and reapply current local policies before reconnecting consumers. A file cannot report later revocations. Recovery restores no Cloud session, device grant, Relay ownership or plugin permission. Each device must enroll again with a registered owner. Losing the only Relay owner still prevents new approvals. Neither email nor SSO decrypts an export.

## Paired remote requests

The MCP server queues up to 64 input lines while a tool runs. If the queue fills, the server finishes accepted requests, reports an error and closes the connection. Reconnect and check the results before retrying any changes.

Use `wispkey mcp serve` on the vault owner device for local vault and proxy tools. Use `wispkey mcp serve --relay` on a paired Cloud requester, including Windows and WSL. `Session: locked` describes the requester's local vault only.

1. Call `wispkey_relay_status` for the requester, project, owner and relay proxy state, or run `wispkey cloud relay status` with the `WISPKEY_VAULT_PATH` configured for the relay MCP server. Check requester identity and saved enrollment. Headless enrollment can work with relay sign-in inactive.
2. Call `wispkey_relay_list` for the paired project. Omit `project` for a saved enrollment. For HTTPS, check the credential, method and destination. For a named operation, find the exact operation and credential together in `operations`. If the pair is absent, stop. The owner can check the project, requester and expiry in the operation catalog. An HTTPS credential alone cannot run an SSH command.
3. For an API call, upload or named operation, run `wispkey proxy status` on the requester. Check that the proxy is running in `relay` mode.
4. Submit the supported request. When policy requires approval, ask the owner to approve that request in the tray. If the owner denies it, stop. Do not retry through direct SSH or another worker.

The enrolled relay MCP server refreshes references at startup and every three minutes after each result. Each lookup checks the owner immediately. Only a signed, encrypted reply is cached. A cache hit requires the owner to confirm the current inventory. New values take effect on the next use without a sync command. The catalog lists HTTPS credential names and requester-bound operations. It grants no access. Both devices need 0.8.8 for discovery.

If the tool returns `relay_owner_locked`, unlock the vault in the owner tray. If the tool returns `relay_owner_session_expired`, sign in to Cloud Relay from the owner tray. If it returns `relay_owner_unavailable`, check whether the owner tray is signed out or offline. Cloud did not queue a request in either case. If the tool returns `relay_unconfirmed`, check the owner tray or destination before retrying. When neither confirms the request, check the Cloud relay transport.

`wispkey_relay_http_request` sends an HTTPS `GET` or `HEAD` and returns a request ID, outcome, and HTTP status. The owner checks the active pairing, credential revision, destination, and required approval each time. To read a native Jenkins console, use an approved owner-side route unless a scoped response-body capability is available. An HTTP 200 from the relay confirms the status only. [Requester setup](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/cloud-login.md#remote-requester)

For an interactive requester, run `wispkey cloud relay login --requester`, then `wispkey cloud relay pair --project PROJECT --label DEVICE`. Cloud can hold a new pairing for up to five minutes while the owner is offline or locked. A running owner tray with a valid Cloud Relay session prompts for unlock. Open **Settings → Relay → Owner approvals** to connect, then compare the pairing code and approve.

Sign-in renewal uses a token encrypted with the owner's vault key. Older sign-ins may need one browser login to acquire that token.

Cloud displays the hostname sent at the first owner claim. For a headless device, choose an invite filename that is safe to display. For example, `--output private/build-linux.invite` sends only `build-linux`. WispKey omits unavailable or invalid names, including names over 64 UTF-8 bytes. Device keys identify registrations even when names match.

An account can have one main device and four paired devices. Free Cloud allows one paired device. Renewing a live grant uses its existing slot. If Cloud refuses to queue a pairing at the limit, remove a paired device in Cloud. Retry with the unused invite before it expires, or use a new invite with `--renew` to keep the same device key. If someone declines a pairing in the workspace, use a new invite to try again. A cancelled renewal leaves the previous grant in place.

For one owner-approved API call, use the paired requester's running relay proxy. Send a JSON object on stdin. Use public request data only. The owner sees the method, URL, JSON body and response selector. The owner vault adds the credential after approval.

```sh
wispkey cloud relay api <<'JSON'
{"project":"default","credential":"service-api","method":"PATCH","target":{"url":"https://api.example/items/42","json":{"enabled":true},"select":"/result/enabled"}}
JSON
```

The proxy accepts GET, POST, PUT, PATCH and DELETE. Omit the JSON body for GET. The proxy returns `arguments_invalid` for a number whose value would change before delivery. This can occur with integers outside the 64-bit range and decimals with more than 15 significant digits. Send that value as a string if the API accepts it. Each call requires its own decision. The proxy never follows redirects. Omit `select` for status only. A selector is a JSON Pointer of at most 128 bytes, such as `/build.id`. Write `~1` for `/` and `~0` for `~` inside a key. Only booleans, integers and canonical UUIDs can return. A missing or blocked field or a response over 64 KiB produces `selection_unavailable` on a successful HTTP call. Check the request ID and destination before retrying a write.

For one owner-approved binary or multipart upload, such as a deployment artifact, name the file and its content type. The owner sees the method, URL, content type, size and SHA-256, never the body. A body that fits in the 8 KiB sealed request travels inline. A larger one, up to 32 MiB, travels as encrypted chunks that Cloud stores only until the request ends.

```sh
wispkey cloud relay upload --project default --credential deploy-api --method put \
  --url https://deploy.example/v1/artifacts/42 --content-type application/zip --file build.zip --select /id
```

For multipart, build the body yourself and pass its full content type, such as `multipart/form-data; boundary=BOUNDARY`. WispKey adds only the credential header. It sends no other headers.

The relay MCP server offers both requests as `wispkey_relay_api_request` and `wispkey_relay_upload_request`. They use the same relay proxy, owner approval and result rules. The API tool takes `url`, `json` and `select` as top-level arguments. The upload tool takes an inline `body_text` or `body_base64` of at most 64 KiB and never reads a file. For a larger file, run the CLI command. A saved enrollment limits both tools to its project. Tool arguments pass through the agent, so never put secret values in them.

A headless requester pairs with a private invite file. An invite lasts ten minutes and admits one pairing. An approved device grant lasts seven days. Use a separate vault profile, invite and approval for each requester, such as Windows and WSL on one computer.

1. On the signed-in, unlocked owner, run `wispkey cloud relay invite --project PROJECT --output INVITE`. The file name without its extension becomes the device name in Cloud. WispKey never overwrites an existing file.
2. Prepare a private destination before copying the invite. On Windows, run the PowerShell example below as the requester without elevation. On Linux and WSL, create a new directory with `mkdir -m 700` in the Linux home directory. Avoid shared mounts such as `/mnt/c`.
3. Copy the file into that directory as the requester through a private channel such as `scp`. On Linux and WSL, run `chmod 600 INVITE`. Use the file's full path for `INVITE`. Do not use chat, email, tickets, a repository or a shared folder.
4. On the requester, run `wispkey cloud relay enroll --invite-file INVITE --label DEVICE`. To renew an ended or ending grant, add `--renew` and use the same vault path. Renewal keeps the device key.
5. Compare the code printed by the requester with the code in the owner tray, then approve there. Approve each requester separately. Pairing does not approve later requests.
6. Delete the requester's copy of the invite. Keep the owner's copy private until the grant ends. `wispkey cloud relay revoke-enrollment --invite-file INVITE` needs it on the owner.

```powershell
$folder = New-Item -ItemType Directory -Path (Join-Path $env:LOCALAPPDATA ([guid]::NewGuid().ToString())) -ErrorAction Stop
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
icacls $folder.FullName /inheritance:r /grant:r "*${sid}:(OI)(CI)F"
if ($LASTEXITCODE -ne 0) { throw "Could not secure the invite directory" }
$folder.FullName
```

The requester keeps its own private key and can start the relay proxy without a browser. It can clear its saved enrollment with `wispkey cloud relay logout`. A revoked key cannot renew. Only one pairing can run per profile.

If the handoff stops, use the row that matches the result:

| Result | Action |
|--------|--------|
| `relay_enrollment_invite_unreadable` | The invite is not used. The file is missing, or its owner or permissions are wrong. On Windows, a file from an elevated terminal can belong to Administrators, and `icacls` access alone does not fix that. Copy it again as in step 3. |
| `relay_enrollment_invite_invalid` | The invite is not used. The copy is damaged. Copy it again from the owner. |
| The command was interrupted | Run the same command with the same invite, label and vault path. WispKey resumes the saved request. |
| `relay_enrollment_pending` | An earlier attempt is still open. Resume it with its own invite, or wait five minutes and use a new invite with `--renew`. |
| The invite or pairing expired | Get a new invite for the same account, owner and project. Enroll with `--renew`. If WispKey returns `relay_enrollment_missing`, enroll without it. |
| The owner declined, or the pairing was cancelled | Ask the owner before you try again. Then use a new invite, with `--renew` only if this profile is already paired. A declined or cancelled renewal leaves the earlier grant in place. |

Machine reports are off by default. Run `wispkey cloud relay reports on` to send this device's version, platform, fixed health checks and basic activity to Cloud about once a minute. A report never includes credential names, hosts, paths or commands. The setting applies to the current account only. The owner reports while WispKey is unlocked and signed in. A paired device reports while its relay proxy runs, and shows vault checks as unknown. Development builds cannot send reports. On the owner, add `--create-projects` to create the projects that you assign to this device in Cloud. It never changes the active project or adopts a local project with the same name. A paired device cannot create projects. Use `reports status` or `reports off` to check or stop reports.

If a request from a saved enrollment returns `relay_rejected` with a hint about the saved enrollment, Cloud did not accept this device's grant. Cloud does not say why. The grant may have ended, been revoked or been replaced. Unlocking the owner vault does not fix it. Ask the owner to check this device's access in WispKey Cloud. If it ended, renew it as above with the same vault path, so the requester keeps its device key and identity. Other `relay_rejected` results have no hint.

To send selected values from an enrolled device, use the same vault path as the paired requester. The requester needs its saved enrollment and no local vault unlock.

```bash
wispkey cloud relay import --env-file .env.local --key DATABASE_URL --key SERVICE_TOKEN
```

WispKey reads the selected assignments without changing the file. It accepts a leading UTF-8 byte order mark and quoted values that span multiple lines. It encrypts the key names and values to the owner key saved at enrollment. The file path stays on the requester. The sealed request must fit in 8 KiB. Split larger sets into separate requests.

Both `env attach` and relay import skip keys inside multiline values. If quotes make a selected key ambiguous, WispKey stops before saving or changing the file. Put double quotes around the full value that contains a literal apostrophe and try again.

Inside single quotes, `\'` represents an apostrophe. At the end of a line, the backslash stays literal and the quote closes the value. Before `#`, WispKey treats the apostrophe as escaped if another single quote follows on the same line. For example, `'can\' # wait'` imports as `can' # wait`.

In **Owner approvals**, check the device and key names. Choose an existing destination project and partition, then select **Approve import** or **Deny**. The destination can differ from the paired project. This does not grant the device access to that project. Daily approvals do not apply.

The owner saves the entire batch as API keys for process injection with HTTP substitution blocked. For example, `DATABASE_URL` in `local-test` becomes `local-test-database-url`. If the partition name has no ASCII letters or digits, WispKey uses `partition-<partition ID>` as the prefix. A name conflict stops the whole import. The requester receives a signed result without values. If confirmation is lost, check the owner vault before sending another request.

### Run one fixed SSH command

Use `ssh-command` when a server needs only SSH authentication. The key stays in the owner process and can remain `critical`. The server needs no WispKey helper or second credential. A request supplies only the operation and key names in the paired project. The owner fixes the host, account and command. No terminal, forwarding, stdin or remote output is available to the requester.

`wispkey exec --stdin` into `ssh-add` would export the key. The critical ring rejects that request before it can queue an approval.

Use the owner's private `operations.toml` with one entry per command. Keep the existing `version = 2` header if the file already has one. Replace the sample address, account and placeholders.

1. On the owner, find the project ID in `wispkey --format json project list`. In that project, read `credential.id` from `wispkey --format json get <key-name>`. Use that key ID in both credential fields.
2. On the paired requester, run `wispkey cloud relay status`. Use **Requester key** for the `relay:` principal. For an enrolled instance, use its `instance:` principal instead.
3. Verify the server's Ed25519 fingerprint independently. Check that the server offers `mlkem768x25519-sha256` and set a future UTC expiry.

```toml
version = 2

[[operation]]
id = "check-host"
kind = "ssh-command"
project_id = "<project UUID or default>"
credential_id = "<key UUID>"
requester_principal = "relay:<paired requester signing public key>"
environment_id = "test"
target_id = "build-host"
expires_at = "<YYYY-MM-DDTHH:MM:SSZ>"
max_grant_seconds = 60
max_runtime_seconds = 30
connect_timeout_seconds = 5
max_concurrency = 1

[operation.ssh]
address = "192.0.2.10"
port = 22
account = "runner"
host_key_algorithm = "ssh-ed25519"
host_key_sha256 = "SHA256:<server fingerprint without padding>"
identity_credential_id = "<key UUID>"

[operation.command]
program = "/usr/bin/uname"
args = ["-s"]
```

Use an absolute executable path and up to 16 literal arguments. Each argument can contain ASCII letters, digits and `_ - . / = :`. The full command is limited to 255 bytes. Keep secrets out of the command. The owner sees it at approval.

Run `wispkey ssh check check-host` on the owner. Then use the route that matches the catalog entry.

- **Paired requester** — Run `wispkey serve --relay` on the requester. Use `wispkey ssh exec check-host --project <project> --credential <key-name>` or `wispkey_relay_operation_request` with action `exec`. The owner checks the device, key, host pin and command, then approves once. A critical key requires [fresh tray confirmation](#desktop-and-browser-handoff). Only `released` returns exit code zero.
- **Enrolled instance** — Set `requester_principal = "instance:<instance UUID>"`. Use the identity-required owner proxy (`wispkey serve --require-identity`) with a finite session. At the owner terminal, run `wispkey operation authorize check-host --seconds 60` and confirm with the vault password. The instance runs `wispkey operation execute --grant <grant-id> --identity-file <private-instance-json>` with its existing enrollment. The command returns status and exits nonzero on failure or uncertainty.

A failed or missing reply can leave the remote outcome unknown. Check [the owner audit](#review-named-ssh-and-http-operations-locally) or `wispkey operation status --grant <grant-id>` and verify the destination before requesting a new approval.

### Named SSH helpers and transfers

Use `ssh-helper` when the remote process needs a separate credential on stdin. The owner binds that credential and the pinned helper in the catalog. The paired requester uses the same relay proxy and `wispkey ssh exec` or MCP tool with the delivery credential's name.

If Cloud loses the creation reply, the requester sends the identical sealed SSH request once more with the same request ID and deadline. A failed status read gets one more read.

Run `wispkey ssh check <operation-id>` to check a vault-backed SSH profile in the owner's private `operations.toml`. Use `--config <path>` to check another private catalog. In that catalog, the profile must be a version 2 `ssh-command`, `ssh-helper`, `ssh-credential-set` or `sftp` entry with `identity_credential_id`. This checks file permissions and catalog metadata only. It does not read the key, authenticate the requester, contact the host or grant access. Use `wispkey operation check` for file-backed identities.

Run this check on the owner before the first named transfer and after each catalog change. Send the transfer only after it passes. Each result has one meaning:

| Result | Meaning |
|--------|---------|
| `operation catalog is missing` | The owner vault directory has no `operations.toml`. Create it on the owner. |
| Another catalog or SSH configuration error | Check the file format, owner and permissions on the owner device. On Windows, inherited permissions can give other accounts access. |
| `relay_rejected` with a saved enrollment hint, on the requester | Cloud did not accept this device's grant. The catalog is not the cause. Renew the grant as above. |

If a named request reaches the owner without a usable catalog, it returns `failed` and never asks for approval. The requester does not see the reason. The owner finds it in `deny_reason` of the `RelaySshFailed` or `RelayHttpFailed` audit event. Fix the catalog, run the check, then send one new request.

For an instance-bound SSH command or helper, run `wispkey ssh check <operation-id> --grant <grant-id>` on the owner. This reads grant metadata without consuming the grant or opening a session. It rejects expired, used, canceled and mismatched grants. A successful check does not authorize execution. Paired relay operations check their own signed approval at use.

For a version 3 token helper, keep the version 2 operation catalog and add a private `ssh-profiles.toml` in the owner vault directory. Match the operation ID, project, requester, SSH target and helper digest. The operation must expire no later than its profile and cannot allow a longer grant. Specify exactly one `exec` rule matching the fixed helper program and arguments. The owner checks the profile at discovery, approval and delivery. A changed profile file requires fresh approval. The helper confirms the command digest before token release.

Run `wispkey ssh check <id> --config <path-to-ssh-profiles.toml>` to validate the profile file alone. Run `wispkey ssh check <id>` to check the operation against the owner profile.

To compare a proposed request with the profile, append `exec <absolute-program> [args...]`, `upload <remote-path> [--overwrite]` or `download <remote-path> [--overwrite]` after the configuration path. A match checks the exact argument list or the remote path components. It cannot detect remote symlinks. Keep roots for the same direction disjoint. Request checks do not contact the destination or authorize dispatch.

Set `version = 3` and add one or more `[[profile]]` entries. Each uses the version 2 operation fields `id`, `project_id`, `requester_principal`, `expires_at` and `max_grant_seconds`. For an exec rule, set `helper_config_sha256` to the lowercase SHA-256 digest of the reviewed helper configuration. Under `[profile.ssh]`, use the SSH fields below with a vault identity. Add at least one permission per profile. Use only nonsecret arguments.

```toml
[[profile.allow]]
kind = "exec"
program = "/usr/bin/true"
args = []

[[profile.allow]]
kind = "upload"
root = "C:/Work/input"
overwrite = false

[[profile.allow]]
kind = "download"
root = "/work/output"
```

For a named transfer, use a separate version 2 operation with `kind = "sftp"` and a matching version 3 profile. Use a relay requester and set `credential_id` to the SSH identity ID. Match the pinned SSH settings in both files. Omit `helper_path`, `helper_config_sha256` and exec rules. Enable the SFTP subsystem on the destination. Add a transfer table to the operation. This example pins the three bytes `abc` with no newline.

```toml
[operation.transfer]
direction = "upload"
remote_root = "C:/Work/input"
overwrite = false
files = [{ path = "sample.txt", size = 3, sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" }]
```

Use the upload rule above for this example. For downloads, use a download rule and set the manifest direction and root accordingly. Prepare the remote root and the owner’s private `ssh-files/<operation-id>/` in the vault directory. List each file relative to those roots. WispKey creates missing destination subdirectories for listed files. Empty directories are excluded. Keep both trees private and free of concurrent writers. Links are rejected, but path checks cannot prevent another writer from swapping a parent directory. Use only nonsecret files. A manifest accepts 1–256 files up to 64 MiB each. Both directions verify length and SHA-256 before publication.

WispKey stages the entire manifest, then publishes new files before replacing an existing file. A batch can replace at most one existing file. Split additional replacements into separate operations. On failure or cancellation WispKey attempts to remove staged files, new files and new empty directories. A lost connection can prevent cleanup or leave a rename unconfirmed. If the result is uncertain, inspect both directories before retrying.

On the paired requester, use `wispkey ssh upload <operation-id> --project <project> --credential <identity-name>` or replace `upload` with `download`. To replace files, set `overwrite = true` in both the profile rule and manifest and pass `--overwrite`. Remote replacement requires the POSIX rename extension. The MCP operation tool accepts `action` values `upload`, `download`, `upload-overwrite` and `download-overwrite`. The default is `exec`. Each signed request must match the manifest and needs one owner approval. The requester receives only an outcome and request ID.

The `[operation.ssh]` table names one SSH identity: `identity_file` for a dedicated key on disk, or `identity_credential_id` for a key in the vault. Version 1 and 2 helpers accept either identity. Version 3 requires a vault identity. Use an Ed25519 key. RSA keys are not supported and fail at sign-in. Store the vault key as an unencrypted OpenSSH private key with `--type api_key --value-file` in the operation's project. WispKey loads a vault key only after the host key matches its pin. It uses the key to authenticate and never sends, writes or prints it. The key keeps its ring. For a `critical` key, the tray asks for [fresh confirmation](#desktop-and-browser-handoff) on each request, and `wispkey operation authorize` asks for the vault master password. A changed key needs a new approval. The identity cannot also be a delivered credential.

Use an `ssh-credential-set` entry for a fixed program with independent credential inputs. By default the helper expects one basic login and up to two bearer tokens. For one to three bearer tokens without a login, keep the owner catalog at version 2, set `helper_version = 3` under `[operation.credential_set]`, set `version = 3` in the destination helper configuration and use `identity_credential_id`. Give each token a distinct binding name, credential ID and environment variable. Pin the updated helper configuration digest. A version mismatch stops delivery before the helper receives any token.

Only a paired relay requester can use this kind. The first binding must be the operation's `credential_id`, and the requester names that credential. One tray approval covers the complete set and names each credential. WispKey checks every credential again at release and sends the entire set or none. If any credential is `critical`, the tray asks for [fresh confirmation](#desktop-and-browser-handoff) on each request. Credentials must have no auth registry entry. As with `ssh-helper`, credential host limits do not apply to the SSH destination.

```toml
[operation.credential_set]
helper_config_sha256 = "<sha256sum of the installed helper.toml>"
[[operation.credential_set.binding]]
name = "build-login"
type = "basic_auth"
credential_id = "<credential ID>"
# Add up to two bindings with type = "bearer_token" if needed.
```

For a registry publisher, pin the destination repository and source revision in the fixed program or its pinned input. The requester cannot supply a command. For builds longer than 60 seconds, use a fixed dispatcher that queues the job. A successful dispatch confirms submission only. Check the result in CI. CI must use its own runtime credentials.

The version 2 `helper.toml` below shows all three credentials. For a registry login alone or a login with one token, update both the owner and helper and omit unused token bindings from both files. The helper fixes the program, arguments, stdin and one environment variable per credential.

```toml
version = 2
program = "/usr/local/libexec/dispatch"
args = ["dispatch"]

[credential_set]
operation = "<operation ID>"
stdin_file = "/etc/wispkey/request.json"
pinned_file = [
  { path = "/usr/local/libexec/dispatch", sha256 = "<sha256>" },
  { path = "/etc/wispkey/request.json", sha256 = "<sha256>" },
]
binding = [
  { name = "build-login", type = "basic_auth", env = "BUILD_AUTH" },
  { name = "read-token", type = "bearer_token", env = "READ_TOKEN" },
  { name = "source-token", type = "bearer_token", env = "SOURCE_TOKEN" },
]
```

Keep the bindings in the same order in both files. Pin the program, the stdin file and each absolute path in `args`. The same owner and permission rules apply to every pinned file as to `program`. The owner releases nothing until the helper proves the pinned configuration digest, and the helper stops if a pinned file changed. After an approved change to `helper.toml`, run `wispkey operation helper-check <path to helper.toml>` on the destination, with `sudo` on Unix. It checks the file, the program and every pinned file, names the cause of a refusal, and prints the new `helper_config_sha256` for the owner catalog. It does not check `attempts.db` or the install location. Pins do not cover other files that the program loads, so also pin a script's local modules. The child starts with only these variables, in `/` on Unix. Other processes of the same account or an administrator can read a process environment on the destination. Update the helper before you add this kind. An older helper or owner refuses it.

The SSH destination must offer hybrid key exchange with `mlkem768x25519-sha256`, which OpenSSH supports from version 9.9. WispKey rejects a server without this algorithm before authentication. The host key pin uses `ssh-ed25519`.

On Windows, install the helper, fixed consumer, `helper.toml` and an empty `attempts.db` in the same private directory. Configure the existing SSH identity to force the helper. Use a drive-qualified path with forward slashes for `program` and `helper_path`. The helper keeps its child processes running only when startup succeeds.
