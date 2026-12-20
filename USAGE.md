# WispKey usage

Start with the [README](README.md) and [security model](SECURITY.md). Run `wispkey <command> --help` for the options in your installed build. The detailed guides below are pinned to the source revision that preceded this consolidation.

## Vault and recovery

Use `wispkey unlock` for a bounded local session. On a trusted headless host, `wispkey unlock --remember --password-file <path>` can save a machine-bound unlock protector. Use `wispkey lock --forget` to revoke the session and remove the protector. [Headless unlock and recovery](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/headless-unlock.md)

Use `wispkey replace-value` with the explicit project and partition to replace one credential without changing its identity. Use the tray's master password change to re-encrypt the vault. Verify that you can recover the vault before starting. [Replace a value](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/replace-value.md) · [Change the master password](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/master-password-change.md)

`wispkey backup create` uses a separate backup passphrase. Use `backup verify` and `backup restore --dry-run` before a restore. Keep the master password that was active when you created the backup. Restore to an empty target first. Re-enroll restored instances and recreate relay pairings. [Backup and restore](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/vault-backup.md)

## Policy and lifecycle

| Ring | Release paths |
| --- | --- |
| `routine` and `restricted` (default) | Token proxy, credential tools, and local injection while unlocked. Browser fill and one-use operations require their own owner approval. |
| `critical` | Paired relay releases with the owner approval passphrase or a valid daily approval |

All release paths apply their scope and policy checks. Unknown rings and unsupported policy versions deny release. Broadening a ring requires the owner password at an interactive terminal and a finite session. Owner recovery and encrypted transfer use separate access rules. [Access rings](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/access-rings.md)

Use `wispkey policy check` to test host, path, method, identity, time, and rate rules. Use `wispkey auth register` for provider expiry and local use deadlines, `auth revoke` for local revocation, and `auth bundle` for scoped alternative credential references. [Policy tests](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/policy-testing.md) · [Auth registry and bundles](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/auth-registry.md)

Use `wispkey audit export` for JSON or JSONL, or `audit tail --follow` for a local stream. For old fallback logs, `audit remediate-fallback` sanitizes an offline snapshot into a new owner-only file. Rotate affected capabilities separately. [Legacy audit remediation](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/audit-remediation.md)

## Worktree environments

Use `wispkey env list .` to find `.env*` files. Use `wispkey env attach .env --project P --key OPENAI_API_KEY --hosts api.openai.com` to store a selected value and replace it in the same file. For HTTP clients, use the substitution path in the [README](README.md#get-started). Use `run`, `exec`, or `inject` for non-HTTP consumers.

Bind a Git repository with `wispkey env bind --project P --environment development --manifest wispkey.toml`. Run `wispkey run -- <command>` inside a registered worktree. The repository supplies the credential binding and manifest. Each worktree can override the allowed local runtime settings. [Binding and precedence](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/worktree-environments.md)

## Worker instances and scoped operations

Use an identity-required listener and enroll each worker with the credentials it needs. Protect enrollment output as a secret. For cross-machine TCP, use authenticated encrypted transport. Bootstrap enrollment can limit scope, lifetime, and use count. Rotate instance secrets with a bounded rollout window. [Multi-instance deployment](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/multi-instance-deployment.md)

One-use operations require an owner-reviewed catalog, a finite session, and a fresh grant for the exact request. The supported operation kinds in source cover a fixed SSH helper, a Kubernetes Secret adapter, and a scoped PostgreSQL password change. Check the destination before approval and reconcile an uncertain post-dispatch outcome before retrying. [Runtime and recovery](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/operation-runtime.md) · [Catalog preflight](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/operation-preflight.md) · [PostgreSQL issuer](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/postgres-issuer.md)

Webhook verification uses a noncritical credential in the owner vault. The calling receiver owns delivery deduplication. [Webhook verification](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/webhook-verification.md)

## Desktop and browser handoff

Start owner IPC with `wispkey tray`. Use the native tray for credential entry, local imports, and approval prompts. The CLI remains the vault owner. Password unlock in the tray opens a 24-hour session. Locking the vault ends the session. [Tray setup and diagnostics](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/tray.md)

Use `wispkey login generate` for a new login, or owner-only `login add-existing` and `login update-existing` for an account with a known password. Encrypted signup profiles supply reusable identity details when generating credentials. [Store an existing login](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/existing-website-login.md) · [Signup profiles](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/signup-profiles.md)

The [browser handoff preview](browser-extension/browser-handoff.md) binds a one-use fill to the approved HTTPS origin. The owner verifies with Windows Hello or macOS Touch ID in a separate browser profile and submits the form manually.

## Cloud sign-in and encrypted sync

`wispkey cloud login` uses an interactive system browser and a compatible Clerk OAuth deployment. Run `wispkey cloud status --remote` to check server acknowledgment. Push, pull, and sync encrypt the partition on the client with a separate bundle passphrase. On conflict, review both devices before choosing a winner with `cloud resolve`. Use `cloud recover` for a saved encrypted recovery copy. [Cloud sign-in](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/cloud-login.md) · [Sync and recovery](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/cloud-sync.md)

The default build provides manual sync. `experimental-sync` enables a bounded foreground watch with an explicit owner invocation. [Foreground watch](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/foreground-sync-watch.md)

## Paired remote requests

Use `wispkey mcp serve` on the vault owner device for local vault and proxy tools. Use `wispkey mcp serve --relay` on a paired Cloud requester, including Windows and WSL. `Session: locked` describes the requester's local vault only.

1. Run `wispkey cloud relay status` with the `WISPKEY_VAULT_PATH` configured for the relay MCP server. Check requester identity and saved enrollment. Headless enrollment can work with relay sign-in inactive.
2. Confirm active project pairing and the exact capability with the owner. Check the credential and allowed HTTPS method and destination, or the named operation and its bindings. Local status and the MCP tool list cannot prove that the owner allows a specific request.
3. For a named operation, run `wispkey proxy status` on the requester. Check that the proxy is running in `relay` mode.
4. Submit the supported request. When policy requires approval, ask the owner to approve that request in the tray.

If the tool returns `relay_owner_unavailable`, Cloud reported the owner offline before the requester sent the request. Ask the owner to unlock the vault and reconnect Cloud Relay. If the tool returns `relay_unconfirmed`, check the owner tray or destination before retrying. When neither confirms the request, check the Cloud relay transport.

`wispkey_relay_http_request` sends an HTTPS `GET` or `HEAD` and returns a request ID, outcome, and HTTP status. The owner checks the active pairing, credential revision, destination, and required approval each time. To read a native Jenkins console, use an approved owner-side route unless a scoped response-body capability is available. An HTTP 200 from the relay confirms the status only. [Requester setup](https://github.com/rankupgames/wispkey/blob/3fc261294d158054e0779bb0df0d52ab1c2e5ce2/docs/cloud-login.md#remote-requester)

For a headless requester, use `wispkey cloud relay invite --project PROJECT --output INVITE` on the signed-in, unlocked owner. Deliver the private invite file through your trusted provisioning channel to the requester. The requester runs `wispkey cloud relay enroll --invite-file INVITE --label DEVICE`. Compare the code printed by the requester with the code in the owner tray, then approve there. The requester keeps its own private key and can start the relay proxy without a browser. An invite lasts ten minutes and admits one pairing. An approved device grant lasts seven days. Use `wispkey cloud relay revoke-enrollment --invite-file INVITE` on the owner to revoke it. The requester can clear its saved enrollment with `wispkey cloud relay logout`.

### Dot requester

Use a separate project invitation and a fresh Dot profile for each machine. Keep the current WispKey CLI on PATH for enrollment, discovery, HTTPS, SSH, SFTP and encrypted imports. This branch predates some of those commands. Until the CLI includes both command sets, point `WISPKEY_DOT_CLI` at the absolute path of this branch's CLI for signed hosted offers only. Both use the same private Dot profile.

Run these commands from `plugins/wispkey/skills/wispkey` with Python 3.10 or later. Transfer the private invite through a trusted provisioning channel. Compare the code on the Mac and approve a regular requester. Never reuse another agent's invitation.

```sh
python scripts/dot.py enroll INVITE_PATH
python scripts/dot.py status
python scripts/dot.py list
python scripts/dot.py --offer check-build http head CREDENTIAL HTTPS_URL
```

The last command waits for one hosted request. The operator sets the action and arguments. Only the action name, ticket and state go through the hosted MCP tools. The existing encrypted relay carries the actual request to the owner. If the operator closes the command, check status before offering it again. Revoke the enrollment with the original invite on the Mac.

To submit selected keys, run `python scripts/dot.py import ENV_FILE KEY` or put `--offer save-keys` before `import` for a hosted request. Create the `dots` partition on the owner first if required. Review the project and choose `dots` or `default` in the owner tray. Imported keys do not grant HTTP access. For SSH and SFTP run `python scripts/dot.py serve` in the Dot profile first.

### Devin Agent Vault pilot

1. Create a fresh headless enrollment for the test project. Select **Approve as connector** after matching the code in the Mac tray.
2. Run `wispkey cloud relay status` in Devin's requester profile. Use its public requester key in the Mac's private `operations.toml`, inside the vault directory. Use the project's ID from `wispkey --format json project list` and the credential's ID from `wispkey --format json get NAME` in the active project.
3. Configure Devin's custom STDIO MCP server to run `wispkey mcp serve --relay --connector` with the enrolled requester's `WISPKEY_VAULT_PATH`. Give Devin the action ID.

Add a version 2 catalog entry on the Mac. Replace the ID, key, destination, and expiry placeholders before use. The credential must restrict the destination host and use a Bearer, Basic, or supported custom header.

```toml
version = 2

[[operation]]
id = "service-health"
kind = "https-health-check"
project_id = "default"
credential_id = "<credential-uuid>"
requester_principal = "relay:<requester-public-key>"
environment_id = "development"
target_id = "example-service"
expires_at = "<UTC-expiry>"
max_grant_seconds = 60
max_runtime_seconds = 10
connect_timeout_seconds = 10
max_concurrency = 1

[operation.health_check]
method = "HEAD"
url = "https://api.example.test/health"
```

`wispkey_request_health_check` takes `action_id` and returns a pending request ID. Use `wispkey_health_check_status` with that ID in the same MCP session. The Mac must be online and unlocked. The tray shows the enrolled connection, action, credential, and destination and requires approval for each use. Critical credentials also need the approval passphrase. The result contains the outcome and, when available, the HTTP status. Check the Mac or destination before trying again after `relay_unconfirmed` or `outcome_unknown`.

To revoke access, run `wispkey cloud relay revoke-connector --requester-key KEY` on the Mac first. This blocks further owner release, including requests the tray already received. Then run `wispkey cloud relay revoke-enrollment --invite-file INVITE` to cancel queued requests and revoke the Cloud grant.

### Named SSH operations

For a named SSH helper operation, run `wispkey serve --relay` on the requester. The relay MCP tool `wispkey_relay_operation_request` uses that loopback proxy and returns only the request ID and outcome. The owner adds an `ssh-helper` entry to the private version 2 operation catalog with `requester_principal = "relay:<requester signing public key>"`. The catalog binds the operation ID, project ID, noncritical API-key ID and pinned SSH helper. Approve each request once in the owner tray. Only the fixed destination process receives the credential on stdin.

On Windows, install the helper, fixed consumer, `helper.toml` and an empty `attempts.db` in the same private directory. Configure the existing SSH identity to force the helper. Use a drive-qualified path with forward slashes for `program` and `helper_path`. The helper keeps its child processes running only when startup succeeds.
