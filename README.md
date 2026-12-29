# WispKey

WispKey stores reusable credentials in a local encrypted vault. Give an agent an opaque `wk_*` token or let a [paired machine](USAGE.md#paired-remote-requests) request an action through the vault owner. WispKey checks policy and sends the credential directly to the approved destination.

Use your CI platform's own credentials for builds and deployments. They must be able to run with the vault owner offline.

## Get started

[Install a published release](INSTALL.md) for your owner vault. Run the following command only on first setup.

Source builds, including `cargo build --release`, run as WispKey Dev. Use synthetic credentials only. Dev uses `~/.wispkey-dev` and assigns a proxy port at startup. Check `wispkey proxy status` for its address. The examples below use the installed release.

```sh
wispkey init
```

Store a credential from protected input. This example assumes the owner shell already has the key in `OPENAI_API_KEY`.

```sh
printf '%s' "$OPENAI_API_KEY" | wispkey add openai-key \
  --type bearer_token --value-file - --ring routine --hosts api.openai.com
wispkey serve --daemon
```

Give the agent the token from `wispkey get openai-key --show-token` or [configure local MCP](#local-mcp). Send HTTPS requests through the local reverse proxy. Replace `<wk_token>` with the token.

```sh
curl http://127.0.0.1:7700 \
  -H 'X-Target-Url: https://api.openai.com/v1/models' \
  -H 'Authorization: Bearer <wk_token>'
```

The request uses a credential restricted to `api.openai.com`. Plain HTTP forward requests also support substitution. HTTPS CONNECT tunnels are opaque to WispKey. [Security model](SECURITY.md)

## Capabilities

| Capability | What WispKey provides |
| --- | --- |
| Local vault | Accountless storage, project and partition isolation, encrypted exports, backup and restore |
| Credential policy | Host, path, HTTP method, identity, time and rate rules, credential access rings, and local audit export |
| Developer workflows | Selective `.env` attachment, Git worktree bindings, audited child-process and template injection, and a Cursor shell hook |
| [Python SDK and shell adapters](sdk/README.md) | Local status and owner-approved HTTPS probes from Python, Bash and PowerShell |
| Worker access | Enrolled instances, scoped bootstrap tokens, instance-secret rotation, and identity-required listeners |
| Owner desktop | Optional tray for credential entry, imports, and owner approvals |
| Browser handoff | Preview for owner-approved HTTPS login and signup fill with Windows Hello or macOS Touch ID. The owner submits the form. |
| Cloud | Compatible deployments support [encrypted partition sync](USAGE.md#cloud-sign-in-and-encrypted-sync) and paired owner-device requests. Relay requests support HTTPS `GET` and `HEAD` and return status metadata. Each API call or upload needs one owner approval. |
| Scoped operations | One-use owner grants for cataloged SSH, Kubernetes Secret delivery, and PostgreSQL password changes |
| Certificate issuance | Sign a leaf certificate with a vault-held CA. Requests that generate a leaf key return that key to the caller. |

The table describes source capabilities. Check your artifact and deployment for platform and Cloud support. See [Usage](USAGE.md) for setup, command groups, and recovery.

## Local MCP

Unlock WispKey, then print the configuration for your client:

```sh
wispkey unlock
wispkey integrate codex --print
```

`wispkey integrate` also supports `claude-code`, `cursor`, and `generic-mcp`. Omit `--print` to write the configuration. Local clients run `wispkey mcp serve` over stdio.

## Trust boundaries

- Treat wisp tokens as capabilities. Configure a host restriction and use identity-required listeners for untrusted workers.
- Give the vault owner and untrusted agents separate OS identities or stronger isolation. A process with the vault owner's OS access can inspect local files and memory.
- `exec`, `run`, and `inject` deliberately give the selected child or output destination plaintext. The proxy workflow keeps the stored credential outside the normal agent interface.
- The unlocked proxy can use routine and restricted credentials within policy. Critical credentials require owner approval through the paired relay. A critical SSH key can also authenticate [one fixed command](USAGE.md#run-one-fixed-ssh-command) for an enrolled instance with a one-use owner grant. [Access rings](USAGE.md#policy-and-lifecycle)

## Roadmap

Near-term work focuses on release and installed-client validation, paired encrypted sync and recovery, and simpler scoped agent setup. Team administration, managed rotation, and certificate lifecycle automation are delivery targets.

[Usage](USAGE.md) · [Installation](INSTALL.md) · [Contributing](CONTRIBUTING.md) · [License](LICENSE)
