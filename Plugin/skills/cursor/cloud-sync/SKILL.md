---
name: wispkey-cloud-sync
description: WispKey optional encrypted partition sync, compatibility limits, and offline backup/sharing workflows. Use when the user asks about cloud backup, sync across devices, teams, organizations, or hosted WispKey.
---

# WispKey Cloud Sync

WispKey is a local-first credential firewall for AI agents. Local vault, proxy,
MCP, injection, and backup/sharing workflows work offline without an account.
Cloud is optional.

## Sync two vaults

Follow [Cloud sign-in and encrypted sync](../../../../USAGE.md#cloud-sign-in-and-encrypted-sync).
The backend must support conditional revisions and encrypted downloads. Apply the
reviewed migration before deploying the Worker. CLI support alone does not prove
a deployment is ready.

1. Unlock both vaults. Use `wispkey cloud login` for the same account and deployment.
   Verify the active project on each client with `wispkey project current`.
2. Run `wispkey cloud push <partition>` on the source, then
   `wispkey cloud pull <partition>` on the other client. Use the same separate
   bundle passphrase. Keep it, the master key and credential values out of Cloud.
3. After reopening, check `wispkey cloud status --remote` and the local partition.
   For later changes, run `wispkey cloud sync` on the changed client, then its peer.

A fresh vault can report zero tracked partitions. A failed first pull can leave
an error in status without enabling uploads. Check the scope and retry by name.
Manual sync covers the active project's tracked partitions, including pending
uploads. On conflict, inspect both copies before using `cloud resolve`. Use
`cloud recover` for local recovery from an encrypted copy.

An unlocked vault can use a provider-issued refresh token to renew sign-in.
If renewal fails or its outcome is uncertain, sign in again after expiry.
Sync and Cloud Relay use separate grants. Neither sync nor restored metadata
grants credential execution or enrolls a device. The default build uses manual
sync. Experimental builds support a bounded foreground watch after manual pairing.
Organization administration and recipient sharing remain separate workflows.

## Offline backup and sharing

Partition, project, and single-credential bundles are encrypted and
passphrase-protected for sharing selected credentials. Use `wispkey backup` for
complete local disaster recovery, including policies, audits, instances and
sidecars; see [vault backup](../../../../USAGE.md#vault-and-recovery).

The bundle passphrase is separate from `WISPKEY_PASSWORD`. For trusted automation,
use `WISPKEY_BUNDLE_PASSPHRASE` or `--bundle-passphrase-file`. Transfer the bundle
and its passphrase through different channels. Use projects for products/repos
and partitions for environments; consistent names and tags keep the scope clear.
Account-owned sync is not team-sharing authorization.
