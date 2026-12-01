# Desktop design

[Paper source](https://app.paper.design/file/01M3FEACTDT4SF44FVZRZQK8P4/p-J-0).
The Desktop Tray page owns the approved 460px dark popout and its tokens.
[WispKey Logo](https://app.paper.design/file/01M3FEACTDT4SF44FVZRZQK8P4/p-K-1)
owns the compact logo and standalone icon. The outlined light and dark assets
live in `branding/` and use the same path as the macOS menu bar.
Account, organization and provider views remain outside the local desktop implementation.
Relay views appear only when the vault is unlocked and owner IPC status lists the `relay` capability.

| Paper artboards | Implementation |
| --- | --- |
| Vault: unlock, invalid password and first vault | `Unlock.svelte`, `App.svelte` vault status and unlock |
| Intake: dropzone, input actions and navigation | `crates/wispkey-tray/ui/src/Intake.svelte`, `App.svelte`, `app.css`, `Icon.svelte` |
| Import: scan, review, conflicts, stored and source failure | `Intake.svelte`, `intake.svelte.js` |
| Credentials: filters, rotate and remove review | `Credentials.svelte`, `inventory.svelte.js` |
| Add credential: entry and host validation | `AddCredential.svelte`, `credential-entry.svelte.js`, `hosts.js` |
| Settings: start at login | `App.svelte` |
| Settings: change vault password | `ChangePassword.svelte`, `App.svelte` |
| Relay: passphrase, owner, device, requests, unavailable and transfer | `Relay.svelte`, `relay.svelte.js`, `App.svelte` |

The UI uses Svelte 5 and custom CSS tokens exported from Paper. It embeds into one HTML file.
The native host owns clipboard, file selection, file drops and popout placement. The CLI owns vault and import operations.
`ipc.js` supplies bounded correlated requests; responses contain metadata and typed results, not secret values.
`App.svelte` composes per-popout controllers. `session.svelte.js` owns request epochs,
operation ownership, result redaction and the host callback/timer lifetime. Navigation
and privacy events invalidate stale replies; an active mutation stays busy until its
own reply settles. An abandoned preview cancels its native plan, including a late plan.

The inventory project filter belongs to `inventory.svelte.js`. Credential entry and
intake each own a destination and confirmation. All start in the active project;
changing an inventory filter never changes a save destination. Native token copy
remains metadata-only in the renderer. Late import results retain counts and a
source-failure flag while source paths and messages are removed.

## Relay renderer contract

The renderer holds public metadata only. It never receives credential values, keys or
Cloud tokens. Approval passphrases stay in `relay.svelte.js` until their request is sent,
then clear. Privacy events, navigation and capability loss clear relay state and ignore
late replies. An invalid projection clears the view and shows an error.

| Method | Params | Result |
| --- | --- | --- |
| `status` | `{}` | adds `capabilities: ["relay"]` and `relay_pending` for an initialized vault |
| `relay_status` | `{}` | `{ approval_passphrase_set, owner_signed_in, transfer }` |
| `relay_list_approvals` | `{}` | `{ approvals: Approval[], unavailable: Unavailable[] }` |
| `relay_set_approval_passphrase` | `{ approval_passphrase, confirm_approval_passphrase }` | `{ accepted: true }` |
| `relay_owner_sign_in` | `{}` | `{ accepted: true }`; the native host owns the Cloud sign-in |
| `relay_decide_approval` | `{ id, decision, approval_passphrase? }` | `{ accepted: true }` |
| `relay_remove_unavailable` | `{ id }` | `{ accepted: true }`; removes request metadata, never a credential |
| `relay_prepare_transfer` | `{ id, approval_passphrase }` | `{ accepted: true }` after local verification and worker enqueue |
| `relay_confirm_transfer` | `{ id }` | `{ accepted: true }` after the old owner signs and queues the offer |

- `transfer`: `null`, `{ id, stage: "prepare", device, code }` or `{ id, stage: "confirm", from, to, code }`.
- `Approval`: `{ id, tier: "device", device, code }`, or `{ id, tier: "critical", credential, agent, device, action, destination }`.
- `decision`: `deny` or `allow`. Critical requests also support `allow_24h`. Both critical allow decisions require `approval_passphrase`.
- `Unavailable`: `{ id, credential, reason: "expired" | "unknown_credential" }`.

All strings are non-empty. If a mutation reply omits `accepted: true`, the renderer reloads status.
The native bridge supports setup, sign-in, approval listing, allow, deny and metadata removal.
The replacement reports `owner_signed_in` after Cloud confirms its new owner binding.
The old owner's release pause persists for the signed generation. If an offer expires,
start a fresh transfer.
The tray opens Approvals for pending decisions when its popout is closed.

The desktop screenshot in Paper is presentation context, not an application asset.
