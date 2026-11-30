# WispKey Tray

The optional tray application is a desktop extension of the WispKey CLI. The CLI remains the shared core. The tray talks to the vault through authenticated, current-user-only owner IPC and never puts secrets on argv or in an unauthenticated localhost web form.

Use **Settings → Approvals** to set the approval passphrase and connect the owner to Cloud. When a decision arrives and the popout is closed, the tray opens Approvals. The tray menu also shows **Review WispKey approvals** while a decision is pending.

## Quick start

```bash
wispkey tray --ipc-only          # headless owner IPC for tests and desktop hosts
cargo build -p wispkey-tray      # optional GUI binary
wispkey-tray                     # tray icon + local Svelte 5 popout
```

`wispkey tray` starts owner IPC. If `wispkey-tray` is on `PATH` or next to the CLI binary, it also launches the GUI.

The popout can create a new vault or unlock the existing CLI vault. The optional
GUI has no separate credential store. Default workspace builds remain CLI-only.

Click the tray icon to toggle the 460px popout. It centers under the icon when
screen space allows. On macOS, clicking away closes it. On Windows and Linux,
moving focus away clears private form state and returns to Intake. Closing the
popout clears form state and cancels staged imports.
These actions do not lock the shared vault. The header lock control locks immediately. Native file
pickers keep the popout open until selection or cancellation. On Linux, use
**Open WispKey** in the tray menu because the tray backend emits no click events.
Use **Quit** to exit the GUI; the shared owner IPC server remains running.

Tray menu:

- Open WispKey
- Lock vault
- Quit

The hamburger menu opens Intake or Credentials. The gear opens local settings.
Secret fields are masked. Idle timeout, save, cancel, lock, and failure clear
secret form state. Copy actions copy opaque WispKey tokens only. All, Recent and
By project filter credential metadata without revealing stored values.

## Start-at-login platform limits

The Settings dialog stores the `start_at_login` preference in the owner-only
`tray.json` file. On Linux, saving it also creates or removes
`autostart/wispkey-tray.desktop` under the user's configuration directory.
On macOS and Windows, the control is disabled and saving returns `unsupported`;
no login-startup registration is created.

## Owner IPC

The owner has one command dispatcher in `src/owner_ipc/dispatch.rs`. Import plan ownership and wire projections live in `imports.rs`; headless preferences and autostart registration live in `settings.rs`. The facade keeps authentication, framing and platform transport. Private protocol helpers are shared without command modules depending on the dispatcher.

The native tray composes `bridge.rs` (renderer commands and clipboard), `owner_client.rs` (serial owner queue) and `popout.rs` (window lifetime and placement). In the renderer, session/privacy coordination is shared; inventory filters, credential destinations and import destinations have separate owners. See [design.md](design.md) for edit locations.

The server listens on an owner-only Unix socket (`~/.wispkey/owner.sock`, or `$WISPKEY_VAULT_PATH/owner.sock`) and writes `owner.json` for discovery. Unix connections must present the same UID as the server. Socket and metadata files are mode `0600`.

Newline-delimited JSON methods:

- `status`, `initialize`, `unlock`, `lock`
- `list_credentials`, `list_projects`, `list_partitions`
- `create_project`, `create_partition`
- `add_credential`, `add_template`, `generate_login`
- `get_token`, `rotate_credential`, `remove_credential`
- `import_preview`, `import_review`, `import_commit`, `import_cancel`
- `get_settings`, `set_settings`
- `shutdown`

Responses never contain stored plaintext values. Inventory and import review
return metadata only. `get_token` returns an opaque token to the native host for
clipboard copy; the renderer cannot call it or receive that token. The native
bridge supplies file pickers, drop paths, clipboard import and window sizing.
Request bodies are not logged, including malformed clipboard/configuration text.

`generate_login` accepts `name`, `username`, an HTTPS `url`, optional `project` /
`partition`, and `destination_confirmed: true`. It saves a strong unique password
without displaying it, sets lifecycle `pending`, and schedules a review in 180
days. The confirmed project and partition are created if needed. Use the
[browser handoff preview](browser-handoff.md) to approve a fill separately; owner
IPC has no browser-fill or password-reveal endpoint.

## Approve one local command

With the tray open, request one use of a restricted credential through
`wispkey exec --approve --credential NAME --stdin -- /absolute/path/to/program`.
Unlock WispKey in the tray with the vault password to open a 24-hour approval
window. The tray shows the project, credential name, command arguments and working
directory. Select **Approve once** or **Deny** for each command. The CLI sends
the saved value to the approved process over standard input. It resolves the
executable to its canonical path and starts the child with only the platform's
home and system directories in its environment. Requests expire
after two minutes or when the vault session ends.

Locking the vault, replacing the session, changing the password, or restarting
the tray or owner service ends the window. If the tray shows **Unlock approvals**,
unlock again and retry the command. The tray keeps its approval capability in
native process memory. CLI unlock and remembered sessions do not open this window.

## Local import

Drop files, choose a project folder, or select **Clipboard import** in the drop
zone. Project import reuses CLI `.env*` discovery and skips symlinks. Selected
files support `.env*`, flat JSON objects of nonempty string values, and opaque
`.pem`, `.key` and `.secret` files. Clipboard supports the same env/JSON text or
one named secret. Nested JSON and malformed or duplicate keys fail closed.
Other configuration formats are not parsed.

The owner process stages values for at most five minutes, bounded by the current
finite unlock session. Review returns key names, source paths, environments and
duplicate status. Values, tokens and secret fingerprints never enter review.
Limits are 64 files, 1 MiB per source, 8 MiB total and 256 items. Lock, session
replacement, changed source files or changed vault state invalidate the plan.

Confirm the destination and selected items before saving. New projects,
partitions, credentials and audit entries commit in one vault transaction.
Keep, replace or skip a duplicate explicitly; replacement preserves its stored
identity, token and restrictions. Scope conflicts cannot move a credential.

**Store only** leaves source files intact. **Replace HTTP values with tokens** is
an explicit `.env` operation and requires bounded allowed hosts. Database URLs,
key files and other non-HTTP consumers remain store-only; use CLI `run`, `exec`
or `inject` for plaintext at their process boundary. Vault saving completes
before source replacement. A failed source write reports **Not changed** while
keeping the saved credentials. A failed source update does not roll back the vault.

Account access, service adapters and Cloud synchronization are separate work.
This flow is local-only. The approved frames are linked in [design.md](design.md).

## OVH API template

`add_template` with `template: "ovh_api"` creates three `api_key` credentials in one transaction:

- `{prefix}-application-key`
- `{prefix}-application-secret`
- `{prefix}-consumer-key`

If any name already exists or any field is empty, none of the three are saved.

## GUI build dependencies

The tray crate needs platform webview and tray libraries, for example on Debian/Ubuntu:

```bash
sudo apt install libgtk-3-dev libwebkit2gtk-4.1-dev libayatana-appindicator3-dev libxdo-dev
cargo build -p wispkey-tray
```

Default `cargo test` does not build the GUI crate.

## Simulated desktop checks

```sh
python scripts/verify.py --suite tray-simulated
```

This command opens the built popout automatically in headless Chromium and
Firefox, performs the UI actions, and closes the isolated browser contexts.
It covers entry, destination confirmation, picker selection/cancellation,
clipboard import/copy requests, blur, lock, stale replies and closing the popout.
No taskbar clicks, File Explorer access, real vault or system clipboard are used.

The suite also runs native bridge/queue/placement unit tests and real owner IPC
integration tests with disposable vaults. It uses the committed npm lockfiles and
the existing browser fixtures; no test endpoint or startup flag enters the app.
The browser bridge supplies synthetic picker and clipboard results. This proves
the simulated interactions and the separate native/IPC boundaries, not actual
OS dialog behavior, clipboard delivery or system-tray menu clicks.

## IPC troubleshooting

Windows owner IPC calls allow five seconds each for connection and request writing, then 30 seconds for the response. A timeout does not cancel admitted owner work; check the result before retrying. Timeout messages identify the phase and prior phase durations without request contents. Server logs include request-handling duration and success status. If a launcher captures stderr, it must continuously drain the pipe; an unread log pipe can stall request handling. The integration harness drains logs while retaining at most 256 KiB, and tests log pressure and concurrent clients without automatic retries.

## Moving the relay owner

Use signed transfer in the tray while both machines are available. Vault backups
preserve credentials and omit the relay device keys. A restored vault on a new
machine still needs the current owner's signature to take over the Cloud relay.
Recovery after losing the current owner machine is a separate, unsupported flow.

## Desktop dry-run bundles

A manual Release run with `dry_run=true` builds paired CLI and tray binaries for
macOS Apple Silicon, macOS Intel, and Windows x64. The
`desktop-tray-<target>-<commit>` run artifact contains the archive and
`SHA256SUMS.txt` for seven days. The job rebuilds the embedded UI, tests the tray,
checks the extracted binaries and `VERSION`, and attests the bundle. Both
binaries must stay in the same directory so `wispkey tray` can find the GUI.

For a Mac upgrade, select `aarch64-apple-darwin` on Apple Silicon or
`x86_64-apple-darwin` on Intel. Verify the archive against the reviewed commit
before replacing the installed pair:

```sh
gh attestation verify "$archive" --repo rankupgames/wispkey \
  --signer-workflow rankupgames/wispkey/.github/workflows/release.yml \
  --source-digest "$commit" --deny-self-hosted-runners
```

Tag runs publish the standalone CLI through the regular release workflow.

## Frontend build maintenance

The tray embeds `ui-dist/index.html`; it must boot without a dev server or
separate JavaScript/CSS downloads. Use Node.js 24 LTS (CI), or Node.js 22.12+,
and run `npm ci` followed by `npm run build` in `crates/wispkey-tray/ui`.
Commit the rebuilt HTML alongside source or toolchain changes. The browser
suite exercises the production bundle in Chromium and Firefox with synthetic
owner IPC, including an external-asset-blocked bootstrap check. Native webview
and human OS-consent acceptance still require the platform-specific checks.

The committed npm lockfile owns the reviewed toolchain versions. Keep Vite and
its source-map tooling on patched releases that satisfy the seven-day npm
release-age gate. Rebuild and test the single-file bundle after toolchain
updates; do not bypass release-age or peer-dependency checks.

The [Vite 7 migration](https://v7.vite.dev/guide/migration) and
[Vite 8 migration](https://vite.dev/guide/migration) change bundlers and default
browser targets. Explicit compile targets preserve the previous Vite 6
JavaScript baseline (Chrome 87, Edge 88, Firefox 78, Safari 14), rather than
silently raising native webview requirements. This does not claim runtime
acceptance on every historical browser. `vite-plugin-singlefile` 2.3.3 supports
Vite 8's bundler and keeps assets inline; the artifact regression checks that
future plugin changes do not split them out.
