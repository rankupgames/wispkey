# Local browser login handoff (preview)

An agent can request a website login fill and poll its status without receiving
the username/password payload. A person opens the site in a **separate,
human-controlled browser profile**, reviews the request in the WispKey extension,
and verifies with Windows Hello or macOS Touch ID. WispKey fills the form but never submits it.

This source-build preview targets Chrome, Edge and Firefox on Windows 11 and
macOS with enrolled, available Touch ID. Windows Hello must be configured on
Windows. macOS uses biometric-only LocalAuthentication, with a fresh context and
no reuse of a recent device unlock. There is no password or approval-button
fallback on macOS; absent, unenrolled or locked-out biometrics refuse fills.
Linux still refuses fills because it has no OS approval backend.
The extension is not yet published in browser stores or included in release archives.

The source-built browser host and CLI use the WispKey Dev vault at
`~/.wispkey-dev`, even in optimized builds. Use only synthetic logins in this
preview. Unlocking the installed owner vault does not unlock the Dev host.
Keep your normal MCP clients on the installed release.

## Set up the human profile

Create a separate profile that your agent/browser automation cannot control.
Do not enable remote debugging in that profile, expose it to a browser-control
MCP server, or install the extension in the agent's profile. Native host
registration is per OS user, **not** per browser profile; install the
extension only in the intended human profile.

### Windows setup

From the repository root:

```powershell
cargo build --release --bin wispkey --bin wispkey-browser-host
npm --prefix extensions/browser-extension run build
$env:PATH = (Resolve-Path ./target/release).Path + [IO.Path]::PathSeparator + $env:PATH
```

Start a dedicated test MCP client from this terminal using `wispkey mcp serve`. The `PATH` change above applies only to this terminal and its child processes.

Chrome/Edge: enable developer mode at `chrome://extensions` or `edge://extensions`,
choose **Load unpacked**, and select `extensions/browser-extension/dist/chromium`. Copy its
extension ID and register that exact ID:

```powershell
./packaging/browser/install-browser-host.ps1 -Browser Chrome -ExtensionId '<extension-id>'
# Or -Browser Edge with the ID from Edge.
```

Firefox: open `about:debugging#/runtime/this-firefox`, choose **Load Temporary
Add-on**, and select `extensions/browser-extension/dist/firefox/manifest.json`. Register it:

```powershell
./packaging/browser/install-browser-host.ps1 -Browser Firefox
```

Firefox temporary add-ons disappear when Firefox restarts; reload the add-on for
each development session. A persistent release needs Mozilla signing. Chromium
unpacked IDs can change when the extension directory moves; register the new ID.

The installer uses `HKCU`, needs no administrator rights, and writes only a native
host manifest under `%LOCALAPPDATA%\WispKey\BrowserHost` plus the selected browser's
`NativeMessagingHosts\com.wispkey.browser` registry key. `-HostPath` can select a
different build. It does not install an extension or change a browser profile.
To uninstall, remove the extension, that browser's registry key, and its manifest
(`chrome.json`, `edge.json` or `firefox.json`). Rebuild/re-register after moving the binary.

### macOS setup (explicit user action)

Build with Rust and Apple's command-line SDK, Node for the extension, and
Python 3.10+ for the installer:

```sh
cargo build --locked --release --bin wispkey --bin wispkey-browser-host
npm --prefix extensions/browser-extension ci
npm --prefix extensions/browser-extension run build
```

Load the extension manually in the separate human profile as described above.
For Chrome/Edge, copy the actual unpacked extension ID from that browser. First
inspect the installer plan, which creates no files:

```sh
python3 packaging/browser/install-browser-host-macos.py --browser Chrome \
  --extension-id '<extension-id>' --host-path "$PWD/target/release/wispkey-browser-host"
# Firefox: --browser Firefox, without --extension-id
# Edge: --browser Edge, using Edge's extension ID
```

Only after reviewing that exact manifest, rerun with `--install` to register it.
The script refuses root/sudo, invalid IDs, missing/non-executable or shared-writable
hosts, unsafe host ancestors, insecure/symlink registration directories, and
existing manifests. Canonical host ancestors must be owned by root or the current
user and prevent untrusted entry replacement (sticky shared ancestors such as
`/tmp` are accepted only with trusted owners throughout the path). The canonical
host path is checked again before publication; a newly redirected path is refused. It
writes an owner-only manifest under the selected browser's user directory:

| Browser | Directory below your home |
| --- | --- |
| Chrome | `Library/Application Support/Google/Chrome/NativeMessagingHosts` |
| Edge | `Library/Application Support/Microsoft Edge/NativeMessagingHosts` |
| Firefox | `Library/Application Support/Mozilla/NativeMessagingHosts` |

The filename is `com.wispkey.browser.json`. It points at the canonical absolute
host binary; it does not copy binaries, install extensions, enroll biometrics,
change browser/security settings, add autostart or request persistent access.
Keep the build at that path. To uninstall, manually remove the selected manifest
and extension. To change registrations, inspect and remove the old manifest
before installing its replacement. No automatic overwrite or system-wide path
is supported. Signing/distribution and installed-browser acceptance remain
separate release gates; do not disable Gatekeeper or change security policy.

The host shows a read-only metadata window and Apple's Touch ID prompt. Closing
the window or cancelling the prompt denies the request. A fresh request is
required after denial or unavailable verification. The prompt is bounded by the
request deadline and at most 110 seconds. The host invalidates its LAContext on
every exit and reopens the vault session only after successful verification.

For an existing account, use the owner-only [typed existing-login entry/update](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/existing-website-login.md) commands. They preserve the supplied password; do not generate a replacement for an existing account unless a password change is intended.

## Generate, request, approve, fill

Unlock WispKey normally. Use **Generate website login** in the optional desktop
tray, or the existing `login generate` CLI / `wispkey_generate_login` MCP tool.
The desktop job application preset selects project `career-ops` and partition
`job-applications`. Confirm the destination before generating; missing projects
and partitions are created for this desktop flow. The login is
encrypted and saved as `pending` with a 180-day review reminder; its password
never enters the desktop form or its IPC response.

An agent then calls:

```json
{
  "name": "wispkey_request_browser_fill",
  "arguments": {
    "name": "acme-careers",
    "project": "career-ops",
    "origin": "https://careers.example.com",
    "requester": "career-ops-agent",
    "reason": "Create the application account I requested"
  }
}
```

The result contains only `request_id`. In the human profile, navigate to the
matching HTTPS page, open the extension, confirm that this is your human profile,
and select the request. Review the full origin, project/name, requester and reason
before approving in the OS verification prompt. Requester and reason are **unverified
agent-supplied labels**, not proof of identity. Denying a request never decrypts it.

The extension needs one visible username/email field and one password field in
the top-level form. It recognizes `autocomplete="username"` and
`autocomplete="email"` on text/email inputs, including section and supported
contact prefixes. If neither is declared, it accepts one email input or one
otherwise-unclassified text input. Fields with other declared purposes (names,
addresses, OTPs, payment fields, or unknown purposes) are never username fallback
candidates and remain untouched. Controls linked with `form="id"` are supported.
Separate email and username inputs remain ambiguous until distinct profile values
are supported; WispKey does not guess or copy one identity into both.

Two password fields are supported only when both explicitly declare
`autocomplete="new-password"`; both receive the same saved password. Ambiguous
forms, hidden/disabled fields (including disabled fieldsets), iframes, unsupported
password purposes, and different submission origins are refused. The selected
form, input elements, field purposes and submission destinations must still match
the inspected mapping after approval. A changed or replaced target requires a
fresh request. Unrelated profile fields and consent controls are never changed.
There is no broad host permission, persistent content script, clipboard use,
automatic form submission, or external messaging endpoint.

```json
{
  "name": "wispkey_browser_fill_status",
  "arguments": { "request_id": "<id-from-request>" }
}
```

States: `pending`, `approved`, `denied`, `completed`, `failed`. `approved` means
OS verification succeeded and the payload was consumed once. `completed` is the
extension's report that it set the fields; it is **not** evidence of submission,
successful login, or account creation. Keep the site open while approving.
Reopen the extension to see the last local result if OS verification closed its popup.
Confirm account creation yourself, then use `wispkey login activate <name>`.

## Boundaries and recovery

- Requests last five minutes and bind the credential ID, project, exact HTTPS
  origin (including a non-default port) and credential revision. Deletion,
  replacement, edits, archival, expiry, denial, or prior consumption prevents
  disclosure. Concurrent consumers have at most one successful release.
- The host closes its vault before prompting and reopens the unlocked session
  afterward. Locking or session expiry during approval prevents release.
- Filling uses a one-use Port attached to the original top-level document. A
  navigation during approval disconnects it. Origin and form checks run again
  just before filling. Passwords are sent only through the browser's private
  native-messaging pipe and its document Port, never through MCP or owner IPC.
- Native messaging uses framed stdin/stdout as required by the browser protocol.
  `wispkey-browser-host` is a dedicated transport binary, not a reveal command or
  normal JSON CLI. Do not capture its transport output or enable payload logging.
- The extension checks each reply against the request. If the host does not
  confirm completion, the fields may already contain the login. Check the form
  and the request status before you request another fill.
- Request, approval, denial, completion and failure events contain metadata only.
  Approval fails closed if its audit write fails. Expiry is applied when requests
  are next accessed; terminal request metadata is retained for up to a day.
  Transient browser requests are omitted from encrypted backup/export bundles.
- A failed fill never deletes the saved credential. Fix the form/profile/session
  and request a fresh approval. Request IDs do not confer approval or allow replay.
- Separate profiles protect against accidental disclosure to browser automation;
  they are **not an OS security boundary**. The destination website necessarily
  sees the filled password. An agent with DOM access to that profile, malicious
  extensions, or code running as the same OS owner can read it. WispKey's existing
  owner-only `exec`/`run`/`inject` tools also permit intentional plaintext egress.
  Use OS-account/process isolation if your agent has unrestricted shell access.

## Verification

```powershell
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
npm --prefix extensions/browser-extension test
npm --prefix extensions/browser-extension run build
npm --prefix extensions/wispkey-tray/ui ci
npm --prefix extensions/wispkey-tray/ui run build
cd extensions/browser-extension
npm ci
npx playwright install chromium firefox
npm run test:browser
cd ..
cargo check -p wispkey-tray
```

Automated tests cover metadata-only MCP/native responses, framing, migration,
expiry, denial, credential changes, concurrent consumption, audit failure, origin
and form checks, and navigation during approval. Chromium and Firefox fixtures
exercise real DOM/layout and the popup with synthetic data and mocked extension
transport. They do not verify extension installation or bypass OS verification.
The browser suite also tests the built tray UI with a mocked owner IPC bridge.
Build the tray UI first, or use `python ci/verify.py --suite browser` to run
the steps in order. See [the feature validation map](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/testing.md) for all suites.
Before release, smoke-test both actual browser families in a disposable human
profile with synthetic logins: approve/cancel OS verification, navigate during
approval, lock the vault during approval, fill a login/signup form, verify no
submission, and inspect metadata-only request status. The real Windows Hello/Touch ID
prompt and browser extension installation require a human check. See the
[macOS trust boundary and acceptance record](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/macos-browser-approval.md).

Protocol references: [Chrome native messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging),
[Firefox native messaging](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging),
[Windows desktop user verification](https://learn.microsoft.com/en-us/windows/win32/api/userconsentverifierinterop/nf-userconsentverifierinterop-iuserconsentverifierinterop-requestverificationforwindowasync).

Reusable encrypted identities can be selected before generating a login; see
[signup profile setup and regression suites](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/signup-profiles.md). Native macOS
setup and outstanding human acceptance are documented in
[macOS browser approval](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/macos-browser-approval.md). The Cloud metadata relay
remains separate work.
