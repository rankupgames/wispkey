# Master password change

The owner IPC method `change_master_password` replaces the vault master password.
The tray Settings screen uses it while the vault is unlocked. There is no CLI
command.

```json
{"id":"1","method":"change_master_password","params":{
  "current_password":"...","new_password":"...","confirm_password":"..."
}}
```

The result is `{"session_active": bool, "protector_cleared": true}`. The three
fields are redacted from owner IPC logs.

## Rules

- The current password must verify. The new password and the confirmation must
  match, must not be empty or whitespace only, and must differ from the current
  password.
- The change takes the exclusive lifecycle lease. Any other open vault handle,
  such as `wispkey serve`, `wispkey mcp serve`, or a running CLI command, makes
  the call fail with `busy`. Stop those processes first, then try again.
- One `BEGIN IMMEDIATE` transaction re-encrypts every credential and signup
  profile with the new key, rebinds Cloud sync hashes, writes the new password
  hash, and records the `MasterPasswordChanged` audit event. Any failure rolls
  back all of it, and the old password stays valid.
- Before commit, the change deletes the session file and the remembered
  protector. After commit, it writes a new session. If that write fails, the
  result has `session_active: false`; unlock again with the new password.
- If the commit fails after the session is cleared, the old password stays valid
  and the owner must unlock again.

## Error codes

| Code | Cause |
|------|-------|
| `invalid_input` | Missing field, mismatch, empty input, or new password equal to the current one |
| `unauthorized` | Current password is wrong |
| `busy` | Another process holds the vault open |
| `not_initialized` | No vault exists |

## Effects to know

- The bundle passphrase for exports, backups, and Cloud sync does not change.
- Existing `.wkbackup` files still need the old master password after restore.
- The remembered protector is always removed. Run `wispkey unlock --remember`
  again if you use headless unlock.
- Sessions, operation grants, and browser fill requests bound to the old key
  become invalid.
- Audit token fingerprints made before the change do not correlate with new ones.
- Cloud sync records keep their state. A pending upload whose hash cannot be
  rebound shows as a local change on the next sync.

## Tray outcomes

- The tray clears all three fields on submit and never retries.
- `busy` asks the owner to stop the WispKey proxy and MCP server, then try again.
- `session_active: false` opens Unlock with "Password changed. Unlock with the
  new password."
- A timeout does not report failure, because the change may have committed. The
  tray refreshes the vault status instead.
