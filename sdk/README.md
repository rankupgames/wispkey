# Python SDK and shell adapters

Use an absolute path to a trusted WispKey executable and a trusted Python on PATH. The SDK uses the existing CLI session.
It has no account login, credential export, shell command, or automatic retry API.

| Contract | Runtime | CLI | Public result |
| --- | --- | --- | --- |
| Python `wispkey_sdk` 1.0.0 | CPython 3.11–3.13 | WispKey 1.0.0 | `Status` or `Receipt` |
| Bash `wispkey_probe` and PowerShell `Invoke-WispKeyProbe` | Same Python on PATH | Same CLI | One v1 JSON receipt |

For development, use the matching `1.0.0-dev` CLI with a disposable test vault only.
Test each new CLI version and runtime against the contract before extending this table.

## Python

Review the package first. It has no runtime dependencies or install hooks. Put
`sdk/python` on the application's module path or install it in a virtual environment
with `python -m pip install ./sdk/python`. Remove an installed package with
`python -m pip uninstall wispkey-sdk`.

- [Local status](python/examples/status.py) reads only the session and proxy flags into the result.
- [Inventory probe](python/examples/probe.py) requests one HTTPS read from a paired requester. A release means the operation ran. Check the HTTP status separately.

```sh
python sdk/python/examples/status.py "$CLI"
python sdk/python/examples/probe.py "$CLI" "$CONFIG" inventory
```

Append `--dry-run` to a probe command or shell adapter call to check the reviewed scope without invoking the CLI or requesting approval.

## Review a provider

Copy the [sample](python/examples/probe.json) into a private configuration directory.
Compare the diff with the sample. Confirm the provider name, enrolled project, credential
name, exact host, HTTPS path and GET or HEAD method. Keep all fields public. The path
must have no query, fragment, escapes or relative components. Never put a token in a path.
The provider argument must match the reviewed name. Configuration is input to the request.
It cannot grant access. WispKey checks pairing, destination, scope, lifecycle, ring,
approval and audit at operation time. A probe does not return headers, a body or a credential.

Use the existing owner-only `wispkey exec` or `run` command separately for a
plaintext-consuming child. That child can read the credential.

## Shell adapters

Review one of these profile diffs, or apply the added line in the current shell only.
Use an absolute path to the reviewed file. Neither file performs an action on load.

```diff
--- .bashrc
+++ .bashrc
@@
+source "$SDK/shell/wispkey.bash"
```

```diff
--- $PROFILE
+++ $PROFILE
@@
+. (Join-Path $SDK 'shell/WispKey.ps1')
```

With `SDK` set to the absolute SDK directory, use
`wispkey_probe "$CLI" "$CONFIG" inventory` in Bash or
`Invoke-WispKeyProbe $CLI $CONFIG inventory` in PowerShell.
Both take exactly three positional arguments and call the same Python module in isolated mode.
Bash returns the process status. PowerShell exposes it in `$LASTEXITCODE`.
Code 0 indicates release, 1 a known non-release receipt, and 2 an input or execution error.
For `outcome_unknown` or `request_unconfirmed`, check the request with the owner before retrying.

To uninstall, remove the added profile line and use `unset -f wispkey_probe` or
`Remove-Item Function:Invoke-WispKeyProbe` in open shells. The adapters do not store settings.

## Offline checks

Build with `cargo build --locked --bin wispkey`. Run
`python -B sdk/python/test_sdk.py target/debug/wispkey` (add `.exe` on Windows).
The suite requires Bash, plus PowerShell on Windows. It creates a disposable vault, checks
both examples and the unpaired requester, and supplies synthetic signed-result projections
to test receipt decoding. It does not sign in, make a provider request or run the tray.
