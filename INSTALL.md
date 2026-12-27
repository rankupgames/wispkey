# Install and Verify WispKey

Build from source with the [README](README.md#get-started). The tagged release workflow can publish signed, checksummed CLI binaries for Linux, macOS, and Windows. The install methods below require the matching published artifact.

## Install

### Homebrew (macOS and Linux)

Set `WISPKEY_CLI_TAG` to a published CLI release tag (`vX.Y.Z`).

```bash
: "${WISPKEY_CLI_TAG:?Set WISPKEY_CLI_TAG to a published CLI release tag}"
tmp_dir="$(mktemp -d)"
tap_name="local/wispkey-install-$$"
cleanup() {
  brew untap "$tap_name" >/dev/null 2>&1 || true
  rm -rf "$tmp_dir"
}
trap cleanup EXIT

formula_url="https://github.com/rankupgames/wispkey/releases/${WISPKEY_CLI_TAG}/download/wispkey.rb"
brew tap-new --no-git "$tap_name"
tap_dir="$(brew --repository "$tap_name")"
curl --fail --location --silent --show-error "$formula_url" --output "$tmp_dir/wispkey.rb"
cp "$tmp_dir/wispkey.rb" "$tap_dir/Formula/wispkey.rb"
HOMEBREW_NO_AUTO_UPDATE=1 brew install --formula "$tap_name/wispkey"
wispkey --version
```

Homebrew's current formula loader does not accept arbitrary remote formula URLs. This temporary-tap flow installs the platform-matching signed archive from GitHub Releases and checks its SHA-256 digest before extracting.

### Cargo (all supported targets)

```bash
cargo install wispkey --locked
```

For a non-dry-run tag operation, the release workflow checks `CARGO_REGISTRY_TOKEN` before any external publication, then verifies this path with a fresh `cargo install` from crates.io after publication.

### GitHub Release archives

Download the archive for your platform from [Releases](https://github.com/rankupgames/wispkey/releases):

| Platform | Archive |
|----------|---------|
| Linux x64 | `wispkey-x86_64-unknown-linux-gnu.tar.gz` |
| Linux ARM64 | `wispkey-aarch64-unknown-linux-gnu.tar.gz` |
| macOS Intel | `wispkey-x86_64-apple-darwin.tar.gz` |
| macOS Apple Silicon | `wispkey-aarch64-apple-darwin.tar.gz` |
| Windows x64 | `wispkey-x86_64-pc-windows-msvc.zip` |

Each archive contains `wispkey` (or `wispkey.exe`), `LICENSE`, `README.md`, and a `VERSION` file with the crate version and source commit.

### Desktop releases

For releases tagged `desktop-v*`, download the `wispkey-with-tray` archive for
your platform and `SHA256SUMS.txt`. Verify the checksum and the archive's GitHub
build attestation before extracting it. Keep `wispkey` and `wispkey-tray` together
in the install directory. Start the desktop with that directory's `wispkey tray`.

On macOS, start the installed release once with the default vault. WispKey
adds `~/Applications/WispKey.app` and enables **Start at login**. Press
**Command–Space**, type **WispKey**, then press **Return** to start the tray
or show the existing panel. To start manually, turn off **Settings → Startup
→ Start at login**. After a manual upgrade, run the new release once to
refresh the Spotlight launcher.

### Update the desktop

The tray shows a download icon beside the vault status when a newer stable
desktop release is published. Click it to see download and verification
progress. **Install and restart** replaces the verified CLI and tray together
and restarts the owner service and any standard loopback proxy in use.
Keep the two executables and the release's `VERSION`, `README.md` and
`LICENSE` files in a dedicated, writable install folder. The tray uses the
authenticated GitHub CLI to verify the build attestation before installation.

Update the owner computer first, then update each other machine using the
platform bundle from the same release. Reconnect any running MCP clients,
including T3 sessions, so they launch the updated executable. Install manually
on headless machines and on machines with binaries copied onto `PATH`.
If another process holds the Windows executables open, close or reconnect
that client and retry. Stop custom proxy configurations before installing,
then restart them with their original arguments.

Keep each role's data directory and `WISPKEY_VAULT_PATH` setting through updates.
The requester grant and pairing keys stay in the existing requester directory.
Run `wispkey cloud relay status` under the same account and data directory before
and after the update to verify requester identity. An expired OAuth grant needs
sign-in under that same account and data directory.

## Verify checksums

Download `SHA256SUMS.txt` from the same release, then verify the archive you fetched:

```bash
# GNU coreutils
sha256sum -c SHA256SUMS.txt --ignore-missing

# macOS: set this to the archive you downloaded.
archive="wispkey-aarch64-apple-darwin.tar.gz"
entry="$(
  awk -v file="$archive" '$2 == file { print; count++ } END { if (count != 1) exit 1 }' SHA256SUMS.txt
)" || {
  echo "missing or duplicate checksum entry for $archive" >&2
  exit 1
}
printf '%s\n' "$entry" | shasum -a 256 -c -
```

Verification must report `OK` for the file you downloaded. Do not install an archive whose digest is missing or mismatched.

On Windows, hash the zip and compare it to the matching line in `SHA256SUMS.txt`:

```powershell
Get-FileHash .\wispkey-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

## Verify Sigstore signatures and provenance

Desktop and standalone CLI releases use a GitHub build attestation for each
archive. Standalone CLI releases also sign the checksum file with Cosign.
The attestations identify this repository, the Git commit and
`.github/workflows/release.yml`.

### GitHub CLI (attestations)

```bash
gh attestation verify wispkey-x86_64-unknown-linux-gnu.tar.gz \
  --repo rankupgames/wispkey
```

Repeat for the archive you installed. A successful check proves the file was built by the WispKey release workflow from the tagged commit.

### Cosign (standalone CLI checksum signature)

```bash
cosign verify-blob \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/rankupgames/wispkey/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS.txt
```

Then re-run the checksum verification above so the signed digest list matches the files on disk.

## SBOM

The CycloneDX 1.5 software bill of materials lists Rust dependencies across
all targets, including build dependencies. Desktop releases use the tray
crate as the root so the inventory covers both the CLI library and native
tray libraries. This inventory excludes npm packages and operating system
libraries.

For a desktop release that includes `wispkey-desktop.cyclonedx.json`, download
it with the archive and check both against `SHA256SUMS.txt`. Set `tag` to the
desktop release you downloaded. Verify the signed inventory against the commit
that the tag points to.

```bash
commit="$(gh api "repos/rankupgames/wispkey/commits/${tag:?Set the desktop release tag}" --jq .sha)" || exit 1
gh attestation verify wispkey-desktop.cyclonedx.json \
  --repo rankupgames/wispkey \
  --signer-workflow rankupgames/wispkey/.github/workflows/release.yml \
  --source-ref refs/heads/publish --source-digest "${commit:?Missing release commit}" \
  --deny-self-hosted-runners
```

Standalone CLI releases use the CLI crate as the root. Verify their inventory
with the following command.

```bash
gh attestation verify wispkey.cyclonedx.json --repo rankupgames/wispkey
```

## Fail-closed publication

For a non-dry-run tag operation, the Cargo registry token preflight and every pre-publication gate must succeed before external publication starts:

- `cargo fmt --check`, clippy, tests, `cargo audit`, and `cargo publish --dry-run`
- native builds for Linux x64/ARM64, macOS x64/ARM64, and Windows x64
- archive smoke tests of the downloaded binary on each of those platforms
- Homebrew formula install and formula test of the macOS archive
- SHA-256 checksums, CycloneDX SBOM, Sigstore checksum signatures, and build provenance

If a pre-publication gate or the token preflight fails, GitHub Releases, the Homebrew formula, and crates.io are not updated.

External publication is sequential, not atomic: the workflow publishes the GitHub Release, tests the published Homebrew formula, publishes to crates.io, and then runs the crates.io install acceptance check. A later failure can leave an earlier destination updated. For recovery, inspect the existing release and crates.io version before retrying, then use GitHub Actions' `Re-run failed jobs` after fixing the failed step. Do not try to republish a version that is already present on crates.io; crate versions are immutable.
