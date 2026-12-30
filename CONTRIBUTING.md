# Contributing to WispKey

Thanks for your interest in contributing to WispKey. This document covers the basics.

## Getting Started

```bash
git clone https://github.com/rankupgames/wispkey.git
cd wispkey
cargo build
cargo test
```

### Development identity

Use only WispKey Dev for development and agent tests. Verify the CLI reports
`-dev` before using its matching tray. A release in a temporary folder is
still production. Each user can run one Dev tray and one production tray,
regardless of vault path or installation directory.

Both debug and optimized source builds report a `-dev` version.
WispKey Dev uses `~/.wispkey-dev` for the
vault, session, IPC, relay pairing and proxy discovery. Its proxy chooses
a free port. For unattended tests set `WISPKEY_VAULT_PATH` to a new private
directory under the system temporary directory. Use synthetic credentials.
Never copy an owner vault into a test directory.

Use the installed CLI and tray for owner operations. If the installed release
cannot read a newer schema, use a compatible published release. Do not launch
a source build as a repair tool or change the database version by hand.
The release workflow sets `WISPKEY_RELEASE_VERSION` only while building
distribution binaries. Cargo registry packages also use the release identity.

Source builds can send feature counts to a local WispKey Cloud development
service. This is off by default. In a `wispkey-cloud` checkout with the
`dev:usage` script, run `npm run dev:usage` and set `WISPKEY_LOCAL_USAGE_PORT`
to its port. Each invocation of `doctor`, `env list`, `integrate` or
`project list/current/create/delete/use` sends one fixed byte to `127.0.0.1`,
even if the command fails. Opening the tray from its icon or menu also counts.
Use a port from 1024 to 65535. Set `DO_NOT_TRACK=1` to stop counting.
Distribution builds and sessions with `CI` or `SSH_CONNECTION` set skip these development counters.

For [optional product analytics](USAGE.md#optional-product-analytics), configure the release repository variable `PUBLIC_POSTHOG_PROJECT_TOKEN` with the public project token. Never use a personal key. Distribution builds without a valid public token keep reporting disabled.

### Local verification

Run this from the WispKey checkout or a linked worktree.

```bash
python3 ci/verify.py --suite local
```

Use Python 3.10+, Git, Bash, the Rust toolchain below, Node 24.21+ (24 LTS)
and npm 11.14.1+. On macOS and Linux, install the OpenSSH client tools
(`ssh`, `ssh-add`, `ssh-keygen`) for local authentication and Git signing.
Keep `wispkey-cloud` and `wispkey-browser-extension` beside
the main checkout, or set `WISPKEY_CLOUD_DIR` and `WISPKEY_EXTENSION_DIR`
to their absolute paths. The first run can download locked packages and
Playwright Chromium. It requires no Clerk, Cloud or PostHog account.

Add `--debug` for stage times, source revision, development version, test
counts and encryption checks. Failed Node tests report their number and
known test file locations. Child logs and environment values stay private.
The suite reuses Cargo's build directory. Each run installs Cloud and UI dependencies
in its own temporary directory and removes its vaults, browser profile, local
databases and signing material on exit. It leaves peer checkouts untouched.

Reuse the names, host and agent run in [local-vault.json](ci/fixtures/local-vault.json).
The Cloud checkout supplies the sync accounts, partition and test markers in
`tests/fixtures/local-sync.json`. Keep only synthetic data in these files.
The suite creates fresh vaults and sessions each time.

The suite checks loopback OAuth, signed Clerk fixtures, scoped sessions,
browser handoff, consent and local feature counts. Node tests check approval
and inventory state, including a ring change that reports success while
the stored ring stays unchanged. The suite verifies critical-key
denial and a fixed SSH command against a disposable loopback server with
one key and no remote helper. On macOS and Linux it also tests one-use
instance grants, host pin rejection, failed and uncertain command outcomes,
and the next `exec` after a ring change in a private terminal. Two synthetic CLI sessions
exercise encrypted sync and recovery against a local Worker. The suite tests
the CLI archive with an ephemeral key and signs a temporary CLI copy ad hoc
on macOS. Keep installed-client, live sign-in and signed distribution checks
in release acceptance.

On macOS and Linux, the local suite connects the bundled tray page in
offline Chromium to a disposable Dev CLI running `tray --ipc-only`. The
page and real MCP tools share a fresh vault for each test. They check
credential changes, critical access, run approval and revocation, stale
reviews and unlock methods. On a Mac the suite checks that only the
`trusted-devices` build offers Reveal and Copy for a critical secret.
It never opens a native tray window or copies a secret to the clipboard.
Use `python3 ci/verify.py --suite browser`
for the separate Chromium and Firefox tests with simulated owner replies.

The suite builds a separate CLI with `--features trusted-devices` after the
default build. A Rust test executable supplies synthetic owner and browser
confirmations. Only the test executable accepts those fixtures. The local
Worker exercises signed device requests, approval races, selective revocation,
rotation, interrupted replies and offline recovery. The fixture checks
credential canaries and the 30-second revocation limit. Physical devices,
OS prompts and a production rollout require separate acceptance.

### Prerequisites

- Current stable **Rust** via [rustup](https://rustup.rs)
- `kache` on `PATH`, used by `.cargo/config.toml` for local Rust builds.
  Set `RUSTC_WRAPPER` to an empty value to build without it, as hosted CI does.
- SQLite is bundled via `rusqlite`.
- For the browser/tray UI, use **Node.js 24 LTS** (CI), or Node.js 22.12+.
  CLI-only development does not require Node.js.

## Development Workflow

The vault, session, and cryptography live in `src/core`. CLI, MCP, relay, and
proxy features live in `src/modules`, with public entry points in `src/lib.rs`.
The native browser host lives in `src/extensions`. The tray and browser preview
packages live in `extensions`. Repository checks and release tools are in `ci`.

Run `python3 ci/verify.py --all` for the CLI, browser UI, and automation suites.
Use `--help` to list optional native and destination suites. Fixtures use synthetic
data. Run `cargo test --locked --test tools` for the CLI and MCP fixture vaults,
and `cargo test --locked --test exec_shell` for `exec` inside a Bash script.
Installed browser, native approval, and real destination checks need
separate acceptance. [Feature coverage and acceptance procedures](https://github.com/rankupgames/wispkey/blob/0d499b5a916c5f17b0c661860433e1091dd4a069/docs/testing.md)

Run `python3 ci/checks/verify_paired_sync.py` with cached dependencies to build two development CLIs with different feature sets. The test uses fresh processes and synthetic vaults against the authenticated loopback fixture. It reports both binary digests, fixture and schema source digests and host platform. It does not sign in to a service or certify an installed release.

For release acceptance, record both installed candidate versions and digests, supported OS builds, authenticated service revision and schema, and the reviewed account and partition. Verify both directions, scoped use, revocation, conflict recovery and restart against that exact combination. Keep that check open until a separate live trial is approved and passes.

1. Fork the repo and create a feature branch from `main`
2. Make your changes
3. Run the full check suite:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

Default `cargo test` and `cargo clippy` build the CLI crate only (`default-members = ["."]`). InstaBox runs the Linux checks. Windows and macOS have [separate native checks](.github/workflows/ci.yml). GUI dependencies remain optional for CLI development. To reproduce the native tray checks on Debian/Ubuntu:

```bash
sudo apt install libgtk-3-dev libwebkit2gtk-4.1-dev libayatana-appindicator3-dev libxdo-dev
npm --prefix extensions/wispkey-tray/ui ci
npm --prefix extensions/wispkey-tray/ui run build
cargo build --locked -p wispkey-tray
cargo test --locked -p wispkey-tray
```

On macOS and Windows, run the same commands without the Linux package install.
For the optional trusted-device build, use `cargo build --locked -p wispkey-tray --features trusted-devices`.
The tray test harness runs without opening windows. The CLI test suite
includes `cargo test --locked --test owner_ipc`, including concurrent clients,
bounded log-pressure capture, authentication, and redaction with temporary
vaults and synthetic values. Interactive tray menus, webview focus, OS approval,
and desktop integration still need a manual check in a real desktop session.

To reproduce the Linux feature job:

```bash
cargo clippy --locked --all-targets --features vsock -- -D warnings
cargo test --locked --features vsock
cargo test --locked --no-default-features vsock_without_platform_feature
```

These checks compile the AF_VSOCK implementation and exercise applicable tests;
they do not require or claim a working AF_VSOCK device on hosted runners. A real
guest/host connection still requires a VM integration run. The default builds
test the unsupported-feature error, and Unix tests cover the separate
Firecracker UDS bridge.

See [tray usage](USAGE.md#desktop-and-browser-handoff) for owner IPC and tray usage.

4. Open a PR against `main`.

### CI credential ownership

Use infrastructure-managed credentials scoped to each job. Keep release credentials out of InstaBox checks. An operator can use WispKey to inspect a failure or provision a credential directly into the platform's secret store. Keep that handoff outside the pipeline.

When changing authentication, verify that checks, status reporting and authorized deployment steps work with the owner device offline. A missing binding must fail the affected step without falling back to a personal vault. Tests of WispKey itself use disposable vaults and synthetic secrets.

### Jenkins platform checks

[The declaration](.github/jenkins.yml) defines eight independent checks for
`main` and same-repository PRs into `main`. Each reports its own
`jenkins/wispkey/<lane>` status after worker cleanup. Linux runs the four
`ci/check.sh` suites and cross-node acceptance. The browser job also runs
automation and compares the extracted extension archive with the build.
Windows runs both native suites. The two Mac jobs run one suite each.

Jenkins sends a Git archive to Linux and Windows. Keep the `export-subst`
rule for the CLI package revision. Provision Git, Python, stable Rust, Clippy,
rustfmt, Node 24 and npm with the seven-day age gate on the relevant workers.
Linux also needs the tracing, GTK, browser and Docker dependencies used by the
Actions checks. The two dispatch-only Mac workflows must match the server-configs
`mac_workflow` template, including the dispatcher actor, phase and 40-minute
job timeout. Each Mac lane reserves another 12 minutes for startup and cleanup.

Enable independent checks in the private Jenkins binding and enroll all eight
lanes. Verify each status, artifact and worker deletion on the same main and
PR revisions before requiring the statuses. Set the GitHub repository variable
`WISPKEY_MAIN_CI` to `jenkins` only after that verification. Clear it to
restore overlapping Actions runs. Manual, non-main, scheduled, specialist
artifact and release workflows keep their triggers. Promotion stays separate.

### InstaBox checks

[InstaBox CI](.github/workflows/instabox.yml) checks pushes to `main` and
`development`, plus same-repository PRs into those branches or `release`.
Each job checks out the exact head with read-only access. Release jobs handle
signing, provenance and publication separately.

On a disposable Linux runner, run one check with `bash ci/check.sh rust`.
Replace `rust` with `tray`, `browser` or `postgres` for the other jobs.
The Rust job checks the packaged CLI against the build, version and commit.
The browser job compares the downloaded extension artifacts with the build.
For the separate cross-node fixture, use `python3 ci/verify.py --suite cross-node`
on a disposable Linux runner with Docker and kind.

Run `python3 ci/verify.py --suite automation` for CI fixtures and the Dot
requester tests in [tests/](tests/). [Plugin/](Plugin/) contains both clients.
Cursor uses the local CLI and [Cursor skills](Plugin/skills/cursor/).
Codex uses the hosted Cloud endpoint and [Codex skills](Plugin/skills/codex/).

## Cutting a Release

Standalone CLI releases use `v*` tags. `.github/workflows/release.yml` requires tests, clippy, `cargo audit`, `cargo publish --dry-run`, native packaging, downloaded-binary smoke tests, Homebrew formula install/test, checksums, Sigstore signatures, provenance, and the Cargo registry token preflight before publication.

1. Set `version` in the root `Cargo.toml` (and keep `extensions/wispkey-tray` in lockstep if it changed).
2. Update [`CHANGES.md`](CHANGES.md) and [`INSTALL.md`](INSTALL.md) if the install path changed.
3. Push an annotated tag that matches the crate version, for example `v0.4.0`.
4. Configure the `CARGO_REGISTRY_TOKEN` repository secret before the first crates.io publish. The non-dry-run tag path checks it before any external publication.
5. After the workflow finishes, verify a downloaded archive with the instructions in [`INSTALL.md`](INSTALL.md).

External publication is sequential rather than atomic. If a post-publication job fails, inspect the existing GitHub Release and crates.io version before using `Re-run failed jobs`; do not republish a version already present on crates.io.

### Desktop releases from `publish`

Desktop releases go through the `publish` branch. The workflow creates the tag.
The supported desktop targets and runners are in [`ci/desktop-targets.json`](ci/desktop-targets.json).

1. After InstaBox checks pass on `main`, run `release.promoteCommand` from [ci/pipeline.json](ci/pipeline.json) in a trusted release environment. Set `SOURCE_SHA` to the checked-out `main` head and `RELEASE_SOURCE_REPOSITORY` to `release.repository` from that file. The command waits up to ten minutes for a successful Release run on that commit, then opens or updates one PR from `publish-candidate` to `publish`. The candidate records the accepted source in `.github/release.json` and takes a higher version from `main` or increments the highest published patch.
2. Review and merge the release PR when ready to publish. Keep the generated release tree intact.
3. Release checks the candidate tree and the successful run on the exact `main` commit. It builds the macOS and Windows bundles from `publish` and checks the tray's CycloneDX inventory against the resolved Cargo graph and `Cargo.lock`.
4. The signing job attests the inventory and binds it to the desktop archives. The publication job verifies the signature against the `publish` commit, compares the checksums with the signing job and checks every draft asset before publishing `desktop-vX.Y.Z`.

Record publication with the `publish` commit, the successful Desktop GitHub Release job, and the published tag. Record the `main` verification run on its own commit.

Protect `publish` with required pull requests. Limit the release writer to WispKey and keep it separate from CI. Verify that it can read Actions runs and write contents and pull requests. Before merging, check that the candidate records the exact `main` commit that passed InstaBox and Release and that `publish` still points to the last release. If packaging exceeds the timeout, rerun promotion for the same current `main` SHA after Release passes.

Run **Promote & Backmerge** manually when you need to reconcile `development`, `release`, and `main`.

If an upload fails, the assets remain on the draft. Rerun the failed publish job for the same commit to finish the draft.

Third-party GitHub Actions in CI and release workflows are pinned to commit SHAs. When bumping an Action, update the pin and the version comment on the same line.

## What We're Looking For

- Bug fixes with a test that reproduces the issue
- New credential types or injection strategies
- MCP tool improvements
- Documentation improvements
- Performance improvements (with benchmarks)

## Code Style

- Run `cargo fmt` before committing
- All clippy warnings must be resolved
- Tests required for new functionality
- Keep functions focused -- single responsibility

## Reporting Issues

Use the repository's GitHub issue forms. Keep one concern per issue and search
existing issues and pull requests before submitting a new report.

Feature requests use this structure:

- **Problem:** the concrete limitation, risk, or unsupported workflow.
- **Goal:** the observable outcome, separate from implementation details.
- **Scope:** the behavior and surfaces included in the request.
- **Proposed interface:** a CLI, MCP, API, UI, or data-contract sketch when useful.
- **Acceptance criteria:** testable checklist items, including fail-closed and
  secret-redaction behavior where relevant.
- **Evidence:** current code, documentation, or sanitized behavior that proves
  the gap exists.
- **Non-goals and overlap:** exclusions and related issues or pull requests.

Bug reports must include expected behavior, minimal reproduction steps, WispKey
version, OS and architecture, Rust version when building from source, the
affected interface, sanitized evidence, and acceptance criteria for the fix.

Never include credentials, tokens, private keys, passwords, vault contents, or
unredacted logs in an issue.

## Security Vulnerabilities

**Do not open a public issue for security vulnerabilities.** Email security@rankupgames.com instead. We'll respond within 48 hours.

## License

By contributing, you agree that your contributions will be licensed under the Apache-2.0 License.
