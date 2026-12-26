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

Use local binaries only for WispKey tests. Both debug and optimized source
builds report a `-dev` version. WispKey Dev uses `~/.wispkey-dev` for the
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
Set `DO_NOT_TRACK=1` to stop it. Distribution builds send nothing.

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

1. Fork the repo and create a feature branch from `main`
2. Make your changes
3. Run the full check suite:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

Default `cargo test` and `cargo clippy` build the CLI crate only (`default-members = ["."]`). Bootstrap workflows keep their prior automatic triggers and Linux, Windows, and macOS matrices until matching Jenkins lanes prove parity. Linux Jenkins results do not establish Windows or macOS coverage. GUI dependencies remain optional for CLI development. To reproduce the native tray checks on Debian/Ubuntu:

```bash
sudo apt install libgtk-3-dev libwebkit2gtk-4.1-dev libayatana-appindicator3-dev libxdo-dev
npm --prefix extensions/wispkey-tray/ui ci
npm --prefix extensions/wispkey-tray/ui run build
cargo build --locked -p wispkey-tray
cargo test --locked -p wispkey-tray
```

On macOS and Windows, run the same commands without the Linux package install.
The tray test harness runs without opening windows. The default CLI matrix also
runs `cargo test --locked --test owner_ipc`, including concurrent clients,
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

### CI credential ownership

Jenkins and the release workflows use infrastructure-managed credentials scoped to each job. An operator can use WispKey to inspect a failure or provision a credential directly into the platform's secret store. Keep that handoff outside the pipeline.

When changing authentication, verify that checks, status reporting and authorized deployment steps work with the owner device offline. A missing binding must fail the affected step without falling back to a personal vault. Tests of WispKey itself use disposable vaults and synthetic secrets.

### Jenkins checks

`.github/workflows/jenkins.yml` owns the Linux CI contract and status names.
Each lane calls the local generic `jenkins-submit.yml`, which submits metadata only.
Jenkins reads the exact committed workflow and source before execution.
Rust and browser use the existing Jenkins VM runner and request 40 GiB of disk.
The `linux-tray` lane uses the existing local small-web worker with Linux GUI
development packages. Its status is `jenkins/wispkey/tray`. PostgreSQL and
tray submit independently. Jenkins waits for an idle local worker before
it admits PostgreSQL. The cross-node acceptance workflow
uses a disposable GitHub Actions runner for kind.
A started failure never moves to another runner.
Worker toolchains, credential references, capacity, and trust policy stay private.
Unsupported profiles or resources fail explicitly.

Run `bash ci/jenkins/check.sh rust|tray|browser|postgres` on a prepared Linux
worker. Run `python3 ci/verify.py --suite cross-node` for the standalone
cross-node fixture on a disposable Linux runner with Docker and kind.
The `rust` lane uses the GitHub Releases packaging script and verifies the
extracted Linux binary, version, and commit.
The browser lane archives `target/jenkins/artifacts/wispkey-browser-extensions.tar`
and checks its unpacked contents. These checks do not publish packages.
Use GitHub Release jobs for Windows and macOS downloads. Release assets,
attestations, native test artifacts, and registry publication keep their separate
workflow gates.

During bootstrap, retain `Jenkinsfile`, `ci/jenkins/request.py`, and automatic
bootstrap workflows. The additive bootstrap can merge under the existing hosted
required checks before its first default-branch Jenkins job exists. The ordinary
default-branch submission creates that job after integration. This bootstrap merge
does not establish native parity.
To print a dispatch request, run
`python3 ci/jenkins/request.py --branch <branch> --source-sha <sha> --lane <lane>`.
This command only prints the request.

Remove bootstrap checks only after matching lane and native OS coverage is proven
in Jenkins. Delete the replaced loader and request emitter after ordinary committed
PR and post-merge default-branch submissions prove the trusted pending-to-terminal
status, native build URL, exact source, actual route, artifact retention, and
owned-resource cleanup. Keep existing required checks until that acceptance and
an authorized cutover.

Size each lane from full-build CPU, aggregate memory, filesystem and temporary-data
measurements, including toolchain, browser and artifact growth with the required
free-space floor. Cache footprints alone do not establish those requirements.
Unsupported requests remain blocked until the owning runtime policy supports them.

4. Open a PR against `main`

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

1. After Jenkins accepts `main`, the promotion job runs `release.promoteCommand` from `ci/pipeline.json`. It waits up to ten minutes for the exact successful Release run, then opens or updates one PR from `publish-candidate` to `publish`. The candidate records the accepted source in `.github/release.json` and takes a higher version from `main` or increments the highest published patch.
2. Review and merge the release PR when ready to publish. Keep the generated release tree intact.
3. Release checks the candidate tree and exact successful `main` run. It builds and attests the macOS and Windows bundles from the `publish` commit. The job publishes `desktop-vX.Y.Z` after it verifies all draft assets against those bundles and their checksums.

Record publication with the `publish` commit, the successful Desktop GitHub Release job, and the published tag. Record the `main` verification run on its own commit.

Protect `publish` with required pull requests. Bind the existing Jenkins release caller in its `promote` phase to WispKey's trusted main check and a WispKey-scoped release writer. Keep that writer separate from the check runner. If packaging exceeds the timeout, rerun promotion for the same current `main` SHA after Release passes.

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
