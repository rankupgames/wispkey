"""Run the development CLI, Cloud and browser fixtures without owner configuration."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[2]
CLOUD_TESTS = ("app-session", "browser-session-policy", "clerk-cache-isolation", "clerk-hosted-access",
               "cli-auth", "http-sync", "partition-sync")
LIB_TESTS = (
    "synthetic_https_oauth_flow_verifies_before_returning_candidate",
    "cross_origin_discovery_redirects_and_wrong_verified_bindings_fail",
    "valid_provider_denial_ends_attempt_and_closes_listener",
    "persistence_logout_and_concurrent_changes_use_isolated_storage",
    "agent_session_is_bound_to_runner_bundle_and_current_authority",
    "desktop_reviews_are_local_single_use_and_fail_closed",
    "tray_open_sends_its_code_and_reports_a_refusal",
)


class LocalError(Exception):
    """Only messages composed from known labels and checked numbers may be printed."""


def scratch_parent():
    parent = Path(tempfile.gettempdir()).resolve()
    # Account for mkdtemp and the nested Rust vault. macOS allows 103 pathname bytes.
    socket = parent / "wk-XXXXXXXX/.tmpXXXXXX/owner.sock"
    if os.name == "posix" and len(os.fsencode(socket)) >= 104:
        return Path("/tmp")
    return parent


def environment(scratch):
    vault = scratch / "vault"
    vault.mkdir(mode=0o700)
    # Carry over tool locations and dependency caches only. All runtime state is disposable.
    home = Path.home()
    cache = home / ("Library/Caches" if sys.platform == "darwin" else ".cache")
    env = {key: os.environ[key] for key in ("PATH", "SystemRoot", "COMSPEC", "PATHEXT") if key in os.environ}
    env.update(dict.fromkeys(("HOME", "USERPROFILE", "TMPDIR", "TMP", "TEMP"), str(scratch)))
    env.update(
        WISPKEY_VAULT_PATH=str(vault), WISPKEY_PROTECTOR="file", DO_NOT_TRACK="1",
        WRANGLER_SEND_METRICS="false", WRANGLER_HIDE_BANNER="true",
        CLOUDFLARE_CF_FETCH_ENABLED="false", CLOUDFLARE_AUTH_USE_KEYRING="false",
        TSX_DISABLE_CACHE="1", COPYFILE_DISABLE="1",
        CARGO_HOME=os.environ.get("CARGO_HOME", str(home / ".cargo")),
        RUSTUP_HOME=os.environ.get("RUSTUP_HOME", str(home / ".rustup")),
        CARGO_TARGET_DIR=str(ROOT / "target"), RUSTC_WRAPPER="", CARGO_INCREMENTAL="0",
        CARGO_PROFILE_DEV_DEBUG="0", CARGO_PROFILE_TEST_DEBUG="0", CARGO_BUILD_JOBS="5",
        npm_config_cache=str(home / ".npm"), npm_config_userconfig=os.devnull,
        PLAYWRIGHT_BROWSERS_PATH=os.environ.get("PLAYWRIGHT_BROWSERS_PATH", str(cache / "ms-playwright")),
        PLAYWRIGHT_SKIP_BROWSER_GC="1", PYTHON=sys.executable,
    )
    return env


def peer(common_dir, name, variable):
    # Git's common directory is the main checkout's .git, even in a linked worktree.
    override = os.environ.get(variable)
    source = Path(override).resolve() if override else common_dir.parent.parent / name
    if not (source / "package-lock.json").is_file():
        raise LocalError(f"missing {name} checkout or lockfile, set {variable} to its directory")
    return source


def prepare_cloud(source, dest):
    # Copy only build/test inputs. Never run npm ci in a shared checkout, pull in
    # .dev.vars, or reuse a developer's Wrangler database, dist or node_modules.
    files = [
        "package.json", "package-lock.json", "tsconfig.json", "tsconfig.browser.json", "wrangler.toml",
        "public/.well-known/security.txt", "plugins/wispkey-cloud/skills/wispkey-cloud-sync-status/SKILL.md",
        "scripts/build-static-landing.mjs", "scripts/build-workspace.mjs", "scripts/check-static-landing.mjs",
        "migrations/0001_partition_revisions.sql", "scripts/local-usage.sql", "scripts/verify-ciphertext.mjs",
        "tests/fixtures/clerk-hosted-worker.ts",
        "tests/browser/legal-pages.test.mjs", "tests/usage.test.ts", *[f"tests/{name}.test.ts" for name in CLOUD_TESTS],
    ]
    files.extend(p.relative_to(source) for p in (source / "src").rglob("*")
                 if p.suffix in {".ts", ".js", ".mjs", ".sql", ".css", ".webp", ".woff2", ".svg", ".txt"})
    copy_inputs(source, dest, files)


def copy_inputs(source, dest, files):
    for name in files:
        path = source / name
        if path.resolve() != path or not path.is_file():
            raise LocalError("missing or linked fixture input")
        (dest / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dest / name)


def test_count(label, output, kind):
    if kind == "node":
        match = re.search(r"^# pass (\d+)\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 0$", output, re.M)
    elif kind == "python":
        match = re.search(r"^Ran (\d+) tests? .*?\n\nOK$", output, re.M)
    else:
        match = re.search(r"^test result: ok\. (\d+) passed; 0 failed; 0 ignored;", output, re.M)
        for name in kind:
            if not re.search(rf"^test (?:\w+::)*{name} \.\.\. ok$", output, re.M):
                raise LocalError(f"{label} did not pass {name}")
    if not match or int(match[1]) == 0:
        raise LocalError(f"{label} has missing or skipped test results")
    return int(match[1])


def check_package(archive, cli, version, revision):
    # Compare the signed payload with the binary used for sync, without installing it.
    windows = archive.suffix == ".zip"
    with (zipfile.ZipFile(archive) if windows else tarfile.open(archive, "r:gz")) as bundle:
        names = bundle.namelist() if windows else bundle.getnames()
        if sorted(names) != sorted([cli.name, "VERSION", "LICENSE", "README.md"]):
            raise LocalError("unexpected archive contents")
        if not windows and not all(entry.isfile() for entry in bundle):
            raise LocalError("expected regular files in CLI package")
        member = bundle.open if windows else bundle.extractfile
        with member("VERSION") as metadata:
            lines = metadata.read().decode().splitlines()
            if f"version: {version}" not in lines or f"commit: {revision}" not in lines:
                raise LocalError("archive metadata does not match this build")
        with member(cli.name) as packaged, cli.open("rb") as built:
            while chunk := built.read(1024 * 1024):
                if packaged.read(len(chunk)) != chunk:
                    raise LocalError("packaged CLI differs from the tested binary")
            if packaged.read(1):
                raise LocalError("unexpected trailing data in packaged CLI")


def check_ciphertext(output):
    report = json.loads(output)
    counts = ("requests", "tables", "objects")
    if (not isinstance(report, dict) or report.get("result") != "passed"
            or type(report.get("plaintext_matches")) is not int or report["plaintext_matches"] != 0
            or report.get("recovery") != "passed" or report.get("failure") != "redacted"
            or any(type(report.get(key)) is not int or report[key] <= 0 for key in counts)):
        raise LocalError("incomplete ciphertext proof")
    return f"{report['requests']} requests, {report['tables']} tables, {report['objects']} objects, 0 plaintext matches"


class Suite:
    def __init__(self, scratch, debug):
        self.scratch = scratch
        self.env = environment(scratch)
        self.debug = debug
        self.total = 0

    def detail(self, message):
        if self.debug:
            print(f"  {message}", flush=True)

    def run(self, label, *args, cwd=ROOT, tests=None, timeout=900, **bindings):
        print(f"[local] {label}", flush=True)
        start = time.monotonic()
        executable = shutil.which(args[0], path=self.env["PATH"])
        if not executable:
            raise LocalError(f"{label} requires {Path(args[0]).name} on PATH")
        result = subprocess.run([executable, *args[1:]], cwd=cwd, env={**self.env, **bindings}, timeout=timeout,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace")
        # Never stream child logs, command arguments, environment or fixture payloads.
        if result.returncode:
            if tests == "node":
                for number in re.findall(r"^not ok (\d{1,5})\b", result.stdout, re.M):
                    self.detail(f"failed test number {number}")
            if isinstance(tests, tuple):
                for name in tests:
                    if f"{name} ... FAILED" in result.stdout:
                        self.detail(f"failed test {name}")
            raise LocalError(f"{label} failed (exit {result.returncode})")
        output = result.stdout + result.stderr if tests == "python" else result.stdout
        count = test_count(label, output, tests) if tests else 0
        self.total += count
        summary = f"passed {count}" if tests else "done"
        self.detail(f"{summary} in {time.monotonic() - start:.2f}s")
        return result.stdout.strip()

    def package(self, revision):
        host = self.run("Rust target", "rustc", "-vV")
        target = re.search(r"^host: ([\w.-]+)$", host, re.M)
        if not target or not re.fullmatch("[0-9a-f]{40}", revision):
            raise LocalError("invalid host or revision")
        self.run("build development CLI", "cargo", "build", "--locked", "--bin", "wispkey")
        cli = self.scratch / ("wispkey.exe" if os.name == "nt" else "wispkey")
        shutil.copy2(ROOT / "target/debug" / cli.name, cli)
        if sys.platform == "darwin":
            self.run("ad hoc sign disposable CLI", "codesign", "--force", "--sign", "-", "--timestamp=none",
                     "--identifier", "local.wispkey.fixture", cli)
            self.run("verify ad hoc signature", "codesign", "--verify", "--strict", cli)
        identity = self.run("check development identity", cli, "--version")
        version = re.fullmatch(r"wispkey (\d+\.\d+\.\d+-dev)", identity)
        if not version:
            raise LocalError("refusing a non-development CLI")
        self.detail(f"{identity} on {target[1]} from {revision[:12]} plus working tree")
        dist = self.scratch / "dist"
        bash = Path(shutil.which("git")).parent.parent / "bin/bash.exe" if os.name == "nt" else "bash"
        self.run("package CLI", bash, "ci/release/package-release-asset.sh", "--target", target[1],
                 "--binary", cli, "--version", version[1], "--commit", revision,
                 "--license", "LICENSE", "--readme", "README.md", "--out-dir", dist)
        manifest = dist / "SHA256SUMS.txt"
        self.run("checksum archive", bash, "ci/release/sha256sums.sh", "--dir", dist, "--out", manifest)
        archive = dist / f"wispkey-{target[1]}.{'zip' if os.name == 'nt' else 'tar.gz'}"
        self.run("test signing and tamper rejection", "node", "ci/fixtures/local-signature.mjs", archive, manifest)
        check_package(archive, cli, version[1], revision)
        self.detail("archive matches the tested CLI, version and commit")
        return cli

    def install(self, label, directory):
        self.run(f"install locked {label} dependencies", "npm", "ci", "--min-release-age=7", "--ignore-scripts",
                 "--prefer-offline", "--no-audit", "--no-fund", cwd=directory)

    def check_controllers(self):
        # Load state modules in Node only. No native IPC, windows or tray automation.
        ui = Path("extensions/wispkey-tray/ui")
        tests = ("tests/relay.test.mjs", "tests/inventory.test.mjs")
        files = ("package.json", "package-lock.json", "svelte.config.js", "vite.config.js",
                 "src/relay.svelte.js", "src/session.svelte.js", "src/inventory.svelte.js",
                 "tests/controllers.mjs", *tests)
        copy_inputs(ROOT / ui, self.scratch / ui, files)
        self.install("desktop UI", self.scratch / ui)
        self.run("approval and access ring state", "node", "--test", "--test-reporter=tap", *tests,
                 cwd=self.scratch / ui, tests="node")

    def check(self):
        common = Path(self.run("resolve peers", "git", "rev-parse", "--path-format=absolute", "--git-common-dir"))
        cloud_source = peer(common, "wispkey-cloud", "WISPKEY_CLOUD_DIR")
        extension = peer(common, "wispkey-browser-extension", "WISPKEY_EXTENSION_DIR")
        cloud = self.scratch / "cloud"
        prepare_cloud(cloud_source, cloud)
        npm = self.run("check npm", "npm", "--version", cwd=cloud)
        if not re.fullmatch(r"\d+\.\d+\.\d+", npm) or tuple(map(int, npm.split("."))) < (11, 14, 1):
            raise LocalError("npm 11.14.1 or newer is required for the seven-day release age")
        self.install("Cloud", cloud)
        # Do not lock or change a shared browser cache when the pinned build is present.
        browser = ["node", "node_modules/playwright/cli.js", "install", "--only-shell", "chromium"]
        plan = self.run("check headless Chromium", *browser, "--dry-run", cwd=cloud)
        locations = re.findall(r"Install location: +(.+)", plan)
        if not locations or not all((Path(path) / "INSTALLATION_COMPLETE").is_file() for path in locations):
            self.run("install headless Chromium", *browser, cwd=cloud, timeout=300)
        self.check_controllers()
        cli = self.package(self.run("source revision", "git", "rev-parse", "HEAD"))
        self.run("automation and release packaging", sys.executable, "-B", "-m", "unittest", "ci.tests.test_verify",
                 "ci.tests.test_local", "ci.tests.test_release_candidate.VersionTests", "ci.tests.test_desktop_release_assets",
                 "ci.tests.test_package_release_asset", tests="python")
        ssh_tests = (
            "delegated_and_local_egress_permit_only_noncritical_credentials",
            "access_ring_write_rejects_a_revoked_or_replaced_session",
            "access_ring_write_requires_the_requested_value_to_be_stored",
            "critical_vault_identity_needs_confirmation_and_stays_critical",
            "critical_ssh_command_uses_the_pinned_key_once_without_delivery",
            "ssh_command_binds_one_key_and_only_literal_catalog_words",
            "ssh_command_rechecks_authority_after_authentication",
            "identity_use_characterization",
            "named_transfer_reports_a_missing_catalog_apart_from_an_invalid_one",
            "mismatched_live_host_key_never_invokes_secret_callback",
            "refused_vault_identity_releases_nothing",
        )
        if sys.platform == "darwin":
            ssh_tests += ("reviewed_owner_ring_change_rejects_invalid_approval_and_scope",
                          "replaced_or_concurrently_updated_credential_requires_new_review")
        if os.name == "posix":
            ssh_tests += ("isolated_agent", "vault_identity_opens_the_set_until_the_key_changes")
        groups = [
            ("OAuth, authority and usage", ["--lib"], LIB_TESTS),
            ("access rings and loopback SSH", ["--lib"], ssh_tests),
            ("CLI, proxy and usage", ["--test", "tools"], (
                "agent_session_survives_cli_restart_without_reissuing_the_capability",
                "critical_keys_do_not_offer_local_token_substitution",
                "relay_tools_require_a_paired_requester_and_never_use_a_local_vault",
                "proxy_substitutes_only_at_the_loopback_destination",
                "local_usage_counts_only_opted_in_feature_groups",
            )),
        ]
        if os.name == "posix":
            groups.append(("terminal owner approval", ["--test", "operation_authorize"], (
                "critical_ssh_key_needs_the_typed_owner_password",
                "approved_ssh_command_runs_once_through_the_instance_proxy",
                "ring_changes_control_the_next_exec_and_survive_reopening",
            )))
            groups.append(("owner isolation", ["--test", "dev_isolation"], ("local_status_cannot_open_or_migrate_the_owner_vault",)))
        for label, target, names in groups:
            self.run(label, "cargo", "test", "--locked", *target, "--", "--test-threads=1", *names, tests=names)
        for label, directory in [("embedded browser", ROOT / "extensions/browser-extension"), ("extension", extension)]:
            files = sorted((directory / "tests").glob("*.test.mjs"))
            if not files:
                raise LocalError(f"missing {label} tests")
            self.run(label, "node", "--test", "--test-reporter=tap", *files, cwd=directory, tests="node")
        self.run("Cloud type checks", "npm", "run", "typecheck", cwd=cloud)
        self.run("public site build and links", "npm", "run", "test:static", cwd=cloud,
                 PUBLIC_POSTHOG_PROJECT_TOKEN="phc_public_synthetic_fixture")
        for label, files in [("Clerk, webhooks and encrypted sync", [f"tests/{name}.test.ts" for name in CLOUD_TESTS]),
                             ("local usage and mock PostHog", ["tests/usage.test.ts"]),
                             ("offline pageview consent", ["tests/browser/legal-pages.test.mjs"])]:
            self.run(label, "node", "--import", "tsx", "--test", "--test-reporter=tap", "--test-concurrency=1",
                     "--test-skip-pattern=ciphertext-only", *files, cwd=cloud, tests="node", WISPKEY_PROOF_CLI=str(cli))
        report = self.run("paired CLI sync, conflict and recovery", "node", "scripts/verify-ciphertext.mjs",
                          cwd=cloud, WISPKEY_PROOF_CLI=str(cli))
        self.detail(check_ciphertext(report))
        print(f"[local] {self.total + 1} tests passed including the ciphertext proof", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix="wk-", dir=scratch_parent()) as scratch:
            Suite(Path(scratch).resolve(), args.debug).check()
    except LocalError as error:
        sys.exit(f"[local] {error}")
    except subprocess.TimeoutExpired as error:
        sys.exit(f"[local] stage timed out after {error.timeout} seconds")
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as error:
        sys.exit(f"[local] fixture setup or verification failed ({type(error).__name__})")


if __name__ == "__main__":
    main()
