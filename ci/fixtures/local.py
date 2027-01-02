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
    "relay_refresh_rotates_sealed_token_and_fails_closed",
    "freshness_denies_at_the_exact_deadline_and_on_clock_rollback",
    "changing_the_vault_key_preserves_the_device_but_requires_fresh_consent",
    "paired_sync_keeps_generic_host_and_archive_restrictions",
    "paired_sync_only_accepts_same_or_narrower_authority",
    "agent_session_is_bound_to_runner_bundle_and_current_authority",
    "desktop_reviews_are_local_single_use_and_fail_closed",
    "tray_open_sends_its_code_and_reports_a_refusal",
    "consent_is_explicit_stable_and_revocable",
    "daily_delivery_retries_failures_and_stops_on_withdrawal",
    "only_fixed_fields_leave_the_client",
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
        "tests/owner-relay.test.ts",
        "scripts/approve-sync-pair.mjs", "scripts/local-usage.sql", "scripts/verify-ciphertext.mjs",
        "tests/fixtures/clerk-hosted-worker.ts", "tests/fixtures/local-sync.json",
        "tests/browser/legal-pages.test.mjs", "tests/usage.test.ts", *[f"tests/{name}.test.ts" for name in CLOUD_TESTS],
    ]
    files.extend(p.relative_to(source) for p in (source / "migrations").glob("*.sql"))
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
                # Use file names from the test invocation, never a path or message from the child.
                for arg in args:
                    name = Path(arg).name
                    if not re.fullmatch(r"[\w.-]+\.test\.(?:mjs|ts)", name) or not (cwd / arg).is_file():
                        continue
                    lines = re.findall(rf"[/\\]{re.escape(name)}:(\d{{1,6}}):\d+\b", result.stdout)
                    for line in dict.fromkeys(lines):
                        self.detail(f"  {name}:{line}")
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

    def stage_cli(self, directory):
        directory.mkdir(exist_ok=True)
        cli = directory / ("wispkey.exe" if os.name == "nt" else "wispkey")
        shutil.copy2(ROOT / "target/debug" / cli.name, cli)
        if sys.platform == "darwin":
            self.run("ad hoc sign disposable CLI", "codesign", "--force", "--sign", "-", "--timestamp=none",
                     "--identifier", "local.wispkey.fixture", cli)
            self.run("verify ad hoc signature", "codesign", "--verify", "--strict", cli)
        identity = self.run("check development identity", cli, "--version")
        version = re.fullmatch(r"wispkey (\d+\.\d+\.\d+-dev)", identity)
        if not version:
            raise LocalError("refusing a non-development CLI")
        return cli, version[1]

    def package(self, revision):
        host = self.run("Rust target", "rustc", "-vV")
        target = re.search(r"^host: ([\w.-]+)$", host, re.M)
        if not target or not re.fullmatch("[0-9a-f]{40}", revision):
            raise LocalError("invalid host or revision")
        self.run("build development CLI", "cargo", "build", "--locked", "--bin", "wispkey")
        cli, version = self.stage_cli(self.scratch)
        self.detail(f"wispkey {version} on {target[1]} from {revision[:12]} plus working tree")
        dist = self.scratch / "dist"
        bash = Path(shutil.which("git")).parent.parent / "bin/bash.exe" if os.name == "nt" else "bash"
        self.run("package CLI", bash, "ci/release/package-release-asset.sh", "--target", target[1],
                 "--binary", cli, "--version", version, "--commit", revision,
                 "--license", "LICENSE", "--readme", "README.md", "--out-dir", dist)
        manifest = dist / "SHA256SUMS.txt"
        self.run("checksum archive", bash, "ci/release/sha256sums.sh", "--dir", dist, "--out", manifest)
        archive = dist / f"wispkey-{target[1]}.{'zip' if os.name == 'nt' else 'tar.gz'}"
        self.run("test signing and tamper rejection", "node", "ci/fixtures/local-signature.mjs", archive, manifest)
        check_package(archive, cli, version, revision)
        self.detail("archive matches the tested CLI, version and commit")
        return cli

    def install(self, label, directory):
        self.run(f"install locked {label} dependencies", "npm", "ci", "--min-release-age=7", "--ignore-scripts",
                 "--prefer-offline", "--no-audit", "--no-fund", cwd=directory)

    def check_controllers(self):
        # Compile controllers and render confirmation markup in Node without native IPC or windows.
        ui = Path("extensions/wispkey-tray/ui")
        tests = ("tests/relay.test.mjs", "tests/inventory.test.mjs", "tests/automatic-sync.test.mjs",
                 "tests/trusted-devices.test.mjs", "tests/agent-runs.test.mjs", "tests/confirmation.test.mjs")
        files = ("package.json", "package-lock.json", "svelte.config.js", "vite.config.js",
                 "src/relay.svelte.js", "src/session.svelte.js", "src/inventory.svelte.js",
                 "src/automatic-sync.js", "src/trusted-devices.svelte.js", "src/confirmation.svelte.js",
                 "src/agent-runs.svelte.js", "src/Confirmation.svelte", "src/Icon.svelte",
                 "tests/controllers.mjs", *tests)
        copy_inputs(ROOT / ui, self.scratch / ui, files)
        self.install("desktop UI", self.scratch / ui)
        # The controller fixtures populate the same Vite SSR cache on first load.
        self.run("approval, access rings and sync state", "node", "--test", "--test-reporter=tap", "--test-concurrency=1", *tests,
                 cwd=self.scratch / ui, tests="node")

    def check_tray_agent(self, cloud, cli):
        # Reuse the pinned Playwright install and the CLI we just packaged.
        # The page drives a private Unix socket, never the installed tray.
        tray = cloud / "tray"
        copy_inputs(ROOT / "ci/fixtures", tray, ["tray-agent.test.mjs", "local-vault.json"])
        copy_inputs(ROOT / "extensions/wispkey-tray/ui-dist", tray, ["index.html"])
        self.run("tray and agent credential changes, run approvals and locking",
                 "node", "--test", "--test-reporter=tap", "tray-agent.test.mjs",
                 cwd=tray, tests="node", WISPKEY_PROOF_CLI=str(cli))

    def check_devices(self, cloud):
        self.run("device enrollment and D1 migrations", "node", "--import", "tsx", "--test",
                 "--test-reporter=tap", "--test-name-pattern=trusted device|relay migrations",
                 "tests/owner-relay.test.ts", cwd=cloud, tests="node")
        # Keep the shipping CLI checks above on their default feature set. This
        # second build is development-only and contains no testing entry points.
        flags = ("--locked", "--features", "trusted-devices")
        self.run("build opt-in CLI", "cargo", "build", *flags, "--bin", "wispkey")
        cli, _ = self.stage_cli(self.scratch / "devices")
        if sys.platform == "darwin":
            self.run("critical credential controls in the Mac device build",
                     "node", "--test", "--test-reporter=tap", "--test-name-pattern=critical reference",
                     "tray-agent.test.mjs", cwd=cloud / "tray", tests="node", WISPKEY_PROOF_CLI=str(cli))
        build = self.run("build synthetic native confirmation fixture", "cargo", "test", *flags,
                         "--lib", "--no-run", "--message-format=json")
        artifacts = [json.loads(line) for line in build.splitlines()]
        binaries = [row["executable"] for row in artifacts if row.get("reason") == "compiler-artifact"
                    and row.get("executable") and row["target"]["name"] == "wispkey" and row["profile"]["test"]]
        if len(binaries) != 1 or not Path(binaries[0]).is_file():
            raise LocalError("missing native device test executable")
        unlock_tests = ("redact_json_strips_secret_fields", "record_opens_only_with_its_passphrase_and_binding",
                        "owner_enables_unlocks_and_disables",
                        "session_change_stops_enrollment", "revoked_changed_or_damaged_record_never_unlocks",
                        "passphrase_unlock_record_blocks_replace", "tray_passphrase_unlock_requires_local_enrollment",
                        "touch_id_approves_a_critical_request_without_a_passphrase",
                        "a_change_during_the_touch_id_scan_stops_the_approval",
                        "a_change_during_the_scan_stops_the_update")
        self.run("passphrase unlock and one-use confirmations", binaries[0], *unlock_tests, tests=unlock_tests)
        rotation_tests = ("rotation_preserves_records_and_invalidates_old_unlock_paths",
                          "rotation_preserves_deleted_project_sync_metadata",
                          "old_session_key_is_rejected_after_rotation",
                          "protector_failure_keeps_the_old_passphrase_unlock",
                          "critical_passphrase_is_checked_each_time_and_survives_rotation")
        self.run("password changes with isolated file protectors", binaries[0], *rotation_tests, tests=rotation_tests)
        if sys.platform == "darwin":
            # The lifecycle test supplies synthetic enrollment and scan callbacks.
            # No running tray, biometric prompt or physical device is required.
            names = ("tray_unlock_lifecycle", "malformed_envelope_fails_before_any_biometric_prompt",
                     "rejects_caller_supplied_touch_id_verification_and_keys_before_opening_vault",
                     "critical_disclosure_is_not_an_owner_socket_method",
                     "only_touch_id_setup_and_scan_candidates_leave_the_ipc_loop")
            self.run("Touch ID and tray-only disclosure", binaries[0], *names, tests=names)
        self.run("device policy and native review", binaries[0], "relay::trusted::tests", "owner_ipc::trusted_devices::tests",
                 "access_ring::disclosure::tests", "owner_confirmation_survives_an_idle_connection_close",
                 tests=("enrollment_binds_account_scope_both_keys_and_approval",
                        "owner_confirmation_survives_an_idle_connection_close",
                        "cancelled_enrollment_discards_only_its_interrupted_grant",
                        "independent_permissions_unknown_policy_and_local_collisions",
                        "critical_use_spends_one_approval_and_returns_only_owner_status",
                        "native_request_accepts_no_password_value_or_verification_flag",
                        "critical_tray_confirmation_binds_action_revision_and_session",
                        "custody_rewrap_requires_the_new_key_and_rejects_lost_writes",
                        "data_recovery_pins_selection_and_never_restores_authority",
                        "both_sides_recheck_policy_at_release",
                        "stale_ring_auth_revocation_rotations_and_one_use_keys",
                        "restricted_browser_delivery_binds_exact_origin_and_fresh_confirmation",
                        "renderer_cannot_execute_or_verify_itself"))
        result = self.run("two devices, revocation and recovery", "node", "--import", "tsx", "--test",
                          "--test-reporter=tap", "--test-name-pattern=trusted devices with native",
                          "tests/cli-auth.test.ts", cwd=cloud, tests="node",
                          WISPKEY_PROOF_CLI=str(cli), WISPKEY_DEVICE_TEST_BIN=binaries[0])
        match = re.search(r"^# trusted_device_proof=(.+)$", result, re.M)
        if not match:
            raise LocalError("missing trusted-device proof")
        report = json.loads(match[1])
        duration = report.get("revocation_ms")
        if (type(duration) is not int or not 0 < duration < 30_000 or report.get("devices") != 2
                or type(report.get("plaintext_matches")) is not int or report["plaintext_matches"] != 0
                or any(type(report.get(key)) is not int or report[key] <= 0 for key in ("tables", "requests"))):
            raise LocalError("incomplete trusted-device proof")
        self.detail(f"two devices, rejection in {duration} ms, 0 plaintext matches")

    def windows_quick(self):
        if sys.platform != "win32":
            raise LocalError("windows-quick requires Windows")
        # Reuse the native checkout's debug artifacts, with no downloads or owner configuration.
        for key in ("CARGO_INCREMENTAL", "CARGO_PROFILE_DEV_DEBUG", "CARGO_PROFILE_TEST_DEBUG"):
            self.env.pop(key)
        self.env.update(CARGO_NET_OFFLINE="true", AWS_LC_SYS_PREBUILT_NASM="1")
        # MSVC discovers the installed linker through the Windows system directories.
        for key in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData", "SystemDrive", "windir", "OS"):
            if key in os.environ:
                self.env[key] = os.environ[key]
        self.run("ZIP and receiver fixtures", sys.executable, "-B", "-m", "unittest",
                 "ci.tests.test_desktop_release_assets.JenkinsDesktopTests",
                 "ci.tests.test_windows_receiver_artifact", tests="python")
        # Match the contention fixture so Cargo can reuse the same CLI for both runs.
        cargo = ("cargo", "test", "--locked", "--config", "profile.test.package.argon2.opt-level=3")
        self.run("compile Windows fixtures", *cargo, "--test", "risk", "--test", "owner_ipc_diagnostics", "--no-run")
        self.stage_cli(self.scratch)
        for target, name in (("risk", "history_scan_does_not_claim_absent_objects"),
                             ("owner_ipc_diagnostics", "controlled_pipe_delivery_after_delayed_application_read")):
            self.run(name, *cargo, "--test", target, name, "--", "--exact", tests=(name,))
        self.run("single-core owner IPC", "powershell.exe", "-NoProfile", "-NonInteractive", "-File",
                 "ci/fixtures/test-owner-ipc-contention.ps1", "-Runs", "1",
                 tests=("abandoned_shutdown_response_still_exits_successfully",
                        "owner_ipc_changes_master_password_and_fails_closed"))
        print(f"[local] {self.total} Windows tests passed", flush=True)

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
        if os.name == "posix":
            self.check_tray_agent(cloud, cli)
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
        sync_tests = (
            "busy_sync_preserves_the_existing_checkpoint",
            "paired_conflicts_are_consistent_in_status_and_journal",
            "revoke_stops_local_sync_before_rejecting_a_changed_project",
            "backup_cannot_claim_device_files_before_opt_in",
            "opting_out_preserves_an_existing_archive_at_an_analytics_path",
        )
        if os.name == "posix":
            ssh_tests += ("isolated_agent", "vault_identity_opens_the_set_until_the_key_changes")
            sync_tests += ("doctor_reports_exposed_device_files",)
        groups = [
            ("OAuth, authority and usage", ["--lib"], LIB_TESTS),
            ("access rings and loopback SSH", ["--lib"], ssh_tests),
            ("paired sync and local device files", ["--test", "cloud_sync"], sync_tests),
            ("expired owner session", ["--test", "owner_ipc"], ("first_credential_list_after_session_expiry_reports_locked",)),
            ("CLI, proxy and usage", ["--test", "tools"], (
                "agent_session_survives_cli_restart_without_reissuing_the_capability",
                "critical_keys_do_not_offer_local_token_substitution",
                "proxy_substitutes_only_at_the_loopback_destination",
                "proxy_rejects_an_incomplete_upstream_response",
                "local_usage_counts_only_opted_in_feature_groups",
            )),
            ("owner and relay MCP tools", ["--test", "tools"], (
                "owner_tools_use_the_same_vault_as_the_cli",
                "owner_tools_never_act_for_a_request_from_before_the_unlock",
                "owner_browser_tools_queue_the_login_and_return_metadata",
                "owner_certificate_tool_signs_with_the_vault_ca",
                "relay_tools_require_a_paired_requester_and_never_use_a_local_vault",
                "relay_api_tools_use_only_the_relay_proxy_and_keep_terminal_replies",
                "local_tool_audit_tracks_results_without_caller_text",
            )),
        ]
        if os.name == "posix":
            groups.append(("terminal owner approval", ["--test", "operation_authorize"], (
                "critical_ssh_key_needs_the_typed_owner_password",
                "approved_ssh_command_runs_once_through_the_instance_proxy",
                "ring_changes_control_the_next_exec_and_survive_reopening",
            )))
            groups.append(("owner isolation", ["--test", "dev_isolation"], (
                "local_status_cannot_open_or_migrate_the_owner_vault",
                "forget_attempts_every_unlock_method_after_a_local_removal_error",
            )))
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
        self.check_devices(cloud)
        print(f"[local] {self.total + 1} tests passed including the ciphertext proof", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--debug", action="store_true")
    parser.add_argument("--windows-quick", action="store_true", help="run cached Windows regression tests only")
    parser.add_argument("--dry-run", action="store_true", help="preview without executing")
    args = parser.parse_args()
    if args.dry_run:
        print(f"Dry run: {parser.prog} (arguments only)")
        return
    try:
        with tempfile.TemporaryDirectory(prefix="wk-", dir=scratch_parent()) as scratch:
            suite = Suite(Path(scratch).resolve(), args.debug)
            if args.windows_quick:
                suite.windows_quick()
            else:
                suite.check()
    except LocalError as error:
        sys.exit(f"[local] {error}")
    except subprocess.TimeoutExpired as error:
        sys.exit(f"[local] stage timed out after {error.timeout} seconds")
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as error:
        sys.exit(f"[local] fixture setup or verification failed ({type(error).__name__})")


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from command_line import run as run_command
    run_command(main)
