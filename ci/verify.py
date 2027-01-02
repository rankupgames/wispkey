#!/usr/bin/env python3
"""Run named validation suites from any working directory. Python 3.10+."""

import argparse
from contextlib import nullcontext
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ci"))
from command_line import execute as supervise, has_repeated_option, stop_on_abort, tail


def suites(root=ROOT, *, debug=False):
    """Each step is (working directory, argv); never invoke a shell."""
    browser = root / "extensions/browser-extension"
    tray = root / "extensions/wispkey-tray/ui"
    tray_build = [(tray, ["npm", "ci"]), (tray, ["npm", "test"]), (tray, ["npm", "run", "build"])]
    tray_checks = [
        (root, ["cargo", "clippy", "--locked", "-p", "wispkey-tray", "--all-targets", "--", "-D", "warnings"]),
        (root, ["cargo", "clippy", "--locked", "-p", "wispkey-tray", "--all-targets",
                "--features", "trusted-devices", "--", "-D", "warnings"]),
        (root, ["cargo", "test", "--locked", "-p", "wispkey-tray"]),
    ]
    host_fixture = "test_windows_receiver_artifact.py" if sys.platform == "win32" else "test_browser_host_macos.py"
    host_tests = (root, [sys.executable, "-B", "-m", "unittest", "discover", "-s", "ci/tests", "-p", host_fixture, "-v"])
    return {
        "native-rust": [
            host_tests,
            (root, ["cargo", "fmt", "--check"]),
            (root, ["cargo", "clippy", "--locked", "--all-targets", "--features", "experimental-browser-receiver",
                    "--", "-D", "warnings", "-W", "clippy::suspicious", "-W", "clippy::style",
                    "-W", "clippy::perf", "-W", "clippy::complexity"]),
            (root, ["cargo", "test", "--locked", "--lib", "schema"]),
            (root, ["cargo", "test", "--locked", "--features", "experimental-browser-receiver"]),
            (root, ["cargo", "build", "--locked", "--release"]),
        ],
        "native-tray": [
            (tray, ["npm", "ci"]),
            (tray, ["npm", "run", "build"]),
            (root, ["cargo", "build", "--locked", "-p", "wispkey-tray"]),
            (root, ["cargo", "test", "--locked", "-p", "wispkey-tray"]),
        ],
        "windows-quick": [(root, [sys.executable, "-I", "-B", "ci/fixtures/local.py", "--windows-quick",
                                  *(["--debug"] if debug else [])])],
        "local": [(root, [sys.executable, "-I", "-B", "ci/fixtures/local.py", *(["--debug"] if debug else [])])],
        "cli": [
            (root, ["cargo", "fmt", "--all", "--", "--check"]),
            (root, ["cargo", "clippy", "--locked", "--all-targets", "--all-features", "--", "-D", "warnings"]),
            # Default and all-features exercise different transport branches.
            (root, ["cargo", "test", "--locked"]),
            (root, ["cargo", "test", "--locked", "--all-features"]),
            (root, ["cargo", "test", "--locked", "--no-default-features", "--test", "cloud_sync",
                    "watch_and_automatic_sync_are_unavailable_without_experimental_feature"]),
        ],
        "browser": [
            (browser, ["npm", "ci"]),
            (browser, ["npm", "test"]),
            (browser, ["npm", "run", "build"]),
            *tray_build,
            (browser, ["npx", "--no-install", "playwright", "install", "chromium", "firefox"]),
            (browser, ["npm", "run", "test:browser"]),
        ],
        "automation": [
            (root, [sys.executable, "-B", "-m", "unittest", "discover", "-s", directory, "-v"])
            for directory in ("ci/tests", "tests")
        ],
        # Compiles the real platform backend, but never opens its OS prompt.
        "native-host": [
            (root, ["cargo", "test", "--locked", "--lib", "core::browser::tests"]),
            (root, ["cargo", "test", "--locked", "--lib", "browser_host::tests"]),
            (root, ["cargo", "test", "--locked", "--test", "browser_handoff"]),
            host_tests,
        ],
        "tray": [*tray_build, *tray_checks,
            (root, ["cargo", "build", "--locked", "-p", "wispkey-tray"]),
        ],
        # Opens the built UI in isolated browser contexts, never the desktop tray.
        # Picker/clipboard replies are synthetic; owner IPC runs separately for real.
        "tray-simulated": [*tray_build,
            (browser, ["npm", "ci"]),
            (browser, ["npx", "--no-install", "playwright", "install", "chromium", "firefox"]),
            (root, ["cargo", "test", "--locked", "--lib", "owner_ipc"]),
            (root, ["cargo", "test", "--locked", "--test", "owner_ipc", "--test", "owner_ipc_diagnostics"]),
            *tray_checks,
            (browser, ["npm", "run", "test:browser", "--", "tests/browser/tray.spec.mjs"]),
        ],
        "offline": [(root, [sys.executable, "ci/checks/verify_personal_offline.py"])],
        "postgres": [(root, ["bash", "ci/fixtures/postgres_operation_fixture.sh"])],
        "cross-node": [(root, [sys.executable, "ci/fixtures/cross_node_fixture.py"])],
    }


def run(selected, catalog, *, dry_run=False, execute=supervise, find=shutil.which,
        timeout=3600, full_output=False):
    failed = []
    for name in dict.fromkeys(selected):
        for directory, argv in catalog[name]:
            if name in ("local", "windows-quick"):
                print(f"[local] python3 {' '.join(argv[1:])}", flush=True)
            else:
                print(f"[{name}] {directory}: {' '.join(argv)}", flush=True)
            if dry_run:
                continue
            executable = find(argv[0])
            if executable is None:
                print(f"[{name}] FAILED: required executable {argv[0]} is unavailable", file=sys.stderr)
                failed.append(name)
                break
            try:
                # An accidentally unscoped library test must never write to the
                # developer's normal vault or Cloud configuration.
                isolation = tempfile.TemporaryDirectory(prefix="wispkey-verify-") if argv[:2] == ["cargo", "test"] else nullcontext(None)
                with isolation as vault:
                    options = {"env": dict(os.environ, WISPKEY_VAULT_PATH=vault)} if vault else {}
                    with (nullcontext(None) if full_output else tempfile.TemporaryFile()) as log:
                        try:
                            result = execute([executable, *argv[1:]], cwd=directory,
                                             timeout=timeout, stdout=log,
                                             stderr=subprocess.STDOUT if log else None, **options)
                        finally:
                            if log is not None:
                                label = "this step. Use --full-output for the full log"
                                print(tail(log, label).decode(errors="replace"), end="", flush=True)
            except subprocess.TimeoutExpired:
                print(f"[{name}] FAILED: deadline exceeded after {timeout}s", file=sys.stderr)
                failed.append(name)
                break
            except OSError:
                print(f"[{name}] FAILED: could not start {argv[0]}", file=sys.stderr)
                failed.append(name)
                break
            if result.returncode:
                print(f"[{name}] FAILED: exit {result.returncode}", file=sys.stderr)
                failed.append(name)
                break
        else:
            print(f"[{name}] {'PLANNED (not executed)' if dry_run else 'PASSED'}", flush=True)
    if failed:
        print(f"Recovery: python3 ci/verify.py --suite {failed[0]} --dry-run", file=sys.stderr)
    return 1 if failed else 0


class VerificationParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, f"Invalid arguments: {message}\nRecovery: python3 ci/verify.py --help\n")


def main(argv=None):
    parser = VerificationParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--timeout-seconds", type=int, default=3600, help="per step, default 3600")
    parser.add_argument("--full-output", action="store_true", help="stream complete child logs")
    parser.add_argument("--suite", action="append", choices=suites(), help="repeat to combine; defaults to cli")
    parser.add_argument("--all", action="store_true", help="cli, browser and automation; optional suites require explicit --suite")
    parser.add_argument("--dry-run", action="store_true", help="print commands without executing or claiming a pass")
    parser.add_argument("--debug", action="store_true", help="show safe local test details, counts and timing")
    argv = sys.argv[1:] if argv is None else argv
    if has_repeated_option(argv, repeatable={"--suite"}):
        parser.error("Supply each option once")
    args = parser.parse_args(argv)
    if not 1 <= args.timeout_seconds <= 86400:
        parser.error("--timeout-seconds must be between 1 and 86400")
    selected = (["cli", "browser", "automation"] if args.all else []) + (args.suite or [])
    if args.debug and not {"local", "windows-quick"}.intersection(selected):
        parser.error("--debug requires --suite local or --suite windows-quick")
    try:
        return run(selected or ["cli"], suites(debug=args.debug), dry_run=args.dry_run,
                   timeout=args.timeout_seconds, full_output=args.full_output)
    except KeyboardInterrupt:
        print("Validation interrupted; incomplete suites did not pass.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    stop_on_abort()
    sys.exit(main())
