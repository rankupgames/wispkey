"""Verify isolation and fail-closed reporting without running the full suite."""

from contextlib import redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("local", ROOT / "ci/fixtures/local.py")
local = importlib.util.module_from_spec(spec)
spec.loader.exec_module(local)


class LocalTests(unittest.TestCase):
    def test_long_temp_paths_leave_room_for_the_approval_socket(self):
        with tempfile.TemporaryDirectory() as base:
            long_path = Path(base) / ("é" * 55)
            long_path.mkdir()
            with patch.object(tempfile, "gettempdir", return_value=str(long_path)):
                with tempfile.TemporaryDirectory(prefix="wk-", dir=local.scratch_parent()) as directory:
                    socket = Path(directory).resolve() / ".tmpXXXXXX/owner.sock"
                    if os.name == "posix":
                        self.assertLess(len(os.fsencode(socket)), 104)
                    else:
                        self.assertEqual(Path(directory).parent, long_path.resolve())

    def test_debug_dry_run_does_not_install_or_test(self):
        with tempfile.TemporaryDirectory() as caller:
            command = [sys.executable, "-B", ROOT / "ci/verify.py", "--dry-run", "--debug"]
            invalid = subprocess.run(command, cwd=caller, capture_output=True, text=True)
            self.assertNotEqual(invalid.returncode, 0)
            plan = subprocess.run([*command, "--suite", "local"], cwd=caller, capture_output=True, text=True)
            self.assertEqual(plan.returncode, 0)
            self.assertIn("ci/fixtures/local.py --debug", plan.stdout)
            self.assertIn("PLANNED (not executed)", plan.stdout)
            self.assertNotIn("PASSED", plan.stdout)
            self.assertNotIn(str(ROOT), plan.stdout)
            self.assertFalse(list(Path(caller).iterdir()))

    def test_windows_quick_requires_windows_and_uses_the_local_runner(self):
        preview = subprocess.run([sys.executable, "-B", ROOT / "ci/verify.py", "--suite", "windows-quick",
                                  "--dry-run", "--debug"], capture_output=True, text=True, check=True)
        self.assertIn("ci/fixtures/local.py --windows-quick --debug", preview.stdout)
        self.assertNotIn("PASSED", preview.stdout)
        with tempfile.TemporaryDirectory() as tmp:
            suite = local.Suite(Path(tmp), debug=False)
            with patch.object(sys, "platform", "linux"), patch.object(suite, "run") as run:
                with self.assertRaisesRegex(local.LocalError, "requires Windows"):
                    suite.windows_quick()
                run.assert_not_called()

    def test_peer_resolution_uses_main_git_directory_or_an_explicit_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            common, sibling, override = base / "core/.git", base / "cloud", base / "other checkout"
            with self.assertRaises(local.LocalError):
                local.peer(common, "cloud", "FIXTURE_CLOUD_DIR")
            for path in (sibling, override):
                path.mkdir()
                (path / "package-lock.json").touch()
            self.assertEqual(local.peer(common, "cloud", "FIXTURE_CLOUD_DIR"), sibling)
            with patch.dict(os.environ, FIXTURE_CLOUD_DIR=str(override)):
                self.assertEqual(local.peer(common, "cloud", "FIXTURE_CLOUD_DIR"), override)

    def test_isolated_homes_and_no_runtime_inheritance(self):
        keys = ("WISPKEY_PASSWORD", "WISPKEY_PROJECT", "WISPKEY_RELEASE_VERSION", "WISPKEY_SIDELOAD_TEST",
                "CLERK_SECRET_KEY", "PUBLIC_POSTHOG_PROJECT_TOKEN", "CLOUDFLARE_API_TOKEN", "NODE_OPTIONS",
                "WISPKEY_LOCAL_USAGE_PORT", "WISPKEY_PROOF_CLI", "WISPKEY_DEVICE_TEST_BIN", "HTTPS_PROXY", "RUST_LOG", "SSH_AUTH_SOCK")
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            with patch.dict(os.environ, dict.fromkeys((*keys, "WISPKEY_VAULT_PATH"), "private")):
                environments = [local.environment(Path(path)) for path in (first, second)]
            for env, root in zip(environments, (first, second)):
                self.assertFalse(set(keys).intersection(env))
                self.assertEqual(env["HOME"], root)
                self.assertEqual(env["TMPDIR"], root)
                self.assertEqual(Path(env["WISPKEY_VAULT_PATH"]), Path(root) / "vault")
                self.assertTrue(Path(env["WISPKEY_VAULT_PATH"]).is_dir())
                self.assertEqual(env["WISPKEY_PROTECTOR"], "file")
                self.assertEqual(env["DO_NOT_TRACK"], "1")
                self.assertEqual(env["CLOUDFLARE_CF_FETCH_ENABLED"], "false")

    def test_debug_never_prints_process_output_or_arguments(self):
        secret = "synthetic-sensitive-marker"
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()) as output:
            suite = local.Suite(Path(tmp), debug=True)
            result = subprocess.CompletedProcess([], 0, secret, secret)
            with patch.object(subprocess, "run", return_value=result):
                suite.run("fixture", sys.executable, secret)
                result.returncode = 6
                with self.assertRaisesRegex(local.LocalError, r"^fixture failed \(exit 6\)$"):
                    suite.run("fixture", sys.executable, secret)
        self.assertNotIn(secret, output.getvalue())
        self.assertIn("fixture", output.getvalue())

    def test_failed_node_check_reports_only_known_source_locations(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()) as output:
            path = Path(tmp)
            (path / "fixture.test.mjs").touch()
            suite = local.Suite(path, debug=True)
            failure = ("not ok 4 - private input\n  at /private/fixture.test.mjs:42:7\n"
                       "  at /private/unrelated.test.ts:9:8\n  at /private/fixture.test.mjs:42:9\n")
            with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1, failure, "")):
                with self.assertRaises(local.LocalError):
                    suite.run("fixture", sys.executable, "fixture.test.mjs", cwd=path, tests="node")
            self.assertIn("failed test number 4", output.getvalue())
            self.assertEqual(output.getvalue().count("fixture.test.mjs:42"), 1)
            self.assertNotIn("private", output.getvalue())
            self.assertNotIn("unrelated", output.getvalue())

    def test_missing_or_skipped_results_fail(self):
        tap = "# pass 1\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 0\n"
        self.assertEqual(local.test_count("test", tap, "node"), 1)
        for output in ("", tap.replace("pass 1", "pass 0"), tap.replace("skipped 0", "skipped 1")):
            with self.assertRaises(local.LocalError):
                local.test_count("test", output, "node")
        with self.assertRaises(local.LocalError):
            local.test_count("test", "test result: ok. 1 passed; 0 failed; 0 ignored;", ("absent",))

    def test_controller_checks_render_only_confirmation_markup_without_the_tray(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = local.Suite(Path(tmp).resolve(), debug=True)
            with patch.object(suite, "run") as run:
                suite.check_controllers()
            commands = [call.args[1] for call in run.call_args_list]
            self.assertEqual(commands, ["npm", "node"])
            self.assertIn("--test-concurrency=1", run.call_args.args)
            self.assertIn("tests/inventory.test.mjs", run.call_args.args)
            self.assertIn("tests/relay.test.mjs", run.call_args.args)
            self.assertIn("tests/automatic-sync.test.mjs", run.call_args.args)
            self.assertIn("tests/trusted-devices.test.mjs", run.call_args.args)
            self.assertIn("tests/confirmation.test.mjs", run.call_args.args)
            self.assertIn("tests/agent-runs.test.mjs", run.call_args.args)
            src = Path(tmp) / "extensions/wispkey-tray/ui/src"
            self.assertTrue((src / "automatic-sync.js").is_file())
            self.assertFalse(list(Path(tmp).rglob("*.html")))
            self.assertEqual(set(Path(tmp).rglob("*.svelte")), {src / "Confirmation.svelte", src / "Icon.svelte"})
            self.assertFalse((src / "main.js").exists())
            self.assertFalse((src / "ipc.js").exists())

    def test_tray_agent_uses_only_the_packaged_page_and_disposable_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp).resolve()
            suite = local.Suite(scratch, debug=False)
            cloud, cli = scratch / "cloud", scratch / "wispkey"
            with patch.object(suite, "run") as run:
                suite.check_tray_agent(cloud, cli)
            tray = cloud / "tray"
            self.assertEqual({path.name for path in tray.iterdir()}, {"index.html", "tray-agent.test.mjs", "local-vault.json"})
            data = json.loads((tray / "local-vault.json").read_text())
            self.assertEqual(set(data), {"host", "owner", "agent", "critical", "run"})
            self.assertTrue(data["host"].endswith(".test"))
            self.assertEqual(len({data["owner"], data["agent"], data["critical"], data["run"]["credential"]}), 4)
            self.assertEqual((tray / "index.html").read_bytes(),
                             (ROOT / "extensions/wispkey-tray/ui-dist/index.html").read_bytes())
            self.assertEqual(run.call_args.args[1:], ("node", "--test", "--test-reporter=tap", "tray-agent.test.mjs"))
            self.assertEqual(run.call_args.kwargs, dict(cwd=tray, tests="node", WISPKEY_PROOF_CLI=str(cli)))

    def test_empty_or_unverified_storage_cannot_pass_as_ciphertext_proof(self):
        report = dict(result="passed", recovery="passed", failure="redacted", requests=3, tables=2,
                      objects=1, plaintext_matches=0, private="synthetic-sensitive-marker")
        self.assertNotIn(report["private"], local.check_ciphertext(json.dumps(report)))
        for key, value in (("requests", 0), ("tables", None), ("objects", False), ("recovery", "skipped"),
                           ("failure", "logged"), ("plaintext_matches", 1), ("plaintext_matches", False)):
            with self.subTest(key=key, value=value), self.assertRaises(local.LocalError):
                local.check_ciphertext(json.dumps({**report, key: value}))

    def test_failure_removes_private_state(self):
        paths = []

        def fail(suite):
            paths.append(suite.scratch)
            (suite.scratch / "vault/session").write_text("synthetic")
            raise local.LocalError("failed proof")

        with patch.object(local.Suite, "check", fail), patch.object(sys, "argv", ["local.py"]):
            with self.assertRaisesRegex(SystemExit, "failed proof"):
                local.main()
        self.assertFalse(paths[0].exists())
