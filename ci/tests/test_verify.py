import contextlib
import importlib.util
import io
import os
import select
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("verify", Path(__file__).parents[1] / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)
offline_spec = importlib.util.spec_from_file_location("offline", Path(__file__).parents[1] / "checks/verify_personal_offline.py")
offline = importlib.util.module_from_spec(offline_spec)
offline_spec.loader.exec_module(offline)
# These tests start their own supervisor, also when a supervised job runs them.
os.environ.pop("WISPKEY_CI_SUPERVISED", None)


class VerifyTests(unittest.TestCase):
    def run_quietly(self, *args, **kwargs):
        with contextlib.redirect_stdout(io.StringIO()) as output, contextlib.redirect_stderr(io.StringIO()):
            result = verify.run(*args, **kwargs)
        return result, output.getvalue()

    def test_failure_stops_dependent_steps_but_runs_other_suites(self):
        calls = []
        def execute(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 9 if argv[0] == "bad" else 0)
        code, output = self.run_quietly(["first", "second"], {
            "first": [(Path.cwd(), ["bad"]), (Path.cwd(), ["must-not-run"])],
            "second": [(Path.cwd(), ["good"])],
        }, execute=execute, find=lambda name: name)
        self.assertEqual(code, 1)
        self.assertEqual(calls, [["bad"], ["good"]])
        self.assertNotIn("[first] PASSED", output)
        self.assertIn("[second] PASSED", output)

    def test_timeout_reports_one_safe_recovery_and_bounds_output(self):
        def execute(argv, **options):
            self.assertEqual(options["timeout"], 3)
            options["stdout"].write(b"omitted" + b"x" * 65536)
            raise subprocess.TimeoutExpired(argv, 3)
        with contextlib.redirect_stdout(io.StringIO()) as output, contextlib.redirect_stderr(io.StringIO()) as errors:
            code = verify.run(["cli"], {"cli": [(Path.cwd(), ["sample"])]},
                              execute=execute, find=lambda name: name, timeout=3)
        self.assertEqual(code, 1)
        self.assertNotIn("omitted", output.getvalue())
        self.assertEqual(errors.getvalue().count("Recovery: python3 ci/verify.py --suite cli --dry-run"), 1)

    def test_script_entry_points_reject_unknown_and_duplicate_options_safely(self):
        root = Path(__file__).resolve().parents[2]
        for pattern in ("ci/checks/*.py","ci/release/*.py","ci/fixtures/*.py","packaging/browser/*.py","ci/verify.py"):
            for script in root.glob(pattern):
                for options in (["--dry-rum"], ["--dry-run", "--dry-run"]):
                    with self.subTest(script=script.name, options=options):
                        result = subprocess.run([sys.executable, "-B", str(script), *options],
                                                cwd=root, capture_output=True, text=True, timeout=5)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertNotIn("Traceback", result.stderr)
                        self.assertEqual(result.stderr.count("Recovery:"), 1, result.stderr)
                        self.assertIn(f"{script.name} --help", result.stderr)

    @unittest.skipUnless(os.name == "posix", "Uses a disposable Bash process group")
    def test_shell_job_deadline_and_log_limit(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            ci = root / "ci"
            ci.mkdir()
            shutil.copyfile(verify.ROOT / "ci/command_line.py", ci / "command_line.py")
            (ci / "jenkins-linux.sh").write_text("bash ci/check.sh rust\n")
            (ci / "check.sh").write_text(
                '[[ -n "${WISPKEY_CI_SUPERVISED:-}" ]] || exec python3 -B ci/command_line.py "$BASH" "$0" "$@"\n'
                "exec 9>alive\nprintf 'log line %s\\n' {1..2000}\nsleep 30\n")
            os.mkfifo(root / "alive")
            alive = os.open(root / "alive", os.O_RDONLY | os.O_NONBLOCK)
            self.addCleanup(os.close, alive)
            code = ("import sys; sys.path.insert(0, 'ci'); import command_line; "
                    "sys.exit(command_line.run_shell('bash', 'ci/jenkins-linux.sh', [], seconds=2))")
            result = subprocess.run([sys.executable, "-B", "-c", code], cwd=root,
                                    capture_output=True, text=True, timeout=8)
            self.assertEqual(result.returncode, 124, result.stderr)
            # The pipe closes only after every process of the nested job ends.
            self.assertTrue(select.select([alive], [], [], 5)[0], "nested job outlived the deadline")
            self.assertEqual(len(result.stdout.splitlines()), 200)
            self.assertIn("log line 2000", result.stdout)
            self.assertEqual(result.stderr.count("Recovery:"), 1)

    @unittest.skipUnless(os.name == "posix", "Uses a POSIX TERM handler")
    def test_nested_timeout_allows_cleanup(self):
        with tempfile.TemporaryDirectory() as folder:
            script = "trap 'touch cleaned; exit 0' TERM; while true; do sleep 0.1; done"
            with patch.dict(os.environ, WISPKEY_CI_SUPERVISED="1"):
                with self.assertRaises(subprocess.TimeoutExpired):
                    verify.supervise(["bash", "-c", script], cwd=folder, timeout=1)
            self.assertTrue((Path(folder) / "cleaned").exists())

    def test_standalone_deadline_interrupts_blocked_input(self):
        root = Path(__file__).resolve().parents[2]
        code = "import sys,time; sys.path.insert(0,'ci'); import command_line; sys.argv[0]='ci/checks/verify_paired_sync.py'; command_line.run(lambda: time.sleep(30), seconds=0.1)"
        result = subprocess.run([sys.executable, "-B", "-c", code], cwd=root,
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 124)
        self.assertEqual(result.stderr.count("Recovery:"), 1)
        self.assertNotIn("Traceback", result.stderr)

    def test_missing_tool_and_start_failure_are_failures(self):
        catalog = {"suite": [(Path.cwd(), ["unavailable"])]}
        def fail(*args, **kwargs):
            raise OSError("synthetic launch error")
        for kwargs in ({"find": lambda name: None}, {"find": lambda name: name, "execute": fail}):
            code, output = self.run_quietly(["suite"], catalog, **kwargs)
            self.assertEqual(code, 1)
            self.assertNotIn("PASSED", output)

    def test_automation_discovers_ci_and_plugin_tests(self):
        steps = verify.suites()["automation"]
        self.assertEqual([command[command.index("-s") + 1] for _, command in steps],
                         ["ci/tests", "tests"])

    def test_dry_run_does_not_execute_or_claim_success(self):
        def forbidden(*args, **kwargs):
            self.fail("dry run attempted execution or lookup")
        code, output = self.run_quietly(["suite", "suite"], {"suite": [(Path.cwd(), ["command"])]},
                                      dry_run=True, execute=forbidden, find=forbidden)
        self.assertEqual(code, 0)
        self.assertEqual(output.count("PLANNED"), 1)
        self.assertNotIn("PASSED", output)

        with tempfile.TemporaryDirectory(prefix="wispkey simulation caller ") as caller:
            result = subprocess.run(
                [sys.executable, str(verify.ROOT / "ci/verify.py"),
                 "--suite", "tray-simulated", "--dry-run"],
                cwd=caller, capture_output=True, text=True, check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        for command in [
            "npm run build",
            "cargo test --locked --lib owner_ipc",
            "cargo test --locked --test owner_ipc --test owner_ipc_diagnostics",
            "cargo clippy --locked -p wispkey-tray --all-targets --features trusted-devices -- -D warnings",
            "cargo test --locked -p wispkey-tray",
            "npm run test:browser -- tests/browser/tray.spec.mjs",
        ]:
            self.assertIn(command, result.stdout)
        self.assertLess(result.stdout.index("npm run build"), result.stdout.index("npm run test:browser"))
        self.assertIn("PLANNED (not executed)", result.stdout)
        self.assertNotIn("PASSED", result.stdout)

    def test_real_subprocess_uses_exact_working_directory_and_exit_status(self):
        with tempfile.TemporaryDirectory(prefix="wispkey runner ") as root:
            path = Path(root)
            script = path / "fixture.py"
            script.write_text("from pathlib import Path\nimport sys\nPath('ran.txt').write_text(sys.argv[1])\nsys.exit(7)\n")
            code, _ = self.run_quietly(["fixture"], {"fixture": [(path, [sys.executable, str(script), "literal spaces & symbols"])]})
            self.assertEqual(code, 1)
            self.assertEqual((path / "ran.txt").read_text(), "literal spaces & symbols")

    def test_offline_proof_bounds_traced_workers_without_filtering_the_suite(self):
        network = {Path("/proc/net/dev"): "header\nheader\n lo: 0\n",
                   Path("/proc/net/route"): "header\n"}
        with (patch.object(Path, "read_text", lambda path: network[path]),
              patch.object(offline.socket, "socket") as socket,
              patch.object(offline.subprocess, "run") as run):
            socket.return_value.__enter__.return_value.connect_ex.return_value = offline.errno.ENETUNREACH
            run.side_effect = [None, subprocess.TimeoutExpired("tracer", 240)]
            with self.assertRaises(subprocess.TimeoutExpired):
                offline.run_isolated(["tools"], "tracer")
        command = run.call_args.args[0]
        self.assertIn("-ff", command)
        self.assertEqual(command[command.index("tools"):], ["tools", "--test-threads=2"])
        self.assertEqual(run.call_args.kwargs["env"]["TOKIO_WORKER_THREADS"], "2")
        self.assertEqual(run.call_args.kwargs["timeout"], 240)

    def test_offline_trace_accepts_only_decoded_loopback_connections_and_connected_writes(self):
        trace = '\n'.join([
            'connect(3, {sa_family=AF_INET, sin_port=htons(7700), sin_addr=inet_addr("127.0.0.1")}, 16) = -1 EINPROGRESS',
            'bind(4, {sa_family=AF_INET6, inet_pton(AF_INET6, "::1", &sin6_addr)}, 28) = 0',
            'sendto(0x3, 0xabc, 0x20, 0x4000, 0, 0) = 0x20',
        ])
        self.assertEqual(offline.inspect_trace(trace), 1)

    def test_offline_trace_rejects_failed_external_unix_and_unknown_egress(self):
        for trace in [
            'connect(3, {sa_family=AF_INET, sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ENETUNREACH',
            'connect(3, {sa_family=AF_INET6, inet_pton(AF_INET6, "2001:db8::1", &sin6_addr)}, 28) = -1 ENETUNREACH',
            'connect(3, {sa_family=AF_UNIX, sun_path=""...}, 110) = -1 ENOENT',
            'connect(3, 0xabc, 16) = -1 EFAULT',
            'sendto(0x3, 0xabc, 0x20, 0, 0xdef, 0x10) = -1 ENETUNREACH',
            'sendmsg(0x3, 0xabc, 0) = -1 ENETUNREACH',
            'sendmmsg(0x3, 0xabc, 0x1, 0) = -1 ENETUNREACH',
        ]:
            with self.subTest(trace=trace), self.assertRaises(ValueError):
                offline.inspect_trace(trace)

    def test_cargo_tests_get_a_temporary_vault_removed_even_on_failure(self):
        paths = []
        def execute(argv, **kwargs):
            vault = Path(kwargs["env"]["WISPKEY_VAULT_PATH"])
            self.assertTrue(vault.is_dir())
            (vault / "cloud.json").write_text("synthetic test configuration")
            paths.append(vault)
            return subprocess.CompletedProcess(argv, 1)
        code, _ = self.run_quietly(["cli"], {"cli": [(Path.cwd(), ["cargo", "test", "--locked"])]},
                                  execute=execute, find=lambda name: name)
        self.assertEqual(code, 1)
        self.assertEqual(len(paths), 1)
        self.assertFalse(paths[0].exists())


if __name__ == "__main__":
    unittest.main()
