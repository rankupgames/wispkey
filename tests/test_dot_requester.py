"""Check Dot's profile isolation and requester commands without a live pairing."""

import json
import os
from pathlib import Path
import runpy
import sys
import subprocess
import tempfile
import unittest
from unittest.mock import patch


PLUGIN = Path(__file__).resolve().parents[1] / "Plugin"
SCRIPT = PLUGIN / "skills/codex/wispkey/scripts/dot.py"


class DotRequesterTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.main = runpy.run_path(str(SCRIPT))["main"]

    @patch("subprocess.run")
    def test_preview_never_opens_profile_or_claims_an_offer(self, run):
        with patch("sys.stdout"):
            self.invoke("enroll", "invite", "--dry-run")
            self.invoke("--offer", "example", "exec", "key", "op", "--dry-run")
        with self.assertRaises(SystemExit), patch("sys.stderr"):
            self.invoke("enroll", "invite", "--dry")
        run.assert_not_called()
        self.assertFalse((self.home / ".wispkey-dot").exists())

    @patch("subprocess.run")
    def test_list_forwards_page_and_checks_bounds(self, run):
        run.side_effect = [
            subprocess.CompletedProcess([], 0, b'{"headless_enrollment_project":"fixture"}'),
            subprocess.CompletedProcess([], 0, b'{"result":{"content":[{"text":"page"}]}}'),
        ]
        with patch("sys.stdout"):
            self.invoke("list", "--offset", "50", "--limit", "10")
        request = json.loads(run.call_args.kwargs["input"])
        self.assertEqual(request["params"]["arguments"], {"offset": 50, "limit": 10})
        with self.assertRaises(SystemExit), patch("sys.stderr"):
            self.invoke("list", "--limit", "0")
        self.assertEqual(run.call_count, 2)

    def test_client_manifests_keep_local_and_hosted_tools_separate(self):
        codex = json.loads((PLUGIN / ".codex-plugin/plugin.json").read_text())
        cursor = json.loads((PLUGIN / ".cursor-plugin/plugin.json").read_text())
        root = json.loads((PLUGIN.parent / ".cursor-plugin/plugin.json").read_text())
        self.assertEqual(PLUGIN / codex["skills"] / "wispkey/scripts/dot.py", SCRIPT)
        self.assertTrue((SCRIPT.parents[1] / "SKILL.md").is_file())
        self.assertNotIn(PLUGIN / cursor["skills"], SCRIPT.parents)
        for field in ("logo", "rules", "skills", "agents", "commands", "hooks"):
            path = PLUGIN / cursor[field]
            self.assertTrue(path.exists(), path)
            self.assertEqual(path, PLUGIN.parent / root[field])
        self.assertEqual(PLUGIN / codex["interface"]["logo"], PLUGIN / cursor["logo"])
        hosted = json.loads((PLUGIN / codex["mcpServers"]).read_text())["mcpServers"]
        local = json.loads((PLUGIN / "mcp.json").read_text())["mcpServers"]
        self.assertEqual(list(hosted), ["wispkey-cloud"])
        self.assertEqual(list(local), ["wispkey"])

    def invoke(self, *args):
        with patch.object(Path, "home", return_value=self.home), patch.object(
            sys, "argv", [str(SCRIPT), *args]
        ), patch.dict(os.environ, WISPKEY_VAULT_PATH=str(self.home / "other"),
                      WISPKEY_PROJECT="other", WISPKEY_PASSWORD="fixture"):
            self.main()

    @patch("subprocess.run")
    def test_import_requires_saved_enrollment_even_when_signed_in(self, run):
        run.return_value.stdout = '{"authenticated":true}'
        with self.assertRaises(SystemExit), patch("sys.stderr"):
            self.invoke("import", "fixture.env", "SERVICE_KEY")
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[0][-3:], ["cloud", "relay", "status"])

    @patch("subprocess.run")
    def test_selected_keys_leave_destination_to_owner(self, run):
        run.return_value.stdout = json.dumps({"headless_enrollment_project": "paired"})
        self.invoke("import", "fixture.env", "FIRST", "SECOND")
        self.assertEqual(run.call_args.args[0], [
            "wispkey", "cloud", "relay", "import", "--env-file", "fixture.env",
            "--key", "FIRST", "--key", "SECOND",
        ])
        for call in run.call_args_list:
            env = call.kwargs["env"]
            self.assertEqual(env["WISPKEY_VAULT_PATH"], str(self.home / ".wispkey-dot"))
            self.assertNotIn("WISPKEY_PASSWORD", env)
            self.assertNotIn("WISPKEY_PROJECT", env)

    @patch("subprocess.run")
    def test_failed_claim_never_runs_operation(self, run):
        run.side_effect = [
            subprocess.CompletedProcess([], 0, b'{"headless_enrollment_project":"paired"}'),
            subprocess.CalledProcessError(1, "dot-offer"),
        ]
        with self.assertRaises(subprocess.CalledProcessError):
            self.invoke("--offer", "check", "exec", "fixture-key", "read-fixture")
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args.args[0][-2:], ["dot-offer", "check"])

    @patch("subprocess.run")
    def test_offer_sends_only_action_and_completion(self, run):
        ticket = "3bac091f-8d77-4285-912d-fbb3888ab662"
        run.side_effect = [
            subprocess.CompletedProcess([], 0, b'{"headless_enrollment_project":"paired"}'),
            subprocess.CompletedProcess([], 0, json.dumps({"id": ticket})),
            subprocess.CompletedProcess([], 0, b""),
            subprocess.CompletedProcess([], 0),
        ]
        self.invoke("--offer", "save", "import", "fixture.env", "FIRST")
        commands = [call.args[0][1:] for call in run.call_args_list]
        self.assertEqual(commands[1], ["cloud", "relay", "dot-offer", "save"])
        self.assertEqual(commands[2], ["--format", "json", "cloud", "relay", "import",
                                       "--env-file", "fixture.env", "--key", "FIRST"])
        self.assertEqual(commands[3], ["cloud", "relay", "dot-finish", ticket, "completed"])

    @patch("subprocess.run")
    def test_named_client_reaches_only_the_signed_offer(self, run):
        ticket = "3bac091f-8d77-4285-912d-fbb3888ab662"
        run.side_effect = [
            subprocess.CompletedProcess([], 0, b'{"headless_enrollment_project":"paired"}'),
            subprocess.CompletedProcess([], 0, json.dumps({"id": ticket})),
            subprocess.CompletedProcess([], 0, b""),
            subprocess.CompletedProcess([], 0),
        ]
        self.invoke("--offer", "save", "--client-id", "second-client", "import", "fixture.env", "FIRST")
        commands = [call.args[0][1:] for call in run.call_args_list]
        self.assertEqual(commands[1], ["cloud", "relay", "dot-offer", "save",
                                       "--client-id", "second-client"])
        for command in (commands[0], commands[2], commands[3]):
            self.assertNotIn("second-client", command)

    @patch("subprocess.run")
    def test_client_without_a_value_or_an_offer_is_rejected(self, run):
        for flags in (["--offer", "save", "--client-id", ""], ["--client-id", "second-client"]):
            with self.subTest(flags=flags), self.assertRaises(SystemExit), patch("sys.stderr"):
                self.invoke(*flags, "import", "fixture.env", "FIRST")
        run.assert_not_called()

    @patch("subprocess.run")
    def test_closed_output_does_not_lose_ticket_result(self, run):
        ticket = "3bac091f-8d77-4285-912d-fbb3888ab662"
        for method in ("write", "flush"):
            with self.subTest(method=method), patch("sys.stdout") as shown:
                run.reset_mock()
                run.side_effect = [
                    subprocess.CompletedProcess([], 0, b'{"headless_enrollment_project":"paired"}'),
                    subprocess.CompletedProcess([], 0, json.dumps({"id": ticket})),
                    subprocess.CompletedProcess([], 0, b'{"outcome":"released"}'),
                    subprocess.CompletedProcess([], 0),
                ]
                getattr(shown.buffer, method).side_effect = BrokenPipeError()
                with self.assertRaises(BrokenPipeError):
                    self.invoke("--offer", "save", "import", "fixture.env", "FIRST")
                self.assertEqual(run.call_count, 4)
                self.assertEqual(run.call_args.args[0][-3:], ["dot-finish", ticket, "completed"])

    @patch("subprocess.run")
    def test_failed_finish_still_shows_request_id(self, run):
        output = b'{"request_id":"fixture","outcome":"released"}'
        for error in (subprocess.CalledProcessError(1, "dot-finish"), OSError(), KeyboardInterrupt()):
            with self.subTest(error=type(error)), patch("sys.stdout") as shown:
                run.reset_mock()
                run.side_effect = [
                    subprocess.CompletedProcess([], 0, b'{"headless_enrollment_project":"paired"}'),
                    subprocess.CompletedProcess([], 0, b'{"id":"3bac091f-8d77-4285-912d-fbb3888ab662"}'),
                    subprocess.CompletedProcess([], 0, output),
                    error,
                ]
                with self.assertRaises(type(error)):
                    self.invoke("--offer", "save", "import", "fixture.env", "FIRST")
                self.assertEqual(run.call_count, 4)
                shown.buffer.write.assert_called_once_with(output)
                self.assertTrue(run.call_args.kwargs["check"])

    @patch("subprocess.run")
    def test_only_a_reported_denial_ends_an_offer_as_denied(self, run):
        ticket = "3bac091f-8d77-4285-912d-fbb3888ab662"
        cases = [(b'{"request_id":"fixture","outcome":"denied"}', "denied")] + [
            (output, "unconfirmed") for output in (
                b'{"request_id":"fixture","outcome":"outcome_unknown"}',
                b'{"request_id":"fixture","outcome":"failed"}',
                b'{"request_id":"fixture","outcome":"expired"}',
                b'{"error":"relay_unconfirmed"}', b'["denied"]', b"denied", b"\xff", b"")]
        operations = (["import", "fixture.env", "FIRST"], ["exec", "fixture-key", "read-fixture"],
                      ["http", "head", "fixture-key", "https://api.example.test/health"])
        for operation in operations:
            for output, state in cases:
                with self.subTest(operation=operation[0], output=output), patch("sys.stdout") as shown:
                    run.reset_mock()
                    run.side_effect = [
                        subprocess.CompletedProcess([], 0, b'{"headless_enrollment_project":"paired"}'),
                        subprocess.CompletedProcess([], 0, json.dumps({"id": ticket})),
                        subprocess.CompletedProcess([], 1, output),
                        subprocess.CompletedProcess([], 0),
                    ]
                    with self.assertRaises(subprocess.CalledProcessError):
                        self.invoke("--offer", "check", *operation)
                    self.assertEqual(run.call_args.args[0][1:],
                                     ["cloud", "relay", "dot-finish", ticket, state])
                    self.assertEqual(run.call_count, 4)
                    submitted = run.call_args_list[2].args[0]
                    self.assertEqual(submitted[:3], ["wispkey", "--format", "json"])
                    self.assertEqual(submitted.count("--format"), 1)
                    shown.buffer.write.assert_called_once_with(output)

    @patch("subprocess.run")
    def test_http_request_reports_its_request_id(self, run):
        run.return_value.stdout = '{"headless_enrollment_project":"paired"}'
        self.invoke("http", "head", "fixture-key", "https://api.example.test/health")
        self.assertEqual(run.call_args.args[0], [
            "wispkey", "--format", "json", "cloud", "relay", "request", "--project", "paired",
            "--credential", "fixture-key", "--method", "head", "--url", "https://api.example.test/health",
        ])

    @patch("subprocess.run")
    def test_named_operation_uses_enrolled_project(self, run):
        run.return_value.stdout = '{"headless_enrollment_project":"paired"}'
        self.invoke("exec", "fixture-key", "read-fixture")
        self.assertEqual(run.call_args.args[0], [
            "wispkey", "ssh", "exec", "read-fixture", "--project", "paired",
            "--credential", "fixture-key",
        ])


if __name__ == "__main__":
    unittest.main()
