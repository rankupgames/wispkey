"""Check the Linux suite list and the boundaries of native CI."""

import json
from pathlib import Path
import re
import unittest

from test_workflow_boundaries import blocks


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"


class CiContractTests(unittest.TestCase):
    def test_instabox_runs_each_linux_check_once(self):
        workflow = (WORKFLOWS / "instabox.yml").read_text()
        script = (ROOT / "ci/check.sh").read_text()
        matrix = re.search(r"(?m)^        check: \[([^\]]+)\]$", workflow)
        self.assertIsNotNone(matrix)
        checks = matrix[1].split(", ")
        self.assertCountEqual(checks, ["rust", "tray", "browser", "postgres"])
        self.assertCountEqual(re.findall(r"(?m)^([a-z]+)\)$", script), checks)
        self.assertIn('run: bash ci/check.sh "${{ matrix.check }}"', workflow)
        self.assertIn("fail-fast: false", workflow)
        self.assertIn("ci/checks/verify_artifact_tree.py", workflow)
        self.assertIn("ci/checks/verify_personal_offline.py --sudo", script)
        self.assertIn("ci/verify.py --suite browser --suite automation", script)

    def test_checks_use_the_exact_source_without_deployment_credentials(self):
        for name in ("instabox", "automation-tests", "cross-node-acceptance"):
            with self.subTest(workflow=name):
                workflow = (WORKFLOWS / f"{name}.yml").read_text()
                events = blocks(workflow, "on")[0]
                for event in ("pull_request", "push", "workflow_dispatch"):
                    self.assertIn(f"  {event}:", events)
                self.assertRegex(workflow, r"(?m)^    runs-on: instabox-(?:medium|large)$")
                self.assertEqual(blocks(workflow, "permissions"), ["permissions:\n  contents: read"])
                self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", workflow)
                self.assertIn("ref: ${{ github.event.pull_request.head.sha || github.sha }}", workflow)
                self.assertIn("persist-credentials: false", workflow)
                self.assertNotIn("secrets", workflow)

    def test_native_platform_fixtures_keep_their_own_runners(self):
        native = (WORKFLOWS / "ci.yml").read_text()
        self.assertEqual(native.count("os: [macos-latest, windows-latest]"), 2)
        self.assertIn("ci/verify.py --suite native-rust", native)
        self.assertIn("ci/verify.py --suite native-tray", native)
        contention = (WORKFLOWS / "owner-ipc-contention.yml").read_text()
        self.assertIn("runs-on: windows-latest", contention)
        self.assertIn("run: ./ci/fixtures/test-owner-ipc-contention.ps1", contention)

    def test_independent_platform_checks_cover_main_with_separate_budgets(self):
        declaration = (ROOT / ".github/jenkins.yml").read_text()
        self.assertEqual(blocks(declaration, "push"), ["push:\n  branches: [main, jenkins/cli-1.0.0]"])
        config = json.loads(blocks(declaration, "JENKINS_CI")[0].split("\n", 1)[1])
        self.assertIs(config["independent"], True)
        self.assertNotIn("release", config)
        lanes = config["lanes"]
        budgets = {"linux-rust": 60, "linux-tray": 60, "linux-browser": 60, "linux-postgres": 60,
                   "cross-node": 30, "macos": 52, "macos-tray": 52, "windows": 80}
        self.assertEqual({name: lane["timeoutMinutes"] for name, lane in lanes.items()}, budgets)
        for name, lane in lanes.items():
            self.assertEqual(lane["status"], "jenkins/wispkey/" + name)
            self.assertEqual(lane["pullRequests"], "same-repository")
            self.assertEqual(lane["execution"], "instabox-only")
            self.assertLessEqual(70 + 2 * lane["timeoutMinutes"], 240)
            script = ROOT / lane["command"].split()[1]
            self.assertTrue(script.is_file())
            if name.startswith("macos"):
                workflow = (WORKFLOWS / f"jenkins-{name}.yml").read_text()
                self.assertIn(f"timeout-minutes: {budgets[name] - 12}\n", workflow)
                self.assertIn(f"PHASE: '{name}'", workflow)
                self.assertIn("steps.cleanup.outcome == 'success'", workflow)
                self.assertIn('test "$(git rev-parse HEAD)" = "$SOURCE_SHA"', workflow)
            elif name != "windows":
                self.assertIn(f'exec bash ci/jenkins-linux.sh {name} "$@"\n', script.read_text())

    def test_cutover_keeps_manual_and_non_main_checks(self):
        for name in ("instabox", "automation-tests", "cross-node-acceptance", "ci"):
            workflow = (WORKFLOWS / f"{name}.yml").read_text()
            self.assertEqual(workflow.count("vars.WISPKEY_MAIN_CI != 'jenkins'"), 2 if name == "ci" else 1)
            self.assertIn("github.event_name == 'workflow_dispatch'", workflow)
            self.assertIn("(github.base_ref || github.ref_name) != 'main'", workflow)
