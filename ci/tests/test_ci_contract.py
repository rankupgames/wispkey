"""Check the Linux suite list and the boundaries of native CI."""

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
        self.assertIn("macOS native-host installer and ACL fixtures", native)
        contention = (WORKFLOWS / "owner-ipc-contention.yml").read_text()
        self.assertIn("runs-on: windows-latest", contention)
        self.assertIn("run: ./ci/fixtures/test-owner-ipc-contention.ps1", contention)
