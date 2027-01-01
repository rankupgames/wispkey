"""Check the Linux suite list and the boundaries of native CI."""

import json
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest

from test_workflow_boundaries import blocks


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ci/release"))
import release_candidate  # noqa: E402


class CiContractTests(unittest.TestCase):
    def test_no_actions_entry_points(self):
        self.assertFalse(list((ROOT / ".github/workflows").glob("*.y*ml")))

    def test_mac_cleanup_only_removes_the_current_build_and_rejects_linked_paths(self):
        script = ROOT / "ci/jenkins-macos.sh"
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            for name in ("wispkey-41", "wispkey-42"):
                (temp / name).mkdir()
            env = dict(os.environ, BUILD_NUMBER="42", RUNNER_TEMP=directory)
            command = ["bash", str(script), "cleanup", "macos"]
            subprocess.run(command, env=env, check=True)
            self.assertFalse((temp / "wispkey-42").exists())
            self.assertTrue((temp / "wispkey-41").is_dir())
            (temp / "wispkey-42").symlink_to(temp / "wispkey-41", target_is_directory=True)
            self.assertNotEqual(subprocess.run(command, env=env).returncode, 0)
            self.assertTrue((temp / "wispkey-41").is_dir())

    def test_jenkins_runs_package_and_recovery_checks(self):
        script = (ROOT / "ci/check.sh").read_text()
        for check in ("audit_dependencies.py", "verify_paired_sync.py", "cargo test --locked",
                      "cargo build --locked --examples", "desktop_release_assets.py inventory",
                      "verify_personal_offline.py", "ci/verify.py --suite browser --suite automation"):
            self.assertIn(check, script)
        self.assertIn("verify_artifact_tree.py", (ROOT / "ci/jenkins-linux.sh").read_text())
        windows = (ROOT / "ci/jenkins-windows.ps1").read_text()
        self.assertIn("test-owner-ipc-contention.ps1", windows)
        self.assertIn("native-rust --suite native-tray", windows)
        self.assertIn("check_desktop.py", windows)
        self.assertIn("ci/release/check_desktop.py export-subst", (ROOT / ".gitattributes").read_text())

    def test_independent_platform_checks_cover_main_with_separate_budgets(self):
        declaration = (ROOT / ".github/jenkins.yml").read_text()
        self.assertEqual(blocks(declaration, "push"), ["push:\n  branches: [main, jenkins/cli-1.0.0]"])
        config = json.loads(blocks(declaration, "JENKINS_CI")[0].split("\n", 1)[1])
        self.assertIs(config["independent"], True)
        self.assertNotIn("release", config)
        lanes = config["lanes"]
        self.assertCountEqual(lanes, release_candidate.LANES)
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
                self.assertEqual(lane["command"], f"bash ci/jenkins-macos.sh check {name}")
                self.assertEqual(lane["cleanup"], f"bash ci/jenkins-macos.sh cleanup {name}")
                self.assertIn("ci/jenkins-macos.sh export-subst", (ROOT / ".gitattributes").read_text())
                self.assertIn("check_desktop.py", script.read_text())
                self.assertIn("native-rust", script.read_text())
                self.assertIn("native-tray", script.read_text())
            elif name != "windows":
                self.assertIn(f'exec bash ci/jenkins-linux.sh {name} "$@"\n', script.read_text())
