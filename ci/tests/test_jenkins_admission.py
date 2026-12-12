"""Exercise the PostgreSQL submission gate without Jenkins or GitHub access."""

import json
import os
from pathlib import Path
import textwrap
import unittest
from unittest.mock import patch

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/jenkins-submit.yml"
ENV = {"REPOSITORY": "example/fixture", "CLEANUP_STATUS": "jenkins/wispkey/tray",
       "SOURCE_SHA": "a" * 40}
SUCCESS = "Native Jenkins SUCCESS, source trust and cleanup verified"
FAILURE = "Native Jenkins acceptance failed or was canceled"


def status(state, description, sha=ENV["SOURCE_SHA"], context=ENV["CLEANUP_STATUS"]):
    return json.dumps({"sha": sha, "statuses": [
        {"context": context, "state": state, "description": description},
    ]})


class JenkinsAdmissionTests(unittest.TestCase):
    def run_gate(self, responses):
        workflow = WORKFLOW.read_text()
        gate = workflow.split("python3 - <<'WAIT'\n", 1)[1].split("\n          WAIT", 1)[0]
        self.assertLess(workflow.index(gate), workflow.index("- name: Submit typed request"))
        with patch.dict(os.environ, ENV, clear=True), patch("time.sleep"), \
                patch("subprocess.check_output", side_effect=responses) as read:
            exec(textwrap.dedent(gate), {})
        self.assertEqual(read.call_count, len(responses))

    def test_waits_for_tray_on_current_commit(self):
        self.run_gate([status("success", SUCCESS, context="jenkins/wispkey/browser"),
                       status("pending", ""), status("success", SUCCESS)])

    def test_completed_tray_failure_releases_worker_for_postgres(self):
        self.run_gate([status("pending", ""), status("failure", FAILURE)])

    def test_refusal_or_mismatched_result_cannot_confirm_cleanup(self):
        for state, description in (("error", FAILURE), ("error", SUCCESS),
                                   ("success", FAILURE), ("failure", SUCCESS)):
            with self.subTest(state=state, description=description), self.assertRaisesRegex(
                    SystemExit, "No dependent job was submitted"):
                self.run_gate([status(state, description)])

    def test_blocks_unverified_cleanup(self):
        for state in ("error", "failure", "success"):
            with self.subTest(state=state), self.assertRaisesRegex(SystemExit, "No dependent job was submitted"):
                self.run_gate([status(state, "Native Jenkins acceptance or cleanup could not be verified")])

    def test_blocks_cleanup_from_another_revision(self):
        with self.assertRaisesRegex(SystemExit, "different source revision"):
            self.run_gate([status("success", SUCCESS, sha="b" * 40)])
