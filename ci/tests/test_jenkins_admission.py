"""Run the actual metadata-only Jenkins preflight without GitHub or Jenkins access."""

import json
import os
from pathlib import Path
import textwrap
import unittest
from unittest.mock import patch

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/jenkins-submit.yml"
ENV = {"REPOSITORY": "example/fixture", "PULL_REQUEST": "42",
       "SOURCE_SHA": "a" * 40, "SOURCE_BRANCH": "feature/example"}


def pull(**changes):
    return json.dumps({"state": "open", "number": 42,
                       "head": {"ref": ENV["SOURCE_BRANCH"], "sha": ENV["SOURCE_SHA"],
                                "repo": {"full_name": ENV["REPOSITORY"]}},
                       "base": {"ref": "main", "repo": {"full_name": ENV["REPOSITORY"]}},
                       "mergeable": True, **changes})


class JenkinsAdmissionTests(unittest.TestCase):
    def run_gate(self, responses):
        workflow = WORKFLOW.read_text()
        self.assertIn("python3 - <<'PR_HEAD'", workflow)
        gate = workflow.split("python3 - <<'PR_HEAD'\n", 1)[1].split("\n          PR_HEAD", 1)[0]
        self.assertLess(workflow.index("          WAIT\n"), workflow.index(gate))
        self.assertLess(workflow.index(gate), workflow.index("- name: Submit typed request"))
        with patch.dict(os.environ, ENV, clear=True), patch("time.sleep"), \
                patch("subprocess.check_output", side_effect=responses) as read:
            exec(textwrap.dedent(gate), {})
        self.assertEqual(read.call_count, len(responses))
        for call in read.call_args_list:
            self.assertEqual(call.args[0], ["gh", "api", "--hostname", "github.com",
                                            "repos/example/fixture/pulls/42"])

    def test_transient_unknown_then_mergeable(self):
        self.run_gate([pull(mergeable=None), pull()])

    def test_unconfirmed_mergeability_stops_before_submission(self):
        with self.assertRaisesRegex(SystemExit, "still unknown"):
            self.run_gate([pull(mergeable=None)] * 10)

    def test_conflict_closed_stale_or_fork_head_stops_dispatch(self):
        for change in ({"mergeable": False}, {"mergeable": "true"}, {"state": "closed"},
                       {"number": 43}, {"base": {"ref": "release"}},
                       *({"head": {**json.loads(pull())["head"], **field}} for field in
                         ({"ref": "other"}, {"sha": "b" * 40}, {"repo": {"full_name": "other/fixture"}}))):
            with self.subTest(change=change), self.assertRaises(SystemExit):
                self.run_gate([pull(**change)])
