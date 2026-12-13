"""Run the inline PostgreSQL submission without Jenkins or GitHub access."""

import contextlib
from email.message import Message
import io
import json
import os
from pathlib import Path
import textwrap
import unittest
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/jenkins-submit.yml"
JENKINS = "https://jenkins.example.test"
QUEUED = JENKINS + "/queue/item/7/"
ENV = {"JENKINS_URL": JENKINS, "REPOSITORY": "example/fixture", "SOURCE_SHA": "a" * 40,
       "SOURCE_BRANCH": "main", "CHECK_TYPE": "postgres", "MACHINE_CONFIG": "", "PULL_REQUEST": "",
       "JENKINS_USER": "fixture-user", "JENKINS_TOKEN": "fixture-token",
       "CF_ACCESS_CLIENT_ID": "fixture-id", "CF_ACCESS_CLIENT_SECRET": "fixture-secret"}
REQUEST = {"version": 1, "repository": "https://github.com/example/fixture.git",
           "branch": "main", "sourceSha": "a" * 40, "lane": "postgres"}


class JenkinsAdmissionTests(unittest.TestCase):
    def submit(self, status=201, locations=(QUEUED,), **env):
        script = WORKFLOW.read_text().split("python3 - <<'PY'\n", 1)[1].split("\n          PY", 1)[0]
        response = MagicMock(status=status, headers=Message())
        for location in locations:
            response.headers["Location"] = location
        response.read.return_value = b""
        self.opener = MagicMock()
        self.opener.open.return_value.__enter__.return_value = response
        # A falsy __exit__ lets SystemExit leave the response context.
        self.opener.open.return_value.__exit__.return_value = False
        self.output = io.StringIO()
        with patch.dict(os.environ, {**ENV, **env}, clear=True), \
                patch("urllib.request.build_opener", return_value=self.opener), \
                contextlib.redirect_stdout(self.output):
            exec(textwrap.dedent(script), {})

    def test_postgres_submits_once_without_another_lane(self):
        cases = {
            "main": ({}, REQUEST),
            "pull request": ({"SOURCE_BRANCH": "feature/fixture", "PULL_REQUEST": "42"},
                             {**REQUEST, "version": 3, "branch": "feature/fixture", "pullRequest": 42}),
        }
        for name, (env, expected) in cases.items():
            with self.subTest(name):
                self.submit(**env)
                self.opener.open.assert_called_once()
                sent = self.opener.open.call_args.args[0]
                self.assertEqual(sent.full_url, JENKINS + "/job/homelab-check-ingress/buildWithParameters")
                self.assertEqual(sent.get_method(), "POST")
                fields = parse_qs(sent.data.decode(), strict_parsing=True)
                self.assertEqual(set(fields), {"REQUEST"})
                self.assertEqual([json.loads(value) for value in fields["REQUEST"]], [expected])
                self.assertIn("Queued: " + QUEUED, self.output.getvalue())

    def test_unconfirmed_queue_admission_fails_without_retry(self):
        cases = {
            "not queued": ({"status": 200}, "did not acknowledge queue admission"),
            "no queue item": ({"locations": ()}, "reconcile Jenkins queue before retry"),
            "other host": ({"locations": ("https://other.example.test/queue/item/7/",)},
                           "reconcile Jenkins queue before retry"),
        }
        for name, (response, message) in cases.items():
            with self.subTest(name):
                with self.assertRaisesRegex(SystemExit, message):
                    self.submit(**response)
                self.opener.open.assert_called_once()
                self.assertEqual(self.output.getvalue(), "")

    def test_invalid_source_or_pull_request_is_never_sent(self):
        for env in ({"SOURCE_SHA": "main"}, {"PULL_REQUEST": "0"}):
            with self.subTest(env):
                with self.assertRaisesRegex(SystemExit, "invalid"):
                    self.submit(**env)
                self.opener.open.assert_not_called()
