"""Keep paused workflows and the Jenkins source/lane contract consistent."""

import importlib.util
import json
from pathlib import Path
import re
import unittest

from test_workflow_boundaries import blocks


ROOT = Path(__file__).resolve().parents[2]
LANE_COMMANDS = {"rust": "rust", "linux-tray": "tray", "browser": "browser", "postgres": "postgres"}
spec = importlib.util.spec_from_file_location('jenkins_request', ROOT / 'ci/jenkins/request.py')
request = importlib.util.module_from_spec(spec)
spec.loader.exec_module(request)


class CiContractTests(unittest.TestCase):
    def test_bootstrap_workflows_preserve_automatic_coverage(self):
        for name in ('ci', 'automation-tests', 'owner-ipc-contention', 'cross-node-acceptance'):
            with self.subTest(workflow=name):
                text = (ROOT / f'.github/workflows/{name}.yml').read_text()
                events = blocks(text, 'on')[0]
                self.assertIn('  pull_request:', events)
                self.assertIn('  workflow_dispatch:', events)
                if name in ('ci', 'automation-tests', 'cross-node-acceptance'):
                    self.assertIn('  push:', events)
                if name == 'owner-ipc-contention':
                    self.assertIn('  schedule:', events)
        native = (ROOT / '.github/workflows/ci.yml').read_text()
        self.assertEqual(native.count('os: [ubuntu-latest, macos-latest, windows-latest]'), 2)
        self.assertIn('macOS native-host installer and ACL fixtures', native)
        contention = (ROOT / '.github/workflows/owner-ipc-contention.yml').read_text()
        self.assertIn('runs-on: windows-latest', contention)
        self.assertIn('run: ./ci/fixtures/test-owner-ipc-contention.ps1', contention)

    def test_dispatch_lanes_match_jenkins_jobs_and_check_arms(self):
        pipeline = (ROOT / 'Jenkinsfile').read_text()
        checks = (ROOT / 'ci/jenkins/check.sh').read_text()
        configured = re.findall(
            r"(?m)^        '?([\w-]+)'?: \[os:[^\n]*checkCommand: 'bash ci/jenkins/check.sh ([\w-]+)'",
            pipeline,
        )
        arms = re.findall(r'(?m)^([\w-]+)\)$', checks)
        self.assertEqual(len(configured), len(request.LANES))
        self.assertEqual(dict(configured), LANE_COMMANDS)
        self.assertEqual(set(LANE_COMMANDS), set(request.LANES))
        self.assertEqual(set(arms), set(LANE_COMMANDS.values()))
        timeouts = re.search(r'def laneTimeoutMinutes = \[([^\]]+)\]', pipeline)
        self.assertIsNotNone(timeouts)
        self.assertEqual(set(re.findall(r"'?([\w-]+)'?: \d+", timeouts[1])), set(request.LANES))

    def test_repository_workflow_preserves_lane_and_artifact_contract(self):
        text = (ROOT / '.github/workflows/jenkins.yml').read_text()
        literal = blocks(text, 'JENKINS_CI')[0].split('\n', 1)[1]
        config = json.loads(literal)
        self.assertEqual(config['schemaVersion'], 1)
        self.assertEqual(config['project'], 'wispkey')
        self.assertEqual(set(config['lanes']), set(request.LANES))
        jobs = text.split('\njobs:\n', 1)[1]
        self.assertEqual(set(re.findall(r'(?m)^  ([a-z-]+):$', jobs)), set(request.LANES))
        for name, lane in config['lanes'].items():
            with self.subTest(lane=name):
                self.assertEqual(lane['status'], 'jenkins/wispkey/' + LANE_COMMANDS[name])
                self.assertEqual(lane['command'], 'bash ci/jenkins/check.sh ' + LANE_COMMANDS[name])
                self.assertEqual(lane['pullRequests'], 'same-repository')
                execution = {'rust': 'instabox-only', 'browser': 'instabox-only', 'linux-tray': 'local-first'}.get(name, 'jenkins-only')
                profile = 'default-4' if name == 'postgres' else 'small-web'
                self.assertEqual(lane['execution'], execution)
                self.assertEqual(lane['runner'], {'os': 'linux', 'profile': profile})
                self.assertEqual(lane.get('resources'), None if execution == 'jenkins-only' else {'vcpus': 8, 'memoryMiB': 16384, 'diskGiB': 40})
                self.assertEqual(lane['artifacts'], 'target/jenkins/artifacts/wispkey-browser-extensions.tar' if name == 'browser' else '')
        self.assertEqual(jobs.count('uses: ./.github/workflows/jenkins-submit.yml'), len(request.LANES))
        self.assertEqual(jobs.count('source-sha: ${{ github.event.pull_request.head.sha || github.sha }}'), len(request.LANES))
        self.assertEqual(jobs.count("if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository"), len(request.LANES))
        self.assertNotIn('secrets: inherit', jobs)
        self.assertNotIn('machine:', jobs)
        postgres = jobs.split('  postgres:\n', 1)[1]
        self.assertIn('    needs: linux-tray\n', postgres)
        self.assertEqual(jobs.count('      statuses: read\n'), 1)
        self.assertIn('      statuses: read\n', postgres)
        self.assertEqual(jobs.count('cleanup-status:'), 1)
        self.assertIn('      cleanup-status: jenkins/wispkey/tray\n', postgres)

    def test_jenkins_admission_accepts_only_cleanup_status_read(self):
        # The Jenkins admission validator rejects additional job permissions,
        # even read-only ones. A workflow snapshot update must not relax this.
        workflow = (ROOT / '.github/workflows/jenkins.yml').read_text()
        self.assertEqual(blocks(workflow, 'permissions'), [
            'permissions: {}', 'permissions:\n  statuses: read',
        ])
        submit = (ROOT / '.github/workflows/jenkins-submit.yml').read_text()
        self.assertEqual(blocks(submit, 'permissions'), [])
        self.assertEqual(submit.count('GH_TOKEN:'), 1)
        self.assertIn('GH_TOKEN: ${{ github.token }}', submit.split('- name: Submit typed request')[0])

    def test_registered_pipeline_requires_exact_source_pin(self):
        pipeline = (ROOT / 'Jenkinsfile').read_text()
        for guard in (
            f"remotes[0].url != '{request.REPOSITORY}'",
            'def revision = params.SOURCE_SHA',
            'revision ==~ /[0-9a-f]{40}/',
            "branches[0].name in [revision, '${SOURCE_SHA}']",
            "sourceRevisionParameter: 'SOURCE_SHA'",
            'pipelineRevision: revision',
            'sourceRepository: remotes[0].url',
            "scriptPath: 'Jenkinsfile'",
        ):
            with self.subTest(guard=guard):
                self.assertIn(guard, pipeline)

    def test_repository_workflow_dispatches_only_the_registered_lanes(self):
        workflow = (ROOT / '.github/workflows/jenkins.yml').read_text()
        manifest = json.loads(blocks(workflow, 'JENKINS_CI')[0].split('\n', 1)[1])
        self.assertEqual(manifest['project'], 'wispkey')
        self.assertEqual(set(manifest['lanes']), set(request.LANES))
        jobs = workflow.split('\njobs:\n', 1)[1]
        self.assertEqual(set(re.findall(r'(?m)^  ([a-z-]+):$', jobs)), set(request.LANES))
        for name, lane in manifest['lanes'].items():
            self.assertEqual(lane['command'], 'bash ci/jenkins/check.sh ' + LANE_COMMANDS[name])
            self.assertEqual(lane['pullRequests'], 'same-repository')
        condition = "if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository"
        self.assertEqual(jobs.count(condition), len(request.LANES))
        self.assertEqual(jobs.count('source-sha: ${{ github.event.pull_request.head.sha || github.sha }}'), len(request.LANES))
        self.assertNotIn('secrets: inherit', jobs)


if __name__ == '__main__':
    unittest.main()
