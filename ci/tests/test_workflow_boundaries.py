"""Protect historical release verification while Jenkins builds unsigned candidates."""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]


def blocks(text, key):
    lines = text.splitlines()
    result = []
    for index, line in enumerate(lines):
        match = re.fullmatch(r"( *)" + re.escape(key) + r":(?: (.*))?", line)
        if not match:
            continue
        indent = len(match[1])
        block = [line.strip()]
        for child in lines[index + 1:]:
            if not child.strip() or child.lstrip().startswith("#"):
                continue
            if len(child) - len(child.lstrip()) <= indent:
                break
            block.append(child[indent:])
        result.append("\n".join(block))
    return result


class WorkflowBoundaryTests(unittest.TestCase):
    def test_published_archives_still_require_the_original_signer(self):
        verifier = (ROOT / "src/modules/release.rs").read_text()
        self.assertIn('const WORKFLOW: &str = "rankupgames/wispkey/.github/workflows/release.yml"', verifier)
        self.assertIn('"--signer-workflow"', verifier)
        self.assertIn('"--source-digest"', verifier)

    def test_no_public_job_selects_distribution_identity_or_receives_a_writer(self):
        declaration = (ROOT / ".github/jenkins.yml").read_text()
        for forbidden in ("credentials", "WISPKEY_RELEASE_VERSION", "GH_TOKEN", "GITHUB_TOKEN", "release_candidate"):
            self.assertNotIn(forbidden, declaration)
        for script in (ROOT / "ci").glob("jenkins-*"):
            self.assertNotIn("WISPKEY_RELEASE_VERSION", script.read_text())
            self.assertNotIn("release_candidate.py", script.read_text())
