"""Exercise the desktop bundle checks without a GitHub release or native build."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ci/release/desktop_release_assets.py"
COMMIT = "a" * 40
TAG = "desktop-v1.2.3"


def release_assets(*args, release=None):
    return subprocess.run([sys.executable, "-B", str(SCRIPT), *map(str, args)],
                          input=json.dumps(release), capture_output=True, text=True)


class DesktopReleaseAssetsTests(unittest.TestCase):
    def setUp(self):
        work = self.enterContext(tempfile.TemporaryDirectory())
        self.artifacts = Path(work) / "artifacts"
        self.dist = Path(work) / "dist"
        result = release_assets("matrix")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.matrix = json.loads(result.stdout)["include"]
        self.archives = []
        for row in self.matrix:
            folder = self.artifacts / f"desktop-tray-{row['target']}-{COMMIT}"
            folder.mkdir(parents=True)
            archive = folder / row["archive"]
            archive.write_bytes(row["target"].encode())
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            (folder / "SHA256SUMS.txt").write_text(f"{digest}  {archive.name}\n")
            self.archives.append(archive)

    def stage(self):
        return release_assets("stage", "--artifacts", self.artifacts, "--dist", self.dist,
                              "--commit", COMMIT)

    def verify(self, draft):
        return release_assets("verify-draft", "--dist", self.dist, "--tag", TAG,
                              "--commit", COMMIT, release=draft)

    def test_build_targets_match_the_updater_archive_contract(self):
        updater = (ROOT / "extensions/wispkey-tray/src/update.rs").read_text(encoding="utf-8")
        updater_names = re.findall(r'Some\("(wispkey-with-tray-[^"]+)"\)', updater)
        self.assertCountEqual([row["archive"] for row in self.matrix], updater_names)

    def test_stage_requires_all_and_only_bundles_from_the_exact_commit(self):
        folder = self.archives[0].parent
        foreign = folder.with_name(folder.name.replace(COMMIT, "b" * 40))
        folder.rename(foreign)
        result = self.stage()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expected platforms and commit", result.stderr)
        self.assertFalse(self.dist.exists())
        foreign.rename(folder)

        self.archives[-1].write_bytes(b"corrupted")
        result = self.stage()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksum mismatch", result.stderr)
        self.assertFalse(self.dist.exists())

    def test_draft_checks_the_uploaded_set_and_digests_before_publication(self):
        result = self.stage()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertCountEqual(self.dist.iterdir(),
                              [self.dist / archive.name for archive in self.archives])
        for archive in self.archives:
            self.assertEqual((self.dist / archive.name).read_bytes(), archive.read_bytes())
        (self.dist / "SHA256SUMS.txt").write_text("synthetic checksum asset\n")
        assets = [
            {"name": asset.name, "state": "uploaded",
             "digest": "sha256:" + hashlib.sha256(asset.read_bytes()).hexdigest()}
            for asset in self.dist.iterdir()
        ]
        draft = {"draft": True, "tag_name": TAG, "target_commitish": COMMIT, "assets": assets}
        result = self.verify(draft)
        self.assertEqual(result.returncode, 0, result.stderr)

        for invalid in (
            {**draft, "draft": False},
            {**draft, "tag_name": "desktop-v1.2.4"},
            {**draft, "target_commitish": "b" * 40},
            {**draft, "assets": assets[1:]},
            {**draft, "assets": [*assets, assets[0]]},
            {**draft, "assets": [{**assets[0], "digest": None}, *assets[1:]]},
            {**draft, "assets": [{**assets[0], "state": "new"}, *assets[1:]]},
        ):
            with self.subTest(invalid=invalid):
                self.assertNotEqual(self.verify(invalid).returncode, 0)
