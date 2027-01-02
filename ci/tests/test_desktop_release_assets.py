"""Exercise the desktop inventory and archive checks without publishing."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ci/release/desktop_release_assets.py"
COMMIT = "a" * 40
TAG = "desktop-v1.2.3"
SBOM = "wispkey-desktop.cyclonedx.json"


def release_assets(*args, payload=None, cwd=None):
    return subprocess.run([sys.executable, "-B", str(SCRIPT), *map(str, args)],
                          input=json.dumps(payload), cwd=cwd, capture_output=True, text=True)


class JenkinsDesktopTests(unittest.TestCase):
    def test_windows_uses_the_bash_beside_gits_shell(self):
        sys.path.insert(0, str(SCRIPT.parent))
        self.addCleanup(sys.path.pop, 0)
        import check_desktop as desktop
        with tempfile.TemporaryDirectory() as scratch:
            tools = Path(scratch) / "Git with spaces/usr/bin"
            tools.mkdir(parents=True)
            with patch.object(desktop, "run", return_value=str(tools / "sh.exe")) as run:
                with self.assertRaisesRegex(SystemExit, "Bash is missing"):
                    desktop.windows_packager()
                run.assert_called_once_with("git", "var", "GIT_SHELL_PATH")
                (tools / "bash.exe").touch()
                with patch.dict(os.environ, MSYS_NO_PATHCONV="1", MSYS2_ARG_CONV_EXCL="*"):
                    command, env = desktop.windows_packager()
                    self.assertNotIn("MSYS_NO_PATHCONV", env)
                    self.assertNotIn("MSYS2_ARG_CONV_EXCL", env)
                    self.assertEqual(os.environ["MSYS_NO_PATHCONV"], "1")
                self.assertEqual(command, (sys.executable, "-B", "ci/command_line.py", tools / "bash.exe"))
                self.assertEqual(env["PATH"], str(tools) + os.pathsep + os.environ["PATH"])

    def test_wrong_source_fails_before_any_build(self):
        sys.path.insert(0, str(SCRIPT.parent))
        self.addCleanup(sys.path.pop, 0)
        import check_desktop
        with (
            patch.dict(os.environ, SOURCE_SHA="0" * 40),
            patch.object(sys, "argv", ["check_desktop.py"]),
            patch.object(check_desktop, "check_bundle") as build,
        ):
            with self.assertRaisesRegex(SystemExit, "source archive"):
                check_desktop.main()
            build.assert_not_called()

    def test_jenkins_bundle_round_trip_checks_dev_identity_and_never_starts_the_tray(self):
        sys.path.insert(0, str(SCRIPT.parent))
        self.addCleanup(sys.path.pop, 0)
        import check_desktop as desktop
        target = "x86_64-pc-windows-msvc" if os.name == "nt" else "aarch64-apple-darwin"
        row = next(row for row in desktop.desktop_matrix()["include"] if row["target"] == target)
        with tempfile.TemporaryDirectory() as scratch, patch.dict(os.environ, CARGO_TARGET_DIR=scratch, PYTHON=sys.executable):
            output = Path(scratch) / row["target"] / "release"
            output.mkdir(parents=True)
            (output / ("wispkey" + row["suffix"])).write_bytes(b"synthetic cli")
            (output / ("wispkey-tray" + row["suffix"])).write_bytes(b"synthetic ui")
            execute = subprocess.run
            def fixture(args, **kwargs):
                name = Path(args[0]).name
                if name in ("cargo", "otool"):
                    return subprocess.CompletedProcess(args, 0, "")
                if name == "wispkey" + row["suffix"]:
                    self.assertEqual(args[1:], ("--version",))
                    return subprocess.CompletedProcess(args, 0, identity)
                if os.name == "nt":
                    self.assertIn(name, ("git", Path(sys.executable).name, "powershell.exe"))
                else:
                    self.assertIn(name, ("tar", "bash"))
                return execute(args, cwd=ROOT, **kwargs)
            with patch.object(subprocess, "run", side_effect=fixture):
                identity = "wispkey 1.2.3-dev"
                desktop.check_bundle(row, "1.2.3", COMMIT, Path(scratch) / "valid")
                identity = "wispkey 1.2.3"
                with self.assertRaisesRegex(SystemExit, "CLI identity"):
                    desktop.check_bundle(row, "1.2.3", COMMIT, Path(scratch) / "invalid")


class DesktopInventoryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.input = self.root / "extensions/wispkey-tray/wispkey.json"
        self.input.parent.mkdir(parents=True)
        self.output = self.root / SBOM
        digest = "b" * 64
        (self.root / "Cargo.lock").write_text(
            f'[[package]]\nname = "tray-icon"\nversion = "1.2.3"\nchecksum = "{digest}"\n')
        tray, cli, library, dev = "wispkey-tray", "wispkey", "tray-icon", "dev-only"
        self.graph = {
            "workspace_members": [cli, tray],
            "packages": [
                {"id": key, "name": key, "version": "1.2.3",
                 "source": None if key in (cli, tray) else "registry"}
                for key in (tray, cli, library, dev)
            ],
            "resolve": {"nodes": [
                {"id": tray, "deps": [{"pkg": cli, "dep_kinds": [{"kind": None}]},
                                     {"pkg": library, "dep_kinds": [{"kind": "build"}]}]},
                {"id": cli, "deps": [{"pkg": dev, "dep_kinds": [{"kind": "dev"}]}]},
                {"id": library, "deps": []}, {"id": dev, "deps": []},
            ]},
        }
        self.bom = {
            "bomFormat": "CycloneDX", "specVersion": "1.5",
            "metadata": {"component": {"type": "application", "name": tray,
                                       "bom-ref": tray, "version": "1.2.3"}},
            "components": [
                {"bom-ref": cli, "name": cli, "version": "1.2.3"},
                {"bom-ref": library, "name": library, "version": "1.2.3",
                 "hashes": [{"alg": "SHA-256", "content": digest}]},
            ],
            "dependencies": [{"ref": tray, "dependsOn": [cli, library]},
                             {"ref": cli}, {"ref": library}],
        }

    def test_dry_run_verifies_inventory_without_moving_it(self):
        self.input.write_text(json.dumps(self.bom))
        result = release_assets("inventory", "--version", "1.2.3", "--dry-run", payload=self.graph, cwd=self.root)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.input.exists())
        self.assertFalse(self.output.exists())

    def prepare(self, bom, version="1.2.3"):
        self.input.write_text(json.dumps(bom))
        return release_assets("inventory", "--version", version, payload=self.graph, cwd=self.root)

    def test_locked_tray_graph_keeps_build_dependencies_and_excludes_dev_only_edges(self):
        result = self.prepare(self.bom)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_bytes(), json.dumps(self.bom).encode())
        self.assertEqual(result.stdout.strip(), hashlib.sha256(self.output.read_bytes()).hexdigest())

    def test_incomplete_or_substituted_inventory_stops_before_staging(self):
        cli, library = self.bom["components"]
        root = self.bom["metadata"]["component"]
        edges = self.bom["dependencies"]
        cases = [
            {"specVersion": "1.4"}, {"bomFormat": "SPDX"},
            {"metadata": {"component": {**root, "bom-ref": "wispkey"}}},
            {"components": [cli]}, {"components": [cli, library, library]},
            {"components": [cli, {**library, "version": "1.2.4"}]},
            {"components": [cli, {**library, "hashes": []}]},
            {"components": [cli, {**library, "hashes": [
                *library["hashes"], {"alg": "SHA-256", "content": "c" * 64}]}]},
            {"dependencies": [{**edges[0], "dependsOn": ["wispkey"]}, *edges[1:]]},
            {"dependencies": [{**edges[0], "dependsOn": ["wispkey", "tray-icon", "tray-icon"]},
                              *edges[1:]]},
            {"dependencies": [*edges, edges[-1]]},
        ]
        for change in cases:
            with self.subTest(change=change):
                self.assertNotEqual(self.prepare({**self.bom, **change}).returncode, 0)
                self.assertFalse(self.output.exists())
        self.assertNotEqual(self.prepare(self.bom, "1.2.4").returncode, 0)
        self.input.with_name("wispkey.cdx.json").write_text("{}")
        self.assertNotEqual(self.prepare(self.bom).returncode, 0)
        self.assertFalse(self.output.exists())

    def test_malformed_inventory_reports_the_failed_check(self):
        result = self.prepare({**self.bom, "metadata": {}})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid desktop inventory or Cargo metadata", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse(self.output.exists())


class DesktopReleaseAssetsTests(unittest.TestCase):
    def setUp(self):
        work = self.enterContext(tempfile.TemporaryDirectory())
        self.artifacts = Path(work) / "artifacts"
        self.dist = Path(work) / "dist"
        self.sbom = self.artifacts / f"desktop-sbom-{COMMIT}" / SBOM
        self.sbom.parent.mkdir(parents=True)
        self.sbom.write_bytes(b"checked desktop inventory")
        self.sbom_hash = hashlib.sha256(self.sbom.read_bytes()).hexdigest()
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

    def test_preview_keeps_verified_assets_in_place(self):
        result = release_assets("stage", "--artifacts", self.artifacts, "--dist", self.dist,
                                "--commit", COMMIT, "--sbom-sha256", self.sbom_hash, "--dry-run")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.dist.exists())

    def stage(self):
        return release_assets("stage", "--artifacts", self.artifacts, "--dist", self.dist,
                              "--commit", COMMIT, "--sbom-sha256", self.sbom_hash)

    def verify(self, draft):
        return release_assets("verify-draft", "--dist", self.dist, "--tag", TAG,
                              "--commit", COMMIT, payload=draft)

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

    def test_inventory_must_match_the_checked_bytes_and_commit(self):
        original = self.sbom.read_bytes()
        self.sbom.unlink()
        self.assertNotEqual(self.stage().returncode, 0)
        self.sbom.write_bytes(b"substitute")
        self.assertNotEqual(self.stage().returncode, 0)
        self.sbom.write_bytes(original)
        self.sbom.parent.rename(self.artifacts / f"desktop-sbom-{'c' * 40}")
        self.assertNotEqual(self.stage().returncode, 0)
        self.assertFalse(self.dist.exists())

    def test_draft_checks_the_uploaded_set_and_digests_before_publication(self):
        result = self.stage()
        self.assertEqual(result.returncode, 0, result.stderr)
        files = [*self.archives, self.sbom]
        self.assertCountEqual(self.dist.iterdir(), [self.dist / asset.name for asset in files])
        for archive in files:
            self.assertEqual((self.dist / archive.name).read_bytes(), archive.read_bytes())
        checksums = self.dist / "SHA256SUMS.txt"
        checksums.write_text("".join(
            f"{hashlib.sha256(asset.read_bytes()).hexdigest()}  {asset.name}\n"
            for asset in sorted(self.dist.iterdir())))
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
            {**draft, "assets": [asset for asset in assets if asset["name"] != SBOM]},
            {**draft, "assets": [*assets, assets[0]]},
            {**draft, "assets": [{**assets[0], "digest": None}, *assets[1:]]},
            {**draft, "assets": [{**assets[0], "state": "new"}, *assets[1:]]},
        ):
            with self.subTest(invalid=invalid):
                self.assertNotEqual(self.verify(invalid).returncode, 0)

        checksums.write_text("".join(line for line in checksums.read_text().splitlines(True)
                                     if not line.endswith(f"  {SBOM}\n")))
        for entry in assets:
            if entry["name"] == checksums.name:
                entry["digest"] = "sha256:" + hashlib.sha256(checksums.read_bytes()).hexdigest()
        self.assertIn("checksums do not cover", self.verify(draft).stderr)
