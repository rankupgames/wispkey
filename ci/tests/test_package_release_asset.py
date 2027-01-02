"""Exercise actual release containers and payloads with disposable binaries."""

from pathlib import Path
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile


SCRIPT = Path(__file__).resolve().parents[1] / "release/package-release-asset.sh"
COMMIT = "1" * 40
# Windows resolves bare `bash` to its WSL launcher before searching PATH.
BASH = (Path(shutil.which("git")).parent.parent / "bin/bash.exe"
        if os.name == "nt" else "bash")
# These tests start their own supervisor, also when a supervised job runs them.
os.environ.pop("WISPKEY_CI_SUPERVISED", None)


class ReleaseArchiveTests(unittest.TestCase):
    def test_script_previews_and_bad_flags_never_write(self):
        root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "out" / "checksums"
            command = [str(BASH), "ci/release/sha256sums.sh", "--dir", directory, "--out"]
            for flags, expected in [([str(target), "--dry-run"], 0), (["--dry-run"], 2),
                                    ([str(target), "--out", str(target)], 2)]:
                result = subprocess.run(command + flags, cwd=root, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, expected)
                self.assertFalse(target.parent.exists())
                self.assertEqual(result.stderr.count(b"Recovery:"), int(expected != 0))

    def run_script(self, root, target, binary, *extra):
        (root / "LICENSE").write_bytes(b"synthetic license\n")
        (root / "README.md").write_bytes(b"synthetic readme\n")
        return subprocess.run(
            [str(BASH), str(SCRIPT), "--target", target, "--binary", str(binary),
             "--version", "0.4.0", "--commit", COMMIT,
             "--license", str(root / "LICENSE"), "--readme", str(root / "README.md"),
             "--out-dir", str(root / "output with spaces"), *extra],
            # macOS metadata sidecars are host-specific, not release payloads.
            env={**os.environ, "COPYFILE_DISABLE": "1", "PYTHON": sys.executable},
            capture_output=True, text=True,
        )

    def package(self, directory, target, binary_name):
        root = Path(directory)
        binary = root / binary_name
        binary.write_bytes(b"synthetic binary\x00\xff")
        result = self.run_script(root, target, binary)
        self.assertEqual(result.returncode, 0, result.stderr)
        return root / "output with spaces", binary.read_bytes()

    def test_windows_tray_asset_places_both_binaries_side_by_side(self):
        with tempfile.TemporaryDirectory(prefix="release fixture ") as directory:
            root = Path(directory)
            cli, tray = root / "wispkey.exe", root / "wispkey-tray.exe"
            cli.write_bytes(b"synthetic cli\x00")
            tray.write_bytes(b"synthetic tray\x00")
            result = self.run_script(root, "x86_64-pc-windows-msvc", cli, "--tray-binary", str(tray))
            self.assertEqual(result.returncode, 0, result.stderr)
            output = root / "output with spaces"
            self.assertEqual(sorted(p.name for p in output.iterdir()),
                             ["wispkey-with-tray-x86_64-pc-windows-msvc.zip"])
            with zipfile.ZipFile(output / "wispkey-with-tray-x86_64-pc-windows-msvc.zip") as package:
                self.assertEqual(sorted(package.namelist()),
                                 ["LICENSE", "README.md", "VERSION", "wispkey-tray.exe", "wispkey.exe"])
                self.assertEqual(package.read("wispkey.exe"), cli.read_bytes())
                self.assertEqual(package.read("wispkey-tray.exe"), tray.read_bytes())
                self.assertIn(f"commit: {COMMIT}\n", package.read("VERSION").decode())

    def test_tray_binary_must_use_the_name_the_cli_launches(self):
        with tempfile.TemporaryDirectory(prefix="release fixture ") as directory:
            root = Path(directory)
            cli, tray = root / "wispkey.exe", root / "tray.exe"
            cli.write_bytes(b"cli")
            tray.write_bytes(b"tray")
            result = self.run_script(root, "x86_64-pc-windows-msvc", cli, "--tray-binary", str(tray))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("tray binary must be named", result.stderr)
            self.assertFalse((root / "output with spaces").exists())

    def test_windows_asset_is_a_zip_with_complete_flat_payload(self):
        with tempfile.TemporaryDirectory(prefix="release fixture ") as directory:
            output, binary = self.package(directory, "x86_64-pc-windows-msvc", "wispkey.exe")
            archive = output / "wispkey-x86_64-pc-windows-msvc.zip"
            self.assertTrue(zipfile.is_zipfile(archive), "Windows .zip must be a ZIP container")
            with zipfile.ZipFile(archive) as package:
                self.assertEqual(sorted(package.namelist()), ["LICENSE", "README.md", "VERSION", "wispkey.exe"])
                self.assertIsNone(package.testzip())
                self.assertEqual(package.read("wispkey.exe"), binary)
                self.assertEqual(package.read("LICENSE"), b"synthetic license\n")
                self.assertEqual(package.read("README.md"), b"synthetic readme\n")
                self.assertIn(f"commit: {COMMIT}\n", package.read("VERSION").decode())
                package.extractall(output / "extracted")
            self.assertEqual((output / "extracted/wispkey.exe").read_bytes(), binary)

    def test_unix_asset_remains_gzip_tar_with_executable_payload(self):
        with tempfile.TemporaryDirectory(prefix="release fixture ") as directory:
            output, binary = self.package(directory, "aarch64-apple-darwin", "wispkey")
            archive = output / "wispkey-aarch64-apple-darwin.tar.gz"
            with tarfile.open(archive, "r:gz") as package:
                self.assertEqual(sorted(package.getnames()), ["LICENSE", "README.md", "VERSION", "wispkey"])
                self.assertTrue(package.getmember("wispkey").mode & 0o111)
                self.assertEqual(package.extractfile("wispkey").read(), binary)
                self.assertIn(f"commit: {COMMIT}\n", package.extractfile("VERSION").read().decode())

    def test_macos_tray_asset_has_two_executable_binaries(self):
        with tempfile.TemporaryDirectory(prefix="release fixture ") as directory:
            root = Path(directory)
            cli, tray = root / "wispkey", root / "wispkey-tray"
            cli.write_bytes(b"synthetic cli\x00")
            tray.write_bytes(b"synthetic tray\x00")
            result = self.run_script(root, "aarch64-apple-darwin", cli, "--tray-binary", str(tray))
            self.assertEqual(result.returncode, 0, result.stderr)
            archive = root / "output with spaces" / "wispkey-with-tray-aarch64-apple-darwin.tar.gz"
            with tarfile.open(archive, "r:gz") as package:
                self.assertEqual(sorted(package.getnames()),
                                 ["LICENSE", "README.md", "VERSION", "wispkey", "wispkey-tray"])
                for path in (cli, tray):
                    self.assertTrue(package.getmember(path.name).mode & 0o111)
                    self.assertEqual(package.extractfile(path.name).read(), path.read_bytes())


if __name__ == "__main__":
    unittest.main()
