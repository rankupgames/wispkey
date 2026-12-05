"""Exercise both Impeccable launchers without installing an engine."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
LAUNCHERS = [
    ROOT / client / "skills/impeccable/scripts/impeccable"
    for client in (".agents", ".claude")
]


class ImpeccableLauncherTests(unittest.TestCase):
    def test_posix_launchers_have_executable_source_mode(self):
        if (ROOT / ".git").exists():
            paths = [path.relative_to(ROOT).as_posix() for path in LAUNCHERS]
            modes = subprocess.check_output(
                ["git", "ls-files", "--stage", "--", *paths], cwd=ROOT, text=True
            )
            self.assertEqual(
                [line.split()[0] for line in modes.splitlines()], ["100755"] * len(paths)
            )
        else:
            if os.name == "nt":
                self.skipTest("Windows archives do not expose POSIX executable modes")
            for launcher in LAUNCHERS:
                with self.subTest(launcher=launcher):
                    self.assertEqual(launcher.stat().st_mode & 0o111, 0o111)

    @unittest.skipIf(os.name == "nt", "Requires POSIX file permissions")
    def test_posix_launchers_run_directly(self):
        with tempfile.TemporaryDirectory() as directory:
            engine = Path(directory) / "stub-engine"
            engine.write_text('#!/bin/sh\nprintf "engine: %s\\n" "$1"\n')
            engine.chmod(0o700)
            for launcher in LAUNCHERS:
                with self.subTest(launcher=launcher):
                    result = subprocess.run(
                        [launcher, "context"], cwd=directory,
                        env=os.environ | {"IMPECCABLE_BIN": str(engine)},
                        capture_output=True, text=True, check=True, timeout=10,
                    )
                    self.assertEqual(result.stdout, "engine: context\n")

    @unittest.skipUnless(os.name == "nt", "Requires Windows cmd.exe")
    def test_windows_launchers_continue_after_probing_a_batch_shim(self):
        cmd = Path(os.environ["ComSpec"])
        for launcher in LAUNCHERS:
            with self.subTest(launcher=launcher), tempfile.TemporaryDirectory() as directory:
                fixture = Path(directory)
                shutil.copyfile(launcher.with_suffix(".cmd"), fixture / "launcher.cmd")
                (fixture / "VERSION").write_text("test-version\n")
                shim = fixture / "npm bin" / "impeccable.cmd"
                shim.parent.mkdir()
                env = os.environ | {
                    "IMPECCABLE_BIN": "",
                    "IMPECCABLE_HOME": str(fixture),
                    "IMPECCABLE_LAUNCHER_PROBE": "",
                    "USERPROFILE": str(fixture),
                    "TEMP": str(fixture),
                    "PATH": os.pathsep.join((str(shim.parent), str(cmd.parent))),
                }
                command = [cmd, "/d", "/c", r".\launcher.cmd", "context"]

                # An absent manifest makes the pinned download path fail before network access.
                shim.write_text("@echo off\necho Unknown command: %1\nexit /b 1\n")
                rejected = subprocess.run(
                    command, cwd=fixture,
                    env=env, capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(rejected.returncode, 127, rejected.stderr)
                self.assertIn("no checksum for engine test-version", rejected.stderr)
                self.assertEqual(rejected.stdout, "")

                shim.write_text(
                    '@echo off\nif "%1"=="engine-probe" (\n'
                    '  echo impeccable-engine test-version\n  exit /b 0\n)\n'
                    'echo engine: %1\n'
                )
                accepted = subprocess.run(
                    command, cwd=fixture,
                    env=env, capture_output=True, text=True, check=True, timeout=10,
                )
                self.assertEqual(accepted.stdout, "engine: context\n")
