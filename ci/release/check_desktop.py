"""Build and verify unsigned Dev bundles on disposable Jenkins desktop workers."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib

from desktop_release_assets import desktop_matrix, sha256


def run(*args, env=None):
    return subprocess.run(args, env=env, check=True, text=True, stdout=subprocess.PIPE).stdout.strip()


def windows_packager():
    # A shim or mingw64/bin/git.exe need not be next to Git's bin directory.
    bash = Path(run("git", "var", "GIT_SHELL_PATH")).with_name("bash.exe")
    if not bash.is_absolute() or not bash.is_file():
        raise SystemExit("Git for Windows Bash is missing")
    # Calling usr/bin/bash.exe directly skips the Git Bash launcher's PATH setup.
    env = dict(os.environ, PATH=str(bash.parent) + os.pathsep + os.environ["PATH"])
    # The ZIP script passes an MSYS output path to native Python.
    env.pop("MSYS_NO_PATHCONV", None)
    env.pop("MSYS2_ARG_CONV_EXCL", None)
    # Pass the native path directly to the supervisor. MSYS can report $BASH as /usr/bin/bash.
    return (sys.executable, "-B", "ci/command_line.py", bash), env


def check_bundle(row, version, revision, directory):
    packager, shell_env = windows_packager() if os.name == "nt" else (("bash",), None)
    target = row["target"]
    binaries = [name + row["suffix"] for name in ("wispkey", "wispkey-tray")]
    output = Path(os.environ.get("CARGO_TARGET_DIR", "target")) / target / "release"
    subprocess.run(["cargo", "build", "--release", "--locked", "--target", target,
                    "-p", "wispkey", "-p", "wispkey-tray", "--bin", "wispkey", "--bin", "wispkey-tray"], check=True)
    subprocess.run(["cargo", "test", "--release", "--locked", "--target", target, "-p", "wispkey-tray"], check=True)
    dist, extracted = directory / "dist", directory / "extracted"
    run(*packager, "ci/release/package-release-asset.sh", "--target", target, "--binary", output / binaries[0],
        "--tray-binary", output / binaries[1], "--version", version, "--commit", revision,
        "--license", "LICENSE", "--readme", "README.md", "--out-dir", dist, env=shell_env)
    archive = dist / row["archive"]
    sums = dist / "SHA256SUMS.txt"
    run(*packager, "ci/release/sha256sums.sh", "--dir", dist, "--out", sums, env=shell_env)
    if sums.read_text().splitlines() != [f"{sha256(archive)}  {archive.name}"]:
        raise SystemExit("archive checksum mismatch")
    if row["suffix"]:
        run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
            "Expand-Archive -LiteralPath $env:CI_ARCHIVE -DestinationPath $env:CI_EXTRACTED -ErrorAction Stop",
            env=dict(os.environ, CI_ARCHIVE=str(archive), CI_EXTRACTED=str(extracted)))
    else:
        extracted.mkdir()
        run("tar", "-xzf", archive, "-C", extracted)
    if {path.name for path in extracted.iterdir()} != {"LICENSE", "README.md", "VERSION", *binaries}:
        raise SystemExit("unexpected archive payload")
    for name in binaries:
        path = extracted / name
        if sha256(output / name) != sha256(path):
            raise SystemExit("packaged binary mismatch")
        if not row["suffix"]:
            if not os.access(path, os.X_OK):
                raise SystemExit("missing executable mode")
            if ("@rpath/libswift" in run("otool", "-L", path)
                    and "path /usr/lib/swift (offset " not in run("otool", "-l", path)):
                raise SystemExit("missing Swift runtime search path")
    fields = (extracted / "VERSION").read_text().splitlines()
    if f"version: {version}" not in fields or f"commit: {revision}" not in fields:
        raise SystemExit("archive version or commit mismatch")
    if run(extracted / binaries[0], "--version") != f"wispkey {version}-dev":
        raise SystemExit("unexpected CLI identity")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--dry-run", action="store_true", help="list configured targets without building")
    if parser.parse_args().dry_run:
        for row in desktop_matrix()["include"]:
            print(f"Dry run: check unsigned bundle for {row['target']}")
        return
    revision = "$Format:%H$"
    if not re.fullmatch("[0-9a-f]{40}", revision) or os.environ.get("SOURCE_SHA") != revision:
        raise SystemExit("expected the exact Jenkins source archive")
    if os.environ.get("WISPKEY_RELEASE_VERSION"):
        raise SystemExit("expected Dev identity")
    version = tomllib.loads(Path("Cargo.toml").read_text())["package"]["version"]
    if tomllib.loads(Path("extensions/wispkey-tray/Cargo.toml").read_text())["package"]["version"] != version:
        raise SystemExit("tray version mismatch")
    platform = {"win32": "windows-", "darwin": "macos-"}.get(sys.platform)
    rows = [row for row in desktop_matrix()["include"] if platform and row["os"].startswith(platform)]
    if not rows:
        raise SystemExit("no desktop targets for this worker")
    os.environ["PYTHON"] = sys.executable
    for row in rows:
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            os.environ["WISPKEY_VAULT_PATH"] = str(root / "vault")
            check_bundle(row, version, revision, root)


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from command_line import run as run_command
    run_command(main)
