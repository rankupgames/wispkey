"""Share the desktop build matrix and check bundles before publication."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys


TARGETS = Path(__file__).resolve().parents[1] / "ci/desktop-targets.json"
CHECKSUMS = "SHA256SUMS.txt"


def desktop_matrix():
    targets = json.loads(TARGETS.read_text(encoding="utf-8"))
    if not isinstance(targets, list) or not targets:
        raise SystemExit("desktop target configuration must contain at least one target")
    rows = []
    seen = set()
    for row in targets:
        if (not isinstance(row, dict) or set(row) != {"target", "os", "suffix"}
                or not all(isinstance(value, str) for value in row.values())
                or not re.fullmatch(r"[a-z0-9_]+(?:-[a-z0-9_]+)+", row["target"])
                or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)+", row["os"])
                or row["suffix"] not in ("", ".exe") or row["target"] in seen):
            raise SystemExit("desktop target configuration is invalid or contains a duplicate")
        target = row["target"]
        seen.add(target)
        extension = "zip" if row["suffix"] == ".exe" else "tar.gz"
        rows.append({**row, "archive": f"wispkey-with-tray-{target}.{extension}"})
    return {"include": rows}


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stage(artifacts, dist, commit):
    bundles = {
        f"desktop-tray-{row['target']}-{commit}": row["archive"]
        for row in desktop_matrix()["include"]
    }
    if {path.name for path in artifacts.iterdir()} != bundles.keys():
        raise SystemExit("desktop artifacts do not match the expected platforms and commit")
    archives = []
    for folder, name in bundles.items():
        archive = artifacts / folder / name
        checksum = archive.with_name(CHECKSUMS).read_text(encoding="utf-8").splitlines()
        if checksum != [f"{sha256(archive)}  {name}"]:
            raise SystemExit(f"{name}: checksum mismatch")
        archives.append(archive)
    dist.mkdir()
    for archive in archives:
        shutil.copy2(archive, dist / archive.name)


def verify_draft(release, dist, tag, commit):
    if (release["draft"] is not True or release["tag_name"] != tag
            or release["target_commitish"] != commit):
        raise SystemExit("desktop draft does not match this release")
    names = {row["archive"] for row in desktop_matrix()["include"]} | {CHECKSUMS}
    if {path.name for path in dist.iterdir()} != names:
        raise SystemExit("desktop release staging does not contain exactly the expected assets")
    expected = {name: f"sha256:{sha256(dist / name)}" for name in names}
    assets = release["assets"]
    uploaded = {asset["name"]: asset.get("digest") for asset in assets
                if asset["state"] == "uploaded"}
    if uploaded != expected or len(assets) != len(expected):
        raise SystemExit("desktop draft assets do not match the verified artifacts")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("matrix")
    prepare = commands.add_parser("stage")
    prepare.add_argument("--artifacts", required=True, type=Path)
    verify = commands.add_parser("verify-draft")
    verify.add_argument("--tag", required=True)
    for command in (prepare, verify):
        command.add_argument("--dist", required=True, type=Path)
        command.add_argument("--commit", required=True)
    args = parser.parse_args()
    if args.command == "matrix":
        print(json.dumps(desktop_matrix(), separators=(",", ":")))
        return
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        parser.error("--commit must be a full Git commit SHA")
    if args.command == "stage":
        stage(args.artifacts, args.dist, args.commit)
    else:
        verify_draft(json.load(sys.stdin), args.dist, args.tag, args.commit)


if __name__ == "__main__":
    main()
