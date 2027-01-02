#!/usr/bin/env python3
"""Pin two source-built clients and run the authenticated loopback recovery proof."""

import argparse
import sys
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from command_line import FixtureError, run as run_command

ROOT = Path(__file__).resolve().parents[2]
CASE = "paired::independent_builds"


def digest(path):
    with path.open("rb") as stream:
        result = hashlib.sha256()
        for part in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(part)
    return result.hexdigest()


def build(env, args):
    result = subprocess.run(
        ["cargo", *args, "--quiet", "--locked", "--offline", "--message-format=json-render-diagnostics"],
        cwd=ROOT, env=env, stdout=subprocess.PIPE, check=True, timeout=1200,
    )
    artifacts = {}
    for line in result.stdout.splitlines():
        row = json.loads(line)
        if row.get("reason") == "compiler-artifact" and row.get("executable"):
            artifacts[row["target"]["name"]] = Path(row["executable"]).resolve(strict=True)
    return artifacts


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if args.dry_run:
        print(f"Dry run: {parser.prog} (arguments only)")
        return
    with tempfile.TemporaryDirectory(prefix="wispkey-paired-") as tmp:
        scratch = Path(tmp)
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("WISPKEY_")}
        env.update(WISPKEY_VAULT_PATH=str(scratch / "unused-vault"), WISPKEY_PROTECTOR="file")
        # Separate target directories prevent either build from replacing the other.
        peer = build({**env, "CARGO_TARGET_DIR": str(scratch / "peer")},
                     ["build", "--no-default-features", "--bin", "wispkey"])["wispkey"]
        app = build(env, ["test", "--no-run", "--test", "cloud_sync"])
        client, suite = app["wispkey"], app["cloud_sync"]
        first, second = digest(client), digest(peer)
        if first == second:
            raise FixtureError("the two clients must be independent builds")
        env.update(WISPKEY_TEST_PEER_CLI=str(peer), WISPKEY_TEST_PEER_SHA256=second)
        result = subprocess.run(
            [suite, "--exact", CASE, "--ignored"], cwd=ROOT, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=900,
        )
        if result.returncode or b"test result: ok. 1 passed;" not in result.stdout:
            raise FixtureError("paired proof failed or did not run, fixture output withheld")
        if first != digest(client) or second != digest(peer):
            raise FixtureError("client changed while the proof ran")
        print(json.dumps({
            "result": "passed", "mode": "synthetic-loopback", "system": platform.system(),
            "release": platform.release(), "architecture": platform.machine(),
            "default_cli_sha256": first, "manual_cli_sha256": second, "fixture_sha256": digest(suite),
            "service_source_sha256": digest(ROOT / "tests/cloud_sync.rs"),
            "scenario_source_sha256": digest(ROOT / "tests/cloud_sync/paired.rs"),
            "snapshot_source_sha256": digest(ROOT / "src/core/cloud_sync.rs"),
        }))


if __name__ == "__main__":
    run_command(main)
