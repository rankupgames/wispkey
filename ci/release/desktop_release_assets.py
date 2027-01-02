"""Check the desktop build matrix, Cargo inventory and release assets."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import tomllib


TARGETS = Path(__file__).resolve().parents[1] / "desktop-targets.json"
CHECKSUMS = "SHA256SUMS.txt"
DESKTOP_SBOM = "wispkey-desktop.cyclonedx.json"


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


def prepare_inventory(metadata, version, dry_run=False):
    """Compare the generated tray graph with Cargo's locked, resolved build graph."""
    tray = Path("extensions/wispkey-tray")
    inputs = [path for path in (tray / "wispkey.json", tray / "wispkey.cdx.json") if path.is_file()]
    if len(inputs) != 1 or inputs[0].is_symlink():
        raise SystemExit("expected exactly one CycloneDX inventory in the tray crate")
    bom = json.loads(inputs[0].read_text(encoding="utf-8"))
    if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.5":
        raise SystemExit("desktop inventory must use CycloneDX 1.5")

    packages = {pkg["id"]: pkg for pkg in metadata["packages"]}
    members = {packages[key]["name"]: key for key in metadata["workspace_members"]}
    root = bom["metadata"]["component"]
    if (root["bom-ref"] != members["wispkey-tray"] or root["type"] != "application"
            or any(packages[members[name]]["version"] != version
                   for name in ("wispkey", "wispkey-tray"))):
        raise SystemExit("desktop inventory must describe the release tray and CLI versions")

    # Cargo includes development-only edges and optional packages in some views.
    # Follow only dependencies resolved for this build, across all targets.
    graph = {
        node["id"]: {dep["pkg"] for dep in node["deps"]
                     if any(kind["kind"] != "dev" for kind in dep["dep_kinds"])}
        for node in metadata["resolve"]["nodes"]
    }
    expected = {}
    pending = [members["wispkey-tray"]]
    while pending:
        key = pending.pop()
        if key not in expected:
            expected[key] = sorted(graph[key])
            pending.extend(graph[key])
    if members["wispkey"] not in expected[members["wispkey-tray"]]:
        raise SystemExit("desktop inventory must include the CLI library")

    components = [root, *bom["components"]]
    refs = {entry["bom-ref"] for entry in components}
    if refs != expected.keys() or len(components) != len(expected):
        raise SystemExit("desktop inventory components differ from the resolved Cargo graph")
    # Order is immaterial, but a repeated edge must fail the comparison.
    edges = {item["ref"]: sorted(item.get("dependsOn", [])) for item in bom["dependencies"]}
    if edges != expected or len(bom["dependencies"]) != len(expected):
        raise SystemExit("desktop inventory dependencies differ from the resolved Cargo graph")

    locked = tomllib.loads(Path("Cargo.lock").read_text(encoding="utf-8"))
    checksums = {(pkg["name"], pkg["version"]): pkg["checksum"]
                 for pkg in locked["package"] if "checksum" in pkg}
    for entry in components:
        pkg = packages[entry["bom-ref"]]
        identity = (pkg["name"], pkg["version"])
        if (entry["name"], entry["version"]) != identity:
            raise SystemExit("desktop inventory package name or version mismatch")
        if pkg["source"] is not None:
            digest = checksums.get(identity)
            hashes = [h["content"] for h in entry.get("hashes", []) if h["alg"] == "SHA-256"]
            if not digest or hashes != [digest]:
                raise SystemExit(f"{pkg['name']}: desktop inventory checksum differs from Cargo.lock")
    if dry_run:
        return f"Dry run: verified inventory for {version}, no file moved"
    inputs[0].replace(DESKTOP_SBOM)
    return sha256(Path(DESKTOP_SBOM))


def stage(artifacts, dist, commit, sbom_sha256, dry_run=False):
    bundles = {
        f"desktop-tray-{row['target']}-{commit}": row["archive"]
        for row in desktop_matrix()["include"]
    }
    inventory = f"desktop-sbom-{commit}"
    if {path.name for path in artifacts.iterdir()} != bundles.keys() | {inventory}:
        raise SystemExit("desktop artifacts do not match the expected platforms and commit")
    sbom = artifacts / inventory / DESKTOP_SBOM
    if (not sbom.is_file() or sbom.is_symlink() or not sbom.stat().st_size
            or set(sbom.parent.iterdir()) != {sbom}
            or sha256(sbom) != sbom_sha256):
        raise SystemExit("desktop inventory missing or different from the checked build")
    assets = [sbom]
    for folder, name in bundles.items():
        archive = artifacts / folder / name
        checksum = archive.with_name(CHECKSUMS).read_text(encoding="utf-8").splitlines()
        if checksum != [f"{sha256(archive)}  {name}"]:
            raise SystemExit(f"{name}: checksum mismatch")
        assets.append(archive)
    if dry_run:
        print(f"Dry run: verified {len(assets)} assets, no files copied")
        return
    dist.mkdir()
    for asset in assets:
        shutil.copy2(asset, dist / asset.name)


def verify_draft(release, dist, tag, commit):
    if (release["draft"] is not True or release["tag_name"] != tag
            or release["target_commitish"] != commit):
        raise SystemExit("desktop draft does not match this release")
    names = {row["archive"] for row in desktop_matrix()["include"]} | {CHECKSUMS, DESKTOP_SBOM}
    if {path.name for path in dist.iterdir()} != names:
        raise SystemExit("desktop release staging does not contain exactly the expected assets")
    hashes = {name: sha256(dist / name) for name in names}
    manifest = [f"{hashes[name]}  {name}" for name in sorted(names - {CHECKSUMS})]
    if (dist / CHECKSUMS).read_text(encoding="utf-8").splitlines() != manifest:
        raise SystemExit("desktop checksums do not cover the exact archives and inventory")
    expected = {name: f"sha256:{digest}" for name, digest in hashes.items()}
    assets = release["assets"]
    uploaded = {asset["name"]: asset.get("digest") for asset in assets
                if asset["state"] == "uploaded"}
    if uploaded != expected or len(assets) != len(expected):
        raise SystemExit("desktop draft assets do not match the verified artifacts")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("matrix", allow_abbrev=False)
    inventory = commands.add_parser("inventory", allow_abbrev=False)
    inventory.add_argument("--dry-run", action="store_true")
    inventory.add_argument("--version", required=True)
    prepare = commands.add_parser("stage", allow_abbrev=False)
    prepare.add_argument("--dry-run", action="store_true")
    prepare.add_argument("--artifacts", required=True, type=Path)
    prepare.add_argument("--sbom-sha256", required=True)
    verify = commands.add_parser("verify-draft", allow_abbrev=False)
    verify.add_argument("--tag", required=True)
    for command in (prepare, verify):
        command.add_argument("--dist", required=True, type=Path)
        command.add_argument("--commit", required=True)
    args = parser.parse_args()
    if args.command == "matrix":
        print(json.dumps(desktop_matrix(), separators=(",", ":")))
        return
    if args.command == "inventory":
        try:
            print(prepare_inventory(json.load(sys.stdin), args.version, args.dry_run))
        except (AttributeError, KeyError, TypeError, ValueError):
            raise SystemExit("invalid desktop inventory or Cargo metadata") from None
        return
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        parser.error("--commit must be a full Git commit SHA")
    if args.command == "stage":
        stage(args.artifacts, args.dist, args.commit, args.sbom_sha256, args.dry_run)
    else:
        verify_draft(json.load(sys.stdin), args.dist, args.tag, args.commit)


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from command_line import run as run_command
    run_command(main)
