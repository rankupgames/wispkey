"""Prepare and verify reviewed desktop releases on the publish branch.

candidate: run from a trusted release job on an accepted main commit.
Wait for the package checks, then prepare its pull request to publish.
verify: on a publish push, prove the commit is the accepted main tree plus the
version bump, then print the tag and notes for the desktop GitHub Release.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SOURCE_FILE = ".github/release.json"
CANDIDATE = "publish-candidate"
PUBLISH = "publish"
STABLE = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
BOT = {
    "GIT_AUTHOR_NAME": "github-actions[bot]",
    "GIT_AUTHOR_EMAIL": "41898282+github-actions[bot]@users.noreply.github.com",
    "GIT_COMMITTER_NAME": "github-actions[bot]",
    "GIT_COMMITTER_EMAIL": "41898282+github-actions[bot]@users.noreply.github.com",
}


class ReleaseError(Exception):
    pass


def git(*args, repo=".", env=None, input=None, check=True):
    result = subprocess.run(
        ["git", *args], cwd=repo, input=input, capture_output=True, text=True,
        env={**os.environ, **(env or {})}, check=False, timeout=60,
    )
    if check and result.returncode:
        raise ReleaseError(f"git {args[0]} failed: {result.stderr.strip()[:200]}")
    return result.stdout.strip() if check else result


def resolve(repo, rev):
    result = git("rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}", repo=repo, check=False)
    return result.stdout.strip() if result.returncode == 0 else None


def is_ancestor(repo, older, newer):
    return git("merge-base", "--is-ancestor", older, newer, repo=repo, check=False).returncode == 0


def show(repo, rev, path):
    result = git("show", f"{rev}:{path}", repo=repo, check=False)
    return result.stdout if result.returncode == 0 else None


def stable(version):
    match = STABLE.fullmatch(version)
    if not match:
        raise ReleaseError(f"version {version!r} is not a stable MAJOR.MINOR.PATCH")
    return tuple(int(part) for part in match.groups())


def package_version(cargo_toml):
    match = re.search(r'(?ms)^\[package\]$.*?^version = "([^"]+)"$', cargo_toml)
    if not match:
        raise ReleaseError("Cargo.toml has no [package] version")
    return match[1]


def released_versions(repo):
    versions = []
    for tag in git("tag", "--list", "desktop-v*", "v*", repo=repo).splitlines():
        match = STABLE.fullmatch(tag.removeprefix("desktop-").removeprefix("v"))
        if match:
            versions.append(tuple(int(part) for part in match.groups()))
    return versions


def next_version(main_version, released):
    main = stable(main_version)
    base = max(released, default=(0, 0, 0))
    if main > base:
        return main_version
    return f"{base[0]}.{base[1]}.{base[2] + 1}"


def version_edits(old):
    # Each pattern must match exactly once, so drift in any version file fails closed.
    q = re.escape(old)
    return {
        "Cargo.toml": [rf'(?m)^(version = "){q}(")$'],
        "extensions/wispkey-tray/Cargo.toml": [rf'(?m)^(version = "){q}(")$'],
        "Cargo.lock": [
            rf'(?m)^(name = "wispkey"\nversion = "){q}(")$',
            rf'(?m)^(name = "wispkey-tray"\nversion = "){q}(")$',
        ],
        "extensions/wispkey-tray/ui/package.json": [rf'(?m)^(  "version": "){q}(",)$'],
        "extensions/wispkey-tray/ui/package-lock.json": [
            rf'\A(\{{\n  "name": "wispkey-tray-ui",\n  "version": "){q}(",)',
            rf'(?m)^(    "": \{{\n      "name": "wispkey-tray-ui",\n      "version": "){q}(",)$',
        ],
    }


def bump(path, text, patterns, new):
    for pattern in patterns:
        text, count = re.subn(pattern, lambda m: f"{m[1]}{new}{m[2]}", text)
        if count != 1:
            raise ReleaseError(f"{path}: expected one version field, found {count}")
    return text


def source_record(source, version):
    return json.dumps({"source": source, "version": version}, indent=2, sort_keys=True) + "\n"


def release_tree(repo, source, version):
    """Return the tree of `source` with the version bump and source record applied."""
    old = package_version(show(repo, source, "Cargo.toml") or "")
    files = {
        path: bump(path, show(repo, source, path) or "", patterns, version)
        for path, patterns in version_edits(old).items()
    }
    files[SOURCE_FILE] = source_record(source, version)
    with tempfile.TemporaryDirectory() as scratch:
        env = {"GIT_INDEX_FILE": str(Path(scratch) / "index")}
        git("read-tree", source, repo=repo, env=env)
        for path, text in files.items():
            blob = git("hash-object", "-w", "--stdin", repo=repo, input=text)
            git("update-index", "--add", "--cacheinfo", f"100644,{blob},{path}", repo=repo, env=env)
        return git("write-tree", repo=repo, env=env)


def candidate(repo, source, api, repository):
    if resolve(repo, "origin/main") != source:
        return f"skip: {source[:12]} is no longer the main head"
    publish = resolve(repo, f"origin/{PUBLISH}")
    if not publish:
        raise ReleaseError(f"origin/{PUBLISH} is missing; bootstrap it first")
    record = show(repo, publish, SOURCE_FILE)
    published_source = json.loads(record)["source"] if record else publish
    if is_ancestor(repo, source, published_source):
        return f"skip: {source[:12]} is already on {PUBLISH}"
    released = released_versions(repo)
    released.append(stable(package_version(show(repo, publish, "Cargo.toml") or "")))
    version = next_version(package_version(show(repo, source, "Cargo.toml") or ""), released)
    tree = release_tree(repo, source, version)
    title = f"Release WispKey Desktop {version}"
    current = resolve(repo, f"origin/{CANDIDATE}")
    unchanged = current and git("rev-parse", f"{current}^{{tree}}", f"{current}^1", repo=repo).split() == [tree, publish]
    if not unchanged:
        message = f"{title}\n\nSource: {source}\n"
        commit = git("commit-tree", tree, "-p", publish, "-p", source, "-m", message, repo=repo, env=BOT)
        git("push", f"--force-with-lease=refs/heads/{CANDIDATE}:{current or ''}",
            "origin", f"{commit}:refs/heads/{CANDIDATE}", repo=repo)
    owner = repository.split("/")[0]
    body = (f"Accepted main commit `{source}` with version {version}.\n\n"
            f"Merging publishes the desktop GitHub Release `desktop-v{version}`.")
    pulls = api(f"repos/{repository}/pulls?state=open&base={PUBLISH}&head={owner}:{CANDIDATE}")
    if pulls:
        api(f"repos/{repository}/pulls/{pulls[0]['number']}", {"title": title, "body": body}, "PATCH")
        return f"updated #{pulls[0]['number']}: {title}"
    pull = api(f"repos/{repository}/pulls",
               {"title": title, "body": body, "head": CANDIDATE, "base": PUBLISH}, "POST")
    return f"opened #{pull['number']}: {title}"


def release_notes(changes, version):
    match = re.search(rf"(?ms)^## {re.escape(version)}\n(.*?)(?=^## |\Z)", changes)
    return match[1].strip() + "\n" if match else ""


def verify(repo, head, version):
    """Return (tag, notes, source), or None when head is already released."""
    tagged = {tag for tag in git("tag", "--points-at", head, "--list", "desktop-v*", repo=repo).splitlines()}
    record = show(repo, head, SOURCE_FILE)
    if record is None:
        if tagged:
            return None
        raise ReleaseError(f"{head[:12]} has no {SOURCE_FILE} and no desktop tag")
    data = json.loads(record)
    source, recorded = data["source"], data["version"]
    if not re.fullmatch(r"[0-9a-f]{40}", source):
        raise ReleaseError(f"{SOURCE_FILE} has an invalid source commit SHA")
    tag = f"desktop-v{recorded}"
    if recorded != version:
        raise ReleaseError(f"{SOURCE_FILE} version {recorded} does not match Cargo.toml {version}")
    if not is_ancestor(repo, source, "origin/main"):
        raise ReleaseError(f"source {source[:12]} is not on main")
    if git("rev-parse", f"{head}^{{tree}}", repo=repo) != release_tree(repo, source, recorded):
        raise ReleaseError(f"{head[:12]} differs from main {source[:12]} plus the version bump")
    if tag in tagged:
        return None
    if resolve(repo, f"refs/tags/{tag}"):
        raise ReleaseError(f"{tag} already exists at another commit")
    if any(released >= stable(recorded) for released in released_versions(repo)):
        raise ReleaseError(f"{recorded} is not newer than every released version")
    return tag, release_notes(show(repo, source, "CHANGES.md") or "", recorded), source


def main_release_checks_passed(api, repository, source):
    path = f"repos/{repository}/actions/workflows/release.yml/runs"
    runs = api(f"{path}?branch=main&event=push&status=success&head_sha={source}&per_page=1")
    return any(
        run["head_sha"] == source
        and run["head_repository"]["full_name"] == repository
        and run["head_branch"] == "main"
        and run["event"] == "push"
        and run["conclusion"] == "success"
        for run in runs["workflow_runs"]
    )


def require_main_release_checks(api, repository, source, wait_seconds=0):
    deadline = time.monotonic() + wait_seconds
    while not main_release_checks_passed(api, repository, source):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ReleaseError(f"source {source[:12]} needs a successful Release run on main")
        time.sleep(min(15, remaining))


def promote_accepted_source(repo, source, source_repository, api, wait_seconds):
    match = re.fullmatch(r"https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)\.git", source_repository)
    if not match or git("remote", "get-url", "origin", repo=repo) != source_repository:
        raise ReleaseError("checkout does not match the release source repository")
    repository = match[1]
    if api(f"repos/{repository}/git/ref/heads/main")["object"]["sha"] != source:
        return f"skip: {source[:12]} is no longer the main head"
    require_main_release_checks(api, repository, source, wait_seconds=wait_seconds)
    git("fetch", "--tags", "origin", "+refs/heads/main:refs/remotes/origin/main",
        "+refs/heads/publish*:refs/remotes/origin/publish*", repo=repo)
    return candidate(repo, source, api, repository)


def gh_api(path, payload=None, method="GET"):
    command = ["gh", "api", path, "--method", method]
    if payload is not None:
        command += ["--input", "-"]
    try:
        result = subprocess.run(command, input=json.dumps(payload) if payload is not None else None,
                                capture_output=True, text=True, timeout=45, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise ReleaseError("GitHub API unavailable or timed out") from None
    if result.returncode:
        # Never echo API bodies or token-bearing stderr.
        status = re.search(r"HTTP (\d{3})", result.stderr)
        raise ReleaseError(f"GitHub API {method} failed{f' (HTTP {status[1]})' if status else ''}")
    return json.loads(result.stdout or "null")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="mode", required=True)
    candidate = sub.add_parser("candidate", allow_abbrev=False)
    check = sub.add_parser("verify", allow_abbrev=False)
    check.add_argument("--version", required=True)
    check.add_argument("--notes", type=Path, required=True)
    for command in (candidate, check):
        command.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if args.dry_run:
        print(f"Dry run: {args.mode} (arguments only, no Git or release operations)")
        return 0
    try:
        head = os.environ.get("SOURCE_SHA" if args.mode == "candidate" else "GITHUB_SHA", "")
        if not re.fullmatch(r"[0-9a-f]{40}", head) or resolve(".", "HEAD") != head:
            raise ReleaseError("checkout is not the triggering commit")
        if args.mode == "candidate":
            print(promote_accepted_source(".", head, os.environ.get("RELEASE_SOURCE_REPOSITORY", ""),
                                          gh_api, wait_seconds=600))
            return 0
        plan = verify(".", head, args.version)
        outputs = {"publish": "false"}
        if plan:
            tag, notes, source = plan
            require_main_release_checks(gh_api, os.environ["GITHUB_REPOSITORY"], source)
            outputs = {"publish": "true", "tag": tag}
            args.notes.write_text(notes or f"WispKey Desktop {args.version}.\n")
        print(f"{'publish ' + plan[0] if plan else 'skip: already released'}")
        with open(os.environ.get("GITHUB_OUTPUT", os.devnull), "a") as out:
            out.writelines(f"{key}={value}\n" for key, value in outputs.items())
        return 0
    except (ReleaseError, OSError, subprocess.TimeoutExpired, KeyError) as error:
        reason = error if isinstance(error, ReleaseError) else type(error).__name__
        print(f"::error::{reason}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from command_line import run as run_command
    run_command(main)
