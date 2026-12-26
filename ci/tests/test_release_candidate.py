import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "release"))
import release_candidate as rc  # noqa: E402

FILES = {
    "Cargo.toml": '[package]\nname = "wispkey"\nversion = "{v}"\n\n[dependencies]\nserde = {{ version = "1" }}\n',
    "extensions/wispkey-tray/Cargo.toml": '[package]\nname = "wispkey-tray"\nversion = "{v}"\n',
    "Cargo.lock": 'version = 4\n\n[[package]]\nname = "wispkey"\nversion = "{v}"\n\n'
                  '[[package]]\nname = "wispkey-tray"\nversion = "{v}"\n',
    "extensions/wispkey-tray/ui/package.json": '{{\n  "name": "wispkey-tray-ui",\n  "version": "{v}",\n  "private": true\n}}\n',
    "extensions/wispkey-tray/ui/package-lock.json":
        '{{\n  "name": "wispkey-tray-ui",\n  "version": "{v}",\n  "lockfileVersion": 3,\n  "packages": {{\n'
        '    "": {{\n      "name": "wispkey-tray-ui",\n      "version": "{v}",\n      "dev": false\n    }},\n'
        '    "node_modules/x": {{\n      "version": "{v}",\n      "dev": true\n    }}\n  }}\n}}\n',
    "CHANGES.md": "# Changes\n\n## 0.9.0\n\n- New desktop.\n\n## {v}\n\n- Earlier.\n",
}


def run(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True,
                          env={**os.environ, **rc.BOT, "GIT_CONFIG_GLOBAL": os.devnull,
                               "GIT_CONFIG_NOSYSTEM": "1"}).stdout.strip()


class FakeApi:
    def __init__(self, pulls=()):
        self.pulls, self.calls = list(pulls), []

    def __call__(self, path, payload=None, method="GET"):
        self.calls.append((method, path, payload))
        return self.pulls if method == "GET" else {"number": 7}


class ReleaseFixture(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        root = Path(self.scratch.name)
        self.origin, self.repo = root / "origin.git", root / "work"
        run(root, "init", "--bare", "-b", "main", str(self.origin))
        run(root, "init", "-b", "main", str(self.repo))
        run(self.repo, "remote", "add", "origin", str(self.origin))
        self.released = self.commit("0.8.4", "desktop")
        run(self.repo, "tag", "desktop-v0.8.4")
        run(self.repo, "push", "origin", "main", "main:publish", "main:release", "--tags")
        (self.repo / "feature.txt").write_text("next\n")
        self.main = self.commit("0.8.4", "feature")
        run(self.repo, "push", "origin", "main")
        run(self.repo, "fetch", "origin")

    def tearDown(self):
        self.scratch.cleanup()

    def commit(self, version, message):
        for path, text in FILES.items():
            file = self.repo / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(text.format(v=version))
        run(self.repo, "add", "-A")
        run(self.repo, "commit", "-m", message)
        return run(self.repo, "rev-parse", "HEAD")

    def make_candidate(self, api=None):
        result = rc.candidate(str(self.repo), self.main, api or FakeApi(), "owner/wispkey")
        run(self.repo, "fetch", "origin")
        return result

    def land(self, how):
        """Merge publish-candidate into publish as a reviewer would."""
        run(self.repo, "checkout", "-q", "-B", "publish", "origin/publish")
        if how == "merge":
            run(self.repo, "merge", "--no-ff", "-m", "Merge candidate", "origin/publish-candidate")
        else:
            run(self.repo, "read-tree", "-u", "--reset", "origin/publish-candidate")
            run(self.repo, "commit", "-m", "Squash candidate")
        run(self.repo, "push", "origin", "publish")
        run(self.repo, "fetch", "origin")
        return run(self.repo, "rev-parse", "HEAD")


class VersionTests(unittest.TestCase):
    def test_main_version_wins_only_when_higher(self):
        self.assertEqual(rc.next_version("0.9.0", [(0, 8, 4)]), "0.9.0")
        self.assertEqual(rc.next_version("0.8.4", [(0, 8, 4), (0, 3, 0)]), "0.8.5")
        self.assertEqual(rc.next_version("0.8.2", [(0, 8, 4)]), "0.8.5")

    def test_unstable_main_version_fails_closed(self):
        with self.assertRaises(rc.ReleaseError):
            rc.next_version("0.9.0-rc.1", [(0, 8, 4)])

    def test_version_field_drift_fails_closed(self):
        with self.assertRaisesRegex(rc.ReleaseError, "found 2"):
            rc.bump("Cargo.toml", 'version = "1.0.0"\nversion = "1.0.0"\n',
                    rc.version_edits("1.0.0")["Cargo.toml"], "1.0.1")


    def test_repository_version_files_bump_exactly_once(self):
        root = Path(__file__).resolve().parents[2]
        current = rc.package_version((root / "Cargo.toml").read_text())
        for path, patterns in rc.version_edits(current).items():
            with self.subTest(path=path):
                rc.bump(path, (root / path).read_text(), patterns, "999.0.0")


class CandidateTests(ReleaseFixture):
    def test_promotion_waits_for_packaging_before_updating_candidate(self):
        repository = "owner/wispkey"
        source_repository = f"https://github.com/{repository}.git"
        github = FakeApi()
        release_runs = []

        def api(path, payload=None, method="GET"):
            if path == f"repos/{repository}/git/ref/heads/main":
                return {"object": {"sha": self.main}}
            if path.startswith(f"repos/{repository}/actions/workflows/release.yml/runs?"):
                return {"workflow_runs": release_runs}
            return github(path, payload, method)

        real_git = rc.git

        def git(*args, **kwargs):
            if args == ("remote", "get-url", "origin"):
                return source_repository
            return real_git(*args, **kwargs)

        with patch.object(rc, "git", side_effect=git):
            with self.assertRaisesRegex(rc.ReleaseError, "needs a successful Release run"):
                rc.promote_accepted_source(str(self.repo), self.main, source_repository, api, wait_seconds=0)
            self.assertEqual(github.calls, [])
            self.assertEqual(run(self.repo, "ls-remote", "--heads", "origin", rc.CANDIDATE), "")

            release_runs.append({"head_sha": self.main, "head_repository": {"full_name": repository},
                                 "head_branch": "main", "event": "push", "conclusion": "success"})
            result = rc.promote_accepted_source(str(self.repo), self.main, source_repository, api, wait_seconds=0)
        self.assertEqual(result, "opened #7: Release WispKey Desktop 0.8.5")
        self.assertEqual(github.calls[-1][2]["base"], rc.PUBLISH)
        self.assertEqual(run(self.repo, "rev-parse", "origin/publish"), self.released)

    def test_opens_one_versioned_candidate_from_the_accepted_main_commit(self):
        api = FakeApi()
        self.assertEqual(self.make_candidate(api), "opened #7: Release WispKey Desktop 0.8.5")
        head = "origin/publish-candidate"
        self.assertEqual(run(self.repo, "rev-parse", f"{head}^1", f"{head}^2").split(),
                         [self.released, self.main])
        self.assertEqual(json.loads(run(self.repo, "show", f"{head}:.github/release.json")),
                         {"source": self.main, "version": "0.8.5"})
        lock = run(self.repo, "show", f"{head}:extensions/wispkey-tray/ui/package-lock.json")
        self.assertEqual(lock.count('"version": "0.8.5"'), 2)
        self.assertIn('"node_modules/x": {\n      "version": "0.8.4"', lock)
        diff = run(self.repo, "diff", "--name-only", self.main, head).splitlines()
        self.assertEqual(sorted(diff), sorted([*rc.version_edits("0.8.4"), rc.SOURCE_FILE]))
        method, path, payload = api.calls[-1]
        self.assertEqual((method, path, payload["head"], payload["base"]),
                         ("POST", "repos/owner/wispkey/pulls", "publish-candidate", "publish"))

    def test_rerun_keeps_the_candidate_commit_and_updates_the_open_pull(self):
        self.make_candidate()
        first = run(self.repo, "rev-parse", "origin/publish-candidate")
        api = FakeApi([{"number": 3}])
        self.assertEqual(self.make_candidate(api), "updated #3: Release WispKey Desktop 0.8.5")
        self.assertEqual(run(self.repo, "rev-parse", "origin/publish-candidate"), first)
        self.assertEqual(api.calls[-1][0], "PATCH")

    def test_superseded_main_commit_is_skipped(self):
        api = FakeApi()
        result = rc.candidate(str(self.repo), self.released, api, "owner/wispkey")
        self.assertIn("no longer the main head", result)
        self.assertEqual(api.calls, [])

    def test_released_source_is_not_offered_again(self):
        self.make_candidate()
        self.land("merge")
        api = FakeApi()
        self.assertIn("already on publish", self.make_candidate(api))
        self.assertEqual(api.calls, [])

    def test_higher_main_version_is_used_as_is(self):
        run(self.repo, "checkout", "-q", "main")
        self.main = self.commit("0.9.0", "minor")
        run(self.repo, "push", "origin", "main")
        run(self.repo, "fetch", "origin")
        self.assertEqual(self.make_candidate(), "opened #7: Release WispKey Desktop 0.9.0")


class VerifyTests(ReleaseFixture):
    def test_merge_and_squash_publish_the_reviewed_tree(self):
        for how in ("merge", "squash"):
            with self.subTest(how=how):
                self.make_candidate()
                head = self.land(how)
                tag, notes, source = rc.verify(str(self.repo), head, "0.8.5")
                self.assertEqual((tag, notes, source), ("desktop-v0.8.5", "", self.main))
                run(self.repo, "reset", "-q", "--hard", self.released)
                run(self.repo, "push", "-f", "origin", f"{self.released}:refs/heads/publish")
                run(self.repo, "fetch", "--prune", "origin")

    def test_notes_come_from_the_changes_section(self):
        run(self.repo, "checkout", "-q", "main")
        self.main = self.commit("0.9.0", "minor")
        run(self.repo, "push", "origin", "main")
        run(self.repo, "fetch", "origin")
        self.make_candidate()
        head = self.land("merge")
        self.assertEqual(rc.verify(str(self.repo), head, "0.9.0"), ("desktop-v0.9.0", "- New desktop.\n", self.main))

    def test_edited_candidate_fails_closed(self):
        self.make_candidate()
        head = self.land("merge")
        (self.repo / "feature.txt").write_text("tampered\n")
        run(self.repo, "commit", "-am", "tamper")
        with self.assertRaisesRegex(rc.ReleaseError, "differs from main"):
            rc.verify(str(self.repo), run(self.repo, "rev-parse", "HEAD"), "0.8.5")
        self.assertIsNotNone(rc.verify(str(self.repo), head, "0.8.5"))

    def test_source_must_be_on_main(self):
        self.make_candidate()
        head = self.land("merge")
        run(self.repo, "push", "-f", "origin", f"{self.released}:refs/heads/main")
        run(self.repo, "fetch", "origin")
        with self.assertRaisesRegex(rc.ReleaseError, "not on main"):
            rc.verify(str(self.repo), head, "0.8.5")

    def test_bootstrap_release_and_rerun_are_noops(self):
        self.assertIsNone(rc.verify(str(self.repo), self.released, "0.8.4"))
        self.make_candidate()
        head = self.land("merge")
        run(self.repo, "tag", "desktop-v0.8.5", head)
        self.assertIsNone(rc.verify(str(self.repo), head, "0.8.5"))

    def test_existing_tag_elsewhere_or_untracked_head_fails(self):
        self.make_candidate()
        head = self.land("merge")
        with self.assertRaisesRegex(rc.ReleaseError, "no .github/release.json"):
            rc.verify(str(self.repo), self.main, "0.8.4")
        run(self.repo, "tag", "desktop-v0.8.5", self.main)
        with self.assertRaisesRegex(rc.ReleaseError, "another commit"):
            rc.verify(str(self.repo), head, "0.8.5")

    def test_stale_version_fails_after_a_newer_release(self):
        self.make_candidate()
        head = self.land("merge")
        run(self.repo, "tag", "v0.9.0", self.main)
        with self.assertRaisesRegex(rc.ReleaseError, "not newer"):
            rc.verify(str(self.repo), head, "0.8.5")


class MainReleaseChecksTests(unittest.TestCase):
    def test_requires_success_for_the_exact_main_push(self):
        source = "a" * 40
        repository = "owner/wispkey"
        accepted = {
            "head_sha": source,
            "head_repository": {"full_name": repository},
            "head_branch": "main",
            "event": "push",
            "conclusion": "success",
        }
        rc.require_main_release_checks(lambda _: {"workflow_runs": [accepted]}, repository, source)
        for field, value in (
            ("head_sha", "b" * 40),
            ("head_branch", "release"),
            ("event", "pull_request"),
            ("conclusion", "failure"),
            ("head_repository", {"full_name": "fork/wispkey"}),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(rc.ReleaseError, "needs a successful Release run"):
                rc.require_main_release_checks(
                    lambda _: {"workflow_runs": [{**accepted, field: value}]}, repository, source,
                )


if __name__ == "__main__":
    unittest.main()
