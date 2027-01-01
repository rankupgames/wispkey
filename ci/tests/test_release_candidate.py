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


AUTHORITY = {
    "JENKINS_REPORTER_LOGIN": "fixture", "JENKINS_REPORTER_ID": "42",
    "JENKINS_PUBLIC_URL": "https://ci.example.invalid", "JENKINS_CHECK_CONTEXT": "jenkins/wispkey/linux-rust",
    "JENKINS_CHECK_JOB": "checks/wispkey-linux-rust/linux-rust",
}


def statuses(source):
    return [{"context": f"jenkins/wispkey/{lane}", "state": "success", "id": number,
             "target_url": f"https://ci.example.invalid/job/checks/job/wispkey-{lane}/job/{lane}/71/",
             "url": f"https://api.github.com/repos/owner/wispkey/statuses/{source}",
             "creator": {"login": "fixture", "id": 42}} for number, lane in enumerate(rc.LANES, 1)]


@patch.dict(os.environ, AUTHORITY)
class CandidateTests(ReleaseFixture):
    def test_shallow_jenkins_checkout_recovers_the_main_and_publish_history(self):
        shallow = self.repo.parent / "jenkins"
        run(self.repo.parent, "init", "-b", "main", str(shallow))
        run(shallow, "remote", "add", "origin", self.origin.as_uri())
        run(shallow, "fetch", "--no-tags", "--depth=1", "origin", self.main)
        run(shallow, "checkout", "--detach", self.main)
        self.assertEqual(run(shallow, "rev-parse", "--is-shallow-repository"), "true")
        with patch.object(rc, "checked_repository", return_value="owner/wispkey"):
            def api(path, *args):
                if "git/ref" in path:
                    return {"object": {"sha": self.main}}
                if "statuses?" in path:
                    return statuses(self.main)
                return FakeApi()(path, *args)
            result = rc.promote_accepted_source(shallow, self.main, "fixture", api)
        self.assertIn("opened #7", result)
        self.assertEqual(run(shallow, "rev-parse", "--is-shallow-repository"), "false")
        self.assertTrue(rc.is_ancestor(shallow, self.released, self.main))

    def test_promotion_requires_all_jenkins_results_before_updating_candidate(self):
        repository = "owner/wispkey"
        source_repository = f"https://github.com/{repository}.git"
        github = FakeApi()
        results = []

        def api(path, payload=None, method="GET"):
            if path == f"repos/{repository}/git/ref/heads/main":
                return {"object": {"sha": self.main}}
            if path == f"repos/{repository}/commits/{self.main}/statuses?per_page=100&page=1":
                return results
            return github(path, payload, method)

        real_git = rc.git

        def git(*args, **kwargs):
            if args == ("remote", "get-url", "origin"):
                return source_repository
            return real_git(*args, **kwargs)

        with patch.object(rc, "git", side_effect=git):
            with self.assertRaisesRegex(rc.ReleaseError, "needs trusted Jenkins success"):
                rc.promote_accepted_source(str(self.repo), self.main, source_repository, api)
            self.assertEqual(github.calls, [])
            self.assertEqual(run(self.repo, "ls-remote", "--heads", "origin", rc.CANDIDATE), "")

            results.extend(statuses(self.main))
            result = rc.promote_accepted_source(str(self.repo), self.main, source_repository, api)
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


@patch.dict(os.environ, AUTHORITY)
class MainReleaseChecksTests(unittest.TestCase):
    def test_requires_every_current_status_from_the_trusted_job_and_reporter(self):
        source = "a" * 40
        rows = statuses(source)
        def check(values):
            rc.require_main_release_checks(lambda _: values, "owner/wispkey", source)
        check(rows)
        for row in rows:
            with self.subTest(missing=row["context"]), self.assertRaises(rc.ReleaseError):
                check([value for value in rows if value != row])
        for change in ({"state": "failure"}, {"state": "pending"}, {"state": "error"},
                       {"creator": {"id": 43, "login": "fixture"}}, {"creator": {"id": 42, "login": "other"}},
                       {"url": rows[0]["url"][:-1] + "b"}, {"context": rows[0]["context"].upper()},
                       {"target_url": rows[1]["target_url"]}, {"target_url": rows[0]["target_url"] + "extra/"}):
            with self.subTest(change=change), self.assertRaises(rc.ReleaseError):
                check([{**rows[0], "id": 99, **change}, *rows])
        with patch.dict(os.environ, {"JENKINS_REPORTER_ID": ""}), self.assertRaises(rc.ReleaseError):
            check(rows)

    def test_newest_result_across_pages_wins(self):
        source = "b" * 40
        rows = statuses(source)
        older = {**rows[-1], "id": 1, "state": "failure"}
        pages = iter([[*rows, *[{"context": "other"}] * 92], [older]])
        rc.require_main_release_checks(lambda _: next(pages), "owner/wispkey", source)


if __name__ == "__main__":
    unittest.main()
