import json
import os
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from vf_extract.pipeline.s11_publish import GITHUB_REPO, covered, plan, publish, release_notes

# Stands in for git and gh: records each call and answers the queries from environment variables.
FAKE = f"""#!{sys.executable}
import json, os, sys
from pathlib import Path
tool, args = Path(sys.argv[0]).name, sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps([tool, *args]) + "\\n")
answers = {{
    ("git", "rev-parse", "--show-toplevel"): os.environ.get("FAKE_TOP", os.getcwd()),
    ("git", "rev-parse", "--abbrev-ref"): "main",
    ("git", "ls-files", "-z"): os.environ.get("FAKE_UNTRACKED", "").replace(",", "\\0"),
    ("git", "status", "--porcelain"): os.environ.get("FAKE_STATUS", " M package.json"),
    ("gh", "issue", "list"): os.environ.get("FAKE_ISSUES", "[]"),
    ("gh", "pr", "list"): os.environ.get("FAKE_PRS", "[]"),
    ("gh", "issue", "create"): "https://github.com/o/r/issues/1",
    ("gh", "pr", "create"): "https://github.com/o/r/pull/2",
}}
print(answers.get((tool, *args[:2]), ""))
"""


def group(package, action, status="reachable"):
    return {"package": package, "installedVersion": "1.0.0", "targetVersion": "2.0.0", "cves": ["CVE-2099-0001"],
            "status": status, "action": action, "reason": "breaking-upgrade"}


PASSED = {"status": "passed", "attempts": [{"passed": True, "build": "passed", "tests": "passed"}]}
FAILED = {"status": "failed", "attempts": [{"reason": "The tests failed", "logs": "validation/attempt-3"}] * 3}


class PlanTest(unittest.TestCase):
    def test_priority_follows_the_original_reachability(self):
        for statuses, label in ((["unreachable"], "low-priority"),
                                (["unreachable", "inconclusive"], "high-priority"),
                                (["reachable"], "high-priority")):
            with self.subTest(statuses=statuses):
                decisions = [group(f"p{i}", "upgrade", s) for i, s in enumerate(statuses)]
                [pr] = plan(decisions, PASSED)
                self.assertEqual((pr["kind"], pr["label"]), ("pr", label))

    def test_exploitability_lowers_only_a_reachable_group_to_medium(self):
        def verdicts(*pairs):
            return [{"package": p, "installedVersion": "1.0.0", "id": "CVE-2099-0001", "exploitable": v} for p, v in pairs]
        for decisions, exploitability, label in (
                ([group("a", "upgrade")], verdicts(("a", "not-exploitable")), "medium-priority"),
                ([group("a", "upgrade")], verdicts(("a", "unknown")), "high-priority"),
                ([group("a", "upgrade")], [], "high-priority"),
                ([group("a", "upgrade", "inconclusive")], verdicts(("a", "unknown")), "high-priority"),
                ([group("a", "upgrade", "unreachable")], verdicts(("a", "not-exploitable")), "low-priority"),
                ([group("a", "upgrade"), group("b", "upgrade")],
                 verdicts(("a", "not-exploitable"), ("b", "unknown")), "high-priority"),
                ([group("a", "upgrade"), group("b", "upgrade", "unreachable")],
                 verdicts(("a", "not-exploitable"), ("b", "not-exploitable")), "medium-priority")):
            with self.subTest(label=label, statuses=[g["status"] for g in decisions]):
                [pr] = plan(decisions, PASSED, exploitability=exploitability)
                self.assertEqual(pr["label"], label)

    def test_exploitability_never_changes_issues(self):
        everything = [{"package": "a", "installedVersion": "1.0.0", "id": "CVE-2099-0001", "exploitable": "not-exploitable"}]
        decisions = [group("a", "upgrade"), group("b", "manual-review")]
        self.assertEqual(plan(decisions, FAILED, everything), plan(decisions, FAILED))

    def test_branch_name_is_the_same_on_every_run_and_ignores_order(self):
        decisions = [group("a", "upgrade"), group("b", "upgrade")]
        self.assertEqual(plan(decisions, PASSED)[0]["branch"], plan(decisions[::-1], PASSED)[0]["branch"])
        self.assertNotEqual(plan(decisions, PASSED)[0]["branch"], plan(decisions[:1], PASSED)[0]["branch"])

    def test_failed_validation_and_manual_review_open_issues(self):
        items = plan([group("a", "upgrade"), group("b", "manual-review"), group("c", "defer")], FAILED)
        self.assertEqual([(i["kind"], i["label"], i["title"]) for i in items], [
            ("issue", "manual-review", "ctpr: validation failed for a@1.0.0 -> 2.0.0"),
            ("issue", "manual-review", "ctpr: manual review for b@1.0.0 -> 2.0.0"),
        ])
        self.assertIn("after 3 attempt(s)", items[0]["body"])

    def test_pr_shows_paths_metrics_tests_and_release_notes(self):
        reachability = [{"id": "CVE-2099-0001", "package": "a", "installedVersion": "1.0.0", "status": "reachable",
                         "path": ["dist/index.js:2", "node_modules/a/x.js:7 (vulnerable)"]}]
        compat = [{"package": "a", "installedVersion": "1.0.0", "targetVersion": "2.0.0", "changeType": "major",
                   "metrics": {"calleeStability": 0.5, "developmentEffort": 1, "missingCallees": ["x.js:old"],
                               "reachableBodyStability": None, "callees": 2, "appCalls": 3, "reachableFunctions": 0},
                   "compatibility": {"status": "compatible", "build": "passed", "tests": "passed"}}]
        [pr] = plan([group("a", "upgrade")], PASSED, reachability, compat, {("a", "1.0.0"): "Fixed | things"})
        for text in ("build passed, tests passed",
                     "| CVE-2099-0001 | reachable | `dist/index.js:2`<br>`node_modules/a/x.js:7 (vulnerable)` |",
                     "major change", "callee stability 0.5 over 2 called functions",
                     "development effort 1 of 3 calls (missing: `x.js:old`)",
                     "reachable body stability none, no reachable function", "compatible, build passed, tests passed",
                     "<summary>Release notes</summary>", "Fixed | things"):
            self.assertIn(text, pr["body"])
        self.assertNotIn("Release notes", pr["summary"])
        self.assertIn("Tests of this upgrade alone:", pr["body"])
        compat[0]["compatibility"]["testedWith"] = ["b@1.0.1"]
        [pr] = plan([group("a", "upgrade")], PASSED, reachability, compat)
        self.assertIn("Tests of this upgrade together with b@1.0.1:", pr["body"])

    def test_cve_without_path_or_reason_says_so(self):
        reachability = [{"id": "CVE-2099-0001", "package": "a", "installedVersion": "1.0.0",
                         "status": "inconclusive", "reason": None, "path": []}]
        [pr] = plan([group("a", "upgrade")], PASSED, reachability)
        self.assertIn("| CVE-2099-0001 | inconclusive | No call path found |", pr["body"])

    def test_path_from_an_executed_function_says_where_it_starts(self):
        reachability = [{"id": "CVE-2099-0001", "package": "a", "installedVersion": "1.0.0", "status": "reachable",
                         "path": ["node_modules/a/x.js:7", "node_modules/a/y.js:3"],
                         "pathStart": {"name": "run", "file": "node_modules/a/x.js", "startLine": 7}}]
        [pr] = plan([group("a", "upgrade")], PASSED, reachability)
        self.assertIn("| reachable | From a function that the tests ran, not from an app call:<br>"
                      "`node_modules/a/x.js:7`<br>`node_modules/a/y.js:3` |", pr["body"])

    def test_metrics_say_why_they_are_missing(self):
        def risk(metrics):
            compat = [{"package": "a", "installedVersion": "1.0.0", "targetVersion": "2.0.0", "changeType": "minor",
                       "metrics": metrics, "compatibility": {}}]
            return next(line for line in plan([group("a", "upgrade")], PASSED, [], compat)[0]["body"].splitlines()
                        if "Risk metrics" in line)
        unused = {"calleeStability": None, "developmentEffort": None, "reachableBodyStability": None,
                  "callees": 0, "missingCallees": [], "appCalls": 0, "reachableFunctions": 0}
        self.assertIn("none, because Jelly found no call from the app", risk(unused))
        self.assertIn("not measured", risk(None))
        indirect = {**unused, "reachableBodyStability": 0.9, "reachableFunctions": 10}
        self.assertEqual(risk(indirect), "**Risk metrics** (1 is best for stability): callee stability and development"
                         " effort: none, no direct call from the app, reachable body stability 0.9 over 10 reachable functions.")

    def test_unchecked_cve_and_missing_evidence_are_said(self):
        [pr] = plan([group("a", "mitigate")], PASSED)
        self.assertIn("| CVE-2099-0001 | not checked |  |", pr["body"])
        self.assertNotIn("Risk metrics", pr["body"])

    def test_covered_reads_the_installed_copies_from_the_title(self):
        self.assertEqual(covered({"title": "ctpr: remediate @s/p@1.0.0 -> 2.0.0, q@3.0.0 -> 3.1.0"}),
                         {"@s/p@1.0.0", "q@3.0.0"})
        self.assertEqual(covered({"title": "Bump lodash", "body": "### `a@1.0.0 -> 2.0.0`: upgrade"}), set())

    def test_long_title_is_shortened_and_the_body_names_the_installed_copies(self):
        many = [group(f"@scope/package-{i}", "upgrade") for i in range(9)] + [{**group("m", "mitigate"), "targetVersion": None}]
        [pr] = plan(many, PASSED)
        self.assertRegex(pr["title"], r"^ctpr: remediate 10 packages \([0-9a-f]{10}\)$")
        self.assertEqual(covered(pr), {f"@scope/package-{i}@1.0.0" for i in range(9)} | {"m@1.0.0"})
        # Another target gives another title, so the open PR is updated and not taken for the same change.
        self.assertNotEqual(plan([{**many[0], "targetVersion": "2.0.1"}, *many[1:]], PASSED)[0]["title"], pr["title"])
        self.assertLessEqual(len(plan(many, FAILED)[0]["title"]), 256)

    def test_title_is_shortened_only_above_the_limit(self):
        length = len("ctpr: remediate @1.0.0 -> 2.0.0")
        self.assertEqual(len(plan([group("a" * (256 - length), "upgrade")], PASSED)[0]["title"]), 256)
        self.assertIn("1 packages", plan([group("a" * (257 - length), "upgrade")], PASSED)[0]["title"])

    def test_github_repository_urls(self):
        for url in ("git://github.com/minimistjs/minimist.git", "git+https://github.com/lodash/lodash.git",
                    "git+ssh://git@github.com/o/r.js.git", "github:o/r", "https://github.com/o/r/"):
            with self.subTest(url=url):
                self.assertIsNotNone(GITHUB_REPO.search(url))
        self.assertIsNone(GITHUB_REPO.search("https://gitlab.com/o/r.git"))

    def test_nothing_to_validate_opens_no_pr(self):
        self.assertEqual(plan([group("c", "defer")], {"status": "nothing-to-validate", "attempts": []}), [])


class ReleaseNotesTest(unittest.TestCase):
    """Reads the npm registry and the GitHub API."""

    def test_github_release_or_a_link(self):
        self.assertIn("Source: https://github.com/lodash/lodash/releases/tag/", release_notes("lodash", "4.18.0"))
        self.assertIn("No GitHub release for 9.0.0", release_notes("jsonwebtoken", "9.0.0"))

    def test_tag_without_v_and_rate_limit(self):
        from urllib.error import HTTPError

        def answer(url):
            if url.endswith("/v4.18.0"):
                raise HTTPError(url, 404, "Not Found", {}, None)
            return b'{"body": "Fixed it"}'

        with patch("vf_extract.pipeline.s11_publish.read_url", side_effect=answer):
            self.assertIn("Fixed it\n\nSource: https://github.com/lodash/lodash/releases/tag/4.18.0",
                          release_notes("lodash", "4.18.0"))
        with patch("vf_extract.pipeline.s11_publish.read_url", side_effect=HTTPError("u", 403, "rate limit exceeded", {}, None)):
            self.assertIn("could not be read", release_notes("lodash", "4.18.0"))


class PublishTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.app = root / "app"
        self.app.mkdir()
        self.log = root / "log"
        for tool in ("git", "gh"):
            (root / tool).write_text(FAKE)
            (root / tool).chmod(0o755)
        self.env = {"PATH": f"{root}:{os.environ['PATH']}", "FAKE_LOG": str(self.log)}
        notes = patch("vf_extract.pipeline.s11_publish.release_notes", return_value="Notes")
        self.addCleanup(notes.stop)
        notes.start()

    def publish(self, decisions, validation, before=None, max_open=None, **env):
        with patch.dict(os.environ, {**self.env, **env}):
            return publish(self.app, decisions, validation, untracked_before=before, max_open=max_open)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_commit_message_is_short_and_pr_body_has_the_evidence(self):
        self.publish([group("a", "upgrade")], PASSED)
        commit = next(c for c in self.calls() if c[:2] == ["git", "commit"])
        create = next(c for c in self.calls() if c[:3] == ["gh", "pr", "create"])
        self.assertNotIn("Notes", commit[commit.index("--message") + 1])
        self.assertIn("Notes", create[create.index("--body") + 1])

    def test_pass_creates_branch_commit_and_labeled_pr(self):
        [result] = self.publish([group("a", "upgrade", "unreachable")], PASSED)
        self.assertEqual((result["status"], result["url"]), ("created", "https://github.com/o/r/pull/2"))
        calls = [c[:3] for c in self.calls()]
        for expected in (["git", "switch", "-C"], ["git", "commit", "--all"], ["git", "push", "--force-with-lease"],
                         ["gh", "pr", "create"], ["git", "switch", "main"]):
            self.assertIn(expected, calls)
        create = next(c for c in self.calls() if c[:3] == ["gh", "pr", "create"])
        self.assertEqual(create[create.index("--label") + 1], "low-priority")
        self.assertIn(["gh", "label", "create", "low-priority"], [c[:4] for c in self.calls()])

    def test_open_pr_is_not_duplicated(self):
        [result] = self.publish([group("a", "upgrade")], PASSED, FAKE_PRS=json.dumps(
            [{"number": 9, "url": "https://github.com/o/r/pull/9", "title": "ctpr: remediate a@1.0.0 -> 2.0.0",
              "headRefName": "ctpr/remediation-any"}]))
        self.assertEqual((result["status"], result["url"]), ("exists", "https://github.com/o/r/pull/9"))
        self.assertNotIn(["git", "commit"], [c[:2] for c in self.calls()])
        self.assertIn(["gh", "api", "-X", "PATCH", "repos/{owner}/{repo}/issues/9", "-f", f"body={result['body']}"],
                      self.calls())

    def test_open_ctpr_prs_are_limited(self):
        prs = [{"number": i, "url": f"u{i}", "title": f"ctpr: remediate other{i}@1.0.0 -> 2.0.0",
                "headRefName": f"ctpr/remediation-{i}"} for i in range(2)]
        prs.append({"number": 7, "url": "team", "title": "Login page", "headRefName": "feature/login"})
        cases = ((None, None, "created"), (2, None, "limited"), (None, {"maxOpenPrs": 2}, "limited"),
                 (3, {"maxOpenPrs": 2}, "created"))
        for given, config, expected in cases:
            with self.subTest(flag=given, config=config):
                (self.app / "ctpr.json").unlink(missing_ok=True)
                self.log.unlink(missing_ok=True)
                if config:
                    (self.app / "ctpr.json").write_text(json.dumps(config))
                [result] = self.publish([group("a", "upgrade")], PASSED, max_open=given, FAKE_PRS=json.dumps(prs))
                self.assertEqual(result["status"], expected)
                if expected == "limited":
                    self.assertEqual(result["reason"], "2 ctpr PRs are open, the limit is 2")
                    self.assertNotIn(["git", "commit"], [c[:2] for c in self.calls()])

    def test_pr_for_the_same_installed_copy_is_overwritten(self):
        prs = [{"number": 3, "url": "u3", "title": "ctpr: remediate a@1.0.0 -> 1.5.0", "headRefName": "ctpr/remediation-old",
                "labels": [{"name": "low-priority"}, {"name": "medium-priority"}, {"name": "keep-me"}]},
               {"number": 4, "url": "u4", "title": "ctpr: remediate b@1.0.0 -> 2.0.0, a@1.0.0 -> 1.6.0",
                "headRefName": "ctpr/remediation-older"},
               {"number": 5, "url": "u5", "title": "ctpr: remediate c@1.0.0 -> 2.0.0", "headRefName": "ctpr/remediation-c"}]
        [result] = self.publish([group("a", "upgrade")], PASSED, max_open=1, FAKE_PRS=json.dumps(prs))
        self.assertEqual((result["status"], result["url"], result["branch"]), ("updated", "u3", "ctpr/remediation-old"))
        self.assertEqual(result["closed"], ["u4"])
        calls = self.calls()
        self.assertIn(["git", "fetch", "origin", "ctpr/remediation-old"], calls)
        self.assertIn(["git", "push", "--force-with-lease", "--set-upstream", "origin", "ctpr/remediation-old"], calls)
        edit = next(c for c in calls if c[:5] == ["gh", "api", "-X", "PATCH", "repos/{owner}/{repo}/issues/3"])
        self.assertIn("title=ctpr: remediate a@1.0.0 -> 2.0.0", edit)
        self.assertEqual([edit[i + 1] for i, arg in enumerate(edit) if arg == "-f" and edit[i + 1].startswith("labels")],
                         ["labels[]=high-priority", "labels[]=keep-me"])
        self.assertIn(["gh", "api", "-X", "POST", "repos/{owner}/{repo}/issues/4/comments", "-f", "body=Replaced by #3."],
                      calls)
        self.assertIn(["gh", "api", "-X", "PATCH", "repos/{owner}/{repo}/pulls/4", "-f", "state=closed"], calls)
        self.assertIn(["git", "push", "origin", "--delete", "ctpr/remediation-older"], calls)
        self.assertNotIn(["gh", "pr", "create"], [c[:3] for c in calls])
        self.assertFalse(any("/5" in arg for c in calls for arg in c))
        self.assertEqual(calls[-1], ["git", "switch", "main"])

    def test_open_pr_with_a_shortened_title_is_overwritten(self):
        many = [group(f"@scope/package-{i}", "upgrade") for i in range(10)]
        [old] = plan(many, PASSED)
        pr = {"number": 3, "url": "u3", "title": old["title"], "headRefName": old["branch"],
              "body": old["body"].replace("\n", "\r\n")}
        [result] = self.publish([{**many[0], "targetVersion": "2.0.1"}, *many[1:]], PASSED, FAKE_PRS=json.dumps([pr]))
        self.assertEqual((result["status"], result["url"]), ("updated", "u3"))
        [result] = self.publish(many, PASSED, FAKE_PRS=json.dumps([pr]))
        self.assertEqual((result["status"], result["url"]), ("exists", "u3"))

    def test_checkout_returns_to_the_base_branch_when_a_step_fails(self):
        (Path(self.env["PATH"].split(":")[0]) / "gh").write_text(FAKE.replace(
            'print(answers', 'sys.exit(1) if args[:2] == ["pr", "create"] else None\nprint(answers'))
        with self.assertRaises(ValueError):
            self.publish([group("a", "upgrade")], PASSED)
        self.assertEqual(self.calls()[-1], ["git", "switch", "main"])

    def test_same_branch_with_another_title_is_replaced(self):
        branch = plan([group("a", "upgrade")], PASSED)[0]["branch"]
        prs = [{"number": 1, "url": "u1", "title": "ctpr: remediate a@1.0.0 -> 3.0.0", "headRefName": branch}]
        [result] = self.publish([group("a", "upgrade")], PASSED, FAKE_PRS=json.dumps(prs))
        self.assertEqual((result["status"], result["branch"]), ("updated", branch))

    def test_pr_with_the_same_title_is_not_replaced(self):
        prs = [{"number": 3, "url": "u3", "title": "ctpr: remediate a@1.0.0 -> 2.0.0", "headRefName": "ctpr/remediation-x"}]
        [result] = self.publish([group("a", "upgrade")], PASSED, FAKE_PRS=json.dumps(prs))
        self.assertEqual((result["status"], result["url"]), ("exists", "u3"))
        self.assertNotIn(["git", "push"], [c[:2] for c in self.calls()])

    def test_unchanged_body_is_not_rewritten(self):
        body = plan([group("a", "upgrade")], PASSED, notes={("a", "1.0.0"): "Notes"})[0]["body"]
        prs = [{"number": 3, "url": "u3", "title": "ctpr: remediate a@1.0.0 -> 2.0.0", "headRefName": "ctpr/x", "body": body}]
        self.publish([group("a", "upgrade")], PASSED, FAKE_PRS=json.dumps(prs))
        self.assertNotIn(["gh", "api"], [c[:2] for c in self.calls()])

    def test_limit_must_be_a_positive_whole_number(self):
        for value in (0, "5", True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                (self.app / "ctpr.json").write_text(json.dumps({"maxOpenPrs": value}))
                self.publish([group("a", "upgrade")], PASSED)

    def test_open_issue_is_not_duplicated(self):
        title = "ctpr: manual review for b@1.0.0 -> 2.0.0"
        [result] = self.publish([group("b", "manual-review")], PASSED, FAKE_ISSUES=json.dumps([{"title": title}]))
        self.assertEqual(result["status"], "exists")
        self.assertNotIn(["gh", "issue", "create"], [c[:3] for c in self.calls()])

    def test_failed_validation_opens_an_issue(self):
        [result] = self.publish([group("a", "upgrade")], FAILED)
        self.assertEqual((result["kind"], result["status"]), ("issue", "created"))
        create = next(c for c in self.calls() if c[:3] == ["gh", "issue", "create"])
        self.assertEqual(create[create.index("--label") + 1], "manual-review")

    def test_no_changes_means_no_commit(self):
        [result] = self.publish([group("a", "upgrade")], PASSED, FAKE_STATUS="")
        self.assertEqual(result["status"], "no-changes")
        self.assertNotIn(["git", "commit"], [c[:2] for c in self.calls()])

    def test_new_untracked_files_are_committed_and_older_ones_are_not(self):
        [result] = self.publish([group("a", "upgrade")], PASSED, before={".env"},
                                FAKE_UNTRACKED=".env,src/guard.js,with space.js")
        self.assertEqual((result["added"], result["leftOut"]), (["src/guard.js", "with space.js"], [".env"]))
        self.assertIn(["git", "add", "--", "src/guard.js", "with space.js"], self.calls())

    def test_without_the_list_no_untracked_file_is_committed(self):
        [result] = self.publish([group("a", "upgrade")], PASSED, FAKE_UNTRACKED="src/guard.js")
        self.assertEqual((result["added"], result["leftOut"]), ([], ["src/guard.js"]))
        self.assertNotIn(["git", "add"], [c[:2] for c in self.calls()])

    def test_a_new_file_alone_is_a_change(self):
        [result] = self.publish([group("a", "mitigate")], PASSED, before=set(),
                                FAKE_STATUS="", FAKE_UNTRACKED="src/guard.js")
        self.assertEqual((result["status"], result["added"]), ("created", ["src/guard.js"]))

    def test_app_inside_another_repository_is_refused(self):
        with self.assertRaisesRegex(ValueError, "not the root of a git repository"):
            self.publish([group("a", "upgrade")], PASSED, FAKE_TOP="/")
        self.assertNotIn("gh", [c[0] for c in self.calls()])

    def test_exploitability_sets_the_pr_label_and_a_bad_file_is_refused(self):
        verdict = [{"package": "a", "installedVersion": "1.0.0", "id": "CVE-2099-0001", "exploitable": "not-exploitable"}]
        with patch.dict(os.environ, self.env):
            [item] = publish(self.app, [group("a", "upgrade")], PASSED, dry_run=True, exploitability=verdict)
            self.assertEqual(item["label"], "medium-priority")
            with self.assertRaises(ValueError):
                publish(self.app, [group("a", "upgrade")], PASSED, dry_run=True, exploitability={})

    def test_dry_run_runs_nothing(self):
        with patch.dict(os.environ, self.env):
            [result] = publish(self.app, [group("a", "upgrade")], PASSED, dry_run=True)
        self.assertEqual(result["status"], "planned")
        self.assertEqual(self.calls(), [])


if __name__ == "__main__":
    unittest.main()
