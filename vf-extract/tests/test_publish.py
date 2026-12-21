import json
import os
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from vf_extract.publish import plan, publish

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


PASSED = {"status": "passed", "attempts": [{"passed": True}]}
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
                [pr] = plan(decisions, PASSED, exploitability)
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

    def test_nothing_to_validate_opens_no_pr(self):
        self.assertEqual(plan([group("c", "defer")], {"status": "nothing-to-validate", "attempts": []}), [])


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

    def publish(self, decisions, validation, before=None, **env):
        with patch.dict(os.environ, {**self.env, **env}):
            return publish(self.app, decisions, validation, untracked_before=before)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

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
        [result] = self.publish([group("a", "upgrade")], PASSED, FAKE_PRS='[{"url": "https://github.com/o/r/pull/9"}]')
        self.assertEqual((result["status"], result["url"]), ("exists", "https://github.com/o/r/pull/9"))
        self.assertNotIn(["git", "commit"], [c[:2] for c in self.calls()])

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
