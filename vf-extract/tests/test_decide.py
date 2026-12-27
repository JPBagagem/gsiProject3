import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from vf_extract.pipeline.s06_decide import decide as decide_with_registry


def decide(reachability, compat, releases=lambda package: None):
    return decide_with_registry(reachability, compat, releases)


def group(compatibility, *cves, target="2.0.0"):
    """cves are (number, fixedByTarget) pairs."""
    return {
        "package": "pkg", "installedVersion": "1.0.0", "targetVersion": target,
        "cves": [{"id": f"CVE-2099-{n:04}", "fixedVersions": [], "fixedByTarget": by} for n, by in cves],
        "compatibility": compatibility and {"status": compatibility},
    }


def check(*statuses):
    return [{"id": f"CVE-2099-{n:04}", "package": "pkg", "installedVersion": "1.0.0", "status": s,
             "entryCalls": [{"file": "dist/a.js", "line": 1}] if s == "reachable" else []}
            for n, s in enumerate(statuses, 1)]


def actions(reachability, compat):
    return [(d["cves"], d["status"], d["action"]) for d in decide(reachability, compat)[0]]


class DecideTest(unittest.TestCase):
    def test_reachability_rule_table(self):
        cases = {
            ("compatible", "reachable"): "upgrade",
            ("compatible", "unreachable"): "upgrade",
            ("compatible", "inconclusive"): "upgrade",
            ("incompatible", "reachable"): "migrate",
            ("incompatible", "unreachable"): "defer",
            ("incompatible", "inconclusive"): "manual-review",
            (None, "reachable"): "mitigate",
            (None, "unreachable"): "defer",
            (None, "inconclusive"): "manual-review",
        }
        for (compatibility, status), expected in cases.items():
            with self.subTest(compatibility=compatibility, status=status):
                target = compatibility and "2.0.0"
                compat = [group(compatibility, (1, bool(target)), target=target)]
                self.assertEqual(actions(check(status), compat), [(["CVE-2099-0001"], status, expected)])

    def test_mitigation_without_an_app_call_goes_to_manual_review(self):
        # Dynamic evidence alone names no app call, so an agent would not know what to remove.
        reachability = check("reachable", "reachable")
        reachability[1]["entryCalls"] = []
        [decision], deferred = decide(reachability, [group(None, (1, False), (2, False), target=None)])
        self.assertEqual((decision["action"], decision["reason"], deferred), ("manual-review", "no-entry-call", []))
        self.assertEqual(actions(reachability, [group("incompatible", (1, True), (2, True))])[0][2], "migrate")

    def test_untested_or_unjudged_upgrade_goes_to_manual_review(self):
        for compatibility in ("no-tests", "inconclusive"):
            with self.subTest(compatibility=compatibility):
                self.assertEqual(actions(check("unreachable"), [group(compatibility, (1, True))]),
                                 [(["CVE-2099-0001"], "unreachable", "manual-review")])

    def test_one_reachable_cve_makes_the_group_reachable(self):
        self.assertEqual(actions(check("unreachable", "reachable"), [group("incompatible", (1, True), (2, True))]),
                         [(["CVE-2099-0001", "CVE-2099-0002"], "reachable", "migrate")])

    def test_inconclusive_cve_blocks_deferral_of_the_group(self):
        decisions, deferred = decide(check("unreachable", "inconclusive"),
                                     [group("incompatible", (1, True), (2, True))])
        self.assertEqual(decisions[0]["action"], "manual-review")
        self.assertEqual(deferred, [])

    def test_cve_missing_from_check_is_inconclusive(self):
        self.assertEqual(actions([], [group(None, (1, False), target=None)]),
                         [(["CVE-2099-0001"], "inconclusive", "manual-review")])

    def test_cves_the_target_does_not_fix_are_decided_without_a_fix(self):
        self.assertEqual(actions(check("reachable", "unreachable"), [group("compatible", (1, True), (2, False))]), [
            (["CVE-2099-0001"], "reachable", "upgrade"),
            (["CVE-2099-0002"], "unreachable", "defer"),
        ])

    def test_deferred_entries_follow_the_readme_format(self):
        compat = [group("incompatible", (1, True)), {**group(None, (2, False), target=None), "package": "other"}]
        reachability = check("unreachable", "unreachable")
        reachability[1]["package"] = "other"
        self.assertEqual(decide(reachability, compat)[1], [
            {"cve": "CVE-2099-0001", "package": "pkg", "installedVersion": "1.0.0",
             "fixedVersion": "2.0.0", "reachable": False, "reason": "breaking-upgrade"},
            {"cve": "CVE-2099-0002", "package": "other", "installedVersion": "1.0.0",
             "fixedVersion": None, "reachable": False, "reason": "no-fixed-version"},
        ])

    def test_rejects_non_arrays(self):
        with self.assertRaises(ValueError):
            decide({}, [])

    def test_cli_writes_deferred_file(self):
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / "check.json").write_text(json.dumps(check("unreachable")))
            (folder / "compat.json").write_text(json.dumps([group(None, (1, False), target=None)]))
            result = subprocess.run(
                [sys.executable, "-c", "import sys; from vf_extract.pipeline.s03_check import cli; sys.exit(cli())",
                 "decide", "--reachability", "check.json", "--compat", "compat.json"],
                cwd=folder, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)[0]["action"], "defer")
            self.assertEqual(json.loads((folder / "deferred-cves.json").read_text())[0]["reason"], "no-fixed-version")


if __name__ == "__main__":
    unittest.main()
