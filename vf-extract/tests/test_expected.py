import json
import random
import sys
import unittest
from pathlib import Path

from vf_extract.compat import group_upgrades
from vf_extract.scan import add_installations

EVAL = Path(__file__).resolve().parents[2] / "eval"
sys.path.insert(0, str(EVAL))

from agreement import kappa
from precision import wilson


class ExpectedResultsTest(unittest.TestCase):
    def test_expected_results_match_the_apps(self):
        cases = json.loads((EVAL / "expected.json").read_text(encoding="utf-8"))
        self.assertEqual(
            {case["app"] for case in cases}, {path.parent.name for path in EVAL.glob("apps/*/package.json")}
        )
        for case in cases:
            with self.subTest(app=case["app"], package=case["package"]):
                lock = json.loads((EVAL / "apps" / case["app"] / "package-lock.json").read_text(encoding="utf-8"))
                cves = [
                    {**cve, "package": case["package"], "installedVersion": case["installedVersion"]}
                    for cve in case["cves"]
                ]
                add_installations(cves, lock)
                self.assertEqual({item["direct"] for item in cves[0]["installations"]}, {case["direct"]})
                group, = group_upgrades(cves)
                self.assertEqual(group["targetVersion"], case["targetVersion"])

    def test_every_saved_finding_is_labeled(self):
        labels = {
            (case["app"], case["package"], case["installedVersion"], cve["id"]): cve["expectedStatus"]
            for case in json.loads((EVAL / "expected.json").read_text(encoding="utf-8"))
            for cve in case["cves"]
        }
        functions = json.loads((EVAL / "functions.json").read_text(encoding="utf-8"))
        findings = {
            (app, finding["package"], finding["installedVersion"], finding["id"])
            for app, found in functions.items()
            for finding in found
        }
        self.assertEqual(findings, labels.keys())
        self.assertLessEqual(set(labels.values()), {"reachable", "unreachable"})

    def test_every_finding_has_an_exploitability_label(self):
        for case in json.loads((EVAL / "expected.json").read_text(encoding="utf-8")):
            for cve in case["cves"]:
                with self.subTest(app=case["app"], cve=cve["id"]):
                    self.assertIn(cve["expectedExploitable"], {"yes", "no", "unknown"})
                    self.assertTrue(cve["exploitCondition"].strip())
                    # A finding that is not reachable cannot be exploitable through the function.
                    if cve["expectedStatus"] != "reachable":
                        self.assertEqual(cve["expectedExploitable"], "no")

    def test_every_new_finding_is_labeled(self):
        functions = json.loads((EVAL / "new-functions.json").read_text(encoding="utf-8"))
        findings = sorted(
            (finding["package"], finding["installedVersion"], finding["id"], app)
            for app, found in functions.items()
            for finding in found
        )
        labels = {
            (case["package"], case["installedVersion"], cve["id"], case["app"]): cve
            for case in json.loads((EVAL / "new-expected.json").read_text(encoding="utf-8"))
            for cve in case["cves"]
        }
        self.assertEqual(findings, sorted(labels))
        for cve in labels.values():
            self.assertIn(cve["expectedStatus"], {"reachable", "unreachable"})
            self.assertIn(cve["expectedExploitable"], {"yes", "no", "unknown"})
            if cve["expectedStatus"] == "unreachable":
                self.assertEqual(cve["expectedExploitable"], "no")
        # The person gets the findings that the selection rule draws.
        human = json.loads((EVAL / "human-labels.json").read_text(encoding="utf-8"))
        self.assertEqual(
            [(item["package"], item["installedVersion"], item["id"], item["app"]) for item in human],
            random.Random(86).sample(findings, 30),
        )

    def test_kappa_matches_a_worked_example(self):
        pairs = [("reachable", "reachable")] * 20 + [("reachable", "unreachable")] * 5
        pairs += [("unreachable", "reachable")] * 10 + [("unreachable", "unreachable")] * 15
        self.assertAlmostEqual(kappa(pairs), 0.4)
        self.assertIsNone(kappa([("unreachable", "unreachable")]))

    def test_wilson_interval_matches_ponta_2020(self):
        # Table 2 gives each interval as center and margin.
        for successes, center, margin in [(30, 0.943, 0.0568), (3, 0.145, 0.111), (19, 0.618, 0.163)]:
            with self.subTest(successes=successes):
                low, high = wilson(successes, 30)
                self.assertAlmostEqual((low + high) / 2, center, delta=0.001)
                self.assertAlmostEqual((high - low) / 2, margin, delta=0.001)
