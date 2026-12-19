import json
import unittest
from pathlib import Path

from vf_extract.compat import group_upgrades
from vf_extract.scan import add_installations

EVAL = Path(__file__).resolve().parents[2] / "eval"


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
