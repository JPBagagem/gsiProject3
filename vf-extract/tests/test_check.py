import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from vf_extract.check import check_findings

ROOT = Path(__file__).resolve().parents[2]
SPEC = ROOT / "eval/specs/jelly/lodash-template-4.17.20.json"


class CheckTest(unittest.TestCase):
    def test_phase_one_candidates(self):
        finding = {
            "id": "CVE-2021-23337", "package": "lodash", "installedVersion": "4.17.20",
            "functions": [{"name": "template", "file": "lodash.js", "startLine": 1}],
        }
        unknown = {**finding, "id": "CVE-2099-0001", "functions": [{"name": "noSuchFunction"}]}
        for app, expected in (("lodash-reachable", True), ("lodash-unreachable", False)):
            with self.subTest(app=app):
                report, unresolved = check_findings(
                    ROOT / "eval/apps" / app, [finding, unknown], Path("dist")
                )
                self.assertEqual(report["id"], finding["id"])
                self.assertEqual(report["reachable"], expected)
                self.assertEqual(report["targetFunction"], "template" if expected else None)
                self.assertEqual(report["status"], "reachable" if expected else "unreachable")
                self.assertFalse(unresolved["reachable"])
                self.assertEqual(unresolved["status"], "inconclusive")

    def test_lodash_reachability(self):
        with TemporaryDirectory() as directory:
            out = Path(directory)
            missing = json.loads(SPEC.read_text(encoding="utf-8"))
            missing[0]["loc"]["filename"] = "missing.js"
            missing_spec = out / "missing.json"
            missing_spec.write_text(json.dumps(missing), encoding="utf-8")

            for app, spec, reachable, found, path, level, counts in (
                ("lodash-reachable", SPEC, True, True, ["dist/index.js:2"], "function", (1, 1, 1, 1)),
                ("lodash-unreachable", SPEC, False, True, [], "module", (1, 1, 0, 0)),
                ("lodash-unreachable", missing_spec, False, False, [], "package", (1, 0, 0, 0)),
            ):
                with self.subTest(app=app, spec=spec.name):
                    result = subprocess.run(
                        [
                            sys.executable, "-m", "vf_extract.check",
                            ROOT / "eval/apps" / app, "--spec", spec, "--out", out,
                        ],
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
                    self.assertEqual(report["reachable"], reachable)
                    self.assertEqual(report["vulnerableNodeFound"], found)
                    self.assertEqual(report["path"], path)
                    self.assertEqual(report["level"], level)
                    self.assertEqual(report["levels"], dict(
                        zip(("package", "module", "function", "callSite"), counts)
                    ))
