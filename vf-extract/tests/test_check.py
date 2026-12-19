import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from vf_extract.check import LOG_TOTALS, check_findings, count_by_vulnerability, run_jelly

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

    def test_one_run_keeps_cves_apart(self):
        def finding(cve, *names):
            return {
                "id": cve, "package": "lodash", "installedVersion": "4.17.20",
                "functions": [{"name": name, "file": file} for name, file in names],
            }

        findings = [
            finding("reachable", ("template", "lodash.js")),
            finding("same-function", ("template", "lodash.js")),
            finding("unreachable", ("trim", "lodash.js")),
            # The app never loads trim.js, so Jelly cannot match its function.
            finding("not-loaded", ("trim", "trim.js")),
            finding("partly-loaded", ("trim", "lodash.js"), ("trim", "trim.js")),
            finding("unknown", ("noSuchFunction", "lodash.js")),
        ]
        app = ROOT / "eval/apps/lodash-reachable"
        with patch("vf_extract.check.run_jelly", wraps=run_jelly) as jelly:
            results = check_findings(app, findings, Path("dist"))
        jelly.assert_called_once()
        self.assertEqual(
            [(r["id"], r["status"], r["vulnerableNodeFound"], r["targetFunction"], r["path"]) for r in results],
            [
                ("reachable", "reachable", True, "template", ["dist/index.js:2"]),
                ("same-function", "reachable", True, "template", ["dist/index.js:2"]),
                ("unreachable", "unreachable", True, None, []),
                ("not-loaded", "inconclusive", False, None, []),
                ("partly-loaded", "inconclusive", True, None, []),
                ("unknown", "inconclusive", False, None, []),
            ],
        )
        levels = {r["id"]: tuple(r["levels"].values()) for r in results if "levels" in r}
        self.assertEqual(levels, {
            "reachable": (1, 1, 1, 1), "same-function": (1, 1, 1, 1),
            "unreachable": (1, 1, 0, 0), "not-loaded": (1, 0, 0, 0), "partly-loaded": (1, 1, 0, 0),
        })

    def test_unreadable_jelly_log_is_an_error(self):
        line = "Vulnerability warning: Entry package function app:index.js may reach function with vulnerability 0"
        totals = [f"{prefix}{int(level == 'function')}" for level, prefix in LOG_TOTALS.items()]
        self.assertEqual(count_by_vulnerability([line, *totals])["function"], {"0": {"app:index.js": 1}})
        for log in ([line.replace("may reach", "can reach"), *totals], [line]):
            with self.subTest(log=log), self.assertRaisesRegex(ValueError, "log format"):
                count_by_vulnerability(log)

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
