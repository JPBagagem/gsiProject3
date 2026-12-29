import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from vf_extract.helpers.changed_fns import fingerprint, function_nodes
from vf_extract.pipeline.s03_check import COUNTERS, LOG_TOTALS, MATCHES, check_findings, count_by_vulnerability, run_jelly, summarize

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

    def test_entry_calls(self):
        finding = {
            "id": "CVE-2021-23337", "package": "lodash", "installedVersion": "4.17.20",
            "functions": [{"name": "template", "file": "lodash.js"}],
        }
        for app, expected in (
            ("lodash-reachable", [{"file": "dist/index.js", "line": 2, "callee": "_.template", "literalArgs": True}]),
            ("lodash-unreachable", []),
        ):
            with self.subTest(app=app):
                result, = check_findings(ROOT / "eval/apps" / app, [finding], Path("dist"))
                self.assertEqual(result["entryCalls"], expected)

    def test_entry_calls_ignore_hops_in_node_modules(self):
        app = ROOT / "eval/apps/lodash-reachable"
        diagnostics = {"vulnerabilities": {**{counter: 0 for counter in COUNTERS.values()}, MATCHES: 1}}
        hop = {"sourceLocation": {"filename": str(app / "node_modules/x/index.js"),
                                  "start": {"line": 1, "column": 0}, "end": {"line": 1, "column": 3}}}
        stacks = [{"vulnerability": {"functionName": "f"}, "paths": {"stacks": [[hop]]}}]
        self.assertEqual(summarize(app, diagnostics, stacks)["entryCalls"], [])

    def test_unchecked_changes_make_no_path_inconclusive(self):
        template = {"id": "CVE-2021-23337", "package": "lodash", "installedVersion": "4.17.20",
                    "functions": [{"name": "template", "file": "lodash.js"}]}
        cases = {
            "complete": ({"incomplete": [], "cweIds": ["CWE-94"]}, None),
            "incomplete": ({"incomplete": ["lodash.js: changes code outside a named function"]}, "lodash.js: changes"),
            "malicious": ({"cweIds": ["CWE-506"]}, "CWE-506"),
            "insecure default": ({"cweIds": ["CWE-1188"]}, "CWE-1188"),
        }
        findings = [{**template, "id": name, **fields} for name, (fields, _) in cases.items()]
        for app, path_found in (("lodash-reachable", True), ("lodash-unreachable", False)):
            for result in check_findings(ROOT / "eval/apps" / app, findings, Path("dist")):
                with self.subTest(app=app, case=result["id"]):
                    reason = cases[result["id"]][1]
                    if path_found or reason is None:
                        # A path found by Jelly, and a complete check, keep their status.
                        self.assertEqual(result["status"], "reachable" if path_found else "unreachable")
                        self.assertNotIn("reason", result)
                    else:
                        self.assertEqual(result["status"], "inconclusive")
                        self.assertIn(reason, result["reason"])
        # Without a located function, the reason is the gap in the check, not the missing match.
        result, = check_findings(ROOT / "eval/apps/lodash-unreachable",
                                 [{**template, "functions": [], "cweIds": ["CWE-506"]}], Path("dist"))
        self.assertEqual(result["status"], "inconclusive")
        self.assertIn("CWE-506", result["reason"])

    def test_excluded_packages_make_no_path_inconclusive(self):
        finding = {"id": "CVE-2021-23337", "package": "lodash", "installedVersion": "4.17.20",
                   "functions": [{"name": "template", "file": "lodash.js"}]}
        for app, exclude, status in (
            ("lodash-reachable", ("left-pad",), "reachable"),
            ("lodash-unreachable", ("left-pad",), "inconclusive"),
            # Jelly does not read the excluded package, so the path disappears.
            ("lodash-reachable", ("left-pad", "lodash"), "inconclusive"),
        ):
            with self.subTest(app=app, exclude=exclude):
                result, = check_findings(ROOT / "eval/apps" / app, [finding], Path("dist"), exclude=exclude)
                self.assertEqual(result["status"], status)
                self.assertEqual("excluded left-pad" in result.get("reason", ""), status == "inconclusive")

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
        with patch("vf_extract.pipeline.s03_check.run_jelly", wraps=run_jelly) as jelly:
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

    def test_installed_code_must_match_the_version_before_the_fix(self):
        app = ROOT / "eval/apps/lodash-reachable"
        code = {}
        for name, _, node in function_nodes((app / "node_modules/lodash/lodash.js").read_bytes()):
            code.setdefault(name, fingerprint(node))

        def function(name, before, after):
            return {"name": name, "file": "lodash.js", "preFix": before, "postFix": [after]}

        template, trim = code["template"], code["trim"]
        cases = {
            "vulnerable": ([function("template", template, "other")], "vulnerable", "reachable"),
            "unused": ([function("trim", trim, "other")], "vulnerable", "unreachable"),
            "fixed": ([function("template", "other", template)], "fixed", "inconclusive"),
            "fixed-unused": ([function("trim", "other", trim)], "fixed", "inconclusive"),
            "different": ([function("template", "other", "another")], "published", "reachable"),
            # The fix left this function as it was, so a match proves nothing.
            "unchanged": ([function("template", template, template)], "published", "reachable"),
            "mixed": ([function("template", template, "other"), function("trim", "other", trim)],
                      "unclear", "inconclusive"),
            # One exact match is enough when no other function matches its fixed version.
            "one-match": ([function("template", template, "other"), function("trim", "other", "another")],
                          "vulnerable", "reachable"),
            "no-patch": ([{"name": "template"}], "not-compared", "inconclusive"),
            "no-versions": ([{"name": "template", "file": "lodash.js"}], "published", "reachable"),
        }
        findings = [
            {"id": name, "package": "lodash", "installedVersion": "4.17.20", "functions": functions}
            for name, (functions, _, _) in cases.items()
        ]
        for result in check_findings(app, findings, Path("dist"), verify=True):
            with self.subTest(case=result["id"]):
                _, installed, status = cases[result["id"]]
                self.assertEqual((result["installedCode"], result["status"]), (installed, status))
                self.assertEqual(result["reachable"], status == "reachable")
                self.assertEqual("reason" in result, status == "inconclusive")

        # Without the flag, the hashes change nothing.
        for result in check_findings(app, findings, Path("dist")):
            with self.subTest(case=result["id"], flag=False):
                self.assertNotIn("installedCode", result)
        # The installed code was edited locally, or the release cannot be downloaded.
        changed = (app / "node_modules/lodash/lodash.js").read_bytes().replace(b"function template(", b"function template(x, ")
        for files, different, no_versions in (
            ({"lodash.js": changed}, ("modified", "inconclusive"), ("modified", "inconclusive")),
            ({}, ("modified", "inconclusive"), ("modified", "inconclusive")),
            (None, ("unclear", "inconclusive"), ("not-compared", "reachable")),
        ):
            with self.subTest(files=files and len(files)), patch("vf_extract.pipeline.s03_check.release_files", return_value=files):
                results = {
                    result["id"]: (result["installedCode"], result["status"])
                    for result in check_findings(app, findings, Path("dist"), verify=True)
                }
                self.assertEqual(results["different"], different)
                self.assertEqual(results["no-versions"], no_versions)
                self.assertEqual(results["vulnerable"], ("vulnerable", "reachable"))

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
                            sys.executable, "-m", "vf_extract.pipeline.s03_check",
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
