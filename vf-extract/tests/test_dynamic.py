import json
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from vf_extract.check import check_findings

ROOT = Path(__file__).resolve().parents[2]
DEPENDENCY = """// é😀 takes a different number of bytes, characters and UTF-16 units
function both() { return 1 }
function hidden() { return 2 }
function untested() { return 3 }
function unused() { return 4 }
class Tool { static make() { return 5 } }
module.exports = { both, untested, unused, Tool }
module.exports[["hid", "den"].join("")] = hidden
"""
APP = """const demo = require("demo")
exports.start = () => {
  demo.both()
  demo[process.env.NAME || ["hid", "den"].join("")]()
  demo.Tool[["ma", "ke"].join("")]()
}
exports.other = () => demo.untested()
"""


class DynamicTest(unittest.TestCase):
    def check(self, test_script, *names, commands=None):
        with TemporaryDirectory() as directory:
            app = Path(directory).resolve()
            package = app / "node_modules/demo"
            package.mkdir(parents=True)
            (app / "dist").mkdir()
            scripts = {"test": test_script} if test_script else {}
            (app / "package.json").write_text(json.dumps({"name": "app", "scripts": scripts}), encoding="utf-8")
            (app / "dist/index.js").write_text(APP, encoding="utf-8")
            (app / "test.js").write_text(
                'require("./dist").start(); require("fs").writeFileSync("written", ""); process.exit(+process.argv[2])',
                encoding="utf-8",
            )
            (package / "package.json").write_text('{"name": "demo", "version": "1.0.0"}', encoding="utf-8")
            (package / "index.js").write_text(DEPENDENCY, encoding="utf-8")
            findings = [{
                "id": name, "package": "demo", "installedVersion": "1.0.0",
                "functions": [{"name": name, "file": "index.js"}],
            } for name in names]
            with redirect_stderr(StringIO()) as log:
                results = check_findings(app, findings, Path("dist"), dynamic=True, commands=commands)
            self.assertFalse((app / "written").exists(), "The tests must run in a copy")
            return {result["id"]: result for result in results}, log.getvalue()

    def test_evidence_is_static_dynamic_or_combined(self):
        # A failing test run still proves that the functions ran.
        for code in (0, 1):
            with self.subTest(exit=code):
                results, log = self.check(
                    f"node test.js {code}", "both", "hidden", "make", "untested", "unused", "missing"
                )
                self.assertEqual("The tests failed" in log, bool(code))
                self.assertEqual({name: (r["status"], r["evidence"]) for name, r in results.items()}, {
                    "both": ("reachable", "combined"),
                    "hidden": ("reachable", "dynamic"),
                    "make": ("reachable", "dynamic"),
                    "untested": ("reachable", "static"),
                    "unused": ("unreachable", None),
                    "missing": ("inconclusive", None),
                })
                self.assertTrue(results["hidden"]["reachable"])
                self.assertEqual(results["hidden"]["targetFunction"], "hidden")
                self.assertEqual(results["hidden"]["executedFunctions"], [
                    {"name": "hidden", "file": "node_modules/demo/index.js", "startLine": 3}
                ])
                self.assertEqual(results["untested"]["executedFunctions"], [])

    def test_without_tests_only_static_evidence_remains(self):
        results, log = self.check(None, "both", "hidden")
        self.assertIn("no test script", log)
        self.assertEqual((results["both"]["evidence"], results["hidden"]["evidence"]), ("static", None))

    def test_given_test_command_replaces_the_npm_script(self):
        results, _ = self.check(None, "hidden", commands={"tests": "node test.js 0"})
        self.assertEqual(results["hidden"]["evidence"], "dynamic")

    def test_functions_run_by_jest(self):
        # Jest wraps each file, and Jelly misses both functions. See issue #14.
        findings = [
            {"id": name, "package": package, "installedVersion": version, "functions": [{"name": name, "file": file}]}
            for name, package, version, file in (
                ("read", "body-parser", "1.20.2", "lib/read.js"),
                ("location", "express", "4.18.2", "lib/response.js"),
            )
        ]
        app = ROOT / "eval/apps/json-server"
        for result in check_findings(app, findings, Path("lib"), dynamic=True):
            with self.subTest(function=result["id"]):
                self.assertEqual((result["status"], result["evidence"]), ("reachable", "dynamic"))


if __name__ == "__main__":
    unittest.main()
