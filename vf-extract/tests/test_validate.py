import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from vf_extract.pipeline.s03_check import check_findings, unchecked_reason
from vf_extract.pipeline.s10_validate import validate

# The test passes once the revision creates the file "fixed".
TEST = "node -e \"process.exit(require('fs').existsSync('fixed') ? 0 : 1)\""
GROUP = {"package": "pkg", "installedVersion": "1.0.0", "cves": ["CVE-2099-0001"], "action": "upgrade"}
CVE = {"id": "CVE-2099-0001", "package": "pkg", "installedVersion": "1.0.0", "fixedVersions": []}
FUNCTION = {"id": "CVE-2099-0001", "package": "pkg", "installedVersion": "1.0.0"}


class ValidateTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.app = Path(directory.name) / "app"
        self.app.mkdir()
        self.out = Path(directory.name) / "validation"
        self.scripts({"test": TEST})
        self.scan = self.mock("vf_extract.pipeline.s10_validate.scan", [])
        self.compat = self.mock("vf_extract.pipeline.s10_validate.check_upgrades", [])
        self.check = self.mock("vf_extract.pipeline.s03_check.check_findings", [])

    def mock(self, name, value):
        patcher = patch(name, return_value=value)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def scripts(self, scripts):
        (self.app / "package.json").write_text(json.dumps({"name": "app", "scripts": scripts}))

    def validate(self, revise=None, decisions=(GROUP,), functions=(FUNCTION,), before=()):
        return validate(self.app, list(decisions), list(functions), list(before), self.out, revise=revise)

    def test_fixed_cve_passes_on_the_first_attempt_and_saves_logs(self):
        (self.app / "fixed").touch()
        result = self.validate()
        self.assertEqual((result["status"], len(result["attempts"])), ("passed", 1))
        self.assertEqual(result["attempts"][0]["groups"][0]["remaining"], {})
        files = {path.name for path in (self.out / "attempt-1").iterdir()}
        self.assertEqual(files, {"tests.log", "scan.json", "reachability.json", "compat.json", "result.json"})
        self.check.assert_not_called()

    def test_revision_runs_between_attempts(self):
        result = self.validate(revise="touch fixed && echo $CTPR_ATTEMPT_DIR")
        self.assertEqual([a["passed"] for a in result["attempts"]], [False, True])
        self.assertEqual(result["status"], "passed")
        self.assertEqual((self.out / "attempt-1/revise.log").read_text().strip(), str((self.out / "attempt-1").resolve()))
        self.assertEqual(result["attempts"][0]["revise"], "passed")

    def test_stops_after_three_attempts(self):
        result = self.validate(revise="true")
        self.assertEqual((result["status"], [a["attempt"] for a in result["attempts"]]), ("failed", [1, 2, 3]))
        self.assertFalse((self.out / "attempt-3/revise.log").exists())

    def test_without_a_revision_one_attempt_is_enough(self):
        result = self.validate()
        self.assertEqual((result["status"], len(result["attempts"])), ("failed", 1))
        self.assertEqual(result["attempts"][0]["reason"], "The tests failed")
        self.scan.assert_not_called()

    def test_app_without_tests_fails(self):
        self.scripts({})
        self.assertEqual(self.validate()["attempts"][0]["reason"], "The app has no test script")

    def test_build_failure_skips_the_tests(self):
        self.scripts({"build": "node -e process.exit(1)", "test": TEST})
        attempt = self.validate()["attempts"][0]
        self.assertEqual((attempt["build"], attempt["tests"], attempt["reason"]),
                         ("failed", "missing", "The build failed"))

    def test_cve_still_reported_must_be_unreachable(self):
        (self.app / "fixed").touch()
        self.scan.return_value = [CVE]
        self.compat.return_value = [{"package": "pkg"}]
        for status, expected in (("unreachable", "passed"), ("reachable", "failed"), ("inconclusive", "failed")):
            with self.subTest(status=status):
                self.check.return_value = [{**FUNCTION, "status": status}]
                result = self.validate()
                self.assertEqual(result["status"], expected)
                self.assertEqual(result["attempts"][0]["groups"][0]["remaining"], {"CVE-2099-0001": status})
        self.assertEqual(json.loads((self.out / "attempt-1/compat.json").read_text()), [{"package": "pkg"}])

    def test_cve_without_extraction_result_is_inconclusive(self):
        (self.app / "fixed").touch()
        self.scan.return_value = [CVE]
        result = self.validate(functions=())
        self.assertEqual(result["attempts"][0]["groups"][0]["remaining"], {"CVE-2099-0001": "inconclusive"})
        self.check.assert_not_called()

    def test_given_commands_replace_the_npm_scripts(self):
        self.scripts({"build": "node -e process.exit(1)"})
        result = validate(self.app, [GROUP], [FUNCTION], [], self.out,
                          commands={"build": "touch built", "tests": "test -f built"})
        self.assertEqual((result["status"], result["attempts"][0]["build"]), ("passed", "passed"))

    def test_app_config_replaces_the_npm_scripts_and_flags_replace_the_config(self):
        self.scripts({"build": "node -e process.exit(1)"})
        (self.app / "ctpr.json").write_text(json.dumps({"build": "touch built", "test": "test -f built"}))
        self.assertEqual(self.validate()["status"], "passed")
        result = validate(self.app, [GROUP], [FUNCTION], [], self.out, commands={"tests": "exit 1"})
        self.assertEqual((result["status"], result["attempts"][0]["tests"]), ("failed", "failed"))

    def test_config_with_a_non_string_command_is_rejected(self):
        (self.app / "ctpr.json").write_text(json.dumps({"test": ["npm", "test"]}))
        with self.assertRaises(ValueError):
            self.validate()

    def test_package_that_is_no_longer_loaded(self):
        (self.app / "fixed").touch()
        self.scan.return_value = [CVE]
        gone = {**FUNCTION, "status": "inconclusive", "reason": None, "vulnerableNodeFound": False, "level": None}
        static = {**FUNCTION, "status": "reachable", "evidence": "static", "vulnerableNodeFound": True}
        for action, change, before, expected in (
            ("mitigate", {}, static, "not-loaded"),
            ("mitigate", {}, {**static, "evidence": "combined"}, "not-loaded"),
            # Jelly matched the function and found no path to it, so a package that is gone is no worse.
            ("mitigate", {}, {**static, "status": "unreachable", "evidence": None}, "not-loaded"),
            # Jelly never saw how the app loads the package, so it cannot show that the app stopped.
            ("mitigate", {}, {**static, "evidence": "dynamic"}, "inconclusive"),
            ("mitigate", {}, {**static, "evidence": "dynamic-path"}, "inconclusive"),
            ("mitigate", {}, {**static, "vulnerableNodeFound": False}, "inconclusive"),
            ("mitigate", {}, {**static, "status": "inconclusive", "evidence": None}, "inconclusive"),
            ("mitigate", {}, None, "inconclusive"),
            ("upgrade", {}, static, "inconclusive"),
            ("mitigate", {"reason": "analysis excluded x"}, static, "inconclusive"),
            ("mitigate", {"level": "package"}, static, "inconclusive"),
            ("mitigate", {"vulnerableNodeFound": True}, static, "inconclusive"),
        ):
            with self.subTest(action=action, change=change, before=before):
                self.check.return_value = [{**gone, **change}]
                result = self.validate(decisions=[{**GROUP, "action": action}], before=[before] if before else [])
                self.assertEqual(result["attempts"][0]["groups"][0]["remaining"], {"CVE-2099-0001": expected})
                self.assertEqual(result["status"], "passed" if expected == "not-loaded" else "failed")

    def test_unchecked_changes_of_a_package_that_is_no_longer_loaded(self):
        (self.app / "fixed").touch()
        self.scan.return_value = [CVE]
        static = {**FUNCTION, "status": "reachable", "evidence": "static", "vulnerableNodeFound": True}
        code = {"incomplete": ["lib/a.js: changes code outside a named function"]}
        for finding, exclude, expected in (
            (code, (), "not-loaded"),
            # An install script runs, and malicious code can, although the app does not load the package.
            ({"incomplete": [*code["incomplete"], "package.json: changes dependencies, entry points or install scripts"]},
             (), "inconclusive"),
            ({**code, "cweIds": ["CWE-506"]}, (), "inconclusive"),
            # The app can load the package through one that Jelly did not read.
            (code, ("other",), "inconclusive"),
        ):
            with self.subTest(finding=finding, exclude=exclude):
                finding = {**FUNCTION, **finding}
                self.check.return_value = [{**FUNCTION, "status": "inconclusive", "vulnerableNodeFound": False,
                                            "level": None, "reason": unchecked_reason(finding)}]
                result = validate(self.app, [{**GROUP, "action": "mitigate"}], [finding], [static], self.out,
                                  exclude=exclude)
                self.assertEqual(result["attempts"][0]["groups"][0]["remaining"], {"CVE-2099-0001": expected})

    def test_dynamic_check_runs_for_dynamic_evidence_and_mitigations(self):
        (self.app / "fixed").touch()
        self.scan.return_value = [CVE]
        for action, evidence, dynamic in (
            ("upgrade", None, False), ("migrate", "static", False), ("migrate", "dynamic", True),
            ("migrate", "combined", True), ("migrate", "dynamic-path", True), ("mitigate", "static", True),
        ):
            with self.subTest(action=action, evidence=evidence):
                self.validate(decisions=[{**GROUP, "action": action}],
                              before=[{**FUNCTION, "status": "reachable", "evidence": evidence}])
                self.assertEqual(self.check.call_args.kwargs["dynamic"], dynamic)

    def test_calls_that_are_left_are_listed(self):
        (self.app / "fixed").touch()
        self.scan.return_value = [CVE]
        self.check.return_value = [{**FUNCTION, "status": "reachable",
                                    "entryCalls": [{"file": "dist/a.js", "line": 4}, {"file": "dist/a.js", "line": 4}]}]
        result = self.validate(decisions=[{**GROUP, "action": "mitigate"}])
        self.assertEqual(result["attempts"][0]["groups"][0]["callsLeft"], ["dist/a.js:4"])

    def test_only_remediated_groups_are_validated(self):
        result = self.validate(decisions=[{**GROUP, "action": "defer"}])
        self.assertEqual(result, {"status": "nothing-to-validate", "attempts": []})


class LeftUsageTest(unittest.TestCase):
    """Runs Jelly and the app's tests after a mitigation that leaves a usage behind, or not."""
    PACKAGE = """function vulnerable() {}
function run(deep) { if (deep) vulnerable() }
module.exports = { vulnerable, run }
"""
    STATIC = 'const pkg = require("pkg"); exports.start = () => pkg.vulnerable()'
    HIDDEN = 'exports.start = () => require(["p", "kg"].join(""))'

    def outcome(self, before, after, dynamic=True):
        with TemporaryDirectory() as directory:
            app = Path(directory).resolve() / "app"
            (app / "dist").mkdir(parents=True)
            package = app / "node_modules/pkg"
            package.mkdir(parents=True)
            (package / "package.json").write_text('{"name": "pkg", "version": "1.0.0"}', encoding="utf-8")
            (package / "index.js").write_text(self.PACKAGE, encoding="utf-8")
            (app / "package.json").write_text('{"name": "app", "scripts": {"test": "node test.js"}}', encoding="utf-8")
            (app / "test.js").write_text('require("./dist").start()', encoding="utf-8")
            index = app / "dist/index.js"
            index.write_text(before, encoding="utf-8")
            functions = [{**FUNCTION, "functions": [{"name": "vulnerable", "file": "index.js"}]}]
            original = check_findings(app, functions, Path("dist"), dynamic=dynamic)
            index.write_text(after, encoding="utf-8")
            with patch("vf_extract.pipeline.s10_validate.scan", return_value=[CVE]), \
                    patch("vf_extract.pipeline.s10_validate.check_upgrades", return_value=[]):
                result = validate(app, [{**GROUP, "action": "mitigate"}], functions, original, app.parent / "out")
            [group] = result["attempts"][0]["groups"]
            return original[0]["evidence"], result["status"], group["remaining"]["CVE-2099-0001"]

    def test_removed_usage_passes(self):
        self.assertEqual(self.outcome(self.STATIC, "exports.start = () => 1"), ("combined", "passed", "not-loaded"))

    def test_computed_require_that_is_left_fails(self):
        self.assertEqual(self.outcome(self.STATIC, self.HIDDEN + ".vulnerable()"), ("combined", "failed", "reachable"))
        self.assertEqual(self.outcome(self.STATIC, self.HIDDEN + ".vulnerable()", dynamic=False),
                         ("static", "failed", "reachable"))

    def test_dynamic_path_that_is_left_fails(self):
        # Jelly loads the package, but misses the computed call to `run`, and the tests do not take the branch to `vulnerable`.
        path = 'const pkg = require("pkg"); exports.start = () => pkg[["r", "un"].join("")]()'
        self.assertEqual(self.outcome(path, path + " // edited"), ("dynamic-path", "failed", "reachable"))


if __name__ == "__main__":
    unittest.main()
