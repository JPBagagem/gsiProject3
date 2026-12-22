import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from vf_extract.validate import validate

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
        self.scan = self.mock("vf_extract.validate.scan", [])
        self.compat = self.mock("vf_extract.validate.check_upgrades", [])
        self.check = self.mock("vf_extract.check.check_findings", [])

    def mock(self, name, value):
        patcher = patch(name, return_value=value)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def scripts(self, scripts):
        (self.app / "package.json").write_text(json.dumps({"name": "app", "scripts": scripts}))

    def validate(self, revise=None, decisions=(GROUP,), functions=(FUNCTION,)):
        return validate(self.app, list(decisions), list(functions), self.out, revise=revise)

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
        result = validate(self.app, [GROUP], [FUNCTION], self.out,
                          commands={"build": "touch built", "tests": "test -f built"})
        self.assertEqual((result["status"], result["attempts"][0]["build"]), ("passed", "passed"))

    def test_app_config_replaces_the_npm_scripts_and_flags_replace_the_config(self):
        self.scripts({"build": "node -e process.exit(1)"})
        (self.app / "ctpr.json").write_text(json.dumps({"build": "touch built", "test": "test -f built"}))
        self.assertEqual(self.validate()["status"], "passed")
        result = validate(self.app, [GROUP], [FUNCTION], self.out, commands={"tests": "exit 1"})
        self.assertEqual((result["status"], result["attempts"][0]["tests"]), ("failed", "failed"))

    def test_config_with_a_non_string_command_is_rejected(self):
        (self.app / "ctpr.json").write_text(json.dumps({"test": ["npm", "test"]}))
        with self.assertRaises(ValueError):
            self.validate()

    def test_mitigation_needs_a_rule_that_no_longer_matches(self):
        (self.app / "fixed").touch()
        rules = Path(self.out.parent, "rules")
        rules.mkdir()
        group = {**GROUP, "action": "mitigate"}
        for rule, hits, expected, semgrep in ((True, [("src/a.ts", 4)], "failed", ["src/a.ts:4"]),
                                              (True, [], "passed", []), (False, [], "failed", None)):
            with self.subTest(rule=rule, hits=hits):
                (rules / "pkg-1.0.0.yml").unlink(missing_ok=True)
                if rule:
                    (rules / "pkg-1.0.0.yml").write_text("rules: []")
                with patch("vf_extract.validate.semgrep_matches", return_value=hits):
                    result = validate(self.app, [group], [FUNCTION], self.out, rules=rules)
                self.assertEqual(result["status"], expected)
                self.assertEqual(result["attempts"][0]["groups"][0]["semgrep"], semgrep)

    def test_mitigation_that_removes_the_import_passes(self):
        (self.app / "fixed").touch()
        self.scan.return_value = [CVE]
        rules = Path(self.out.parent, "rules")
        rules.mkdir()
        (rules / "pkg-1.0.0.yml").write_text("rules: []")
        gone = {**FUNCTION, "status": "inconclusive", "reason": None, "vulnerableNodeFound": False, "level": None}
        for action, change, expected in (("mitigate", {}, "not-loaded"), ("upgrade", {}, "inconclusive"),
                                         ("mitigate", {"reason": "analysis excluded x"}, "inconclusive"),
                                         ("mitigate", {"level": "package"}, "inconclusive"),
                                         ("mitigate", {"vulnerableNodeFound": True}, "inconclusive")):
            with self.subTest(action=action, change=change):
                self.check.return_value = [{**gone, **change}]
                with patch("vf_extract.validate.semgrep_matches", return_value=[]):
                    result = validate(self.app, [{**GROUP, "action": action}], [FUNCTION], self.out, rules=rules)
                self.assertEqual(result["attempts"][0]["groups"][0]["remaining"], {"CVE-2099-0001": expected})
                self.assertEqual(result["status"], "passed" if expected == "not-loaded" else "failed")

    def test_only_remediated_groups_are_validated(self):
        result = self.validate(decisions=[{**GROUP, "action": "defer"}])
        self.assertEqual(result, {"status": "nothing-to-validate", "attempts": []})


if __name__ == "__main__":
    unittest.main()
