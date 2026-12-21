import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vf_extract.rule import SemgrepError, SemgrepNotFound, build_template, check_rule, safe_example, semgrep_matches

ROOT = Path(__file__).resolve().parents[2]
LODASH = ROOT / "eval/apps/lodash-reachable"
LODASH_CALL = {"file": "dist/index.js", "line": 2, "callee": "_.template"}

needs_semgrep = unittest.skipUnless(shutil.which("semgrep"), "semgrep is not installed")


def matches(rule_text: str, files: dict[str, str]) -> list[tuple[str, int]]:
    """Run Semgrep with the rule on files and return (file name, line) for each match."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "rules").mkdir()
        (root / "rules/rule.yml").write_text(rule_text, encoding="utf-8")
        (root / "src").mkdir()
        for name, source in files.items():
            (root / "src" / name).write_text(source, encoding="utf-8")
        run = subprocess.run(
            ["semgrep", "--config", str(root / "rules/rule.yml"), "--json", "--metrics=off", "--quiet",
             "--disable-version-check", str(root / "src")],
            capture_output=True, text=True, check=True,
        )
    return sorted((Path(r["path"]).name, r["start"]["line"]) for r in json.loads(run.stdout)["results"])


@needs_semgrep
class TemplateTest(unittest.TestCase):
    def test_default_import_bare_call(self):
        rule = build_template("request", ["request"])
        self.assertEqual(matches(rule, {"a.js": 'import request from "request";\nrequest(u, cb);\n'}), [("a.js", 2)])

    def test_aliased_default_import(self):
        rule = build_template("request", ["r"])
        self.assertEqual(matches(rule, {"a.js": 'import r from "request";\nr(u);\n'}), [("a.js", 2)])

    def test_require_member_call(self):
        rule = build_template("lodash", ["_.template"])
        source = 'const _ = require("lodash");\nfunction f() {\n  _.template("x");\n}\n'
        self.assertEqual(matches(rule, {"a.js": source}), [("a.js", 3)])

    def test_named_import(self):
        rule = build_template("lodash", ["template"])
        self.assertEqual(matches(rule, {"a.js": 'import {template} from "lodash";\ntemplate("x");\n'}), [("a.js", 2)])

    def test_renamed_named_import(self):
        rule = build_template("lodash", ["t"])
        self.assertEqual(matches(rule, {"a.js": 'import {template as t} from "lodash";\nt("x");\n'}), [("a.js", 2)])

    def test_namespace_import(self):
        rule = build_template("lodash", ["_.template"])
        self.assertEqual(matches(rule, {"a.ts": 'import * as _ from "lodash";\n_.template("x");\n'}), [("a.ts", 2)])

    def test_destructured_require(self):
        rule = build_template("lodash", ["template"])
        self.assertEqual(matches(rule, {"a.js": 'const {template} = require("lodash");\ntemplate("x");\n'}), [("a.js", 2)])

    def test_scoped_package(self):
        rule = build_template("@scope/pkg", ["pkg.run"])
        self.assertEqual(matches(rule, {"a.js": 'import pkg from "@scope/pkg";\npkg.run();\n'}), [("a.js", 2)])

    def test_several_callees_in_one_rule(self):
        rule = build_template("lodash", ["_.template", "_.merge"])
        source = 'import _ from "lodash";\n_.template("x");\n_.merge({}, {});\n_.chunk([], 2);\n'
        self.assertEqual(matches(rule, {"a.js": source}), [("a.js", 2), ("a.js", 3)])

    def test_ignores_local_function_without_import(self):
        rule = build_template("request", ["request"])
        self.assertEqual(matches(rule, {"a.js": "function request() {}\nrequest(u);\n"}), [])

    def test_ignores_same_name_from_another_package(self):
        rule = build_template("request", ["request"])
        self.assertEqual(matches(rule, {"a.js": 'import request from "other";\nrequest(u);\n'}), [])

    def test_ignores_other_member_of_the_package(self):
        rule = build_template("lodash", ["_.template"])
        self.assertEqual(matches(rule, {"a.js": 'import _ from "lodash";\n_.chunk([], 2);\n'}), [])

    def test_unsupported_callees_are_skipped_and_none_left_raises(self):
        self.assertIn("lodash", build_template("lodash", ["_.template", "(a || b)"]))
        with self.assertRaises(ValueError):
            build_template("lodash", ["(a || b)", None])

    def test_safe_example_has_no_match(self):
        cases = [("request", ["request"]), ("lodash", ["_.template"]), ("lodash", ["template"]),
                 ("lodash", ["_.template", "_.merge"]), ("@scope/pkg", ["pkg.run.deep"])]
        for package, callees in cases:
            with self.subTest(package=package, callees=callees):
                self.assertEqual(matches(build_template(package, callees), {"safe.js": safe_example(package, callees)}), [])

    def test_safe_example_uses_the_entry_names_without_the_package(self):
        source = safe_example("request", ["request"])
        self.assertIn("function request", source)
        self.assertIn("request(", source)


@needs_semgrep
class CheckRuleTest(unittest.TestCase):
    def check(self, rule, entry_calls=(LODASH_CALL,)):
        return check_rule(rule, LODASH, Path("dist"), list(entry_calls), "lodash", ["_.template"])

    def test_valid_rule_passes_all_checks(self):
        result = self.check(build_template("lodash", ["_.template"]))
        self.assertEqual(result, {"valid": True, "jelly": "passed", "safeExample": "passed", "reason": None})

    def test_entry_calls_without_a_callee_are_not_required(self):
        calls = [LODASH_CALL, {"file": "dist/index.js", "line": 1, "callee": None}]
        self.assertEqual(self.check(build_template("lodash", ["_.template"]), calls)["jelly"], "passed")

    def test_missed_entry_call_fails_jelly(self):
        calls = [LODASH_CALL, {"file": "dist/index.js", "line": 99, "callee": "_.template"}]
        result = self.check(build_template("lodash", ["_.template"]), calls)
        self.assertEqual((result["valid"], result["jelly"], result["safeExample"]), (True, "failed", "passed"))
        self.assertIn("dist/index.js:99", result["reason"])

    def test_rule_matching_the_safe_example_fails(self):
        rule = json.dumps({"rules": [{"id": "all", "languages": ["javascript"], "message": "m",
                                      "severity": "WARNING", "pattern": "$X(...)"}]})
        result = self.check(rule)
        self.assertEqual((result["valid"], result["jelly"], result["safeExample"]), (True, "passed", "failed"))
        self.assertIn("safe example", result["reason"])

    def test_invalid_rule_fails_valid(self):
        result = self.check("rules: [not a rule")
        self.assertEqual((result["valid"], result["jelly"], result["safeExample"]), (False, "failed", "failed"))
        self.assertTrue(result["reason"])


class SemgrepMissingTest(unittest.TestCase):
    def test_missing_semgrep_raises_a_clear_error(self):
        with patch("vf_extract.rule.subprocess.run", side_effect=FileNotFoundError("semgrep")):
            with self.assertRaisesRegex(SemgrepNotFound, "Install semgrep"):
                semgrep_matches(Path("rule.yml"), Path("."))
            with self.assertRaises(SemgrepNotFound):
                check_rule("{}", LODASH, Path("dist"), [LODASH_CALL], "lodash", ["_.template"])
        self.assertTrue(issubclass(SemgrepNotFound, SemgrepError))


if __name__ == "__main__":
    unittest.main()
