import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from vf_extract.rule import build_template, safe_example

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


if __name__ == "__main__":
    unittest.main()
