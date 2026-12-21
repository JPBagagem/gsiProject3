import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vf_extract.check import check_findings, cli
from vf_extract.llm import run_llm

from vf_extract.rule import SemgrepError, SemgrepNotFound, build_template, check_rule, make_rule, rule_command, rule_groups, safe_example, semgrep_matches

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

    def test_new_expression(self):
        rule = build_template("p", ["Foo"])
        self.assertEqual(matches(rule, {"a.js": 'import Foo from "p";\nnew Foo(1);\n'}), [("a.js", 2)])

    def test_compiled_commonjs_interop_and_sequence_callee(self):
        rule = build_template("request", ["(0, request_1.default)"])
        source = 'const request_1 = __importDefault(require("request"));\n(0, request_1.default)(url, cb);\n'
        self.assertEqual(matches(rule, {"a.js": source}), [("a.js", 2)])
        babel = 'var _request = _interopRequireDefault(require("request"));\n(0, _request.default)(url);\n'
        self.assertEqual(matches(build_template("request", ["(0, _request.default)"]), {"b.js": babel}), [("b.js", 2)])

    def test_sequence_callee_does_not_match_another_package(self):
        rule = build_template("request", ["(0, request_1.default)"])
        source = 'const request_1 = __importDefault(require("other"));\n(0, request_1.default)(url);\n'
        self.assertEqual(matches(rule, {"a.js": source}), [])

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

    def test_file_over_one_megabyte_is_scanned(self):
        rule = build_template("lodash", ["_.template"])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "bundle.js").write_text('import _ from "lodash";\n_.template("x");\n/*' + " " * 1_300_000 + "*/\n")
            (root / "rule.yml").write_text(rule)
            self.assertEqual(semgrep_matches(root / "rule.yml", root), [("bundle.js", 2)])

    def test_entry_call_in_a_file_outside_a_file_entry_is_checked(self):
        rule = build_template("lodash", ["_.template"])
        with tempfile.TemporaryDirectory() as directory:
            app = Path(directory)
            (app / "dist").mkdir()
            (app / "dist/index.js").write_text('import "./lib.js";\n')
            (app / "dist/lib.js").write_text('import _ from "lodash";\n_.template("x");\n')
            call = {"file": "dist/lib.js", "line": 2, "callee": "_.template"}
            result = check_rule(rule, app, Path("dist/index.js"), [call], "lodash", ["_.template"])
        self.assertEqual((result["jelly"], result["safeExample"]), ("passed", "passed"))

    def test_semgrep_failure_on_the_safe_example_fails_that_check_only(self):
        rule = build_template("lodash", ["_.template"])
        ok = [("dist/index.js", 2)]
        with patch("vf_extract.rule.scan", side_effect=[ok, SemgrepError("timed out")]):
            result = check_rule(rule, LODASH, Path("dist"), [LODASH_CALL], "lodash", ["_.template"])
        self.assertEqual((result["valid"], result["jelly"], result["safeExample"]), (True, "passed", "failed"))
        self.assertIn("timed out", result["reason"])


class SemgrepMissingTest(unittest.TestCase):
    def test_missing_semgrep_raises_a_clear_error(self):
        with patch("vf_extract.rule.subprocess.run", side_effect=FileNotFoundError("semgrep")):
            with self.assertRaisesRegex(SemgrepNotFound, "Install semgrep"):
                semgrep_matches(Path("rule.yml"), Path("."))
            with self.assertRaises(SemgrepNotFound):
                check_rule("{}", LODASH, Path("dist"), [LODASH_CALL], "lodash", ["_.template"])
        self.assertTrue(issubclass(SemgrepNotFound, SemgrepError))


PASSED = {"valid": True, "jelly": "passed", "safeExample": "passed", "reason": None}
MISSED = {"valid": True, "jelly": "failed", "safeExample": "passed",
          "reason": "The rule misses the entry calls dist/index.js:2"}


class MakeRuleTest(unittest.TestCase):
    def make(self, checks, answers=(), callees=("_.template",)):
        """Run make_rule with a fake check_rule and a fake LLM. Returns the result, the prompts and the rules checked."""
        prompts, rules = [], []
        replies = iter(answers)

        def ask(prompt):
            prompts.append(prompt)
            reply = next(replies)
            if isinstance(reply, Exception):
                raise reply
            return reply

        sequence = iter(checks)

        def check(rule_text, *args):
            rules.append(rule_text)
            return next(sequence)

        with patch("vf_extract.rule.check_rule", side_effect=check):
            result = make_rule("lodash", ["CVE-2099-0001"], list(callees), LODASH, Path("dist"), [LODASH_CALL], ask)
        return result, prompts, rules

    def test_template_passes_first_try(self):
        result, prompts, rules = self.make([PASSED])
        self.assertEqual((result["attempts"], result["source"], result["status"]), (1, "template", "validated"))
        self.assertEqual(result["rule"], build_template("lodash", ["_.template"]))
        self.assertEqual((prompts, result["checks"], result["reason"]), ([], PASSED, None))

    def test_llm_repairs_on_second_attempt(self):
        result, prompts, rules = self.make([MISSED, PASSED], ["rules: repaired\n"])
        self.assertEqual((result["attempts"], result["source"], result["status"]), (2, "llm", "validated"))
        self.assertEqual(result["rule"], "rules: repaired\n")
        self.assertEqual(len(prompts), 1)
        for expected in ("lodash", "CVE-2099-0001", "_.template", MISSED["reason"], rules[0]):
            self.assertIn(expected, prompts[0])

    def test_fenced_answer_is_unwrapped(self):
        result, _, rules = self.make([MISSED, PASSED], ["```yaml\nrules: repaired\n```\n"])
        self.assertEqual(rules[1], "rules: repaired\n")

    def test_three_failures_end_failed(self):
        result, prompts, _ = self.make([MISSED] * 3, ["bad one", "bad two"])
        self.assertEqual((result["attempts"], result["status"], result["source"]), (3, "failed", "llm"))
        self.assertEqual((len(prompts), result["rule"], result["reason"]), (2, "bad two", MISSED["reason"]))

    def test_llm_error_counts_as_a_failed_attempt(self):
        errors = [ValueError("no command"), subprocess.TimeoutExpired("llm", 120)]
        result, _, _ = self.make([MISSED], errors)
        self.assertEqual((result["attempts"], result["status"]), (3, "failed"))
        self.assertIn("timed out", result["reason"])

    def test_final_reason_keeps_why_the_template_failed(self):
        result, _, _ = self.make([MISSED], [ValueError("set VF_EXTRACT_LLM_COMMAND to repair a Semgrep rule")] * 2)
        self.assertIn(MISSED["reason"], result["reason"])
        self.assertIn("set VF_EXTRACT_LLM_COMMAND", result["reason"])

    def test_no_usable_callee_goes_straight_to_the_llm(self):
        result, prompts, _ = self.make([PASSED], ["rules: from llm\n"], callees=(None,))
        self.assertEqual((result["attempts"], result["source"], result["status"]), (2, "llm", "validated"))
        self.assertIn("no entry call that a template rule can match", prompts[0])


class RunLlmTest(unittest.TestCase):
    def test_uses_the_command_and_model_from_the_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "echo.py"
            script.write_text("import sys\nprint(sys.argv[1:], sys.stdin.read())\n")
            env = {"VF_EXTRACT_LLM_COMMAND": f"{sys.executable} {script}", "VF_EXTRACT_LLM_MODEL": "m 1"}
            with patch.dict(os.environ, env):
                self.assertEqual(run_llm("hello").strip(), "['-m', 'm 1'] hello")

    def test_needs_a_command(self):
        with patch.dict(os.environ, {"VF_EXTRACT_LLM_COMMAND": "", "VF_EXTRACT_LLM_MODEL": ""}):
            with self.assertRaisesRegex(ValueError, "VF_EXTRACT_LLM_COMMAND"):
                run_llm("hello")


def decision(action, cves, package="pkg", version="1.0.0"):
    return {"package": package, "installedVersion": version, "targetVersion": None, "cves": cves,
            "status": "reachable", "action": action, "reason": "no-fixed-version"}


def reach(cve, status, calls, package="pkg", version="1.0.0"):
    return {"id": cve, "package": package, "installedVersion": version, "status": status, "entryCalls": calls}


CALL = {"file": "dist/index.js", "line": 4, "callee": "request"}
VALIDATED = {"rule": '{"rules": []}\n', "source": "template", "attempts": 1, "checks": PASSED,
             "status": "validated", "reason": None}


class RuleCommandTest(unittest.TestCase):
    def test_groups_only_mitigate_and_reachable_cves(self):
        other = {"file": "dist/other.js", "line": 9, "callee": "other"}
        decisions = [decision("mitigate", ["A", "B"]), decision("upgrade", ["C"], package="up")]
        reachability = [reach("A", "reachable", [CALL, {"file": "dist/index.js", "line": 1, "callee": None}]),
                        reach("B", "inconclusive", [other]), reach("C", "reachable", [other], package="up")]
        group, = rule_groups(decisions, reachability)
        self.assertEqual((group["package"], group["installedVersion"], group["cves"]), ("pkg", "1.0.0", ["A"]))
        self.assertEqual(group["callees"], ["request"])
        self.assertIn(CALL, group["entryCalls"])
        self.assertNotIn(other, group["entryCalls"])

    def test_no_entry_call_fails_without_the_llm_or_a_file(self):
        decisions = [decision("mitigate", ["A"])]
        reachability = [reach("A", "reachable", [{"file": "dist/index.js", "line": 1, "callee": None}])]
        with tempfile.TemporaryDirectory() as out, patch("vf_extract.rule.make_rule", side_effect=AssertionError):
            results, ok = rule_command(LODASH, decisions, reachability, Path("dist"), Path(out) / "rules")
            self.assertFalse((Path(out) / "rules").exists())
        result, = results
        self.assertFalse(ok)
        self.assertEqual((result["status"], result["reason"], result["rule"], result["cves"]),
                         ("failed", "no entry call", None, ["A"]))

    def test_validated_rule_is_written_and_a_failed_one_is_not(self):
        decisions = [decision("mitigate", ["A"]), decision("mitigate", ["B"], package="@scope/pkg")]
        reachability = [reach("A", "reachable", [CALL]), reach("B", "reachable", [CALL], package="@scope/pkg")]
        answers = iter([VALIDATED, {**VALIDATED, "status": "failed", "reason": "no luck"}])
        with tempfile.TemporaryDirectory() as out, patch("vf_extract.rule.make_rule", side_effect=lambda *a, **k: next(answers)):
            results, ok = rule_command(LODASH, decisions, reachability, Path("dist"), Path(out) / "rules")
            self.assertEqual(sorted(p.name for p in (Path(out) / "rules").iterdir()), ["pkg-1.0.0.yml"])
            self.assertEqual((Path(out) / "rules/pkg-1.0.0.yml").read_text(), VALIDATED["rule"])
        self.assertFalse(ok)
        self.assertEqual([r["status"] for r in results], ["validated", "failed"])
        self.assertTrue(results[0]["rule"].endswith("pkg-1.0.0.yml"))
        self.assertIsNone(results[1]["rule"])

    def test_failed_group_removes_its_stale_rule_file(self):
        decisions = [decision("mitigate", ["A"])]
        reachability = [reach("A", "reachable", [CALL])]
        with tempfile.TemporaryDirectory() as out:
            rules = Path(out) / "rules"
            rules.mkdir()
            (rules / "pkg-1.0.0.yml").write_text("old rule")
            (rules / "keep.yml").write_text("not ours")
            failed = {**VALIDATED, "status": "failed", "reason": "no luck"}
            with patch("vf_extract.rule.make_rule", return_value=failed):
                rule_command(LODASH, decisions, reachability, Path("dist"), rules)
            self.assertEqual(sorted(p.name for p in rules.iterdir()), ["keep.yml"])

    def test_scoped_package_file_name_has_no_separator(self):
        decisions = [decision("mitigate", ["A"], package="@scope/pkg")]
        reachability = [reach("A", "reachable", [CALL], package="@scope/pkg")]
        with tempfile.TemporaryDirectory() as out, patch("vf_extract.rule.make_rule", return_value=VALIDATED):
            results, ok = rule_command(LODASH, decisions, reachability, Path("dist"), Path(out) / "rules")
            self.assertEqual([p.name for p in (Path(out) / "rules").iterdir()], ["_scope_pkg-1.0.0.yml"])
        self.assertTrue(ok)

    def run_cli(self, make_rule_effect):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "decisions.json").write_text(json.dumps([decision("mitigate", ["A"])]))
            (root / "reachability.json").write_text(json.dumps([reach("A", "reachable", [CALL])]))
            argv = ["ctpr", "rule", str(LODASH), "--decisions", str(root / "decisions.json"),
                    "--reachability", str(root / "reachability.json"), "--rules-out", str(root / "rules")]
            out, err = io.StringIO(), io.StringIO()
            with patch("sys.argv", argv), patch("vf_extract.rule.make_rule", **make_rule_effect), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli()
        return code, out.getvalue(), err.getvalue()

    def test_cli_prints_the_results_and_exits_0_when_all_validated(self):
        code, out, err = self.run_cli({"return_value": VALIDATED})
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)[0]["status"], "validated")

    def test_cli_exits_1_when_a_group_failed(self):
        code, out, err = self.run_cli({"return_value": {**VALIDATED, "status": "failed", "reason": "no luck"}})
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)[0]["reason"], "no luck")

    def test_cli_reports_missing_semgrep_in_one_line(self):
        code, out, err = self.run_cli({"side_effect": SemgrepNotFound("Install semgrep to run ctpr rule")})
        self.assertEqual(code, 1)
        self.assertEqual(err.strip(), "ctpr rule failed: Install semgrep to run ctpr rule")


@needs_semgrep
class EndToEndTest(unittest.TestCase):
    def test_request_no_fix_rule_hits_the_app_call_and_misses_the_safe_example(self):
        app = ROOT / "eval/apps/request-no-fix"
        if not (app / "dist").exists():
            self.skipTest("build eval/apps/request-no-fix first")
        findings = json.loads((ROOT / "eval/functions.json").read_text(encoding="utf-8"))["request-no-fix"]
        result = next(r for r in check_findings(app, findings, Path("dist")) if r["id"] == "CVE-2023-28155")
        # The vulnerable function is inside request, so the entry call is the app's call into the package.
        self.assertEqual([c for c in result["entryCalls"] if c["callee"]],
                         [{"file": "dist/index.js", "line": 4, "callee": "request"}])

        def no_llm(prompt):
            raise AssertionError("the template rule should pass without the LLM")

        made = make_rule("request", ["CVE-2023-28155"], ["request"], app, Path("dist"), result["entryCalls"], no_llm)
        self.assertEqual((made["status"], made["source"], made["attempts"]), ("validated", "template", 1))
        self.assertEqual(made["checks"], PASSED)


if __name__ == "__main__":
    unittest.main()
