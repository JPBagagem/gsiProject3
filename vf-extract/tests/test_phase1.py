import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vf_extract.changed_fns import fingerprint, function_nodes
from vf_extract.extract import extract, parse_names
from vf_extract.scan import add_installations, normalize

ROOT = Path(__file__).resolve().parents[2]
COMMIT = "https://github.com/lodash/lodash/commit/" + "1" * 40


class PhaseOneTest(unittest.TestCase):
    def test_scan_both_app_lockfiles(self):
        # A Trivy stand-in reads the real lockfile in the scanner's working directory.
        with tempfile.TemporaryDirectory() as directory:
            trivy = Path(directory) / "trivy"
            trivy.write_text(
                f"#!{sys.executable}\n"
                "import json, sys\n"
                "from pathlib import Path\n"
                "assert sys.argv[1:] == ['fs', '--format', 'json', '.']\n"
                "lock = json.loads(Path('package-lock.json').read_text())\n"
                "finding = {'VulnerabilityID': 'CVE-2021-23337', 'PkgName': 'lodash',\n"
                "           'InstalledVersion': lock['packages']['node_modules/lodash']['version'],\n"
                f"           'FixedVersion': '4.17.21', 'References': [{COMMIT!r}]}}\n"
                "print(json.dumps({'SchemaVersion': 2, 'Results': [{'Vulnerabilities': [finding]}]}))\n"
            )
            trivy.chmod(0o755)
            env = {**os.environ, "PATH": f'{directory}:{os.environ["PATH"]}'}
            for name in ("lodash-reachable", "lodash-unreachable"):
                with self.subTest(app=name):
                    output = subprocess.check_output(
                        [sys.executable, "-m", "vf_extract.scan", ROOT / "eval/apps" / name],
                        env=env,
                    )
                    self.assertEqual(json.loads(output), [{
                        "id": "CVE-2021-23337",
                        "package": "lodash",
                        "installedVersion": "4.17.20",
                        "fixedVersions": ["4.17.21"],
                        "description": "",
                        "patchLinks": [COMMIT],
                        "installations": [
                            {"path": "node_modules/lodash", "direct": True, "via": ["lodash"]},
                        ],
                    }])

    def test_direct_and_transitive_installations(self):
        old = {"version": "4.17.20"}
        lock = {"packages": {
            "": {"dependencies": {"lodash": "4.17.20", "parent": "1.0.0", "other": "1.0.0"},
                 "devDependencies": {"renamed": "npm:lodash@4.17.20"}},
            "node_modules/lodash": old,
            "node_modules/renamed": {**old, "name": "lodash"},
            "node_modules/parent": {"version": "1.0.0", "dependencies": {"hoisted": "1.0.0"}},
            # npm can place a transitive package at the top level.
            "node_modules/hoisted": {"version": "1.0.0", "dependencies": {"lodash": "4.17.20"}},
            "node_modules/hoisted/node_modules/lodash": old,
            "node_modules/other": {"version": "1.0.0", "dependencies": {"lodash": "4.17.21"}},
            "node_modules/other/node_modules/lodash": {"version": "4.17.21"},
            "node_modules/workspace": {"resolved": "packages/workspace", "link": True},
            "packages/workspace": {"version": "1.0.0", "dependencies": {"lodash": "4.17.20"}},
            "packages/workspace/node_modules/lodash": old,
        }}
        cves = [{"package": "lodash", "installedVersion": "4.17.20"},
                {"package": "hoisted", "installedVersion": "1.0.0"}]
        add_installations(cves, lock)
        self.assertEqual(
            [(item["path"], item["direct"], item["via"]) for item in cves[0]["installations"]],
            [
                ("node_modules/hoisted/node_modules/lodash", False, ["parent", "hoisted", "lodash"]),
                ("node_modules/lodash", True, ["lodash"]),
                ("node_modules/renamed", True, ["renamed"]),
                ("packages/workspace/node_modules/lodash", True, ["lodash"]),
            ],
        )
        self.assertEqual(cves[1]["installations"], [
            {"path": "node_modules/hoisted", "direct": False, "via": ["parent", "hoisted"]},
        ])
        add_installations(cves, {})
        self.assertEqual(cves[0]["installations"], [])

    def test_missing_fix_and_duplicate_findings(self):
        item = {
            "VulnerabilityID": "CVE-2021-23337",
            "PkgName": "lodash",
            "InstalledVersion": "4.17.20",
            "Description": "The template function is affected.",
        }
        report = {"SchemaVersion": 2, "Results": [{"Vulnerabilities": [item, item]}]}
        cve, = normalize(report)
        self.assertEqual(cve["fixedVersions"], [])
        self.assertEqual(cve["patchLinks"], [])

    def test_findings_without_a_cve_id_are_kept(self):
        item = {"VulnerabilityID": "GHSA-5p4m-2wfm-xmqj", "PkgName": "js-yaml", "InstalledVersion": "4.1.0"}
        finding, = normalize({"SchemaVersion": 2, "Results": [{"Vulnerabilities": [item]}]})
        self.assertEqual(finding["id"], "GHSA-5p4m-2wfm-xmqj")

    def test_all_fixed_versions_are_kept(self):
        item = {"VulnerabilityID": "CVE-2099-0001", "PkgName": "pkg", "InstalledVersion": "2.0.0"}
        cve, = normalize({"SchemaVersion": 2, "Results": [
            {"Vulnerabilities": [{**item, "FixedVersion": "1.2.3, 2.0.1"}]},
            {"Vulnerabilities": [{**item, "FixedVersion": ">=2.0.1, >= 3.0.0"}]},
        ]})
        self.assertEqual(cve["fixedVersions"], ["1.2.3", "2.0.1", "3.0.0"])

    def test_commit_diff_and_llm(self):
        cve = {"id": "CVE-2021-23337", "package": "lodash", "installedVersion": "4.17.20"}
        commit = {
            "parents": [{"sha": "2" * 40}],
            "files": [{
                "filename": "lodash.js",
                "status": "modified",
                "patch": "@@ -2 +2 @@\n-oldCall();\n+newCall();",
            }],
        }
        source = b"function template() {\noldCall();\n}\nfunction chunk() {}\n"
        fixed = source.replace(b"oldCall", b"newCall")
        with patch("vf_extract.extract.read_url", side_effect=[json.dumps(commit), source, fixed]) as read:
            report = extract({**cve, "patchLinks": [COMMIT]}, verify=True)
        self.assertIn("1" * 40, read.call_args.args[0])
        (_, _, before), = [item for item in function_nodes(source) if item[0] == "template"]
        (_, _, after), = [item for item in function_nodes(fixed) if item[0] == "template"]
        self.assertEqual(report["functions"], [
            {"name": "template", "file": "lodash.js", "startLine": 1, "endLine": 3,
             "commit": COMMIT, "preFix": fingerprint(before), "postFix": [fingerprint(after)]}
        ])
        # Without the flag, the fixed version is not downloaded.
        with patch("vf_extract.extract.read_url", side_effect=[json.dumps(commit), source]):
            function, = extract({**cve, "patchLinks": [COMMIT]})["functions"]
        self.assertEqual(function.keys(), {"commit", "name", "file", "startLine", "endLine"})
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "model.py"
            script.write_text(
                'import sys\nassert sys.argv[1:] == ["-m", "test model"]\n'
                'assert "The template function" in sys.stdin.read()\n'
                'print(\'["template"]\')\n'
            )
            with patch.dict(os.environ, {
                "VF_EXTRACT_LLM_COMMAND": f"{sys.executable} {script}",
                "VF_EXTRACT_LLM_MODEL": "test model",
            }):
                report = extract({**cve, "description": "The template function is affected."})
        self.assertEqual(report["source"], "llm")
        self.assertEqual(report["functions"], [{"name": "template"}])

    def test_model_answers_are_read_as_declared_names(self):
        for answer, names in (
            ('["template"]', ["template"]),
            ("[]", []),
            ('```json\n["_.template", "template"]\n```\n', ["template"]),
            ('```\n[]\n```', []),
            ('["res.location()", "FormData#append", "sign(a, b.c)", "#priv"]', ["location", "append", "sign", "#priv"]),
        ):
            with self.subTest(answer=answer):
                self.assertEqual(parse_names(answer), names)
        for answer in ("", "The function is template.", '{"name": "template"}', "[1]", '[" "]', '["()"]'):
            with self.subTest(answer=answer), self.assertRaises(ValueError):
                parse_names(answer)

    def test_fingerprint_ignores_only_comments_and_formatting(self):
        def of(source):
            (_, _, node), = function_nodes(source)
            return fingerprint(node)

        code = of(b"function f(a) { return a + 'x y'; }")
        self.assertEqual(code, of(b"function f(a) {\n  // note\n  return a + /* b */ 'x y';\n}"))
        for other in (b"function f(a) { return a - 'x y'; }", b"function f(a) { return a + 'x  y'; }"):
            self.assertNotEqual(code, of(other))
        self.assertNotEqual(of(b"function f() { return `a b`; }"), of(b"function f() { return `a  b`; }"))
