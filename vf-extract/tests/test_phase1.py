import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from io import BytesIO, StringIO
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

from vf_extract.helpers.changed_fns import fingerprint, function_nodes
from vf_extract.pipeline.s03_check import check_findings
from vf_extract.pipeline.s02_extract import extract, parse_names, read_url
from vf_extract.pipeline.s01_scan import add_installations, normalize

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
                f"           'FixedVersion': '4.17.21', 'CweIDs': ['CWE-94'], 'References': [{COMMIT!r}]}}\n"
                "print(json.dumps({'SchemaVersion': 2, 'Results': [{'Vulnerabilities': [finding]}]}))\n"
            )
            trivy.chmod(0o755)
            env = {**os.environ, "PATH": f'{directory}:{os.environ["PATH"]}'}
            for name in ("lodash-reachable", "lodash-unreachable"):
                with self.subTest(app=name):
                    output = subprocess.check_output(
                        [sys.executable, "-m", "vf_extract.pipeline.s01_scan", ROOT / "eval/apps" / name],
                        env=env,
                    )
                    self.assertEqual(json.loads(output), [{
                        "id": "CVE-2021-23337",
                        "package": "lodash",
                        "installedVersion": "4.17.20",
                        "fixedVersions": ["4.17.21"],
                        "description": "",
                        "patchLinks": [COMMIT],
                        "cweIds": ["CWE-94"],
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
        self.assertEqual(cve["cweIds"], [])
        cve, = normalize({**report, "Results": [{"Vulnerabilities": [
            {**item, "CweIDs": ["CWE-94"]}, {**item, "CweIDs": ["CWE-94", "CWE-506"]},
        ]}]})
        self.assertEqual(cve["cweIds"], ["CWE-94", "CWE-506"])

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
        with patch("vf_extract.pipeline.s02_extract.read_url", side_effect=[json.dumps(commit), source, fixed]) as read, \
                patch("vf_extract.pipeline.s02_extract.release_files", return_value={"lodash.js": source}) as release:
            report = extract({**cve, "patchLinks": [COMMIT]}, verify=True)
        release.assert_called_once_with(Path.cwd(), "lodash", "4.17.20")
        self.assertIn("1" * 40, read.call_args.args[0])
        (_, _, before), = [item for item in function_nodes(source) if item[0] == "template"]
        (_, _, after), = [item for item in function_nodes(fixed) if item[0] == "template"]
        self.assertEqual(report["functions"], [
            {"name": "template", "file": "lodash.js", "startLine": 1, "endLine": 3,
             "commit": COMMIT, "preFix": fingerprint(before), "postFix": [fingerprint(after)]}
        ])
        # Without the flag, the functions have no hashes.
        with patch("vf_extract.pipeline.s02_extract.read_url", side_effect=[json.dumps(commit), source, fixed]), \
                patch("vf_extract.pipeline.s02_extract.release_files", return_value={"lodash.js": source}):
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

    def test_no_patch_link_and_no_llm_is_inconclusive(self):
        cve = {"id": "CVE-2099-0001", "package": "lodash", "installedVersion": "4.17.20",
               "description": "The template function is affected."}
        with patch.dict(os.environ, {"VF_EXTRACT_LLM_COMMAND": "", "VF_EXTRACT_LLM_MODEL": ""}):
            report = extract(cve)
        self.assertEqual((report["source"], report["functions"]), (None, []))
        self.assertIn("VF_EXTRACT_LLM_COMMAND", report["error"])
        result, = check_findings(ROOT / "eval/apps/lodash-reachable", [report], Path("dist"))
        self.assertEqual((result["status"], result["reason"]), ("inconclusive", report["error"]))
        # A configured LLM that fails is still an error.
        with patch.dict(os.environ, {"VF_EXTRACT_LLM_COMMAND": "false", "VF_EXTRACT_LLM_MODEL": ""}):
            with self.assertRaises(subprocess.CalledProcessError):
                extract(cve)

    def test_commits_are_cached_and_the_token_goes_only_to_the_api(self):
        api = "https://api.github.com/repos/lodash/lodash"
        raw = "https://raw.githubusercontent.com/lodash/lodash"
        sha = "1" * 40
        requests = []

        def answer(request, timeout):
            requests.append(request)
            return BytesIO(f"body {len(requests)}".encode())

        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(os.environ, {"XDG_CACHE_HOME": directory, "GH_TOKEN": "secret"}), \
                patch("vf_extract.pipeline.s02_extract.urlopen", side_effect=answer):
            for url in (f"{api}/commits/{sha}", f"{raw}/{sha}/lodash.js"):
                self.assertEqual(read_url(url), read_url(url))
            self.assertEqual(len(requests), 2)
            # A short SHA, a branch and a tag can point to something else later.
            for url in (f"{api}/commits/1111111", f"{raw}/main/lodash.js", f"{api}/releases/tags/v1"):
                self.assertNotEqual(read_url(url), read_url(url))
            for request in requests:
                expected = "Bearer secret" if request.host == "api.github.com" else None
                self.assertEqual(request.get_header("Authorization"), expected)
                # urllib copies ordinary headers to the target of a redirect.
                self.assertNotIn("Authorization", request.headers)
            with patch.dict(os.environ, {"GH_TOKEN": ""}):
                read_url(f"{api}/commits/2222222")
            self.assertIsNone(requests[-1].get_header("Authorization"))
            # An error is not cached.
            with patch("vf_extract.pipeline.s02_extract.urlopen", side_effect=HTTPError("u", 403, "rate limit exceeded", {}, None)):
                with self.assertRaises(HTTPError):
                    read_url(f"{api}/commits/{'2' * 40}")
            self.assertTrue(read_url(f"{api}/commits/{'2' * 40}"))
        # A cache that cannot be written does not stop the extraction.
        with patch.dict(os.environ, {"XDG_CACHE_HOME": "/dev/null"}), \
                patch("vf_extract.pipeline.s02_extract.urlopen", side_effect=answer):
            self.assertTrue(read_url(f"{api}/commits/{sha}"))

    def test_changes_outside_named_functions_are_incomplete(self):
        cve = {"id": "CVE-2099-0001", "package": "pkg", "installedVersion": "1.0.0", "patchLinks": [COMMIT]}

        def run(files, sources, published=None):
            commit = {"parents": [{"sha": "2" * 40}], "files": files}
            with patch("vf_extract.pipeline.s02_extract.read_url", side_effect=[json.dumps(commit), *sources]), \
                    patch("vf_extract.pipeline.s02_extract.release_files", return_value=published), redirect_stderr(StringIO()):
                return extract(cve)

        def apply(source, diff):
            # Rebuild the fixed file from the old one and a diff that lists every changed hunk.
            old, new, line = source.decode().splitlines(keepends=True), [], 0
            for row in diff.splitlines():
                if row.startswith("@@"):
                    start = int(row.split()[1].split(",")[0][1:])
                    new += old[line:start - 1]
                    line = start - 1
                elif row.startswith("+"):
                    new.append(row[1:] + "\n")
                elif row.startswith("-"):
                    line += 1
                elif row.startswith(" "):
                    new.append(old[line])
                    line += 1
            return "".join(new + old[line:]).encode()

        # The lodash fix for CVE-2021-23337 also adds constants and a test, which run no vulnerable code.
        commit = json.loads((Path(__file__).parent / "fixtures/lodash-3469357.json").read_text(encoding="utf-8"))
        package = ROOT / "eval/apps/lodash-reachable/node_modules/lodash"
        source = (package / "lodash.js").read_bytes()
        release = {path.relative_to(package).as_posix(): b"" for path in package.rglob("*.js")}
        report = run(commit["files"], [source, apply(source, commit["files"][0]["patch"])], release)
        self.assertEqual([function["name"] for function in report["functions"]], ["template"])
        self.assertEqual(report["incomplete"], [])

        old = b"var A = 'a';\nfunction f() {\nold();\n}\n"
        cases = {
            "top-level call": ("@@ -4,0 +5 @@\n+f();", old + b"f();\n", ["lib.js: changes code outside a named function"]),
            "removed top-level code": ("@@ -1 +0,0 @@\n-var A = 'a';", old[13:], []),
            "changed constant": ("@@ -1 +1 @@\n-var A = 'a';\n+var A = `b`;", old.replace(b"'a'", b"`b`"), []),
            "computed value": ("@@ -1 +1 @@\n-var A = 'a';\n+var A = g();", old.replace(b"'a'", b"g()"),
                               ["lib.js: changes code outside a named function"]),
            "comment": ("@@ -4,0 +5 @@\n+// note", old + b"// note\n", []),
            "alias and export": ("@@ -4,0 +5,2 @@\n+var join = Array.prototype.join;\n+module.exports = {f: f, join};",
                                 old + b"var join = Array.prototype.join;\nmodule.exports = {f: f, join};\n", []),
            "exported call": ("@@ -4,0 +5 @@\n+module.exports = f();", old + b"module.exports = f();\n",
                              ["lib.js: changes code outside a named function"]),
        }
        for name, (diff, fixed, incomplete) in cases.items():
            with self.subTest(case=name):
                files = [{"filename": "lib.js", "status": "modified", "changes": 1, "patch": diff}]
                self.assertEqual(run(files, [old, fixed], {"lib.js": b""})["incomplete"], incomplete)
        files = [
            {"filename": "lib/new.js", "status": "added", "changes": 1, "patch": "@@ -0,0 +1 @@\n+run();"},
            {"filename": "package.json", "status": "modified", "changes": 1, "patch": "@@ -1 +1 @@\n-{}\n+{}"},
            {"filename": "test/new.js", "status": "added", "changes": 1, "patch": "@@ -0,0 +1 @@\n+run();"},
            {"filename": "lib.test.js", "status": "modified", "changes": 1, "patch": "@@ -1 +1 @@\n-a();\n+b();"},
            {"filename": "test.js", "status": "modified", "changes": 1, "patch": "@@ -1 +1 @@\n-a();\n+b();"},
        ]
        manifest = {"version": "1.0.0", "scripts": {"test": "a"}, "dependencies": {"x": "1"}}
        for changed, incomplete in (
            ({"version": "1.0.1", "scripts": {"test": "b"}}, []),
            ({"dependencies": {"x": "2"}}, ["package.json: changes dependencies, entry points or install scripts"]),
            ({"scripts": {"test": "a", "postinstall": "node x"}},
             ["package.json: changes dependencies, entry points or install scripts"]),
        ):
            with self.subTest(manifest=changed):
                sources = [json.dumps(manifest).encode(), json.dumps({**manifest, **changed}).encode()]
                self.assertEqual(run(files, sources)["incomplete"], ["lib/new.js: adds a JavaScript file", *incomplete])
        # The LLM fallback has no diff to check, so it does not report the field.
        with patch("vf_extract.pipeline.s02_extract.ask_llm", return_value="[]"):
            self.assertNotIn("incomplete", extract({**cve, "patchLinks": [], "description": "x"}))

    def test_the_published_package_tells_which_files_are_installed(self):
        cve = {"id": "CVE-2099-0001", "package": "pkg", "installedVersion": "1.0.0", "patchLinks": [COMMIT]}
        old = b"var A = 'a';\nfunction f() {\nold();\n}\n"
        constant = "@@ -1 +0,0 @@\n-var A = 'a';"
        files = [
            # Not published and not named like a test: perhaps built into another file.
            {"filename": "qa/check.js", "status": "modified", "changes": 1, "patch": constant},
            # Published, so the folder name does not make it a test.
            {"filename": "test/helper.js", "status": "modified", "changes": 1, "patch": "@@ -5 +4,0 @@\n-f();"},
            {"filename": "test/other.js", "status": "modified", "changes": 1, "patch": "@@ -5 +4,0 @@\n-f();"},
            # A monorepo publishes this file as lib.js.
            {"filename": "packages/pkg/lib.js", "status": "modified", "changes": 1, "patch": constant},
        ]
        commit = json.dumps({"parents": [{"sha": "2" * 40}], "files": files})
        for published, sources, incomplete, message in (
            ({"lib.js": b"", "test/helper.js": b""}, [old, old + b"f();\n", old], [
                "qa/check.js: is not in the published package, so it may be built into another file",
                "test/helper.js: changes code outside a named function",
            ], ""),
            # Without the release, only the names tell the tests apart.
            (None, [old, old], [], "Telling test files apart by their names only\n"),
        ):
            with self.subTest(published=published), \
                    patch("vf_extract.pipeline.s02_extract.read_url", side_effect=[commit, *sources]), \
                    patch("vf_extract.pipeline.s02_extract.release_files", return_value=published), \
                    redirect_stderr(StringIO()) as stderr:
                self.assertEqual(extract(cve)["incomplete"], incomplete)
            self.assertEqual(stderr.getvalue(), message)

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
