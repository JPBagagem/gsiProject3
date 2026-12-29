import json
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from subprocess import CalledProcessError
from tempfile import TemporaryDirectory
from unittest.mock import patch

from vf_extract.helpers.changed_fns import function_nodes
from vf_extract.pipeline.s03_check import check_findings, installed_specs
from vf_extract.pipeline.s02_extract import extract
from vf_extract.helpers.release import release_diff

APPS = Path(__file__).resolve().parents[2] / "eval/apps"
VERSIONS = ["1.0.0", "1.0.1", "1.1.0", "2.0.0"]


class ReleaseTest(unittest.TestCase):
    def diff(self, before, fixed, fixes=("2.0.0", "1.1.0"), versions=VERSIONS):
        files = {"1.0.1": before, "1.1.0": fixed}
        with patch("vf_extract.helpers.release.releases", return_value=versions), \
                patch("vf_extract.helpers.release.release_files", side_effect=lambda _, package, version: files[version]):
            return release_diff(Path("."), "p", "1.0.0", list(fixes))

    def test_functions_are_named_by_what_they_are_assigned_to(self):
        for source, names in (
            (b"module.exports = function () {}", ["exports"]),
            (b"exports.verify = (a) => a", ["verify"]),
            (b"A.prototype.run = async function () {}", ["run"]),
            (b"x = {'a-b': function () {}, c: () => 1, d() {}}", ["a-b", "c", "d"]),
            (b"class A { f = () => 1 }", ["f"]),
            # The function's own name is enough, so it is not found twice.
            (b"exports.a = function b() {}", ["b"]),
            (b"list[0] = function () {}; call(function () {})", []),
        ):
            with self.subTest(source=source):
                self.assertEqual(sorted(name for name, *_ in function_nodes(source)), names)

    def test_the_last_vulnerable_release_is_compared_with_the_first_fixed_one(self):
        old = b"exports.f = function () {\n  return 1\n}\nfunction g() {\n  return 2\n}\n"
        manifest = {"version": "1.0.1", "dependencies": {"x": "1"}}
        before = {"a.js": old, "same.js": b"run()", "README.md": b"a", "package.json": json.dumps(manifest).encode()}
        fixed = {**before, "a.js": old.replace(b"return 1", b"return 3"), "README.md": b"b", "new.js": b"run()",
                 "package.json": json.dumps({**manifest, "version": "1.1.0"}).encode()}
        self.assertEqual(self.diff(before, fixed), {
            "before": "1.0.1", "fixed": "1.1.0", "functions": [{"name": "f", "file": "a.js", "assigned": True}],
            "incomplete": [],
        })
        for name, change, note in (
            ("top-level code", {"a.js": fixed["a.js"] + b"g()\n"}, "a.js: changes code outside a named function"),
            ("dependency", {"package.json": b'{"dependencies": {"x": "2"}}'},
             "package.json: changes dependencies, entry points or install scripts"),
            ("data", {"data.json": b"2"}, "data.json: is not JavaScript"),
            ("long file", {"long.js": b"\n" * 30_001}, "long.js: is too long to compare"),
        ):
            with self.subTest(change=name):
                result = self.diff({**before, "data.json": b"1", "long.js": b""},
                                   {**fixed, "data.json": b"1", "long.js": b"", **change})
                self.assertEqual(result["incomplete"], [note])
        # A removed file changes all its functions.
        removed = self.diff(before, {name: body for name, body in fixed.items() if name != "a.js"})
        self.assertEqual([function["name"] for function in removed["functions"]], ["f", "g"])

    def test_no_release_to_compare(self):
        self.assertIsNone(self.diff({}, {}, fixes=["1.0.0", "3.0.0"]))
        self.assertIsNone(self.diff(None, {}))
        with patch("vf_extract.helpers.release.releases", side_effect=CalledProcessError(1, "npm")), \
                redirect_stderr(StringIO()) as stderr:
            self.assertIsNone(release_diff(Path("."), "p", "1.0.0", ["1.1.0"]))
        self.assertIn("Cannot compare the releases of p", stderr.getvalue())

    def test_the_release_is_compared_only_when_the_commit_does_not_cover_the_fix(self):
        cve = {"id": "CVE-1", "package": "p", "installedVersion": "1.0.0", "fixedVersions": ["1.1.0"]}
        found = {"functions": [{"name": "f", "file": "a.js"}], "incomplete": []}
        release = {**found, "before": "1.0.1", "fixed": "1.1.0"}
        for name, change, compared in (
            ("complete", {}, False),
            ("other code", {"incomplete": ["x"]}, True),
            ("nothing found", {"functions": []}, True),
            ("not installed", {"functions": [{"name": "f", "file": "src/a.js"}]}, True),
            ("named by a model", {"functions": [{"name": "f"}]}, True),
        ):
            with self.subTest(case=name), \
                    patch("vf_extract.pipeline.s02_extract.extract_functions", return_value={**found, **change}), \
                    patch("vf_extract.pipeline.s02_extract.release_files", return_value={"a.js": b"function f() {}"}), \
                    patch("vf_extract.pipeline.s02_extract.release_diff", return_value=release):
                self.assertEqual(extract(cve).get("release"), release if compared else None)
        # A comparison that cannot rule the CVE out is left out.
        for change in ({"incomplete": ["x"]}, {"functions": []}, {"functions": [{"name": "g", "file": "a.js"}]}):
            with self.subTest(release=change), \
                    patch("vf_extract.pipeline.s02_extract.extract_functions", return_value={**found, "functions": []}), \
                    patch("vf_extract.pipeline.s02_extract.release_files", return_value={"a.js": b"function f() {}"}), \
                    patch("vf_extract.pipeline.s02_extract.release_diff", return_value={**release, **change}):
                self.assertNotIn("release", extract(cve))

    def test_a_declared_and_an_assigned_name_are_kept_apart(self):
        with TemporaryDirectory() as directory:
            app = Path(directory).resolve()
            root = app / "node_modules/p"
            root.mkdir(parents=True)
            (root / "package.json").write_text('{"name": "p", "version": "1.0.0"}')
            (root / "a.js").write_text("function f() {}\nx.f = function () {}\nx.g = function () {}\ny.g = function () {}\n")
            for candidate, line in (
                ({"name": "f", "file": "a.js"}, 1),
                ({"name": "f", "file": "a.js", "assigned": True}, 2),
                ({"name": "f"}, 1),
                ({"name": "g", "file": "a.js"}, None),
                ({"name": "g", "file": "a.js", "assigned": True}, None),
            ):
                with self.subTest(candidate=candidate):
                    finding = {"package": "p", "installedVersion": "1.0.0", "functions": [candidate]}
                    specs, resolved, *_ = installed_specs(app, finding, [])
                    self.assertEqual([spec["loc"]["start"]["line"] for spec in specs], [line] if line else [])
                    self.assertEqual(resolved, line is not None)

    def test_the_release_can_only_rule_a_cve_out(self):
        base = {"package": "lodash", "installedVersion": "4.17.20",
                "functions": [], "incomplete": ["lodash.js: changes code outside a named function"]}
        release = {"before": "4.17.20", "fixed": "4.17.21", "incomplete": [],
                   "functions": [{"name": "template", "file": "lodash.js"}]}
        findings = [
            {**base, "id": "complete", "release": release},
            {**base, "id": "none"},
            {**base, "id": "incomplete", "release": {**release, "incomplete": ["package.json: x"]}},
            {**base, "id": "missing", "release": {**release, "functions": [*release["functions"], {"name": "no", "file": "x.js"}]}},
            {**base, "id": "malicious", "cweIds": ["CWE-506"], "release": release},
        ]
        for app, status in (("lodash-reachable", "inconclusive"), ("lodash-unreachable", "unreachable")):
            with self.subTest(app=app):
                first, *others = check_findings(APPS / app, findings, Path("dist"))
                self.assertEqual((first["id"], first["status"], first["reachable"]), ("complete", status, False))
                self.assertEqual(first.get("ruledOutBy"),
                                 {"before": "4.17.20", "fixed": "4.17.21"} if status == "unreachable" else None)
                self.assertEqual([(result["id"], result["status"]) for result in others],
                                 [(finding["id"], "inconclusive") for finding in findings[1:]])


if __name__ == "__main__":
    unittest.main()
