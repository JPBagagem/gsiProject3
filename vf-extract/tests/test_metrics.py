import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from vf_extract.pipeline.s05_compat import call_graph
from vf_extract.helpers.metrics import parse_functions, upgrade_metrics

APP = b"""const lib = require('lib');
lib.kept();
lib.gone();
lib.gone();
lib.moved();
"""
OLD = b"""exports.kept = function () { return helper(); };
exports.gone = () => 1;
function helper() { return 1; }
function unused() { return 1; }
[1].map(function () { return 2; });
"""
NEW = b"""// Only this comment and the spacing of kept changed.
exports.kept = function () {
  return helper();
};
function helper() { return 2; }
[1].map(function () { return 2; });
"""


class MetricsTest(unittest.TestCase):
    def measure(self, calls, edges):
        """Build Jelly's call graph by hand. Calls are (app line, file, function), edges are between functions."""
        with TemporaryDirectory() as directory:
            before, after = Path(directory, "before"), Path(directory, "after")
            copies = ["node_modules/lib", "node_modules/parent/node_modules/lib"]
            for root, sources in (
                (before / copies[0], {"index.js": OLD, "old.js": b"exports.moved = function () {};\n"
                                                                b"module.exports = function () {};\n"}),
                (before / copies[1], {"index.js": OLD}),
                (after / copies[0], {"index.js": NEW, "new.js": b"exports.moved = function () {};\n"
                                                              b"module.exports = function () {};\n"}),
            ):
                root.mkdir(parents=True)
                for name, source in sources.items():
                    (root / name).write_bytes(source)
            files = ["index.js", *(f"{copies[0]}/{name}" for name in ("index.js", "old.js")), f"{copies[1]}/index.js"]
            functions, keys = {"0": "0:1:1:6:1", "1": "1:1:1:6:1"}, {("lib", "whole module"): 1}
            for index, label in ((1, "lib"), (2, "old"), (3, "copy")):
                for position, (name, _) in parse_functions((before / files[index]).read_bytes()).items():
                    keys[label, name] = len(functions)
                    functions[str(len(functions))] = f"{index}:{position}"
            graph = {
                "files": files, "functions": functions,
                "calls": {str(line): f"0:{line}:1:{line}:9" for line, _, _ in calls},
                "call2fun": [[line, keys[file, name]] for line, file, name in calls],
                "fun2fun": [[0, 1], *([0, keys[file, name]] for _, file, name in calls),
                            *([keys[a], keys[b]] for a, b in edges)],
            }
            return upgrade_metrics(graph, before, copies, after, copies[0])

    def test_changed_and_missing_functions(self):
        metrics = self.measure(
            [(2, "lib", "exports.kept"), (3, "lib", "exports.gone"), (4, "lib", "exports.gone"),
             (5, "old", "exports.moved")],
            # The second copy has the same helper, which counts once.
            [(("lib", "exports.kept"), ("lib", "helper")), (("lib", "exports.kept"), ("copy", "helper"))],
        )
        self.assertEqual(metrics, {
            "calleeStability": 0.667,
            "developmentEffort": 2,
            # kept and moved are the same, gone is missing, and helper changed.
            "reachableBodyStability": 0.5,
            "callees": 3,
            "missingCallees": ["index.js:exports.gone"],
            "appCalls": 4,
            "reachableFunctions": 4,
            # The app files are not on disk here, so the callee text is unknown.
            "affectedCalls": [{"file": "index.js", "line": 3, "callee": None},
                              {"file": "index.js", "line": 4, "callee": None}],
        })

    def test_default_export_of_a_removed_file_is_missing(self):
        metrics = self.measure([(2, "old", "module.exports")], [])
        self.assertEqual((metrics["calleeStability"], metrics["developmentEffort"]), (0.0, 1))
        self.assertEqual(self.measure([], [])["affectedCalls"], [])

    def test_package_that_the_app_does_not_call(self):
        metrics = self.measure([], [(("lib", "whole module"), ("lib", "helper"))])
        self.assertIsNone(metrics["calleeStability"])
        self.assertIsNone(metrics["developmentEffort"])
        self.assertEqual((metrics["reachableBodyStability"], metrics["reachableFunctions"]), (0.0, 1))
        self.assertIsNone(self.measure([], [])["reachableBodyStability"])

    def test_function_names(self):
        source = (b"const a = () => 1; b.c = function () {}; x = {d: function () {}, e() {}};\n"
                  b"class F { g() {} h = () => 1 } /* \xc3\xa9 */ function i() {} (function () {});\n")
        functions = parse_functions(source)
        self.assertEqual(
            [functions[key][0] for key in sorted(functions, key=lambda key: [int(part) for part in key.split(":")])],
            ["a", "b.c", "d", "e", "F", "F.g", "h", "i", None],
        )
        # Jelly counts columns from 1, in characters and not in bytes.
        self.assertEqual(functions["2:40:2:55"][0], "i")

    def test_missing_call_graph_is_not_an_error(self):
        with TemporaryDirectory() as directory, redirect_stderr(StringIO()) as log:
            app = Path(directory)
            self.assertIsNone(call_graph(app, Path("dist")))
            self.assertIsNone(call_graph(app, Path("..")))
            (app / "dist").mkdir()
            for result in ({"return_value": (False, "out of memory")}, {"return_value": (True, "")},
                           {"side_effect": FileNotFoundError("jelly")}):
                with patch("vf_extract.pipeline.s05_compat.run", **result):
                    self.assertIsNone(call_graph(app, Path("dist")))
        self.assertEqual(log.getvalue().count("No risk metrics"), 5)
