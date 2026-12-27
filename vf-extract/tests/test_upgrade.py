import json
import shutil
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from vf_extract.pipeline.s07_upgrade import apply_upgrades, read_lock

EVAL = Path(__file__).resolve().parents[2] / "eval"


def decision(package, installed, target, action="upgrade"):
    return {"package": package, "installedVersion": installed, "targetVersion": target, "action": action}


class UpgradeTest(unittest.TestCase):
    """Installs packages from the npm registry."""

    def app(self, name, **dependencies):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        app = Path(directory.name) / name
        shutil.copytree(EVAL / "apps" / name, app, ignore=shutil.ignore_patterns("node_modules", "dist"))
        if dependencies:
            manifest = json.loads((app / "package.json").read_text())
            manifest["dependencies"].update(dependencies)
            (app / "package.json").write_text(json.dumps(manifest))
        # npm ci refuses a lockfile that no longer matches package.json.
        subprocess.run(["npm", "install" if dependencies else "ci", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=app, check=True,
                       capture_output=True)
        return app

    def versions(self, app, package):
        return sorted(entry["version"] for path, entry in read_lock(app)["packages"].items()
                      if path.endswith(f"node_modules/{package}"))

    def test_direct_dependency_is_installed_at_the_target(self):
        app = self.app("lodash-reachable")
        [result] = apply_upgrades(app, [decision("lodash", "4.17.20", "4.18.0")])
        self.assertEqual((result["status"], [s["step"] for s in result["steps"]]), ("upgraded", ["direct"]))
        self.assertEqual(self.versions(app, "lodash"), ["4.18.0"])
        self.assertIn("4.18.0", json.loads((app / "package.json").read_text())["dependencies"]["lodash"])

    def test_transitive_dependency_updates_the_parent_first(self):
        # The range lets npm move mkdirp to 0.5.6, which depends on a fixed minimist.
        app = self.app("minimist-transitive", mkdirp="^0.5.1")
        [result] = apply_upgrades(app, [decision("minimist", "0.0.8", "0.2.4")])
        self.assertEqual((result["status"], [s["step"] for s in result["steps"]]), ("upgraded", ["parent"]))
        self.assertNotIn("overrides", json.loads((app / "package.json").read_text()))
        self.assertNotIn("0.0.8", self.versions(app, "minimist"))

    def test_pinned_parent_falls_back_to_a_scoped_override(self):
        app = self.app("minimist-transitive")
        [result] = apply_upgrades(app, [decision("minimist", "0.0.8", "0.2.4")])
        self.assertEqual((result["status"], [s["step"] for s in result["steps"]]),
                         ("upgraded", ["parent", "override"]))
        manifest = json.loads((app / "package.json").read_text())
        self.assertEqual(manifest["overrides"], {"mkdirp": {"minimist": "0.2.4"}})
        self.assertEqual(manifest["dependencies"]["minimist"], "1.2.8")
        self.assertEqual(self.versions(app, "minimist"), ["0.2.4", "1.2.8"])

    def test_package_that_an_earlier_upgrade_replaced_is_upgraded(self):
        # mkdirp 0.5.6 depends on a fixed minimist, so no copy of 0.0.8 is left for the second upgrade.
        app = self.app("minimist-transitive")
        minimist = decision("minimist", "0.0.8", "0.2.4")
        results = apply_upgrades(app, [decision("mkdirp", "0.5.1", "0.5.6"), minimist])
        self.assertEqual([(r["status"], len(r["steps"])) for r in results], [("upgraded", 1), ("upgraded", 0)])
        # Not in the lockfile when the run starts: the decisions are for another state of the app.
        self.assertEqual(apply_upgrades(app, [minimist])[0]["status"], "failed")

    def test_direct_major_upgrade(self):
        app = self.app("jsonwebtoken-breaking")
        [result] = apply_upgrades(app, [decision("jsonwebtoken", "8.5.1", "9.0.0")])
        self.assertEqual((result["status"], [s["step"] for s in result["steps"]]), ("upgraded", ["direct"]))
        self.assertEqual(self.versions(app, "jsonwebtoken"), ["9.0.0"])
        self.assertEqual(json.loads((app / "package.json").read_text())["dependencies"]["jsonwebtoken"], "^9.0.0")

    def test_transitive_major_upgrade_through_the_override(self):
        # mkdirp 0.5.1 asks for minimist 0.0.8 exactly, so only the override can reach 1.x.
        app = self.app("minimist-transitive")
        [result] = apply_upgrades(app, [decision("minimist", "0.0.8", "1.2.6")])
        self.assertEqual((result["status"], [s["step"] for s in result["steps"]]),
                         ("upgraded", ["parent", "override"]))
        self.assertEqual(json.loads((app / "package.json").read_text())["overrides"],
                         {"mkdirp": {"minimist": "1.2.6"}})
        self.assertEqual(self.versions(app, "minimist"), ["1.2.6", "1.2.8"])

    def test_only_upgrade_actions_run_and_missing_packages_fail(self):
        app = self.app("lodash-reachable")
        results = apply_upgrades(app, [decision("lodash", "4.17.20", "4.18.0", "defer"),
                                       decision("lodash", "1.0.0", "4.18.0")])
        self.assertEqual([r["status"] for r in results], ["failed"])
        self.assertEqual(self.versions(app, "lodash"), ["4.17.20"])


if __name__ == "__main__":
    unittest.main()
