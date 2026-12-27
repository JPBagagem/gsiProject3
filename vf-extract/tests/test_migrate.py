import json
import os
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from vf_extract.pipeline.s08_migrate import installed_version, migrate, migrate_prompt

GROUP = {"package": "jwt", "installedVersion": "1.0.0", "targetVersion": "2.0.0", "cves": ["CVE-1"],
         "action": "migrate", "status": "reachable"}
OTHER = {**GROUP, "package": "other", "action": "upgrade", "cves": ["CVE-2"]}
COMPAT = [{"package": "jwt", "installedVersion": "1.0.0",
           "metrics": {"affectedCalls": [{"file": "dist/a.js", "line": 3, "callee": "jwt.gone"}],
                       "missingCallees": ["index.js:gone"]},
           "compatibility": {"output": "key too small"}}]
REACH = [{"id": "CVE-1", "package": "jwt", "installedVersion": "1.0.0", "status": "reachable",
          "targetFunction": "verify", "path": ["dist/a.js:3"],
          "entryCalls": [{"file": "dist/a.js", "line": 3, "callee": "jwt.verify", "literalArgs": False}]},
         {"id": "CVE-2", "package": "other", "installedVersion": "1.0.0", "status": "reachable", "path": []}]
# A fake agent that appends a line to src.txt in its working directory.
AGENT = f"{sys.executable} -c \"import sys; sys.stdin.read(); open('src.txt', 'a').write('x')\""


def lock(**versions):
    return {"packages": {f"node_modules/{path.replace('__', '/node_modules/')}": {"version": version}
                         for path, version in versions.items()}}


class MigrateTest(unittest.TestCase):
    def setUp(self):
        self.lock = self.enterContext(patch("vf_extract.pipeline.s08_migrate.read_lock", return_value=lock(jwt="2.0.0")))

    def test_prompt_names_the_installed_version(self):
        for versions, expected in (({"jwt": "2.0.3"}, "2.0.3"), ({"jwt": "2.0.0"}, "2.0.0"),
                                   ({"jwt": "0.9.0", "other__jwt": "2.0.0"}, "2.0.0"), ({"other__jwt": "2.0.0"}, "2.0.0")):
            self.lock.return_value = lock(**versions)
            self.assertEqual(installed_version(Path("."), GROUP), expected)
        prompt = migrate_prompt(GROUP, "2.0.3", COMPAT, REACH)
        self.assertIn("to jwt 2.0.3, which is already installed", prompt)
        self.assertIn('"to": "2.0.3"', prompt)

    def test_prompt_has_paths_calls_and_failure(self):
        prompt = migrate_prompt(GROUP, "2.0.0", COMPAT, REACH, {"tests.log": "boom"})
        for text in ("dist/a.js:3", "jwt.verify", "jwt.gone", "key too small", "boom", "CVE-1"):
            self.assertIn(text, prompt)
        self.assertNotIn("CVE-2", prompt)

    def test_missing_command_stops_before_any_change(self):
        with patch.dict(os.environ, {"VF_EXTRACT_AGENT_COMMAND": ""}), patch("vf_extract.pipeline.s08_migrate.apply_upgrade") as up:
            with self.assertRaises(ValueError):
                migrate(Path("."), [GROUP], COMPAT, REACH)
            up.assert_not_called()
            self.assertEqual(migrate(Path("."), [OTHER], COMPAT, REACH), [])

    def test_install_failure_skips_the_agent(self):
        with patch.dict(os.environ, {"VF_EXTRACT_AGENT_COMMAND": AGENT}), TemporaryDirectory() as app, \
                patch("vf_extract.pipeline.s08_migrate.apply_upgrade", return_value={"status": "failed", "reason": "left"}):
            result, = migrate(Path(app), [GROUP], COMPAT, REACH)
            self.assertEqual((result["status"], result["reason"]), ("failed", "left"))
            self.assertFalse((Path(app) / "src.txt").exists())

    def test_agent_edits_the_app(self):
        with patch.dict(os.environ, {"VF_EXTRACT_AGENT_COMMAND": AGENT}), TemporaryDirectory() as app, \
                patch("vf_extract.pipeline.s08_migrate.apply_upgrade", return_value={"status": "upgraded"}):
            results = migrate(Path(app), [GROUP, OTHER], COMPAT, REACH)
            self.assertEqual([r["status"] for r in results], ["migrated"])
            self.assertTrue((Path(app) / "src.txt").exists())

    def test_package_that_an_earlier_upgrade_replaced_is_migrated(self):
        def run(version, install):
            with patch.dict(os.environ, {"VF_EXTRACT_AGENT_COMMAND": AGENT}), TemporaryDirectory() as app:
                (Path(app) / "package-lock.json").write_text(json.dumps({"packages": {
                    "": {"dependencies": {"jwt": "*"}}, "node_modules/jwt": {"version": version}}}), encoding="utf-8")
                compat = [{**COMPAT[0], "compatibility": {"install": install}}]
                result, = migrate(Path(app), [GROUP], compat, REACH)
                return result["status"], (Path(app) / "src.txt").exists()

        self.assertEqual(run("2.0.0", "passed"), ("migrated", True))
        # ctpr compat did not find 1.0.0 either, so the decisions are for another state of the app.
        self.assertEqual(run("2.0.0", "not-run"), ("failed", False))
        # Replaced, but by a version that is still below the target.
        self.assertEqual(run("1.5.0", "passed"), ("failed", False))

    def test_agent_errors_are_failed_results(self):
        for command in (f"{sys.executable} -c 'raise SystemExit(3)'", "no-such-agent-command"):
            with patch.dict(os.environ, {"VF_EXTRACT_AGENT_COMMAND": command}), TemporaryDirectory() as app, \
                    patch("vf_extract.pipeline.s08_migrate.apply_upgrade", return_value={"status": "upgraded"}):
                result, = migrate(Path(app), [GROUP], COMPAT, REACH)
                self.assertEqual(result["status"], "failed")

    def test_retry_skips_install_and_sends_logs(self):
        with TemporaryDirectory() as app, TemporaryDirectory() as attempt:
            (Path(attempt) / "tests.log").write_text("assertion failed", encoding="utf-8")
            cat = f"{sys.executable} -c \"import sys; open('prompt.txt','w').write(sys.stdin.read())\""
            with patch.dict(os.environ, {"VF_EXTRACT_AGENT_COMMAND": cat}), \
                    patch("vf_extract.pipeline.s08_migrate.apply_upgrade") as up:
                result, = migrate(Path(app), [GROUP], COMPAT, REACH, Path(attempt))
            up.assert_not_called()
            self.assertEqual(result["status"], "migrated")
            self.assertIn("assertion failed", (Path(app) / "prompt.txt").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
