import os
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from vf_extract.pipeline.s09_mitigate import mitigate, mitigate_prompt

GROUP = {"package": "req", "installedVersion": "1.0.0", "cves": ["CVE-1"], "action": "mitigate"}
REACH = [{"id": "CVE-1", "package": "req", "installedVersion": "1.0.0", "status": "reachable",
          "targetFunction": "get", "path": ["dist/a.js:3"],
          "entryCalls": [{"file": "dist/a.js", "line": 3, "callee": "req", "literalArgs": False}]}]
# A fake agent that appends a line to src.txt in its working directory.
AGENT = f"{sys.executable} -c \"import sys; sys.stdin.read(); open('src.txt', 'a').write('x')\""


class MitigateTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.app = Path(directory.name, "app")
        self.app.mkdir()

    def run_agent(self, command=AGENT, decisions=(GROUP,), attempt=None, reachability=REACH):
        with patch.dict(os.environ, {"VF_EXTRACT_AGENT_COMMAND": command}):
            return mitigate(self.app, list(decisions), reachability, attempt)

    def test_prompt_has_calls_paths_and_failure(self):
        prompt = mitigate_prompt(GROUP, REACH, {"result.json": "left dist/a.js:9"})
        for text in ('"entryCalls"', "dist/a.js:3", "req", "CVE-1", "left dist/a.js:9"):
            self.assertIn(text, prompt)
        self.assertNotIn("rule", prompt.lower())

    def test_agent_edits_the_app(self):
        result, = self.run_agent(decisions=[GROUP, {**GROUP, "package": "o", "action": "upgrade"}])
        self.assertEqual(result["status"], "mitigated")
        self.assertTrue((self.app / "src.txt").exists())

    def test_no_entry_call_skips_the_agent(self):
        result, = self.run_agent(reachability=[{**REACH[0], "entryCalls": []}])
        self.assertEqual((result["status"], result["reason"]), ("failed", "no entry call"))
        self.assertFalse((self.app / "src.txt").exists())

    def test_agent_errors_are_failed_results(self):
        for command in (f"{sys.executable} -c 'raise SystemExit(3)'", "no-such-agent-command"):
            self.assertEqual(self.run_agent(command)[0]["status"], "failed")

    def test_missing_command_raises_only_with_a_group(self):
        with self.assertRaises(ValueError):
            self.run_agent("")
        self.assertEqual(self.run_agent("", decisions=[]), [])

    def test_retry_sends_the_logs(self):
        attempt = Path(self.app.parent, "attempt")
        attempt.mkdir()
        (attempt / "result.json").write_text("left x.ts:9", encoding="utf-8")
        cat = f"{sys.executable} -c \"import sys; open('prompt.txt','w').write(sys.stdin.read())\""
        self.assertEqual(self.run_agent(cat, attempt=attempt)[0]["status"], "mitigated")
        self.assertIn("left x.ts:9", (self.app / "prompt.txt").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
