import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vf_extract.extract import extract
from vf_extract.scan import normalize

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
                        "fixedVersion": "4.17.21",
                        "description": "",
                        "patchLinks": [COMMIT],
                    }])

    def test_missing_fix_and_duplicate_findings(self):
        item = {
            "VulnerabilityID": "CVE-2021-23337",
            "PkgName": "lodash",
            "InstalledVersion": "4.17.20",
            "Description": "The template function is affected.",
        }
        report = {"SchemaVersion": 2, "Results": [{"Vulnerabilities": [item, item]}]}
        cve, = normalize(report)
        self.assertIsNone(cve["fixedVersion"])
        self.assertEqual(cve["patchLinks"], [])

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
        with patch("vf_extract.extract.read_url", side_effect=[json.dumps(commit), source]):
            report = extract({**cve, "patchLinks": [COMMIT]})
        self.assertEqual(report["functions"], [
            {"name": "template", "file": "lodash.js", "startLine": 1, "endLine": 3,
             "commit": COMMIT}
        ])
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
