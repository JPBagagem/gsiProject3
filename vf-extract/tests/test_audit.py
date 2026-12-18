import json
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from vf_extract.audit import changed_functions, npm_audit


class AuditTest(unittest.TestCase):
    def test_changed_line_maps_to_its_function(self):
        with TemporaryDirectory() as directory:
            old = Path(directory) / "old.js"
            new = Path(directory) / "new.js"
            old.write_text("function changed() {\n  return 1;\n}\nconst same = () => 0;\n")
            new.write_text(old.read_text().replace("return 1", "return 2"))
            self.assertEqual(changed_functions(old, new), {"changed": 1})

    def audit(self, report, returncode):
        result = subprocess.CompletedProcess([], returncode, json.dumps(report), "")
        with patch("vf_extract.audit.subprocess.run", return_value=result):
            return npm_audit(".")

    def test_advisories_keep_their_own_ranges(self):
        ranges = {"GHSA-35jh-r3h4-6jhm": "<4.17.21", "GHSA-r5fr-rjxr-66jc": ">=4.0.0 <=4.17.23"}
        via = [
            {"name": "lodash", "url": f"https://github.com/advisories/{ghsa}", "range": value}
            for ghsa, value in ranges.items()
        ]
        found = self.audit({"vulnerabilities": {
            "lodash": {"range": "<=4.17.23", "via": via},
            "parent": {"range": "*", "via": ["lodash"]},
        }}, 1)
        self.assertEqual([item["package"] for item in found], ["lodash", "lodash"])
        self.assertEqual({item["ghsa"]: item["range"] for item in found}, ranges)

    def test_empty_audit_differs_from_failed_audit(self):
        self.assertEqual(self.audit({"vulnerabilities": {}}, 0), [])
        with self.assertRaisesRegex(SystemExit, "registry unavailable"):
            self.audit({"message": "registry unavailable", "error": {}}, 1)
