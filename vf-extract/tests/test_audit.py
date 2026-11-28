import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from vf_extract.audit import changed_functions


class AuditTest(unittest.TestCase):
    def test_changed_line_maps_to_its_function(self):
        with TemporaryDirectory() as directory:
            old = Path(directory) / "old.js"
            new = Path(directory) / "new.js"
            old.write_text("function changed() {\n  return 1;\n}\nconst same = () => 0;\n")
            new.write_text(old.read_text().replace("return 1", "return 2"))
            self.assertEqual(changed_functions(old, new), {"changed": 1})
