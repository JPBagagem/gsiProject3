import unittest

from vf_extract.calls import callee_at


class CalleeAtTest(unittest.TestCase):
    def test_member_call(self):
        self.assertEqual(callee_at(b'_.template("Hello!");', 1, 0), "_.template")

    def test_bare_call(self):
        self.assertEqual(callee_at(b"request(url, cb);", 1, 0), "request")

    def test_call_on_a_later_line_and_column(self):
        source = b"const a = 1;\n    foo(1);\n"
        self.assertEqual(callee_at(source, 2, 4), "foo")

    def test_nested_call_returns_innermost(self):
        self.assertEqual(callee_at(b"a(b(c));", 1, 2), "b")

    def test_new_expression(self):
        self.assertEqual(callee_at(b"new Foo();", 1, 0), "Foo")

    def test_no_call_returns_none(self):
        self.assertIsNone(callee_at(b"const x = 1;", 1, 0))
        self.assertIsNone(callee_at(b'import request from "request";', 1, 0))

    def test_column_counts_utf16_units(self):
        # "é" is one UTF-16 unit but two UTF-8 bytes, and an emoji is two units and four bytes.
        source = 'const s = "é😀"; foo(1);'.encode()
        self.assertEqual(callee_at(source, 1, source.decode().index("foo") + 1), "foo")


if __name__ == "__main__":
    unittest.main()
