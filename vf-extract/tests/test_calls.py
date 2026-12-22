import unittest

from vf_extract.calls import callee_at, literal_args_at, named_imports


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


class LiteralArgsAtTest(unittest.TestCase):
    def check(self, code: str) -> bool | None:
        return literal_args_at(code.encode(), 1, 0)

    def test_literals(self):
        for code in ('f("a")', "f(1, true, null, undefined)", "f(/x/g)", "f(`static`)", "f()",
                     'f([1, "a"], {a: 1, "b": [2]})', "f(-1)"):
            with self.subTest(code=code):
                self.assertTrue(self.check(code))

    def test_not_literals(self):
        for code in ("f(x)", "f(a.b)", "f(g())", "f(...xs)", "f(`a${x}`)", "f({a: x})", "f({[k]: 1})",
                     "f({...o})", "f([x])", "f(1 + x)", 'f("a" + x)', "new F(x)", "f(() => 1)", "f(-x)"):
            with self.subTest(code=code):
                self.assertFalse(self.check(code))

    def test_no_call_returns_none(self):
        self.assertIsNone(self.check("const x = 1;"))


class NamedImportsTest(unittest.TestCase):
    def names(self, code: str) -> list[tuple[str, str]]:
        return sorted(found[:2] for found in named_imports(code.encode(), "pkg"))

    def test_import_and_require(self):
        for code in ('import d, {a, b as c} from "pkg";', "const {a, b: c} = require('pkg');",
                     'var {a, "b": c = 1, d: {e}, ...rest} = require("pkg");'):
            with self.subTest(code=code):
                self.assertEqual(self.names(code), [("a", "a"), ("c", "b")])

    def test_other_bindings_are_ignored(self):
        for code in ('import {a as b} from "other";', 'const {a: b} = require("other");', "const {a: b} = pkg;",
                     "const {a: b} = load('pkg');", "const {a: b} = require(pkg);", "const {a: b} = require();",
                     'const b = require("pkg");', 'import b from "pkg";', "for (const {a: b} of pkg) {}"):
            with self.subTest(code=code):
                self.assertEqual(self.names(code), [])

    def test_scope_lines(self):
        self.assertEqual(named_imports(b'\nfunction f() {\n  const {a: b} = require("pkg");\n}\n', "pkg"), [("b", "a", 2, 4)])


if __name__ == "__main__":
    unittest.main()
