"""Find the call at a position that Jelly reports in a JavaScript file."""

from tree_sitter import Parser

from vf_extract.changed_fns import JS


def callee_at(source: bytes, line: int, column: int) -> str | None:
    """Return the callee of the innermost call or `new` that contains the position.

    `line` starts at 1 and `column` at 0, in UTF-16 units, as Jelly reports them.
    """
    lines = source.split(b"\n")
    if not 1 <= line <= len(lines):
        return None
    prefix = lines[line - 1].decode("utf-8", "replace").encode("utf-16-le")[: column * 2].decode("utf-16-le", "ignore")
    point = (line - 1, len(prefix.encode("utf-8")))
    node = Parser(JS).parse(source).root_node.descendant_for_point_range(point, point)
    while node is not None and node.type not in ("call_expression", "new_expression"):
        node = node.parent
    if node is None:
        return None
    callee = node.child_by_field_name("function" if node.type == "call_expression" else "constructor")
    return callee.text.decode("utf-8") if callee else None
