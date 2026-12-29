"""Find the call at a position that Jelly reports in a JavaScript file."""

from tree_sitter import Parser

from vf_extract.helpers.changed_fns import JS


LITERALS = {"string", "number", "true", "false", "null", "undefined", "regex"}


def call_at(source: bytes, line: int, column: int):
    """Return the innermost call or `new` node that contains the position, or None.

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
    return node


def callee_of(node) -> str | None:
    callee = node and node.child_by_field_name("function" if node.type == "call_expression" else "constructor")
    return callee.text.decode("utf-8") if callee else None


def callee_at(source: bytes, line: int, column: int) -> str | None:
    """Return the callee of the call at the position."""
    return callee_of(call_at(source, line, column))


def literal(node) -> bool:
    """True when the value is fixed in the source: no variable, call or other expression."""
    if node.type in LITERALS:
        return True
    if node.type == "template_string":
        return not any(child.type == "template_substitution" for child in node.named_children)
    if node.type == "unary_expression":
        return node.children[0].type in ("-", "+") and node.named_children[0].type == "number"
    if node.type == "pair":
        key, value = node.named_children
        return key.type != "computed_property_name" and literal(value)
    return node.type in ("array", "object") and all(literal(child) for child in node.named_children)


def literal_args_of(node) -> bool | None:
    """True when every argument of the call is a literal, None when there is no call."""
    if node is None:
        return None
    args = node.child_by_field_name("arguments")
    return all(literal(arg) for arg in args.named_children) if args else False


def literal_args_at(source: bytes, line: int, column: int) -> bool | None:
    return literal_args_of(call_at(source, line, column))
