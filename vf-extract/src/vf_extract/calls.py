"""Find the call at a position that Jelly reports in a JavaScript file."""

from tree_sitter import Parser

from vf_extract.changed_fns import JS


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


def named_imports(source: bytes, package: str) -> list[tuple[str, str, int, int]]:
    """The named imports of the package, as (local name, imported name, first line, last line of the scope)."""
    found = []
    nodes = [Parser(JS).parse(source).root_node]
    while nodes:
        node = nodes.pop()
        nodes += node.named_children
        pairs = []
        if node.type == "import_specifier":
            statement = node.parent.parent.parent
            origin = statement.child_by_field_name("source")
            name = node.child_by_field_name("name")
            pairs = [(node.child_by_field_name("alias") or name, name)]
        elif node.type == "variable_declarator" and node.child_by_field_name("name").type == "object_pattern":
            statement = node.parent
            value = node.child_by_field_name("value")
            if value is None or value.type != "call_expression" or value.child_by_field_name("function").text != b"require":
                continue
            origin = next(iter(value.child_by_field_name("arguments").named_children), None)
            for item in node.child_by_field_name("name").named_children:
                if item.type == "shorthand_property_identifier_pattern":
                    pairs.append((item, item))
                elif item.type == "pair_pattern":
                    local = item.child_by_field_name("value")
                    if local.type == "assignment_pattern":
                        local = local.child_by_field_name("left")
                    pairs.append((local, item.child_by_field_name("key")))
        if not pairs or origin is None or origin.type != "string" or origin.text[1:-1].decode() != package:
            continue
        scope = statement.parent
        found += [(local.text.decode(), name.text.decode().strip("\"'"), scope.start_point.row + 1, scope.end_point.row + 1)
                  for local, name in pairs if local.type in ("identifier", "shorthand_property_identifier_pattern")]
    return found
