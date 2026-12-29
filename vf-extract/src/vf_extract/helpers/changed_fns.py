"""Map changed JavaScript lines to function ranges in the old source."""

import hashlib
import re

from tree_sitter import Language, Parser
from tree_sitter_javascript import language

JS = Language(language())


def old_hunk_lines(diff: str) -> list[int]:
    lines = []
    old_line = None
    insertion = False
    for row in diff.splitlines():
        hunk = re.match(r"^@@ -(\d+)(?:,(\d+))? \+", row)
        if hunk:
            old_line = int(hunk[1]) + (hunk[2] == "0")
            insertion = True
        elif old_line is not None and row.startswith("-"):
            lines.append(old_line)
            old_line += 1
            insertion = False
        elif old_line is not None and row.startswith(" "):
            old_line += 1
            insertion = True
        elif old_line is not None and row.startswith("+") and insertion:
            # shortcut: attribute pure insertions to the preceding old line; refine for boundary edits
            lines.append(old_line - 1)
            insertion = False
    return lines


def changed_lines(diff: str) -> tuple[list[int], list[int]]:
    """List the removed lines, numbered in the old file, and the added lines, numbered in the new file."""
    removed, added = [], []
    old = new = None
    for row in diff.splitlines():
        if hunk := re.match(r"^@@ -(\d+)(?:,\d+)? \+(\d+)", row):
            old, new = int(hunk[1]), int(hunk[2])
        elif old is None:
            continue
        elif row.startswith("-"):
            removed.append(old)
            old += 1
        elif row.startswith("+"):
            added.append(new)
            new += 1
        elif row.startswith(" "):
            old += 1
            new += 1
    return removed, added


CONSTANTS = {"string", "number", "regex", "true", "false", "null", "undefined", "identifier", "property_identifier",
             "shorthand_property_identifier", "comment"}


def runs_no_code(node) -> bool:
    """Tell whether evaluating an expression only reads values, as in `'a'`, `Array.prototype.join` or `{merge: merge}`."""
    if node.type in CONSTANTS:
        return True
    if node.type == "template_string":
        return not any(child.type == "template_substitution" for child in node.children)
    if node.type == "unary_expression" and node.child_by_field_name("operator").type == "delete":
        return False
    # shortcut: a getter or a Proxy could still run code on a property read, check for them if a fix hides there
    if node.type in ("member_expression", "unary_expression", "binary_expression", "parenthesized_expression",
                     "object", "array", "pair"):
        return all(runs_no_code(child) for child in node.named_children)
    return False


def declares_values(node) -> bool:
    """Tell whether a statement only declares or exports values, so it changes no behavior by itself."""
    if node.type in ("variable_declaration", "lexical_declaration"):
        return all(
            (value := declarator.child_by_field_name("value")) is None or runs_no_code(value)
            for declarator in node.named_children if declarator.type == "variable_declarator"
        )
    if node.type == "expression_statement" and node.named_children[0].type == "assignment_expression":
        target = node.named_children[0].child_by_field_name("left")
        exported = target.text.decode("utf-8", errors="replace")
        return (exported == "module.exports" or exported.startswith(("module.exports.", "exports."))) and runs_no_code(
            node.named_children[0].child_by_field_name("right")
        )
    return False


def lines_outside_functions(source: bytes, lines: list[int]) -> list[int]:
    """Return the lines with code outside every named function, other than comments and value declarations."""
    functions = source_functions(source)
    inert = []
    nodes = [Parser(JS).parse(source).root_node]
    while nodes:
        node = nodes.pop()
        if node.type == "comment" or declares_values(node):
            inert.append((node.start_byte, node.end_byte))
        else:
            nodes.extend(node.children)
    starts = [0, *(index + 1 for index, byte in enumerate(source) if byte == ord("\n"))]
    found = []
    for line in lines:
        if line > len(starts) or any(start <= line <= end for _, start, end in functions):
            continue
        begin = starts[line - 1]
        text = source[begin:starts[line] if line < len(starts) else len(source)]
        code = [begin + offset for offset, byte in enumerate(text) if not chr(byte).isspace()]
        if any(not any(start <= offset < end for start, end in inert) for offset in code):
            found.append(line)
    return found


def source_functions(source: bytes) -> list[tuple[str, int, int]]:
    return [
        (name, declaration.start_point.row + 1, declaration.end_point.row + 1)
        for name, declaration, _ in function_nodes(source)
    ]


def is_assigned(declaration) -> bool:
    """Tell whether a function has its name only from what it is assigned to. Such a name is more often repeated."""
    return declaration.type in ("assignment_expression", "pair", "field_definition")


def changed_functions(source: bytes, fixed: bytes | None, diff: str) -> tuple[list[tuple[str, int, int, bool]], bool]:
    """Return the innermost named functions that a diff changes, and whether it changes code outside all of them.

    Each function has its name, its first and last line, and whether the name comes from an assignment.
    """
    removed, added = changed_lines(diff)
    outside = lines_outside_functions(source, removed) or fixed and lines_outside_functions(fixed, added)
    ranges = [(name, node.start_point.row + 1, node.end_point.row + 1, is_assigned(node))
              for name, node, _ in function_nodes(source)]
    candidates = set()
    for line in old_hunk_lines(diff):
        containing = [item for item in ranges if item[1] <= line <= item[2]]
        if containing:
            candidates.add(min(containing, key=lambda item: item[2] - item[1]))
    return sorted(candidates, key=lambda item: (item[1], item[0], item[2])), bool(outside)


def source_position(source: bytes, point, offset: int) -> dict:
    prefix = source[offset - point.column:offset].decode("utf-8")
    return {"line": point.row + 1, "column": len(prefix.encode("utf-16-le")) // 2}


def fingerprint(node) -> str:
    """Hash the code of a node, without comments or the spaces and line breaks between tokens."""
    tokens = []
    nodes = [node]
    while nodes:
        node = nodes.pop()
        if node.type == "comment":
            continue
        # Spaces inside these are part of the value.
        if node.child_count and node.type not in ("string", "template_string", "regex"):
            nodes.extend(reversed(node.children))
        else:
            tokens.append(node.text)
    return hashlib.sha256(b"\0".join(tokens)).hexdigest()


ANONYMOUS = ("arrow_function", "function_expression", "generator_function")
# The nodes that give a name to a function without its own, with the fields of the name and the function.
NAMING = {"variable_declarator": ("name", "value"), "assignment_expression": ("left", "right"),
          "pair": ("key", "value"), "field_definition": ("property", "value")}


def target_name(target) -> str | None:
    """Name the target of an assignment or a key, such as `verify` for `exports.verify` and `exports` for `module.exports`."""
    if target.type == "member_expression":
        target = target.child_by_field_name("property")
    if target.type == "string":
        return target.text.decode("utf-8", errors="replace")[1:-1]
    if target.type in ("identifier", "property_identifier", "private_property_identifier"):
        return target.text.decode("utf-8", errors="replace")
    return None


def function_nodes(source: bytes):
    """Yield the name, the declaration and the function node of each function that has a name or is assigned to one."""
    tree = Parser(JS).parse(source)
    nodes = [tree.root_node]
    while nodes:
        node = nodes.pop()
        nodes.extend(node.named_children)
        if node.type in NAMING:
            target, value = map(node.child_by_field_name, NAMING[node.type])
            if value is None or value.type not in ANONYMOUS:
                continue
            # A function with its own name is found by that name, except in a variable, which gives it both.
            if node.type != "variable_declarator" and value.child_by_field_name("name") is not None:
                continue
            name = target_name(target)
        elif node.type in ("function_declaration", "generator_function_declaration", "function_expression",
                           "generator_function", "method_definition"):
            value = node
            name = node.child_by_field_name("name")
            name = name and name.text.decode("utf-8", errors="replace")
        else:
            continue
        if name is not None:
            yield name, node, value
