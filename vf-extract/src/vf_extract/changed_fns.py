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


def function_nodes(source: bytes):
    tree = Parser(JS).parse(source)
    nodes = [tree.root_node]
    while nodes:
        node = nodes.pop()
        nodes.extend(node.named_children)
        if node.type == "variable_declarator":
            value = node.child_by_field_name("value")
            if value is None or value.type not in ("arrow_function", "function_expression"):
                continue
        elif node.type not in (
            "function_declaration", "generator_function_declaration", "function_expression", "method_definition"
        ):
            continue
        else:
            value = node
        name = node.child_by_field_name("name")
        if name is not None:
            yield name.text.decode("utf-8", errors="replace"), node, value
