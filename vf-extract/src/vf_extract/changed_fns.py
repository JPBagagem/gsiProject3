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
