"""Map changed JavaScript lines to function ranges in the old source."""

import re
import subprocess
from pathlib import Path

from tree_sitter import Language, Parser
from tree_sitter_javascript import language

JS = Language(language())


def changed_lines(old_file: str, new_file: str) -> list[int]:
    result = subprocess.run(
        ["git", "diff", "--no-index", "--no-ext-diff", "--no-color", "-U0", "--", old_file, new_file],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if result.returncode not in (0, 1):
        raise RuntimeError(f"git diff failed: {result.stderr.strip()}")

    lines = []
    for start, count in re.findall(r"^@@ -(\d+)(?:,(\d+))? \+", result.stdout, re.MULTILINE):
        first = int(start)
        # shortcut: attribute insertion-only hunks to the preceding old line, refine if boundary edits matter
        lines.extend(range(first, first + max(1, int(count or "1"))))
    return lines


def named_functions(path: str) -> list[tuple[str, int, int]]:
    tree = Parser(JS).parse(Path(path).read_bytes())
    functions = []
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
        name = node.child_by_field_name("name")
        if name is not None:
            functions.append((
                name.text.decode("utf-8", errors="replace"),
                node.start_point.row + 1,
                node.end_point.row + 1,
            ))
    return functions
