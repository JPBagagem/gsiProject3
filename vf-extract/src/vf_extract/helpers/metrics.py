"""Estimate the risk of an upgrade for one app, with the update metrics of Ponta et al. (2020), section 3."""

from pathlib import Path

from tree_sitter import Parser

from vf_extract.helpers.calls import callee_at
from vf_extract.helpers.changed_fns import JS, fingerprint, source_position

FUNCTIONS = {
    "function_declaration", "generator_function_declaration", "function_expression", "generator_function",
    "arrow_function", "method_definition",
    # Jelly uses the location of the class when it has no constructor.
    "class_declaration", "class",
}
# An anonymous function takes its name from what it is assigned to.
NAME_FIELDS = {
    "variable_declarator": "name", "assignment_expression": "left", "pair": "key", "field_definition": "property",
}


def parse_functions(source: bytes) -> dict[str, tuple]:
    """Map Jelly's location of each function to its name, or None, and its node."""
    functions = {}
    nodes = [Parser(JS).parse(source).root_node]
    while nodes:
        node = nodes.pop()
        nodes.extend(node.named_children)
        if node.type not in FUNCTIONS:
            continue
        name, parent = node.child_by_field_name("name"), node.parent
        if name is None and parent.type in NAME_FIELDS:
            name = parent.child_by_field_name(NAME_FIELDS[parent.type])
        text = name.text.decode("utf-8", errors="replace") if name else None
        if node.type == "method_definition" and parent.type == "class_body":
            owner = parent.parent.child_by_field_name("name")
            text = f"{owner.text.decode('utf-8', errors='replace') if owner else ''}.{text}"
        start = source_position(source, node.start_point, node.start_byte)
        end = source_position(source, node.end_point, node.end_byte)
        functions[f"{start['line']}:{start['column'] + 1}:{end['line']}:{end['column'] + 1}"] = (text, node)
    return functions


def reachable_functions(graph: dict) -> set[int]:
    """Follow Jelly's call graph from every function of the app."""
    edges = {}
    for caller, callee in graph["fun2fun"]:
        edges.setdefault(caller, []).append(callee)
    nodes = [int(key) for key, location in graph["functions"].items() if in_app(graph, location)]
    seen = set(nodes)
    while nodes:
        for callee in edges.get(nodes.pop(), []):
            if callee not in seen:
                seen.add(callee)
                nodes.append(callee)
    return seen


def in_app(graph: dict, location: str) -> bool:
    return "node_modules" not in graph["files"][int(location.partition(":")[0])].split("/")


def affected_calls(graph: dict, app: Path, ids: list) -> list[dict]:
    """The app calls that reach a function the target lacks, as file, line and callee, for an agent to edit."""
    found = []
    for call in ids:
        index, line, column, *_ = (int(part) for part in graph["calls"][str(call)].split(":"))
        file = graph["files"][index]
        try:
            callee = callee_at((app / file).read_bytes(), line, column - 1)  # Jelly counts columns from 1
        except OSError:
            callee = None
        found.append({"file": file, "line": line, "callee": callee})
    return sorted(found, key=lambda call: (call["file"], call["line"], str(call["callee"])))


def upgrade_metrics(graph: dict, before: Path, old: list[str], after: Path, new: str) -> dict:
    """Compare the functions that the app uses in the installed copies of a package with the target version."""
    parsed = {}
    used = {}
    for key in reachable_functions(graph):
        index, _, position = graph["functions"][str(key)].partition(":")
        path = graph["files"][int(index)]
        copy = next((copy for copy in old if path.startswith(f"{copy}/")), None)
        if copy is None or "node_modules" in path.removeprefix(copy).split("/"):
            continue
        if path not in parsed:
            parsed[path] = parse_functions((before / path).read_bytes())
        # The only other location that Jelly reports is the whole module, which is not a function.
        if position in parsed[path]:
            used[key] = (path.removeprefix(f"{copy}/"), position, *parsed[path][position])

    root = after / new
    target = {
        file.relative_to(root).as_posix(): file for file in root.rglob("*")
        if file.suffix in {".js", ".cjs", ".mjs"} and file.is_file()
        and "node_modules" not in file.relative_to(root).parts
    }
    functions = {}

    def counterparts(file: str, name: str | None) -> list:
        """Find the functions with this name in the same file, or anywhere if the file is gone."""
        nodes = []
        for other in [file] if file in target else target:
            if other not in functions:
                functions[other] = list(parse_functions(target[other].read_bytes()).values())
            nodes += [node for found, node in functions[other] if found == name]
        return nodes

    def exists(file: str, name: str) -> bool:
        # Every file can have a module.exports, so it only identifies a function within its file.
        return (file in target or name != "module.exports") and bool(counterparts(file, name))

    # An app can have several copies of the same version, so count each function once.
    distinct = {(file, position): (file, name, node) for file, position, name, node in used.values()}
    unchanged = sum(
        fingerprint(node) in map(fingerprint, counterparts(file, name)) for file, name, node in distinct.values()
    )
    callees, calls = {}, {}
    for call, key in graph["call2fun"]:
        # A function without a name cannot be looked up in the target.
        if key in used and used[key][2] is not None and in_app(graph, graph["calls"][str(call)]):
            file, _, name, _ = used[key]
            if (file, name) not in callees:
                callees[file, name] = exists(file, name)
            calls[call] = calls.get(call, False) or not callees[file, name]
    return {
        "calleeStability": round(sum(callees.values()) / len(callees), 3) if callees else None,
        "developmentEffort": sum(calls.values()) if callees else None,
        "reachableBodyStability": round(unchanged / len(distinct), 3) if distinct else None,
        "callees": len(callees),
        "missingCallees": sorted(f"{file}:{name}" for (file, name), found in callees.items() if not found),
        "appCalls": len(calls),
        "reachableFunctions": len(distinct),
        "affectedCalls": affected_calls(graph, before, [call for call, missing in calls.items() if missing]),
    }
