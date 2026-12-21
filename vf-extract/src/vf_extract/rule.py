"""Generate and validate Semgrep rules for the app calls that reach a vulnerable function."""

import json
import re

# A callee the template can anchor to an import: `request`, `_.template` or `a.b.c`.
CALLEE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*")


def usable(callees: list) -> list[str]:
    return sorted({c for c in callees if isinstance(c, str) and CALLEE.fullmatch(c)})


def imports_of(binding: str, package: str) -> list[dict]:
    """The ways a file can bind `binding` to the package."""
    quoted = json.dumps(package)
    forms = [
        f"import {binding} from {quoted}",
        f"import * as {binding} from {quoted}",
        f"import {{..., {binding}, ...}} from {quoted}",
        f"import {{..., $N as {binding}, ...}} from {quoted}",
        f"const {binding} = require({quoted})",
        f"var {binding} = require({quoted})",
        f"let {binding} = require({quoted})",
        f"const {{..., {binding}, ...}} = require({quoted})",
    ]
    return [{"pattern-inside": f"{form}\n...\n"} for form in forms]


def build_template(package: str, callees: list) -> str:
    """Semgrep rule text that matches calls to the callees when they come from the package's import."""
    names = usable(callees)
    if not names:
        raise ValueError("no entry call that a template rule can match")
    patterns = [
        {"patterns": [{"pattern": f"{name}(...)"}, {"pattern-either": imports_of(name.split(".")[0], package)}]}
        for name in names
    ]
    rule = {
        "id": "ctpr-entry-" + re.sub(r"[^A-Za-z0-9_-]", "-", package).strip("-"),
        "languages": ["javascript", "typescript"],
        "message": f"Call into {package} that can reach a vulnerable function",
        "severity": "WARNING",
        "pattern-either": patterns,
    }
    return json.dumps({"rules": [rule]}, indent=2) + "\n"


def object_literal(tree: dict) -> str:
    return "{ " + ", ".join(f"{key}() {{}}" if not child else f"{key}: {object_literal(child)}"
                            for key, child in tree.items()) + " }"


def safe_example(package: str, callees: list) -> str:
    """JavaScript that the template rule must not match: same names, but not from the package."""
    tree: dict = {}
    calls = []
    for name in usable(callees):
        node = tree
        for part in name.split("."):
            node = node.setdefault(part, {})
        calls.append(f"{name}(1);")
    lines = []
    for root, child in tree.items():
        lines.append(f"function {root}() {{}}" if not child else f"const {root} = {object_literal(child)};")
    lines += calls
    quoted = json.dumps(package)
    # The package's own import, calling a member that is not an entry call.
    lines += [f"import * as ctprSafe from {quoted};", "ctprSafe.ctprSafeMember(1);"]
    for root, child in tree.items():
        if child:
            lines.append(f"function ctprScoped_{root}() {{ const {root} = require({quoted}); {root}.ctprSafeMember(1); }}")
    return "\n".join(lines) + "\n"
