"""Compare the last vulnerable release of a package with the first fixed one."""

import json
import re
import subprocess
import sys
from difflib import unified_diff
from functools import cache
from pathlib import Path

from vf_extract.helpers.changed_fns import changed_functions
from vf_extract.pipeline.s05_compat import release_files, version_key

JAVASCRIPT = (".js", ".cjs", ".mjs")
# Node.js does not load these, so a change to them does not change what the app runs.
INERT = (".md", ".markdown", ".txt", ".ts", ".mts", ".cts", ".flow", ".map", ".yml", ".yaml", ".html", ".css", ".min.js")
# Changes to other fields, such as the version or the test script, do not change the installed code.
RUNTIME_FIELDS = ("dependencies", "optionalDependencies", "peerDependencies", "bundleDependencies",
                  "bundledDependencies", "main", "exports", "module", "browser", "bin", "type")
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")
# shortcut: a longer file is not compared, because difflib is slow on it, use another diff tool if many fixes hide there
MAX_LINES = 30_000


def runtime_fields(manifest: bytes) -> object:
    """Keep the package.json fields that change what is installed or what runs, without any call."""
    try:
        data = json.loads(manifest)
        scripts = data.get("scripts") or {}
        return {key: data.get(key) for key in RUNTIME_FIELDS} | {key: scripts.get(key) for key in INSTALL_SCRIPTS}
    except (ValueError, AttributeError):
        return manifest  # A file that is not valid JSON counts as changed.


@cache
def releases(app: Path, package: str) -> list[str]:
    """List the published versions in order, without prereleases."""
    # Run in the app, so that npm uses its registry settings.
    output = subprocess.run(["npm", "view", "--json", "--", package, "versions"],
                            cwd=app, capture_output=True, text=True, check=True, timeout=120).stdout
    versions = json.loads(output)
    return sorted((v for v in ([versions] if isinstance(versions, str) else versions)
                   if re.fullmatch(r"\d+\.\d+\.\d+", v, re.ASCII)), key=version_key)


def release_pair(app: Path, package: str, installed: str, fixes: list[str]) -> tuple[str, str] | None:
    """The first fixed release above the installed one, and the release just before it."""
    published = releases(app, package)
    later = [v for v in published if v in fixes and version_key(v) > version_key(installed)]
    if not later:
        return None
    return max((v for v in published if version_key(v) < version_key(later[0])), key=version_key, default=None), later[0]


def release_diff(app: Path, package: str, installed: str, fixes: list[str]) -> dict | None:
    """Return the functions that the first fixed release changes, and the changes that a check of them would miss.

    A release can also hold changes that have nothing to do with the CVE. So a path to these functions proves nothing,
    but if there is none, the app cannot run the vulnerable code either.
    """
    try:
        pair = release_pair(app, package, installed, fixes)
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        print(f"Cannot compare the releases of {package}: {error}", file=sys.stderr)
        return None
    if pair is None or pair[0] is None:
        return None
    before, after = (release_files(app, package, version) for version in pair)
    if before is None or after is None:
        return None
    functions, incomplete = [], []
    # A file that only the fixed release has is not installed, and the code that starts to use it has to change too.
    for file, source in sorted(before.items()):
        fixed = after.get(file, b"")
        if source == fixed or file.endswith(INERT):
            continue
        if file == "package.json":
            if runtime_fields(source) != runtime_fields(fixed):
                incomplete.append(f"{file}: changes dependencies, entry points or install scripts")
            continue
        if not file.endswith(JAVASCRIPT):
            if Path(file).suffix:
                incomplete.append(f"{file}: is not JavaScript")
            continue
        # Split as tree-sitter counts lines.
        old, new = (text.decode("utf-8", errors="replace").split("\n") for text in (source, fixed))
        if max(len(old), len(new)) > MAX_LINES:
            incomplete.append(f"{file}: is too long to compare")
            continue
        diff = "\n".join([*unified_diff(old, new, n=0, lineterm="")][2:])
        found, outside = changed_functions(source, fixed, diff)
        functions += [{"name": name, "file": file, **({"assigned": True} if assigned else {})}
                      for name, assigned in dict.fromkeys((name, assigned) for name, _, _, assigned in found)]
        if outside:
            incomplete.append(f"{file}: changes code outside a named function")
    return {"before": pair[0], "fixed": pair[1], "functions": functions, "incomplete": incomplete}
