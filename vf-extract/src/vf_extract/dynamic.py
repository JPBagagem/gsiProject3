"""Record which functions run during the app's tests, with the coverage built into V8."""

import json
import shutil
import sys
import tempfile
from pathlib import Path
from urllib.parse import unquote, urlsplit

from vf_extract.compat import run, step_command

# Jest runs each file as `({"Object.<anonymous>":function(...){` + code + this, which moves every offset.
JEST_SUFFIX = len("\n}});")


def utf16_length(source: bytes) -> int:
    """Measure source in the units of V8 offsets."""
    return len(source.decode("utf-8", errors="replace").encode("utf-16-le")) // 2


def v8_range(source: bytes, node) -> tuple[int, int]:
    """Return the range that V8 reports for a function node."""
    # V8 leaves out the `static` keyword of a method.
    start = next(child for child in [*node.children, node] if child.type != "static").start_byte
    return utf16_length(source[:start]), utf16_length(source[:node.end_byte])


def read_coverage(app: Path, directory: Path) -> dict[str, set[tuple[int, int]]]:
    """Return the ranges of the executed functions, by file path inside the app."""
    executed = {}
    sizes = {}
    for report in directory.glob("*.json"):
        try:
            scripts = json.loads(report.read_text(encoding="utf-8"))["result"]
        except ValueError as error:
            # A process stopped while it wrote its report. The other reports are still valid.
            print(f"Ignoring an incomplete coverage report: {error}", file=sys.stderr)
            continue
        for script in scripts:
            url = urlsplit(script["url"])
            file = Path(unquote(url.path))
            if url.scheme != "file" or not file.is_relative_to(app) or not file.is_file():
                continue
            if file not in sizes:
                sizes[file] = utf16_length(file.read_bytes())
            # The first function is the whole script, so its length shows whether the code was wrapped.
            extra = script["functions"][0]["ranges"][0]["endOffset"] - sizes[file]
            shift = extra - JEST_SUFFIX if extra else 0
            ranges = executed.setdefault(file.relative_to(app).as_posix(), set())
            for function in script["functions"]:
                whole = function["ranges"][0]
                if whole["count"]:
                    ranges.add((whole["startOffset"] - shift, whole["endOffset"] - shift))
    return executed


def executed_functions(app: Path, commands: dict | None = None) -> dict[str, set[tuple[int, int]]]:
    """Run the app's tests in a temporary copy and record the functions that they execute."""
    if not (command := step_command(app, "tests", commands)):
        print("No dynamic evidence: the app has no test script", file=sys.stderr)
        return {}
    with tempfile.TemporaryDirectory(prefix="ctpr-dynamic-") as directory:
        # V8 reports real paths.
        copy = Path(directory).resolve() / "app"
        coverage = Path(directory).resolve() / "coverage"
        coverage.mkdir()
        shutil.copytree(app, copy, symlinks=True)
        passed, output = run(command, copy, {"NODE_V8_COVERAGE": str(coverage)})
        if not passed:
            # What ran before the failure did run, so it still counts.
            print(f"The tests failed, so dynamic evidence can be incomplete:\n{output}", file=sys.stderr)
        return read_coverage(copy, coverage)
