"""Time each step of audit.py on the evaluation apps. See AUDIT.md.

Pass app names to test only those, for example: bench_audit.py lodash-unreachable
"""

import contextlib
import io
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import audit

APPS = Path(__file__).resolve().parents[2] / "eval/apps"
DEFAULT = ["lodash-unreachable", "minimist-transitive", "jsonwebtoken-breaking", "request-no-fix", "json-server"]
STEPS = ["npm_audit", "first_patched", "unpack", "changed_js_files", "changed_functions"]


def profile(app: Path) -> list:
    seconds, finished, downloads, error = Counter(), Counter(), [], "-"

    def timed(step):
        function = getattr(audit, step)

        def run(*args):
            if step == "unpack":
                downloads.append(args[:2])
            start = time.monotonic()
            try:
                result = function(*args)
                finished[step] += 1
                return result
            finally:
                seconds[step] += time.monotonic() - start
        return run

    with TemporaryDirectory() as out, contextlib.ExitStack() as stack:
        for step in STEPS:
            stack.enter_context(patch.object(audit, step, timed(step)))
        stack.enter_context(patch.object(sys, "argv", ["audit.py", str(app), "--out", out]))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        start = time.monotonic()
        try:
            audit.main()
        except (OSError, subprocess.SubprocessError, SystemExit) as failure:
            error = f"{type(failure).__name__}: {failure}"
        total = time.monotonic() - start
    times = [total, seconds["npm_audit"], seconds["first_patched"], seconds["unpack"],
             seconds["changed_js_files"] + seconds["changed_functions"]]
    return [finished["first_patched"], *(f"{value:.1f} s" for value in times),
            f"{len(downloads)} ({len(set(downloads))} different)", error]


def main() -> None:
    print("| App | Advisories analyzed | Total | `npm audit` | Advisory API | `npm pack` and unpacking "
          "| Comparison | Downloads | Error |")
    print("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for name in sys.argv[1:] or DEFAULT:
        if not (APPS / name / "node_modules").is_dir():
            raise SystemExit(f"Install the dependencies of {name} first")
        print("|", " | ".join(map(str, [f"`{name}`", *profile(APPS / name)])), "|", flush=True)


if __name__ == "__main__":
    main()
