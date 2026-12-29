"""Compare Jelly options on the evaluation apps. See jelly-options.md.

Without arguments, test every configuration. Otherwise test the current settings and each argument,
for example: bench_jelly_options.py "--proto" "--max-indirections 2"
"""

import json
import os
import shlex
import signal
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

from vf_extract.pipeline import s03_check as check

EVAL = Path(__file__).resolve().parent
TIMEOUT = 90
CONFIGURATIONS = [
    "--proto",
    "--max-indirections 1 --full-indirection-bounding",
    "--max-indirections 3 --full-indirection-bounding",
    "--max-indirections 1",
    "--no-natives",
    "--ignore-imprecise-native-calls",
    "--no-patch-this",
    "--max-indirections 2",
    "--max-indirections 3",
    "--no-patch-escaping",
    "--native-overwrites",
    "--patch-dynamics",
    "--obj-spread",
    "--no-callgraph-implicit",
    "--no-callgraph-native",
    "--no-callgraph-external",
    "--no-callgraph-require",
    "--approx",
    "--patch-method-calls",
]


def check_with(options: list[str], app: str, findings: list, verify: bool = False, dynamic: bool = False) -> list[dict]:
    original = subprocess.run

    def run(command, **kwargs):
        if Path(command[0]).name != "jelly":
            return original(command, **kwargs)
        command = [command[0], *options, *command[1:]]
        # --approx starts child processes that outlive Jelly, so stop the whole group.
        with subprocess.Popen(command, start_new_session=True, **kwargs) as process:
            try:
                output, _ = process.communicate(timeout=TIMEOUT)
            except BaseException:
                os.killpg(process.pid, signal.SIGKILL)
                raise
        return subprocess.CompletedProcess(command, process.returncode, output)

    # ctpr check has no setting for extra Jelly options, so add them to the command it runs.
    subprocess.run = run
    try:
        entry = Path("lib" if app == "json-server" else "dist")
        return check.check_findings(EVAL / "apps" / app, findings, entry, verify, dynamic)
    finally:
        subprocess.run = original


def main() -> None:
    expected = {
        (case["app"], case["package"], case["installedVersion"], cve["id"]): cve["expectedStatus"]
        for case in json.loads((EVAL / "expected.json").read_text(encoding="utf-8"))
        for cve in case["cves"]
    }
    functions = json.loads((EVAL / "functions.json").read_text(encoding="utf-8"))
    print("| Options | Found | False alarms | Missed | Inconclusive | Time, all apps | Time, `json-server` | Failed apps |")
    print("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for configuration in ["", *(sys.argv[1:] or CONFIGURATIONS)]:
        counts, seconds, failed = Counter(), {}, []
        for app, findings in functions.items():
            start = time.monotonic()
            try:
                for result in check_with(shlex.split(configuration), app, findings):
                    key = (app, result["package"], result["installedVersion"], result["id"])
                    counts[expected.get(key), result["status"]] += 1
            except (subprocess.SubprocessError, ValueError) as error:
                failed.append(f"{app} ({type(error).__name__})")
            seconds[app] = time.monotonic() - start
        cells = [
            f"`{configuration}`" if configuration else "Current settings",
            counts["reachable", "reachable"],
            counts["unreachable", "reachable"],
            counts["reachable", "unreachable"],
            counts["reachable", "inconclusive"],
            f"{sum(seconds.values()):.1f} s",
            f"{seconds['json-server']:.1f} s",
            ", ".join(failed) or "-",
        ]
        print("|", " | ".join(map(str, cells)), "|", flush=True)


if __name__ == "__main__":
    main()
