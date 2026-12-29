"""Compare static reachability with the functions that the apps' own tests execute. See precision.md.

A vulnerable function that ran is reachable, whatever anyone labeled. So this needs no labels, but it says nothing
about the functions that did not run. To add an app outside this repository:

executed.py NAME APP_PATH ENTRY FUNCTIONS_JSON
"""

import json
import sys
from pathlib import Path

from bench_jelly_options import check_with
from precision import EVAL, STATUSES, share
from vf_extract.pipeline.s03_check import check_findings


def main() -> None:
    saved = json.loads((EVAL / "functions.json").read_text(encoding="utf-8"))
    runs = {app: lambda dynamic, app=app, found=found: check_with([], app, found, dynamic=dynamic)
            for app, found in saved.items()}
    if len(sys.argv) == 5:
        name, path, entry, functions = sys.argv[1:]
        found = json.loads(Path(functions).read_text(encoding="utf-8"))
        runs = {name: lambda dynamic: check_findings(Path(path).resolve(), found, Path(entry), False, dynamic)}
    print("| App | Findings | Executed by the tests | Static: reachable | Static: unreachable | Static: inconclusive |")
    print("| --- | --- | --- | --- | --- | --- |")
    rows = []
    for app, check in runs.items():
        static = [result["status"] for result in check(False)]
        ran = [(result, status) for result, status in zip(check(True), static, strict=True) if result["executedFunctions"]]
        rows += [(app, result, status) for result, status in ran]
        print("|", " | ".join(map(str, [app, len(static), len(ran), *(sum(s == status for _, s in ran) for status in STATUSES)])), "|")
    if rows:
        print("\nStatic analysis finds:", share(sum(status == "reachable" for *_, status in rows), len(rows)))
        print("Static analysis calls unreachable:", share(sum(status == "unreachable" for *_, status in rows), len(rows)))
    print("\nExecuted, but not found by static analysis:")
    for app, result, status in rows:
        if status != "reachable":
            names = ", ".join(sorted({function["name"] for function in result["executedFunctions"]}))
            print(f"- {app}: {result['id']} {result['package']} {result['installedVersion']}: {status} ({names})")


if __name__ == "__main__":
    main()
