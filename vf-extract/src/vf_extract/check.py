"""Check function reachability in a compiled Node.js app using Jelly."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
COUNTERS = {
    "package": "entryPackagesThatMayDependOnVulnerablePackages",
    "module": "entryPackageModulesThatMayDependOnVulnerableModules",
    "function": "entryPackageFunctionsThatMayReachVulnerableFunctions",
    "callSite": "entryPackageCallsThatMayReachVulnerableFunctions",
}
MATCHES = "functionsWithVulnerabilityLocationMatches"


def run_jelly(app: Path, spec: Path) -> tuple[dict, list]:
    if not (app / "dist").is_dir():
        raise ValueError(f"Build the app first: {app / 'dist'} does not exist")
    entries = json.loads(spec.read_text(encoding="utf-8"))
    if not isinstance(entries, list) or not entries:
        raise ValueError("Expected a non-empty array in Jelly's native spec format")

    with tempfile.TemporaryDirectory(prefix="ctpr-check-") as directory:
        diagnostics = Path(directory) / "diagnostics.json"
        stacks = Path(directory) / "stacks.json"
        subprocess.run(
            [
                ROOT / "node_modules/.bin/jelly", "--basedir", app,
                "--no-tty", "--loglevel", "warn", "-v", spec,
                "--diagnostics-json", diagnostics, "--callstacks-json", stacks,
                "dist",
            ],
            cwd=app,
            check=True,
        )
        return (
            json.loads(diagnostics.read_text(encoding="utf-8")),
            json.loads(stacks.read_text(encoding="utf-8")),
        )


def summarize(app: Path, diagnostics: dict, stacks: list) -> dict:
    summary = diagnostics["vulnerabilities"]
    levels = {level: summary[counter] for level, counter in COUNTERS.items()}
    matches = summary[MATCHES]
    if any(type(count) is not int or count < 0 for count in [matches, *levels.values()]):
        raise ValueError("Jelly returned invalid vulnerability counts")

    paths = []
    for entry in stacks:
        for stack in entry["paths"]["stacks"]:
            if stack:
                locations = [call["sourceLocation"] for call in stack]
                paths.append([
                    f"{os.path.relpath(loc['filename'], app)}:{loc['start']['line']}"
                    for loc in locations
                ])

    path = min(paths, key=lambda hops: (len(hops), hops), default=[])
    reachable = bool(levels["function"] or levels["callSite"] or path)
    level = "function" if reachable else next(
        (level for level in ("module", "package") if levels[level]), None
    )
    return {
        "reachable": reachable,
        "vulnerableNodeFound": matches > 0,
        "path": path,
        "level": level,
        "levels": levels,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("--spec", required=True, type=Path, help="Native Jelly vulnerability spec")
    parser.add_argument("--out", type=Path, help="Directory for report.json")
    args = parser.parse_args()

    app = args.app.resolve()
    out = args.out or ROOT / "eval/results" / app.name
    try:
        report = summarize(app, *run_jelly(app, args.spec.resolve()))
        out.mkdir(parents=True, exist_ok=True)
        report_path = out / "report.json"
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError, TypeError) as error:
        print(f"Check failed: {error}", file=sys.stderr)
        return 1

    if report["reachable"]:
        print("Vulnerable function is reachable")
    elif report["vulnerableNodeFound"]:
        print("Vulnerable function found. No path from the app was found.")
    else:
        print("No vulnerable function matched. Reachability is inconclusive.", file=sys.stderr)
    for hop in report["path"]:
        print(f"  {hop}")
    print(f"Wrote {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
