"""Check function reachability in a compiled Node.js app using Jelly."""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from vf_extract.changed_fns import function_nodes


ROOT = Path(__file__).resolve().parents[3]
COUNTERS = {
    "package": "entryPackagesThatMayDependOnVulnerablePackages",
    "module": "entryPackageModulesThatMayDependOnVulnerableModules",
    "function": "entryPackageFunctionsThatMayReachVulnerableFunctions",
    "callSite": "entryPackageCallsThatMayReachVulnerableFunctions",
}
MATCHES = "functionsWithVulnerabilityLocationMatches"


def run_jelly(app: Path, spec: Path, entry: Path = Path("dist")) -> tuple[dict, list]:
    target = (app / entry).resolve()
    if not target.is_relative_to(app):
        raise ValueError("The Jelly entry must be inside the app")
    if not target.exists():
        raise ValueError(f"Build the app first: {target} does not exist")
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
                "--", target.relative_to(app),
            ],
            cwd=app,
            check=True,
            stdout=sys.stderr,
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
                hops = [
                    f"{os.path.relpath(loc['filename'], app)}:{loc['start']['line']}"
                    for loc in locations
                ]
                paths.append((hops, entry["vulnerability"].get("functionName")))

    path, target = min(paths, key=lambda item: (len(item[0]), item[0]), default=([], None))
    reachable = bool(levels["function"] or levels["callSite"] or path)
    level = "function" if reachable else next(
        (level for level in ("module", "package") if levels[level]), None
    )
    return {
        "reachable": reachable,
        "vulnerableNodeFound": matches > 0,
        "path": path,
        "targetFunction": target,
        "level": level,
        "levels": levels,
    }


def source_position(source: bytes, point, offset: int) -> dict:
    prefix = source[offset - point.column:offset].decode("utf-8")
    return {"line": point.row + 1, "column": len(prefix.encode("utf-16-le")) // 2}


def installed_specs(app: Path, finding: dict, package_paths: list[str]) -> tuple[list[dict], bool]:
    package = finding["package"]
    version = finding["installedVersion"]
    if not re.fullmatch(r"(?:@[\w-][\w.-]*/)?[\w-][\w.-]*", package, re.ASCII):
        return [], False
    relative_root = f"node_modules/{package}"
    roots = set()
    for path in {relative_root, *package_paths}:
        if path != relative_root and not path.endswith(f"/{relative_root}"):
            continue
        root = (app / path).resolve()
        manifest = root / "package.json"
        if root.is_relative_to(app) and manifest.is_file():
            metadata = json.loads(manifest.read_text(encoding="utf-8"))
            if metadata.get("name") == package and metadata.get("version") == version:
                roots.add(root)

    candidates = finding.get("functions", [])
    specs = []
    resolved = set()
    for root in sorted(roots):
        for index, candidate in enumerate(candidates):
            filename = candidate.get("file")
            if filename:
                files = [(root / filename).resolve()]
            else:
                files = sorted(root.rglob("*"))
            matches = []
            for file in files:
                if (
                    not file.resolve().is_relative_to(root) or file.suffix not in {".js", ".cjs", ".mjs"}
                    or file.name.endswith(".min.js") or not file.is_file()
                    or "node_modules" in file.relative_to(root).parts
                ):
                    continue
                source = file.read_bytes()
                for name, _, node in function_nodes(source):
                    if name == candidate["name"]:
                        matches.append({
                            "functionName": name,
                            "npm": {"name": package, "range": version},
                            "loc": {
                                "filename": file.relative_to(root).as_posix(),
                                "start": source_position(source, node.start_point, node.start_byte),
                                "end": source_position(source, node.end_point, node.end_byte),
                            },
                        })
            if len(matches) == 1:
                resolved.add(index)
                if matches[0] not in specs:
                    specs.append(matches[0])
    return specs, len(roots) == 1 and len(resolved) == len(candidates)


def check_findings(app: Path, findings: list, entry: Path) -> list[dict]:
    if not isinstance(findings, list):
        raise ValueError("Expected a JSON array of Phase 1 extraction results")
    lock = app / "package-lock.json"
    package_paths = []
    if lock.is_file():
        package_paths = list(json.loads(lock.read_text(encoding="utf-8")).get("packages", {}))
    results = []
    with tempfile.TemporaryDirectory(prefix="ctpr-spec-") as directory:
        spec = Path(directory) / "spec.json"
        for finding in findings:
            result = {key: finding[key] for key in ("id", "package", "installedVersion")}
            specs, resolved = installed_specs(app, finding, package_paths)
            if not specs:
                results.append({
                    **result, "reachable": False, "status": "inconclusive",
                    "vulnerableNodeFound": False, "path": [],
                    "targetFunction": None,
                    "reason": finding.get("error", "No unique installed function matched"),
                })
                continue
            spec.write_text(json.dumps(specs), encoding="utf-8")
            diagnostics, stacks = run_jelly(app, spec, entry)
            report = summarize(app, diagnostics, stacks)
            matches = diagnostics["vulnerabilities"][MATCHES]
            status = "reachable" if report["reachable"] else (
                "unreachable" if resolved and matches >= len(specs) else "inconclusive"
            )
            results.append({**result, **report, "status": status})
    return results


def fixed_version_availability(cves: list) -> list[dict]:
    if not isinstance(cves, list):
        raise ValueError("Expected a JSON array of Phase 1 scan results")
    results = []
    for cve in cves:
        fixed = cve.get("fixedVersion")
        if fixed is not None and not isinstance(fixed, str):
            raise ValueError("Expected fixedVersion to be a string or null")
        fixed = (fixed or "").strip() or None
        results.append({
            **{key: cve[key] for key in ("id", "package", "installedVersion")},
            "fixedVersion": fixed,
            "fixedVersionAvailable": fixed is not None,
        })
    # TODO: Assess compatibility with SemVer, an isolated install, build, and tests.
    return results


def cli() -> int:
    parser = argparse.ArgumentParser(prog="ctpr")
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="Check Phase 1 function candidates with Jelly")
    check.add_argument("app", type=Path)
    check.add_argument("--functions", required=True, type=Path, help="Phase 1 extraction JSON")
    check.add_argument("--entry", type=Path, default=Path("dist"), help="App entry file or directory (default: dist)")
    compat = commands.add_parser("compat", help="Report whether a fixed version is listed")
    compat.add_argument("--cves", required=True, type=Path, help="Phase 1 scan JSON")
    args = parser.parse_args()
    try:
        if args.command == "compat":
            cves = json.loads(args.cves.read_text(encoding="utf-8"))
            results = fixed_version_availability(cves)
        else:
            findings = json.loads(args.functions.read_text(encoding="utf-8"))
            results = check_findings(args.app.resolve(), findings, args.entry)
        print(json.dumps(results, indent=2))
        return 0
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"ctpr {args.command} failed: {error}", file=sys.stderr)
        return 1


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
