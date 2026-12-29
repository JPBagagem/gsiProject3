"""Check function reachability in a compiled Node.js app using Jelly."""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

from vf_extract.helpers.calls import call_at, callee_of, literal_args_of
from vf_extract.helpers.changed_fns import fingerprint, function_nodes, is_assigned, source_position
from vf_extract.pipeline.s05_compat import ROOT, check_upgrades, exclude_flag, group_upgrades, release_files
from vf_extract.pipeline.s06_decide import decide
from vf_extract.pipeline.s04_exploit import exploit
from vf_extract.pipeline.s11_publish import publish
from vf_extract.pipeline.s08_migrate import migrate
from vf_extract.pipeline.s09_mitigate import mitigate
from vf_extract.pipeline.s07_upgrade import apply_upgrades
from vf_extract.pipeline.s10_validate import validate
from vf_extract.helpers.dynamic import executed_functions, executed_paths, v8_range


COUNTERS = {
    "package": "entryPackagesThatMayDependOnVulnerablePackages",
    "module": "entryPackageModulesThatMayDependOnVulnerableModules",
    "function": "entryPackageFunctionsThatMayReachVulnerableFunctions",
    "callSite": "entryPackageCallsThatMayReachVulnerableFunctions",
}
MATCHES = "functionsWithVulnerabilityLocationMatches"
# Jelly's diagnostics only have totals. Its log names the vulnerability, by npm.url, on each line.
LOG_LINES = {
    "found": re.compile(r"Detected vulnerable function (.+) \(vulnerability: (\d+)\)"),
    "package": re.compile(r"Vulnerability warning: Entry package (.+) depends on package with vulnerability (\d+)"),
    "module": re.compile(r"Vulnerability warning: Entry package module (.+) depends on module with vulnerability (\d+)"),
    "function": re.compile(
        r"Vulnerability warning: Entry package function (?!call site )(.+) may reach function with vulnerability (\d+)"
    ),
    "callSite": re.compile(
        r"Vulnerability warning: Entry package function call site (.+) may reach function with vulnerability (\d+)"
    ),
}
# Jelly also logs how many lines of each kind it wrote.
LOG_TOTALS = {
    "package": "  Entry packages that depend on package with vulnerability: ",
    "module": "  Entry package modules that depend on module with vulnerability: ",
    "function": "  Entry package functions that may reach function with vulnerability: ",
    "callSite": "  Entry package function call site that may reach function vulnerability: ",
}
UNCONFIRMED = {
    "fixed": "The installed code matches the version after the fix",
    "unclear": "The installed code does not clearly match the version before or after the fix",
    "modified": "The installed code differs from the published release of this version",
}
# The vulnerability can act without a call to any function, so an unreachable function proves nothing.
NO_CALL_CWES = {
    "CWE-506": "The package can contain malicious code (CWE-506), which can run without a call to the function",
    "CWE-1188": "The vulnerability is an insecure default (CWE-1188), which can apply without a call to the function",
}
# Anything else, such as a warning or parse error, still goes to stderr.
ROUTINE_LOG = re.compile(
    r"\s|Loading vulnerability|Analyzing module|Analyzed packages|Detected vulnerable|Call edges|Calls with"
    r"|Functions with|Analysis (time|errors|diagnostics)|Vulnerability |Call graph written"
)


def run_jelly(app: Path, spec: Path, entry: Path = Path("dist"),
              exclude: tuple[str, ...] = (), graph: Path | None = None) -> tuple[dict, list, list[str]]:
    """Run Jelly with the vulnerability spec. It also writes its call graph to `graph`, if given."""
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
        process = subprocess.run(
            [
                ROOT / "node_modules/.bin/jelly", "--basedir", app, *exclude_flag(exclude),
                "--no-tty", "--loglevel", "info", "--vulnerabilities-full", "-v", spec,
                "--diagnostics-json", diagnostics, "--callstacks-json", stacks,
                *(["--callgraph-json", graph] if graph else []),
                "--", target.relative_to(app),
            ],
            cwd=app,
            stdout=subprocess.PIPE,
            encoding="utf-8",
        )
        log = process.stdout.splitlines()
        for line in log:
            if line and (process.returncode or not ROUTINE_LOG.match(line)):
                print(line, file=sys.stderr)
        process.check_returncode()
        return (
            json.loads(diagnostics.read_text(encoding="utf-8")),
            json.loads(stacks.read_text(encoding="utf-8")),
            log,
        )


def count_by_vulnerability(log: list[str]) -> dict[str, dict[str, Counter]]:
    """Count the log lines of each kind, by vulnerability and then by code location."""
    counts = {kind: {} for kind in LOG_LINES}
    for line in log:
        for kind, pattern in LOG_LINES.items():
            if match := pattern.fullmatch(line):
                location, vulnerability = match.groups()
                counts[kind].setdefault(vulnerability, Counter())[location] += 1
    # A line we fail to read could turn a reachable CVE into an unreachable one, so stop instead.
    for level, prefix in LOG_TOTALS.items():
        parsed = sum(locations.total() for locations in counts[level].values())
        if f"{prefix}{parsed}" not in log:
            raise ValueError(f"Cannot read Jelly's {level} results. Its log format may have changed")
    return counts


def entry_call(app: Path, location: dict) -> tuple[str, int, str | None, bool | None] | None:
    """The app call that starts a Jelly call stack, or None when it is inside node_modules."""
    file = os.path.relpath(location["filename"], app)
    if "node_modules" in Path(file).parts:
        return None
    try:
        call = call_at((app / file).read_bytes(), location["start"]["line"], location["start"]["column"])
    except OSError:
        call = None
    return file, location["start"]["line"], callee_of(call), literal_args_of(call)


def summarize(app: Path, diagnostics: dict, stacks: list) -> dict:
    summary = diagnostics["vulnerabilities"]
    levels = {level: summary[counter] for level, counter in COUNTERS.items()}
    matches = summary[MATCHES]
    if any(type(count) is not int or count < 0 for count in [matches, *levels.values()]):
        raise ValueError("Jelly returned invalid vulnerability counts")

    paths = []
    entry_calls = set()
    for entry in stacks:
        for stack in entry["paths"]["stacks"]:
            if stack:
                locations = [call["sourceLocation"] for call in stack]
                entry_calls.add(entry_call(app, locations[0]))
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
        "entryCalls": [{"file": f, "line": n, "callee": c, "literalArgs": a} for f, n, c, a in sorted(
            (item for item in entry_calls if item), key=lambda item: (item[0], item[1], item[2] or "", str(item[3])))],
        "targetFunction": target,
        "level": level,
        "levels": levels,
    }


def compare_versions(app: Path, package: str, version: str, matches: list[tuple[str, str, dict]]) -> str:
    """Compare installed functions with the fix, as in Ponta et al. (2020), section 2.2, then with the release."""
    if not matches:
        return "not-compared"
    compared = [(code, item["preFix"], item["postFix"]) for _, code, item in matches if "preFix" in item]
    # A function that is the same on both sides says nothing about the version.
    vulnerable = any(code == before and code not in after for code, before, after in compared)
    fixed = any(code != before and code in after for code, before, after in compared)
    if vulnerable or fixed:
        return "unclear" if vulnerable and fixed else "vulnerable" if vulnerable else "fixed"
    files = release_files(app, package, version)
    if files is None:
        return "unclear" if compared else "not-compared"
    published = all(
        code in {fingerprint(node) for name, _, node in function_nodes(files.get(file, b"")) if name == item["name"]}
        for file, code, item in matches
    )
    return "published" if published else "modified"


def installed_specs(app: Path, finding: dict, package_paths: list[str]) -> tuple[list[dict], bool, list, list[dict]]:
    package = finding["package"]
    version = finding["installedVersion"]
    if not re.fullmatch(r"(?:@[\w-][\w.-]*/)?[\w-][\w.-]*", package, re.ASCII):
        return [], False, [], []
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
    compared = []
    located = []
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
                for name, declaration, node in function_nodes(source):
                    if name == candidate["name"]:
                        matches.append((is_assigned(declaration), file, source, node))
            # A model only gives a name, so it can mean either kind. A declared function is the likelier one.
            assigned = candidate.get("assigned", False) if filename else all(kind for kind, *_ in matches)
            matches = [match for match in matches if match[0] == assigned]
            if len(matches) == 1:
                _, file, source, node = matches[0]
                spec = {
                    "functionName": candidate["name"],
                    "npm": {"name": package, "range": version},
                    "loc": {
                        "filename": file.relative_to(root).as_posix(),
                        "start": source_position(source, node.start_point, node.start_byte),
                        "end": source_position(source, node.end_point, node.end_byte),
                    },
                }
                resolved.add(index)
                compared.append((spec["loc"]["filename"], fingerprint(node), candidate))
                located.append({
                    "name": candidate["name"], "file": file.resolve().relative_to(app).as_posix(),
                    "startLine": spec["loc"]["start"]["line"], "offsets": v8_range(source, node),
                })
                if spec not in specs:
                    specs.append(spec)
    return specs, len(roots) == 1 and len(resolved) == len(candidates), compared, located


def unchecked_reason(finding: dict, loaded: bool = True) -> str | None:
    """Say why no path to the functions does not make the finding unreachable, if a reason applies.

    When the app no longer loads the package, none of its code runs except what package.json can start at install time.
    """
    notes = [note for note in finding.get("incomplete") or []
             if loaded or note.partition(": ")[0].endswith("package.json")]
    if notes:
        return "The fix also changes code that the function check does not cover: " + "; ".join(notes)
    return next((NO_CALL_CWES[cwe] for cwe in finding.get("cweIds", []) if cwe in NO_CALL_CWES), None)


def check_findings(app: Path, findings: list, entry: Path, verify: bool = False, dynamic: bool = False,
                   commands: dict | None = None, exclude: tuple[str, ...] = ()) -> list[dict]:
    if not isinstance(findings, list):
        raise ValueError("Expected a JSON array of Phase 1 extraction results")
    # The same Jelly run also checks the functions that the fixed release changes.
    releases = {index: {**finding, "error": None, **finding["release"]}
                for index, finding in enumerate(findings) if finding.get("release")}
    results = check_functions(app, [*findings, *releases.values()], entry, verify, dynamic, commands, exclude)
    for index, broad in zip(releases, results[len(findings):], strict=True):
        # The release can change unrelated functions, so it can only rule the CVE out. It never makes it reachable.
        if (results[index]["status"] == "inconclusive" and broad["status"] == "unreachable"
                and results[index].get("installedCode") not in UNCONFIRMED):
            results[index] = {**broad, "ruledOutBy": {key: findings[index]["release"][key] for key in ("before", "fixed")}}
    return results[:len(findings)]


def check_functions(app: Path, findings: list, entry: Path, verify: bool, dynamic: bool,
                    commands: dict | None, exclude: tuple[str, ...]) -> list[dict]:
    lock = app / "package-lock.json"
    packages = {}
    if lock.is_file():
        packages = json.loads(lock.read_text(encoding="utf-8")).get("packages", {})
    prepared = []
    combined = {}
    for finding in findings:
        specs, resolved, matches, located = installed_specs(app, finding, list(packages))
        installed = None
        if verify:
            installed = compare_versions(app, finding["package"], finding["installedVersion"], matches)
        ids = set()
        for spec in specs:
            entry_id = str(len(combined))
            shared = combined.setdefault(
                json.dumps(spec, sort_keys=True), {**spec, "npm": {**spec["npm"], "url": entry_id}}
            )
            ids.add(shared["npm"]["url"])
        prepared.append((finding, ids, resolved, installed, located))

    executed, paths = {}, {}
    if combined:
        with tempfile.TemporaryDirectory(prefix="ctpr-spec-") as directory:
            spec_file = Path(directory) / "spec.json"
            spec_file.write_text(json.dumps(list(combined.values())), encoding="utf-8")
            graph_file = Path(directory) / "graph.json" if dynamic else None
            _, stacks, log = run_jelly(app, spec_file, entry, exclude, graph_file)
            if dynamic and (executed := executed_functions(app, commands)):
                paths = executed_paths(app, json.loads(graph_file.read_text(encoding="utf-8")), executed, packages)
        counts = count_by_vulnerability(log)

    results = []
    for finding, ids, resolved, installed, located in prepared:
        result = {key: finding[key] for key in ("id", "package", "installedVersion")}
        if verify:
            result["installedCode"] = installed
        ran, linked = [], []
        for function in located:
            offsets = function.pop("offsets")
            if path := paths.get((function["file"], offsets)):
                linked.append((path, function["name"]))
            if offsets in executed.get(function["file"], ()) and function not in ran:
                ran.append(function)
        if dynamic:
            result.update(executedFunctions=ran, pathStart=None)
        if not ids:
            results.append({
                **result, "reachable": False, "status": "inconclusive", "evidence": None,
                "vulnerableNodeFound": False, "path": [], "entryCalls": [],
                "targetFunction": None,
                "reason": finding.get("error") or unchecked_reason(finding) or "No unique installed function matched",
            })
            continue
        totals = {}
        for level, counter in COUNTERS.items():
            # One location can reach several functions of the same CVE, but counts once.
            locations = Counter()
            for entry_id in ids:
                locations |= counts[level].get(entry_id, Counter())
            totals[counter] = locations.total()
        found = ids & counts["found"].keys()
        totals[MATCHES] = len(found)
        report = summarize(
            app, {"vulnerabilities": totals},
            [item for item in stacks if item["vulnerability"]["npm"]["url"] in ids],
        )
        status = "reachable" if report["reachable"] else (
            "unreachable" if resolved and found == ids else "inconclusive"
        )
        evidence = "static" if report["reachable"] else None
        if ran:
            evidence = "combined" if evidence else "dynamic"
            status = "reachable"
            report.update(reachable=True, targetFunction=report["targetFunction"] or ran[0]["name"])
        elif linked and not evidence:
            # Neither method found the function alone, but Jelly has a path to it from a function that ran.
            path, target = min(linked, key=lambda item: len(item[0]))
            evidence = "dynamic-path"
            status = "reachable"
            report.update(reachable=True, targetFunction=target,
                          path=[f"{step['file']}:{step['startLine']}" for step in path])
            result["pathStart"] = path[0]
        result.update(report, status=status, evidence=evidence)
        if exclude and status != "reachable":
            # A path can go through a package that Jelly did not read, so no path proves nothing.
            result.update(status="inconclusive", reason="No path found, but the analysis excluded " + ", ".join(exclude))
        if status != "reachable" and (reason := unchecked_reason(finding)):
            result.update(status="inconclusive", reason=reason)
        if installed in UNCONFIRMED:
            # The path and the executed functions stay in the result as evidence for the manual review.
            result.update(reachable=False, status="inconclusive", reason=UNCONFIRMED[installed])
        results.append(result)
    return results


def cli() -> int:
    parser = argparse.ArgumentParser(prog="ctpr")
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="Check Phase 1 function candidates with Jelly")
    check.add_argument("app", type=Path)
    check.add_argument("--functions", required=True, type=Path, help="Phase 1 extraction JSON")
    check.add_argument("--entry", type=Path, default=Path("dist"), help="App entry file or directory (default: dist)")
    check.add_argument("--verify-code", action="store_true",
                       help="Compare the installed functions with the fix and with the published release")
    check.add_argument("--dynamic", action="store_true",
                       help="Also run the app's tests in a temporary copy, and count the functions they execute as reachable")
    compat = commands.add_parser("compat", help="Try one target version per package in an isolated copy")
    compat.add_argument("app", type=Path)
    compat.add_argument("--cves", required=True, type=Path, help="Phase 1 scan JSON")
    compat.add_argument("--entry", type=Path, default=Path("dist"),
                        help="App entry file or directory, for the risk metrics (default: dist)")
    choose = commands.add_parser("decide", help="Choose one action per upgrade group and write deferred-cves.json")
    choose.add_argument("--reachability", required=True, type=Path, help="ctpr check JSON")
    choose.add_argument("--compat", required=True, type=Path, help="ctpr compat JSON")
    choose.add_argument("--deferred-out", type=Path, default=Path("deferred-cves.json"),
                        help="File for the deferred CVEs, replaced if it exists (default: deferred-cves.json)")
    upgrade = commands.add_parser("upgrade", help="Apply the upgrades that ctpr decide chose, in the app's checkout")
    upgrade.add_argument("app", type=Path)
    upgrade.add_argument("--decisions", required=True, type=Path, help="ctpr decide JSON")
    agent = commands.add_parser("migrate", help="Agent B: install the target of each breaking upgrade and migrate the app's code")
    agent.add_argument("app", type=Path)
    agent.add_argument("--decisions", required=True, type=Path, help="ctpr decide JSON")
    agent.add_argument("--compat", required=True, type=Path, help="ctpr compat JSON")
    agent.add_argument("--reachability", required=True, type=Path, help="ctpr check JSON")
    agent.add_argument("--retry", action="store_true",
                       help="Skip the install and give the agent the failed attempt in CTPR_ATTEMPT_DIR, for validate --revise")
    fence = commands.add_parser("mitigate", help="Agent C: remove the app calls that reach the vulnerable function of each group to mitigate")
    fence.add_argument("app", type=Path)
    fence.add_argument("--decisions", required=True, type=Path, help="ctpr decide JSON")
    fence.add_argument("--reachability", required=True, type=Path, help="ctpr check JSON")
    fence.add_argument("--retry", action="store_true",
                       help="Give the agent the failed attempt in CTPR_ATTEMPT_DIR, for validate --revise")
    judge = commands.add_parser("exploit", help="Estimate whether each reachable CVE can happen in the app, to rank PR priority")
    judge.add_argument("--reachability", required=True, type=Path, help="ctpr check JSON")
    check_fix = commands.add_parser("validate", help="Build, test, scan and check the remediated app, up to three times")
    check_fix.add_argument("app", type=Path)
    check_fix.add_argument("--decisions", required=True, type=Path, help="ctpr decide JSON")
    check_fix.add_argument("--functions", required=True, type=Path, help="Phase 1 extraction JSON")
    check_fix.add_argument("--entry", type=Path, default=Path("dist"), help="App entry file or directory (default: dist)")
    check_fix.add_argument("--reachability", required=True, type=Path,
                           help="ctpr check JSON from before the remediation")
    check_fix.add_argument("--out", type=Path, default=Path("validation"),
                           help="Folder for the result and logs of each attempt (default: validation)")
    check_fix.add_argument("--revise", help="Shell command run in the app after a failed attempt, such as an agent. "
                                            "CTPR_ATTEMPT_DIR names the failed attempt's folder")
    output = commands.add_parser("publish", help="Open a PR for a validated remediation, or Issues for a manual review")
    output.add_argument("app", type=Path, help="Root of the app's git repository, with a GitHub remote")
    output.add_argument("--decisions", required=True, type=Path, help="ctpr decide JSON")
    output.add_argument("--validation", required=True, type=Path, help="ctpr validate JSON")
    output.add_argument("--dry-run", action="store_true", help="Print what would be opened, and change nothing")
    output.add_argument("--reachability", type=Path, help="ctpr check JSON, for the call paths in the PR")
    output.add_argument("--compat", type=Path, help="ctpr compat JSON, for the metrics and tests in the PR")
    output.add_argument("--max-open-prs", type=int,
                        help="Open no PR while this many ctpr PRs are open (default: maxOpenPrs in ctpr.json, else 5)")
    output.add_argument("--untracked-before", type=Path,
                        help="Output of git ls-files -z --others --exclude-standard from before the remediation. "
                             "New untracked files are then committed too")
    output.add_argument("--exploitability", type=Path,
                        help="ctpr exploit JSON. A reachable CVE that is not exploitable then gets medium-priority")
    for command in (compat, check_fix):
        command.add_argument("--build", help="Shell command that builds the app, in place of its npm build script")
    for command in (check, compat, check_fix):
        command.add_argument("--test", help="Shell command that runs the app's tests, in place of its npm test script")
        command.add_argument("--exclude-packages", type=lambda names: tuple(filter(None, names.split(","))), default=(),
                             metavar="NAMES", help="Comma-separated packages that Jelly does not analyze. "
                                                   "A CVE with no path found is then inconclusive")
    args = parser.parse_args()
    commands = {"build": getattr(args, "build", None), "tests": getattr(args, "test", None)}
    succeeded = True
    try:
        if args.command == "exploit":
            results = exploit(json.loads(args.reachability.read_text(encoding="utf-8")))
        elif args.command == "migrate":
            attempt = os.environ.get("CTPR_ATTEMPT_DIR") if args.retry else None
            if args.retry and not attempt:
                raise ValueError("--retry needs CTPR_ATTEMPT_DIR, which ctpr validate sets for --revise")
            results = migrate(args.app.resolve(), *(json.loads(path.read_text(encoding="utf-8"))
                                                    for path in (args.decisions, args.compat, args.reachability)),
                              Path(attempt) if attempt else None)
            succeeded = all(result["status"] == "migrated" for result in results)
        elif args.command == "mitigate":
            attempt = os.environ.get("CTPR_ATTEMPT_DIR") if args.retry else None
            if args.retry and not attempt:
                raise ValueError("--retry needs CTPR_ATTEMPT_DIR, which ctpr validate sets for --revise")
            results = mitigate(args.app.resolve(), *(json.loads(path.read_text(encoding="utf-8"))
                                                     for path in (args.decisions, args.reachability)),
                               Path(attempt) if attempt else None)
            succeeded = all(result["status"] == "mitigated" for result in results)
        elif args.command == "publish":
            results = publish(args.app.resolve(), *(json.loads(path.read_text(encoding="utf-8"))
                                                    for path in (args.decisions, args.validation)), args.dry_run,
                              set(filter(None, args.untracked_before.read_text(encoding="utf-8").split("\0")))
                              if args.untracked_before else None,
                              *(json.loads(path.read_text(encoding="utf-8")) if path else []
                                for path in (args.reachability, args.compat)),
                              args.max_open_prs,
                              json.loads(args.exploitability.read_text(encoding="utf-8"))
                              if args.exploitability else None)
        elif args.command == "validate":
            results = validate(args.app.resolve(), *(json.loads(path.read_text(encoding="utf-8"))
                                                     for path in (args.decisions, args.functions, args.reachability)),
                               args.out, args.entry, args.revise, commands, args.exclude_packages)
        elif args.command == "upgrade":
            results = apply_upgrades(args.app.resolve(), json.loads(args.decisions.read_text(encoding="utf-8")))
        elif args.command == "decide":
            results, deferred = decide(*(json.loads(path.read_text(encoding="utf-8"))
                                         for path in (args.reachability, args.compat)))
            args.deferred_out.write_text(json.dumps(deferred, indent=2) + "\n", encoding="utf-8")
        elif args.command == "compat":
            cves = json.loads(args.cves.read_text(encoding="utf-8"))
            results = check_upgrades(args.app.resolve(), group_upgrades(cves), args.entry, commands, args.exclude_packages)
        else:
            findings = json.loads(args.functions.read_text(encoding="utf-8"))
            results = check_findings(args.app.resolve(), findings, args.entry, args.verify_code, args.dynamic, commands,
                                     args.exclude_packages)
        print(json.dumps(results, indent=2))
        return 0 if succeeded else 1
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError, TypeError,
            AttributeError) as error:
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
        diagnostics, stacks, _ = run_jelly(app, args.spec.resolve())
        report = summarize(app, diagnostics, stacks)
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
