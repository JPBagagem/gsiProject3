"""Check the extracted functions against the published npm releases. See extraction.md.

For each finding, find the last release before the fix and the first fixed release on the same line. The linked
commit is confirmed when a function has the code from before the commit in the first one and from after it in the second.
"""

import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from functools import cache
from pathlib import Path

from precision import share
from vf_extract.changed_fns import fingerprint, function_nodes

EVAL = Path(__file__).resolve().parent


def number(version: str) -> tuple[int, ...]:
    return tuple(map(int, re.match(r"(\d+)\.(\d+)\.(\d+)", version).groups()))


@cache
def releases(package: str) -> list[str]:
    output = subprocess.run(["npm", "view", package, "versions", "--json"], capture_output=True, text=True, check=True).stdout
    versions = json.loads(output)
    return sorted((v for v in ([versions] if isinstance(versions, str) else versions) if re.fullmatch(r"\d+\.\d+\.\d+", v)), key=number)


@cache
def code(package: str, version: str) -> dict[tuple[str, str], frozenset[str]]:
    """The hashes of each named function in a release, by file and name."""
    with tempfile.TemporaryDirectory(prefix="ctpr-extraction-") as directory:
        name = subprocess.run(["npm", "pack", f"{package}@{version}", "--silent", "--pack-destination", directory],
                              capture_output=True, text=True, check=True).stdout.strip().splitlines()[-1]
        archive = (Path(directory) / name).read_bytes()
    found = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for member in tar:
            path = member.name.partition("/")[2]
            if member.isfile() and path.endswith((".js", ".cjs", ".mjs")) and not path.endswith(".min.js"):
                for function, _, node in function_nodes(tar.extractfile(member).read()):
                    found.setdefault((path, function), set()).add(fingerprint(node))
    return {key: frozenset(hashes) for key, hashes in found.items()}


def pair(package: str, installed: str, fixes: list[str]) -> tuple[str, str] | None:
    """The first fixed release above the installed one, and the release just before it."""
    published = releases(package)
    later = [v for v in fixes if re.fullmatch(r"\d+\.\d+\.\d+", v) and v in published and number(v) > number(installed)]
    if not later:
        return None
    fixed = min(later, key=number)
    return max((v for v in published if number(v) < number(fixed)), key=number), fixed


def changed(before: dict, after: dict) -> set[tuple[str, str]]:
    """The functions of the release before the fix that are different or gone in the fixed one."""
    return {key for key, hashes in before.items() if hashes != after.get(key)}


def grade(finding: dict, fixes: list[str]) -> dict:
    package = finding["package"]
    functions = [f for f in finding.get("functions") or [] if f.get("file")]
    row = {"id": finding["id"], "package": package, "installed": finding["installedVersion"], "functions": len(functions)}
    if not functions:
        return {**row, "result": "extraction-failed" if "error" in finding else "nothing-extracted"}
    if not (versions := pair(package, finding["installedVersion"], fixes)):
        return {**row, "result": "no-fixed-release"}
    before, after = (code(package, version) for version in versions)
    installed = code(package, finding["installedVersion"])
    names = {(f["file"], f["name"]) for f in functions}
    row.update(before=versions[0], fixed=versions[1], names=len(names), published=len(names & before.keys()),
               installed_names=len(names & installed.keys()), changed=len(names & changed(before, after)),
               release_changed=len(changed(before, after)))
    # Otherwise ctpr check can only say `reachable` or `inconclusive`.
    row["usable"] = row["installed_names"] == row["names"] and not finding.get("incomplete")
    confirmed = early = late = False
    for f in functions:
        key = (f["file"], f["name"])
        old, new = before.get(key, frozenset()), after.get(key, frozenset())
        # A function that the commit leaves as it was says nothing.
        if f.get("preFix") in f.get("postFix", []):
            continue
        confirmed |= f.get("preFix") in old and bool(new & set(f["postFix"]))
        early |= bool(old & set(f.get("postFix", [])))
        late |= f.get("preFix") in new
    if confirmed:
        result = "confirmed"
    elif early:
        result = "already-in-the-vulnerable-release"
    elif late:
        result = "not-in-the-fixed-release"
    elif row["changed"]:
        result = "changed-but-other-code"
    else:
        result = "not-found"
    return {**row, "result": result}


def main() -> None:
    if "--sample" in sys.argv:
        sample = json.loads((EVAL / "extraction-sample.json").read_text(encoding="utf-8"))
        report([(finding, finding["fixedVersions"]) for finding in sample])
        return
    fixes = {(case["package"], cve["id"]): cve["fixedVersions"]
             for case in json.loads((EVAL / "expected.json").read_text(encoding="utf-8")) for cve in case["cves"]}
    findings = {}
    for found in json.loads((EVAL / "functions.json").read_text(encoding="utf-8")).values():
        for finding in found:
            findings.setdefault((finding["id"], finding["package"], finding["installedVersion"]), finding)
    report([(finding, fixes[finding["package"], finding["id"]]) for finding in findings.values()])


def report(findings: list[tuple[dict, list[str]]]) -> None:
    with ThreadPoolExecutor(6) as pool:
        rows = list(pool.map(lambda item: grade(*item), findings))
    rows.sort(key=lambda r: (r["package"], r["id"], r["installed"]))
    if "--json" in sys.argv:
        print(json.dumps(rows, indent=2))
        return
    print("| CVE | Package | Compared releases | Names | In the installed release | Changed by the fixed release | Functions the release changes | Result |")
    print("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for r in rows:
        versions = f"{r['before']}, {r['fixed']}" if "fixed" in r else "-"
        print(f"| {r['id']} | {r['package']} {r['installed']} | {versions} | {r.get('names', 0)} | {r.get('installed_names', '-')} "
              f"| {r.get('changed', '-')} | {r.get('release_changed', '-')} | {r['result']} |")
    print("\n| Result | Findings |\n| --- | --- |")
    results = Counter(r["result"] for r in rows)
    for result, count in results.most_common():
        print(f"| {result} | {count} |")
    compared = [r for r in rows if "fixed" in r]
    extracted = [r for r in rows if r["functions"]]
    usable = [r for r in compared if r["usable"]]
    small = [r for r in compared if 0 < r["release_changed"] <= 5]
    print("\n| Measure | Result (95% Wilson interval) |\n| --- | --- |")
    for name, successes, size in [
        ("Findings with at least one extracted function", len(extracted), len(rows)),
        ("Compared findings whose fix is confirmed by the releases", results["confirmed"], len(compared)),
        ("Usable findings: every function is in the installed release, and nothing is `incomplete`", len(usable), len(rows)),
        ("Usable findings whose fix is confirmed by the releases",
         sum(r["result"] == "confirmed" for r in usable), len(usable)),
        ("Fixed releases that change 1 to 5 functions: all of them extracted",
         sum(r["changed"] == r["release_changed"] for r in small), len(small)),
    ]:
        print(f"| {name} | {share(successes, size)} |")


if __name__ == "__main__":
    main()
