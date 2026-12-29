"""Compare ctpr check with a Trivy-only baseline on the evaluation apps. See precision.md.

Pass --verify-code or --dynamic to run ctpr check with that option. Pass --new WORK_DIR, the folder of select_apps.py,
to also evaluate the applications of the selection rule, alone and together with the first ones. With --dynamic, their
tests run in a Docker container, as in select_apps.py.
"""

import json
import os
import re
import subprocess
import sys
from collections import Counter
from math import sqrt
from pathlib import Path
from unittest import mock

from bench_jelly_options import check_with
from vf_extract.check import check_findings, run_jelly
from vf_extract.exploit import exploit

EVAL = Path(__file__).resolve().parent
STATUSES = ["reachable", "unreachable", "inconclusive"]


def wilson(successes: int, total: int) -> tuple[float, float]:
    """Return the 95% Wilson score interval."""
    z = 1.959964
    share = successes / total
    center = (share + z**2 / (2 * total)) / (1 + z**2 / total)
    margin = z * sqrt(share * (1 - share) / total + z**2 / (4 * total**2)) / (1 + z**2 / total)
    return center - margin, center + margin


def share(successes: int, total: int) -> str:
    if not total:
        return "-"
    low, high = wilson(successes, total)
    return f"{successes}/{total} = {successes / total:.1%} ({max(low, 0.0):.1%} to {min(high, 1.0):.1%})"


def loaded_packages(app: Path, entry: Path) -> set[tuple[str, str]]:
    """The (package, version) pairs of which Jelly reads at least one file from the app's entry."""
    # Jelly needs a specification to run. Any will do, because only the list of files is used.
    spec = EVAL / "specs/jelly/lodash-template-4.17.20.json"
    _, _, log = run_jelly(app, spec, entry)
    return {match.groups() for line in log if (match := re.match(r"Analyzing module (.+?)@([^:@]+):", line))}


def run_in_container(command: list[str], cwd: Path, extra_env: dict[str, str]) -> tuple[bool, str]:
    """Replace vf_extract.compat.run for the tests of third-party applications."""
    # V8 reports absolute paths, so the folder has the same path inside the container.
    process = subprocess.run([
        "docker", "run", "--rm", "--init", "--user", f"{os.getuid()}:{os.getgid()}",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "2500m", "--pids-limit", "1024",
        "--env", "HOME=/tmp", "--env", "CI=true", *(arg for item in extra_env.items() for arg in ("--env", "=".join(item))),
        "--volume", f"{cwd.parent}:{cwd.parent}", "--workdir", cwd,
        "node:22-bookworm", "timeout", "--kill-after=10", "600", *command,
    ], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    if process.returncode == 125:
        raise SystemExit(f"Docker could not start the container:\n{process.stdout}")
    return process.returncode == 0, "\n".join(process.stdout.strip().splitlines()[-40:])


def load(name: str) -> dict:
    return json.loads((EVAL / name).read_text(encoding="utf-8"))


def collect(functions: dict, expected: list, check, location) -> list[tuple]:
    """Return (app, result, label, whether the app loads the package) for each finding."""
    labels = {
        (case["app"], case["package"], case["installedVersion"], cve["id"]): cve
        for case in expected
        for cve in case["cves"]
    }
    rows = []
    # Each entry in the functions file is one Trivy finding.
    for app, findings in functions.items():
        packages = loaded_packages(*location(app))
        for result in check(app, findings):
            key = (app, result["package"], result["installedVersion"], result["id"])
            if key not in labels:
                raise SystemExit(f"Label this finding first: {' '.join(key)}")
            rows.append((app, result, labels[key], (result["package"], result["installedVersion"]) in packages))
    return rows


def main() -> None:
    verify, dynamic = "--verify-code" in sys.argv, "--dynamic" in sys.argv
    work = Path(sys.argv[sys.argv.index("--new") + 1]).resolve() if "--new" in sys.argv else None
    first = collect(
        load("functions.json"), load("expected.json"),
        lambda app, findings: check_with([], app, findings, verify, dynamic),
        lambda app: (EVAL / "apps" / app, Path("lib" if app == "json-server" else "dist")),
    )
    if not work:
        report(first)
        return
    entries = {item["repository"]: Path(item["entry"]) for item in load("selection.json") if "entry" in item}

    def location(app: str) -> tuple[Path, Path]:
        return work / app.replace("/", "__"), entries[app]

    with mock.patch("vf_extract.dynamic.run", run_in_container):
        new = collect(
            load("new-functions.json"), load("new-expected.json"),
            lambda app, findings: check_findings(location(app)[0], findings, location(app)[1], verify, dynamic), location,
        )
    for title, rows in [("First applications", first), ("New applications", new), ("All applications", first + new)]:
        print(f"\n# {title}\n")
        report(rows)


def report(rows: list[tuple]) -> None:
    counts, labeled, verdicts, apps, wrong = Counter(), Counter(), Counter(), {}, []
    loaded = Counter()
    for app, result, cve, is_loaded in rows:
        label, status = cve["expectedStatus"], result["status"]
        counts[label, status] += 1
        loaded[label, is_loaded] += 1
        labeled[cve["expectedExploitable"], status] += 1
        if status != "unreachable":
            verdicts[cve["expectedExploitable"], exploit([result])[0]["exploitable"]] += 1
        apps.setdefault(app, Counter())[status] += 1
        if status not in (label, "inconclusive"):
            wrong.append(f"- {app} {result['package']} {result['installedVersion']} {result['id']}: "
                         f"labeled {label}, reported {status}")

    reachable = {status: counts["reachable", status] for status in STATUSES}
    total = {status: reachable[status] + counts["unreachable", status] for status in STATUSES}
    kept = total["reachable"] + total["inconclusive"]
    findings = sum(total.values())

    print("| App | Trivy alerts | Reachable | Unreachable | Inconclusive |")
    print("| --- | --- | --- | --- | --- |")
    for app, statuses in [*apps.items(), ("**Total**", total)]:
        print("|", " | ".join(map(str, [app, sum(statuses.values()), *(statuses[s] for s in STATUSES)])), "|")
    print("\n| Measure | Result (95% Wilson interval) |")
    print("| --- | --- |")
    for name, successes, size in [
        ("Trivy only: alerts labeled `reachable`", sum(reachable.values()), findings),
        ("Precision of `reachable`", reachable["reachable"], total["reachable"]),
        ("Precision of `unreachable`", counts["unreachable", "unreachable"], total["unreachable"]),
        ("Recall: findings labeled `reachable` that are reported `reachable`",
         reachable["reachable"], sum(reachable.values())),
        ("Findings labeled `reachable` that stay visible", sum(reachable.values()) - reachable["unreachable"],
         sum(reachable.values())),
        ("`inconclusive` findings labeled `reachable`", reachable["inconclusive"], total["inconclusive"]),
        ("`reachable` or `inconclusive` findings labeled `reachable`",
         reachable["reachable"] + reachable["inconclusive"], kept),
        ("Alerts removed by hiding `unreachable`", total["unreachable"], findings),
        ("Findings labeled `reachable` that this would hide", reachable["unreachable"], sum(reachable.values())),
    ]:
        print(f"| {name} | {share(successes, size)} |")

    print("\n| Filter | Alerts hidden | Of these, labeled `reachable` |\n| --- | --- | --- |")
    print("| None (Trivy only) | 0 | 0 |")
    print(f"| Hide packages that the app never loads | {loaded['reachable', False] + loaded['unreachable', False]} "
          f"| {loaded['reachable', False]} |")
    print(f"| Hide `unreachable` (function level) | {total['unreachable']} | {reachable['unreachable']} |")

    # Second meaning: a finding "matters" only when the bug can actually happen in the app.
    # Jelly cannot judge this, so compare each ctpr status with the by-hand exploitability label.
    yes = {status: labeled["yes", status] for status in STATUSES}
    unknown = {status: labeled["unknown", status] for status in STATUSES}
    exploitable = sum(yes.values())
    maybe = sum(unknown.values())
    reported_reachable = total["reachable"]
    print("\n## Second meaning: can the bug happen\n")
    print(f"Of the {sum(reachable.values())} findings labeled `reachable`, {exploitable} is labeled exploitable (`yes`), "
          f"{maybe} `unknown`, and the rest `no`. The other {findings - sum(reachable.values())} findings are not "
          "reachable, so their bug cannot happen through the missing function.\n")
    print("| ctpr status | Exploitable `yes` | `unknown` | `no` |")
    print("| --- | --- | --- | --- |")
    for status in STATUSES:
        no = apps_total(apps, status) - yes[status] - unknown[status]
        print("|", " | ".join(map(str, [f"`{status}`", yes[status], unknown[status], no])), "|")
    print("\n| Measure | Result (95% Wilson interval) |")
    print("| --- | --- |")
    for name, successes, size in [
        ("Trivy only: alerts that are exploitable (`yes`)", exploitable, findings),
        ("Trivy only: exploitable or `unknown`", exploitable + maybe, findings),
        ("`reachable` results that are exploitable (`yes`)", yes["reachable"], reported_reachable),
        ("`reachable` results that are exploitable or `unknown`",
         yes["reachable"] + unknown["reachable"], reported_reachable),
    ]:
        print(f"| {name} | {share(successes, size)} |")

    # Third meaning: ctpr exploit rates the findings that are not unreachable. It only ranks PR priority.
    lowered = sum(n for (label, verdict), n in verdicts.items() if verdict == "not-exploitable")
    print("\n## Priority: `ctpr exploit`\n")
    print("| Labeled exploitable | `not-exploitable` | `unknown` |")
    print("| --- | --- | --- |")
    for label in ("yes", "unknown", "no"):
        print(f"| `{label}` | {verdicts[label, 'not-exploitable']} | {verdicts[label, 'unknown']} |")
    print("\n| Measure | Result (95% Wilson interval) |")
    print("| --- | --- |")
    for name, successes, size in [
        ("`not-exploitable` results that are labeled `no`", verdicts["no", "not-exploitable"], lowered),
        ("`reachable` or `inconclusive` findings lowered to `not-exploitable`", lowered, kept),
        ("Findings labeled `yes` or `unknown` that were lowered (must be 0)",
         verdicts["yes", "not-exploitable"] + verdicts["unknown", "not-exploitable"], exploitable + maybe),
    ]:
        print(f"| {name} | {share(successes, size)} |")

    print("\nWrong results:\n" + "\n".join(wrong))


def apps_total(apps: dict, status: str) -> int:
    return sum(counter[status] for counter in apps.values())


if __name__ == "__main__":
    main()
