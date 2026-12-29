"""Compare ctpr check with a Trivy-only baseline on the evaluation apps. See precision.md.

Pass --verify-code or --dynamic to run ctpr check with that option.
"""

import json
import re
import sys
from collections import Counter
from math import sqrt
from pathlib import Path

from bench_jelly_options import check_with
from vf_extract.pipeline.s03_check import run_jelly
from vf_extract.pipeline.s04_exploit import exploit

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


def loaded_packages(app: str) -> set[tuple[str, str]]:
    """The (package, version) pairs of which Jelly reads at least one file from the app's entry."""
    # Jelly needs a specification to run. Any will do, because only the list of files is used.
    spec = EVAL / "specs/jelly/lodash-template-4.17.20.json"
    _, _, log = run_jelly(EVAL / "apps" / app, spec, Path("lib" if app == "json-server" else "dist"))
    return {match.groups() for line in log if (match := re.match(r"Analyzing module (.+?)@([^:@]+):", line))}


def main() -> None:
    labels = {
        (case["app"], case["package"], case["installedVersion"], cve["id"]): cve
        for case in json.loads((EVAL / "expected.json").read_text(encoding="utf-8"))
        for cve in case["cves"]
    }
    # Each entry in functions.json is one Trivy finding.
    functions = json.loads((EVAL / "functions.json").read_text(encoding="utf-8"))
    counts, labeled, verdicts, apps, wrong = Counter(), Counter(), Counter(), {}, []
    loaded = Counter()
    for app, findings in functions.items():
        apps[app] = Counter()
        packages = loaded_packages(app)
        for result in check_with([], app, findings, "--verify-code" in sys.argv, "--dynamic" in sys.argv):
            key = (app, result["package"], result["installedVersion"], result["id"])
            cve, status = labels.get(key), result["status"]
            if cve is None:
                raise SystemExit(f"Label this finding in expected.json first: {' '.join(key)}")
            label = cve["expectedStatus"]
            counts[label, status] += 1
            loaded[label, (result["package"], result["installedVersion"]) in packages] += 1
            labeled[cve["expectedExploitable"], status] += 1
            if status != "unreachable":
                verdicts[cve["expectedExploitable"], exploit([result])[0]["exploitable"]] += 1
            apps[app][status] += 1
            if status not in (label, "inconclusive"):
                wrong.append(f"- {' '.join(key)}: labeled {label}, reported {status}")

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
    print(f"Of the 25 findings labeled `reachable`, {exploitable} is labeled exploitable (`yes`), "
          f"{maybe} `unknown`, and the rest `no`. The other {findings - 25} findings are not "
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
