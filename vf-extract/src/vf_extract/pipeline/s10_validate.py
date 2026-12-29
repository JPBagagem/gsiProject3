"""Validate the remediations in the app's checkout, with at most three attempts."""

import json
import os
import subprocess
from pathlib import Path

from vf_extract.pipeline.s05_compat import check_upgrades, group_upgrades, run, step_command
from vf_extract.pipeline.s01_scan import scan

ATTEMPTS = 3
REMEDIATED = ("upgrade", "migrate", "mitigate")
# Evidence from the app's tests, which Jelly alone cannot check again.
DYNAMIC = ("dynamic", "combined", "dynamic-path")


def save(folder: Path, name: str, data) -> None:
    (folder / name).write_text(data if isinstance(data, str) else json.dumps(data, indent=2) + "\n", encoding="utf-8")


def build_and_test(app: Path, folder: Path, commands: dict | None) -> dict:
    """Run the build, if there is one, and the tests, and keep the end of each output in the attempt's folder."""
    result = {"build": "missing", "tests": "missing"}
    for step in ("build", "tests"):
        if not (command := step_command(app, step, commands)):
            continue
        passed, output = run(command, app)
        save(folder, f"{step}.log", output + "\n")
        result[step] = "passed" if passed else "failed"
        if not passed:
            break
    return result


def cve_key(item: dict) -> tuple[str, str, str]:
    return item["id"], item["package"], item["installedVersion"]


def was_loaded(before: dict | None) -> bool:
    """Say whether Jelly saw the app load the package before the mitigation, so that it can also see that it is gone."""
    # Without static evidence the app loads it in a way that Jelly misses, unless nothing reached the function at all.
    return bool(before and before.get("vulnerableNodeFound")
                and (before.get("evidence") in ("static", "combined") or before["status"] == "unreachable"))


def left_status(group: dict, row: dict | None, before: dict | None, finding: dict, exclude: tuple[str, ...]) -> str:
    """The status of a CVE that the scan still reports. before is its ctpr check result from before the remediation."""
    from vf_extract.pipeline.s03_check import unchecked_reason  # check.py imports this module for its CLI
    if row is None:
        return "inconclusive"
    # ctpr check calls this inconclusive, because Jelly may have failed to match the function. If Jelly did match
    # it before the mitigation, the app no longer loads the package. Any reason that still applies then means that
    # more is unknown.
    if (group["action"] == "mitigate" and was_loaded(before) and row["status"] == "inconclusive"
            and row.get("reason") in (None, unchecked_reason(finding))
            and not exclude and not unchecked_reason(finding, loaded=False)
            and row.get("vulnerableNodeFound") is False and row.get("level") is None):
        return "not-loaded"
    return row["status"]


def attempt(app: Path, groups: list[dict], functions: list, before: dict, entry: Path, folder: Path,
            commands: dict | None, exclude: tuple[str, ...] = ()) -> dict:
    folder.mkdir(parents=True, exist_ok=True)
    result = build_and_test(app, folder, commands)
    if result["build"] == "failed" or result["tests"] != "passed":
        # No test script means nothing shows that the app still works.
        reason = {"failed": "The tests failed", "missing": "The app has no test script"}.get(result["tests"])
        reason = "The build failed" if result["build"] == "failed" else reason
        return {**result, "passed": False, "reason": reason, "groups": []}

    cves = scan(app)
    save(folder, "scan.json", cves)
    wanted = {(cve, group["package"]) for group in groups for cve in group["cves"]}
    left = [cve for cve in cves if (cve["id"], cve["package"]) in wanted]
    # A CVE that is still reported must now be unreachable. Only ctpr check can show that.
    left_keys = {cve_key(c) for c in left}
    findings = [f for f in functions if cve_key(f) in left_keys]
    reachability = []
    if findings:
        from vf_extract.pipeline.s03_check import check_findings  # check.py imports this module for its CLI
        # An agent can leave a usage that Jelly does not see, such as a computed require, so also run the tests.
        dynamic = (any(before.get(cve_key(f), {}).get("evidence") in DYNAMIC for f in findings)
                   or any(g["action"] == "mitigate" and (f["id"], f["package"]) in {(i, g["package"]) for i in g["cves"]}
                          for g in groups for f in findings))
        reachability = check_findings(app, findings, entry, dynamic=dynamic, commands=commands, exclude=exclude)
    save(folder, "reachability.json", reachability)
    # Recorded as evidence: an upgrade that is still possible for what is left.
    compat = check_upgrades(app, group_upgrades(left), entry, commands, exclude) if left else []
    save(folder, "compat.json", compat)

    rows = {cve_key(r): r for r in reachability}
    extracted = {cve_key(f): f for f in findings}
    checked = []
    for group in groups:
        remaining = [c for c in left if c["package"] == group["package"] and c["id"] in group["cves"]]
        status = {c["id"]: left_status(group, rows.get(cve_key(c)), before.get(cve_key(c)),
                                        extracted.get(cve_key(c), {}), exclude) for c in remaining}
        # Where a revision has to look.
        calls = {f"{call['file']}:{call['line']}" for c in remaining
                 for call in rows.get(cve_key(c), {}).get("entryCalls", [])}
        checked.append({
            "package": group["package"], "installedVersion": group["installedVersion"],
            "action": group["action"], "cves": group["cves"], "remaining": status, "callsLeft": sorted(calls),
            "passed": all(s in ("unreachable", "not-loaded") for s in status.values()),
        })
    passed = all(g["passed"] for g in checked)
    reason = "Every CVE is fixed or unreachable" if passed else "Some CVEs are still reachable or not checked"
    return {**result, "passed": passed, "reason": reason, "groups": checked}


def validate(app: Path, decisions: list, functions: list, reachability: list, out: Path,
             entry: Path = Path("dist"), revise: str | None = None, commands: dict | None = None,
             exclude: tuple[str, ...] = ()) -> dict:
    """reachability is the ctpr check result from before the remediation."""
    if not all(isinstance(x, list) for x in (decisions, functions, reachability)):
        raise ValueError("Expected the JSON arrays of ctpr decide, the extraction results and ctpr check")
    groups = [g for g in decisions if g["action"] in REMEDIATED]
    if not groups:
        return {"status": "nothing-to-validate", "attempts": []}
    before = {cve_key(r): r for r in reachability}
    attempts = []
    for number in range(1, ATTEMPTS + 1):
        folder = out / f"attempt-{number}"
        result = {"attempt": number, **attempt(app, groups, functions, before, entry, folder, commands, exclude),
                  "logs": str(folder)}
        save(folder, "result.json", result)
        attempts.append(result)
        if result["passed"]:
            return {"status": "passed", "attempts": attempts}
        if not revise or number == ATTEMPTS:
            break
        # The revision, such as an agent, reads the failed attempt's folder and changes the checkout.
        process = subprocess.run(revise, shell=True, cwd=app, capture_output=True, text=True,
                                 env={**os.environ, "CTPR_ATTEMPT_DIR": str(folder.resolve())})
        save(folder, "revise.log", process.stdout + process.stderr)
        result["revise"] = "passed" if process.returncode == 0 else "failed"
        save(folder, "result.json", result)
    return {"status": "failed", "attempts": attempts}
