"""Validate the remediations in the app's checkout, with at most three attempts."""

import json
import os
import subprocess
from pathlib import Path

from vf_extract.compat import check_upgrades, group_upgrades, run, step_command
from vf_extract.rule import rule_file, semgrep_matches
from vf_extract.scan import scan

ATTEMPTS = 3
REMEDIATED = ("upgrade", "migrate", "mitigate")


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


def left_status(group: dict, row: dict | None) -> str:
    """The status of a CVE that the scan still reports."""
    if row is None:
        return "inconclusive"
    # ctpr check calls this inconclusive, because Jelly may have failed to match the function. Here Jelly did match
    # it before the mitigation, so the app no longer loads the package. A reason means that more is unknown.
    if (group["action"] == "mitigate" and row["status"] == "inconclusive" and not row.get("reason")
            and row.get("vulnerableNodeFound") is False and row.get("level") is None):
        return "not-loaded"
    return row["status"]


def attempt(app: Path, groups: list[dict], functions: list, entry: Path, folder: Path, commands: dict | None,
            rules: Path, exclude: tuple[str, ...] = ()) -> dict:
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
    findings = [f for f in functions if any(
        (f["id"], f["package"], f["installedVersion"]) == (c["id"], c["package"], c["installedVersion"]) for c in left
    )]
    reachability = []
    if findings:
        from vf_extract.check import check_findings  # check.py imports this module for its CLI
        reachability = check_findings(app, findings, entry, exclude=exclude)
    save(folder, "reachability.json", reachability)
    # Recorded as evidence: an upgrade that is still possible for what is left.
    compat = check_upgrades(app, group_upgrades(left), entry, commands, exclude) if left else []
    save(folder, "compat.json", compat)

    rows = {(r["id"], r["package"], r["installedVersion"]): r for r in reachability}
    checked = []
    for group in groups:
        remaining = [c for c in left if c["package"] == group["package"] and c["id"] in group["cves"]]
        status = {c["id"]: left_status(group, rows.get((c["id"], c["package"], c["installedVersion"])))
                  for c in remaining}
        passed = all(s in ("unreachable", "not-loaded") for s in status.values())
        entry_result = {"package": group["package"], "installedVersion": group["installedVersion"],
                        "action": group["action"], "cves": group["cves"], "remaining": status}
        if group["action"] == "mitigate":
            # The mitigated usage must be gone, whatever Jelly says. None: Agent A's rule is missing.
            rule = rule_file(rules, group["package"], group["installedVersion"])
            hits = [f"{file}:{line}" for file, line in semgrep_matches(rule, app)] if rule.is_file() else None
            entry_result["semgrep"] = hits
            passed = passed and hits == []
        checked.append({**entry_result, "passed": passed})
    passed = all(g["passed"] for g in checked)
    reason = "Every CVE is fixed or unreachable" if passed else "Some CVEs are still reachable or not checked"
    return {**result, "passed": passed, "reason": reason, "groups": checked}


def validate(app: Path, decisions: list, functions: list, out: Path,
             entry: Path = Path("dist"), revise: str | None = None, commands: dict | None = None,
             rules: Path = Path("rules"), exclude: tuple[str, ...] = ()) -> dict:
    if not isinstance(decisions, list) or not isinstance(functions, list):
        raise ValueError("Expected the JSON arrays of ctpr decide and the extraction results")
    groups = [g for g in decisions if g["action"] in REMEDIATED]
    if not groups:
        return {"status": "nothing-to-validate", "attempts": []}
    attempts = []
    for number in range(1, ATTEMPTS + 1):
        folder = out / f"attempt-{number}"
        result = {"attempt": number, **attempt(app, groups, functions, entry, folder, commands, rules, exclude),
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
