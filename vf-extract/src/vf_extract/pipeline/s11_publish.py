"""Open a PR for a validated remediation, or an Issue for a CVE that needs a manual review."""

import hashlib
import json
import re
import subprocess
from pathlib import Path

from urllib.error import HTTPError

from vf_extract.pipeline.s05_compat import CONFIG
from vf_extract.pipeline.s02_extract import read_url

LABELS = {
    "medium-priority": ("ff9f1c", "ctpr: the vulnerable code was reachable, but its call passes only literal arguments"),
    "high-priority": ("b60205", "ctpr: the vulnerable code was reachable or not proven unreachable"),
    "low-priority": ("0e8a16", "ctpr: the vulnerable code was unreachable"),
    "manual-review": ("fbca04", "ctpr: a person must decide how to remediate"),
}
MAX_OPEN_PRS = 5
NOTES_LIMIT = 2000
GITHUB_REPO = re.compile(r"(?:github\.com[/:]|^github:)([\w.-]+)/([\w.-]+?)(?:\.git)?/?$")


def release_notes(package: str, version: str) -> str:
    """The GitHub release notes of the version, or a link to where they may be."""
    npm = f"https://www.npmjs.com/package/{package}/v/{version}"
    try:
        return github_notes(package, version, npm)
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError):
        # Includes the GitHub rate limit.
        return f"The release notes could not be read. See {npm}"


def github_notes(package: str, version: str, npm: str) -> str:
    process = subprocess.run(["npm", "view", f"{package}@{version}", "repository.url"],
                             capture_output=True, text=True, timeout=60)
    if not (match := GITHUB_REPO.search(process.stdout.strip())):
        return f"No GitHub repository is listed. See {npm}"
    repo = f"{match[1]}/{match[2]}"
    for tag in (f"v{version}", version):
        # The same reader as extraction: public releases need no login, and GH_TOKEN raises the rate limit.
        try:
            body = (json.loads(read_url(f"https://api.github.com/repos/{repo}/releases/tags/{tag}"))["body"] or "").strip()
        except HTTPError as error:
            if error.code == 404:
                continue
            raise
        if body:
            cut = body[:NOTES_LIMIT] + ("\n\n(shortened)" if len(body) > NOTES_LIMIT else "")
            return f"{cut}\n\nSource: https://github.com/{repo}/releases/tag/{tag}"
    return f"No GitHub release for {version}. See https://github.com/{repo}/releases and {npm}"


def cell(text) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def evidence(group: dict, reachability: list, compat: list, notes: dict) -> str:
    """The CVEs with their call paths, the upgrade metrics and test results, and the release notes of one group."""
    key = (group["package"], group["installedVersion"])
    found = {r["id"]: r for r in reachability if (r["package"], r["installedVersion"]) == key}
    rows = ["| CVE | Reachability | Call path or reason |", "| --- | --- | --- |"]
    for cve in group["cves"]:
        result = found.get(cve, {})
        path = ("<br>".join(f"`{cell(hop)}`" for hop in result.get("path") or [])
                or cell(result.get("reason") or ("No call path found" if result else "")))
        if result.get("pathStart"):
            path = f"From a function that the tests ran, not from an app call:<br>{path}"
        rows.append(f"| {cve} | {result.get('status', 'not checked')} | {path} |")
    text = [f"### `{describe(group)}`: {group['action']}", "", *rows]
    upgrade = next((c for c in compat if (c["package"], c["installedVersion"]) == key), None)
    if upgrade and upgrade.get("targetVersion"):
        metrics = upgrade.get("metrics")
        if not metrics:
            risk = ("**Risk metrics:** not measured, because the upgrade was not installed, the app failed before it,"
                    " or Jelly could not analyze the app.")
        elif not metrics["callees"] and not metrics["reachableFunctions"]:
            risk = ("**Risk metrics:** none, because Jelly found no call from the app to this copy of the package"
                    " and no function of it that the app can reach.")
        else:
            missing = ", ".join(f"`{m}`" for m in metrics["missingCallees"])
            callers, reached = metrics["callees"], metrics["reachableFunctions"]
            risk = ("**Risk metrics** (1 is best for stability): callee stability "
                    + (f"{metrics['calleeStability']} over {callers} called functions, development effort "
                       f"{metrics['developmentEffort']} of {metrics['appCalls']} calls"
                       + (f" (missing: {missing})" if missing else "")
                       if callers else "and development effort: none, no direct call from the app")
                    + ", reachable body stability "
                    + (f"{metrics['reachableBodyStability']} over {reached} reachable functions" if reached
                       else "none, no reachable function") + ".")
        tested = upgrade.get("compatibility") or {}
        others = tested.get("testedWith")
        scope = f"this upgrade together with {', '.join(others)}" if others else "this upgrade alone"
        text += [
            "", f"**Upgrade:** {upgrade['changeType']} change.",
            risk,
            f"**Tests of {scope}:** {tested.get('status')}, build {tested.get('build')},"
            f" tests {tested.get('tests')}.",
        ]
    if key in notes:
        text += ["", "<details><summary>Release notes</summary>", "", notes[key], "", "</details>"]
    return "\n".join(text)


PR_TITLE = "ctpr: remediate "
TITLE_LIMIT = 256  # GitHub refuses a longer title.
# The heading that evidence() writes for each group.
HEADING = re.compile(r"^### `([^ `]+@[^ `]+)(?: -> [^`]+)?`: (?:upgrade|migrate|mitigate)\b", re.MULTILINE)


def covered(pr: dict) -> set[str]:
    """The package@installedVersion pairs that a ctpr PR names in its title, or in its body if the title is short."""
    if not pr["title"].startswith(PR_TITLE):
        return set()
    parts = pr["title"].removeprefix(PR_TITLE).split(", ")
    return {part.split(" -> ")[0] for part in parts if "@" in part} | set(HEADING.findall(pr.get("body") or ""))


def make_title(prefix: str, groups: list[dict]) -> str:
    """Name every group, or give their number and a hash when that is too long. The hash tells two such titles apart."""
    names = ", ".join(describe(g) for g in groups)
    if len(prefix + names) <= TITLE_LIMIT:
        return prefix + names
    return f"{prefix}{len(groups)} packages ({hashlib.sha256(names.encode()).hexdigest()[:10]})"


def describe(group: dict) -> str:
    target = f" -> {group['targetVersion']}" if group.get("targetVersion") else ""
    return f"{group['package']}@{group['installedVersion']}{target}"


def lines(groups: list[dict]) -> str:
    return "\n".join(
        f"- `{describe(g)}`: {g['action']}, reachability `{g['status']}`, {', '.join(g['cves'])}" for g in groups
    )


PRIORITIES = ["low-priority", "medium-priority", "high-priority"]


def priority(group: dict, verdicts: dict) -> int:
    """0 unreachable, 1 reachable but not exploitable, 2 anything else. Without a verdict a CVE counts as exploitable."""
    if group["status"] == "unreachable":
        return 0
    key = (group["package"], group["installedVersion"])
    return 1 if all(verdicts.get((*key, cve)) == "not-exploitable" for cve in group["cves"]) else 2


def plan(decisions: list, validation: dict, reachability: list = (), compat: list = (), notes: dict | None = None,
         exploitability: list | None = None) -> list[dict]:
    """What to open, with titles that stay the same between runs so that a rerun finds what it opened.

    notes maps (package, installedVersion) to the release notes of the target version.
    """
    fixed = [g for g in decisions if g["action"] in ("upgrade", "migrate", "mitigate")]
    items = []
    if fixed and validation["status"] == "passed":
        key = json.dumps(sorted(describe(g) + g["action"] for g in fixed))
        verdicts = {(r["package"], r["installedVersion"], r["id"]): r["exploitable"] for r in exploitability or []}
        last = validation["attempts"][-1]
        summary = (f"Remediations validated by ctpr in {len(validation['attempts'])} attempt(s): build "
                   f"{last.get('build')}, tests {last.get('tests')}, and every CVE is fixed or unreachable.")
        items.append({
            "kind": "pr",
            "branch": "ctpr/remediation-" + hashlib.sha256(key.encode()).hexdigest()[:10],
            "title": make_title(PR_TITLE, fixed),
            "label": PRIORITIES[max(priority(g, verdicts) for g in fixed)],
            "summary": summary + "\n\n" + lines(fixed),
            "body": "\n\n".join([summary, *(evidence(g, reachability, compat, notes or {}) for g in fixed)]),
        })
    elif fixed and validation["status"] == "failed":
        last = validation["attempts"][-1]
        items.append({
            "kind": "issue",
            "title": make_title("ctpr: validation failed for ", fixed),
            "label": "manual-review",
            "body": f"The remediations failed validation after {len(validation['attempts'])} attempt(s). "
                    f"Last reason: {last['reason']}. The logs are in `{last['logs']}`.\n\n" + lines(fixed),
        })
    for group in decisions:
        if group["action"] == "manual-review":
            items.append({
                "kind": "issue",
                "title": f"ctpr: manual review for {describe(group)}",
                "label": "manual-review",
                "body": f"ctpr could not choose a remediation: {group['reason']}.\n\n" + lines([group]),
            })
    return items


def replace(run, older: list[dict], item: dict) -> None:
    """Give the first older PR the new title, body and label, and close the others."""
    # REST, because gh pr edit fails on some gh versions since GitHub removed Projects (classic).
    first = older[0]
    # Every other priority label goes, so the PR never has two.
    labels = {label["name"] for label in first.get("labels", [])} - set(PRIORITIES) | {item["label"]}
    run("gh", "api", "-X", "PATCH", f"repos/{{owner}}/{{repo}}/issues/{first['number']}",
        "-f", f"title={item['title']}", "-f", f"body={item['body']}",
        *(arg for label in sorted(labels) for arg in ("-f", f"labels[]={label}")))
    for pr in older[1:]:
        run("gh", "api", "-X", "POST", f"repos/{{owner}}/{{repo}}/issues/{pr['number']}/comments",
            "-f", f"body=Replaced by #{first['number']}.")
        run("gh", "api", "-X", "PATCH", f"repos/{{owner}}/{{repo}}/pulls/{pr['number']}", "-f", "state=closed")
        run("git", "push", "origin", "--delete", pr["headRefName"])


def max_open_prs(app: Path, given: int | None) -> int:
    """The flag, else maxOpenPrs in the app's ctpr.json, else MAX_OPEN_PRS."""
    config = app / CONFIG
    value = given if given is not None else (
        json.loads(config.read_text(encoding="utf-8")).get("maxOpenPrs") if config.is_file() else None)
    if value is None:
        return MAX_OPEN_PRS
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError(f"The maximum number of open PRs must be a whole number of at least 1, not {value!r}")
    return value


def publish(app: Path, decisions: list, validation: dict, dry_run: bool = False,
            untracked_before: set[str] | None = None, reachability: list = (), compat: list = (),
            max_open: int | None = None, exploitability: list | None = None) -> list[dict]:
    """untracked_before lists the untracked files from before the remediation, as git ls-files -z --others gives
    them. Untracked files that are not in it are new, so they are committed. Without it, none are.

    reachability and compat are the ctpr check and ctpr compat results, shown as evidence in the PR.
    """
    if not isinstance(decisions, list) or not isinstance(validation, dict):
        raise ValueError("Expected the JSON of ctpr decide and ctpr validate")
    if exploitability is not None and not isinstance(exploitability, list):
        raise ValueError("Expected the JSON of ctpr exploit")
    limit = max_open_prs(app, max_open)
    notes = {}
    if validation["status"] == "passed":
        for group in decisions:
            if group["action"] in ("upgrade", "migrate") and group.get("targetVersion"):
                notes[(group["package"], group["installedVersion"])] = release_notes(group["package"], group["targetVersion"])
    items = plan(decisions, validation, reachability, compat, notes, exploitability)
    if dry_run:
        return [{**item, "status": "planned"} for item in items]

    def run(*command: str) -> str:
        process = subprocess.run(command, cwd=app, capture_output=True, text=True)
        if process.returncode:
            raise ValueError(f"{' '.join(command[:3])} failed: {process.stderr.strip()}")
        return process.stdout.strip()

    # Without this check, an app inside a bigger repository would commit to and open PRs on that repository.
    if Path(run("git", "rev-parse", "--show-toplevel")).resolve() != app.resolve():
        raise ValueError(f"{app} is not the root of a git repository")
    for label in {item["label"] for item in items}:
        color, description = LABELS[label]
        run("gh", "label", "create", label, "--color", color, "--description", description, "--force")
    open_issues = {i["title"] for i in json.loads(run(
        "gh", "issue", "list", "--label", "manual-review", "--state", "open", "--limit", "1000", "--json", "title"
    ) or "[]")}
    results = []
    for item in items:
        if item["kind"] == "issue":
            if item["title"] in open_issues:
                results.append({**item, "status": "exists"})
                continue
            url = run("gh", "issue", "create", "--title", item["title"], "--body", item["body"], "--label", item["label"])
            results.append({**item, "status": "created", "url": url})
            continue
        prs = [pr for pr in json.loads(run("gh", "pr", "list", "--state", "open", "--limit", "1000",
                                           "--json", "number,url,title,headRefName,labels,body") or "[]")
               if pr["headRefName"].startswith("ctpr/")]
        # The title is unique to the targets. A replaced PR keeps its old branch name, so the branch says nothing.
        existing = [pr for pr in prs if item["title"] == pr["title"]]
        if existing:
            if existing[0].get("body") != item["body"]:
                # Same change, newer evidence, such as other metrics or release notes.
                run("gh", "api", "-X", "PATCH", f"repos/{{owner}}/{{repo}}/issues/{existing[0]['number']}",
                    "-f", f"body={item['body']}")
            results.append({**item, "status": "exists", "url": existing[0]["url"]})
            continue
        # A PR that fixes the same installed copy is out of date, so this remediation replaces it.
        older = [pr for pr in prs if covered(pr) & covered(item)]
        # Only ctpr's own PRs count, so the team's other PRs do not block it. A replacement adds no PR.
        if not older and (count := len(prs)) >= limit:
            results.append({**item, "status": "limited", "reason": f"{count} ctpr PRs are open, the limit is {limit}"})
            continue
        untracked = set(filter(None, run("git", "ls-files", "-z", "--others", "--exclude-standard").split("\0")))
        # Files that were already there, such as a local .env, stay out of the commit.
        new = sorted(untracked - untracked_before) if untracked_before is not None else []
        left_out = sorted(untracked - set(new))
        if not new and not run("git", "status", "--porcelain", "--untracked-files=no"):
            results.append({**item, "status": "no-changes", "leftOut": left_out})
            continue
        base = run("git", "rev-parse", "--abbrev-ref", "HEAD")
        branch = older[0]["headRefName"] if older else item["branch"]
        run("git", "switch", "-C", branch)
        try:
            if new:
                run("git", "add", "--", *new)
            run("git", "commit", "--all", "--message", f"{item['title']}\n\n{item['summary']}")
            if older:
                # The lease needs the remote branch as git last saw it.
                run("git", "fetch", "origin", branch)
            run("git", "push", "--force-with-lease", "--set-upstream", "origin", branch)
            if older:
                url, status = older[0]["url"], "updated"
                replace(run, older, item)
            else:
                url = run("gh", "pr", "create", "--head", branch, "--base", base,
                          "--title", item["title"], "--body", item["body"], "--label", item["label"])
                status = "created"
        finally:
            run("git", "switch", base)
        results.append({**item, "branch": branch, "status": status, "url": url, "added": new, "leftOut": left_out,
                        **({"closed": [pr["url"] for pr in older[1:]]} if older else {})})
    return results
