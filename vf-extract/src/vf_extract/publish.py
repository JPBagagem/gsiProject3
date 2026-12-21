"""Open a PR for a validated remediation, or an Issue for a CVE that needs a manual review."""

import hashlib
import json
import subprocess
from pathlib import Path

LABELS = {
    "medium-priority": ("ff9f1c", "ctpr: the vulnerable code was reachable, but its call passes only literal arguments"),
    "high-priority": ("b60205", "ctpr: the vulnerable code was reachable or not proven unreachable"),
    "low-priority": ("0e8a16", "ctpr: the vulnerable code was unreachable"),
    "manual-review": ("fbca04", "ctpr: a person must decide how to remediate"),
}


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


def plan(decisions: list, validation: dict, exploitability: list | None = None) -> list[dict]:
    """What to open, with titles that stay the same between runs so that a rerun finds what it opened."""
    fixed = [g for g in decisions if g["action"] in ("upgrade", "migrate", "mitigate")]
    items = []
    if fixed and validation["status"] == "passed":
        key = json.dumps(sorted(describe(g) + g["action"] for g in fixed))
        verdicts = {(r["package"], r["installedVersion"], r["id"]): r["exploitable"] for r in exploitability or []}
        items.append({
            "kind": "pr",
            "branch": "ctpr/remediation-" + hashlib.sha256(key.encode()).hexdigest()[:10],
            "title": "ctpr: remediate " + ", ".join(describe(g) for g in fixed),
            "label": PRIORITIES[max(priority(g, verdicts) for g in fixed)],
            "body": f"Remediations validated by ctpr in {len(validation['attempts'])} attempt(s): "
                    "the build and tests pass, and every CVE is fixed or unreachable.\n\n" + lines(fixed),
        })
    elif fixed and validation["status"] == "failed":
        last = validation["attempts"][-1]
        items.append({
            "kind": "issue",
            "title": "ctpr: validation failed for " + ", ".join(describe(g) for g in fixed),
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


def publish(app: Path, decisions: list, validation: dict, dry_run: bool = False,
            untracked_before: set[str] | None = None, exploitability: list | None = None) -> list[dict]:
    """untracked_before lists the untracked files from before the remediation, as git ls-files -z --others gives
    them. Untracked files that are not in it are new, so they are committed. Without it, none are."""
    if not isinstance(decisions, list) or not isinstance(validation, dict):
        raise ValueError("Expected the JSON of ctpr decide and ctpr validate")
    if exploitability is not None and not isinstance(exploitability, list):
        raise ValueError("Expected the JSON of ctpr exploit")
    items = plan(decisions, validation, exploitability)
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
        existing = json.loads(run("gh", "pr", "list", "--head", item["branch"], "--state", "open", "--json", "url") or "[]")
        if existing:
            results.append({**item, "status": "exists", "url": existing[0]["url"]})
            continue
        untracked = set(filter(None, run("git", "ls-files", "-z", "--others", "--exclude-standard").split("\0")))
        # Files that were already there, such as a local .env, stay out of the commit.
        new = sorted(untracked - untracked_before) if untracked_before is not None else []
        left_out = sorted(untracked - set(new))
        if not new and not run("git", "status", "--porcelain", "--untracked-files=no"):
            results.append({**item, "status": "no-changes", "leftOut": left_out})
            continue
        base = run("git", "rev-parse", "--abbrev-ref", "HEAD")
        run("git", "switch", "-C", item["branch"])
        if new:
            run("git", "add", "--", *new)
        run("git", "commit", "--all", "--message", f"{item['title']}\n\n{item['body']}")
        run("git", "push", "--force-with-lease", "--set-upstream", "origin", item["branch"])
        url = run("gh", "pr", "create", "--head", item["branch"], "--base", base,
                  "--title", item["title"], "--body", item["body"], "--label", item["label"])
        run("git", "switch", base)
        results.append({**item, "status": "created", "url": url, "added": new, "leftOut": left_out})
    return results
