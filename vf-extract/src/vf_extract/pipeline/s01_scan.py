"""Scan a local checkout and write normalized Trivy findings to stdout."""

import argparse
import json
import re
import subprocess
from collections import deque
from pathlib import Path

GITHUB_COMMIT = re.compile(
    r"https://github\.com/([\w.-]+)/([\w.-]+)/commit/([0-9a-fA-F]{7,40})(?:\.patch|\.diff)?"
)


def normalize(report: dict) -> list[dict]:
    if not isinstance(report, dict) or "SchemaVersion" not in report:
        raise ValueError("expected a Trivy JSON report")
    findings = {}
    for result in report.get("Results") or []:
        for finding in result.get("Vulnerabilities") or []:
            # The ID is not always a CVE: some advisories only have a GHSA ID.
            key = (finding["VulnerabilityID"], finding["PkgName"], finding["InstalledVersion"])
            cve = findings.setdefault(key, {
                "id": key[0],
                "package": key[1],
                "installedVersion": key[2],
                "fixedVersions": [],
                "description": "",
                "patchLinks": [],
                "cweIds": [],
            })
            for fixed in (finding.get("FixedVersion") or "").split(","):
                # Some advisories list the first fixed version as a range, such as ">=4.17.11".
                fixed = fixed.strip().removeprefix(">=").strip()
                if fixed and fixed not in cve["fixedVersions"]:
                    cve["fixedVersions"].append(fixed)
            cve["description"] = cve["description"] or finding.get("Description") or ""
            for cwe in finding.get("CweIDs") or []:
                if cwe not in cve["cweIds"]:
                    cve["cweIds"].append(cwe)
            refs = finding.get("References") or []
            # shortcut: recognize GitHub commit references, extend when other patch hosts are needed
            for link in refs:
                match = GITHUB_COMMIT.fullmatch(link)
                if match:
                    commit = match[0].removesuffix(".patch").removesuffix(".diff")
                    if commit not in cve["patchLinks"]:
                        cve["patchLinks"].append(commit)
    return list(findings.values())


def resolve(packages: dict, location: str, name: str) -> str | None:
    """Like Node.js, find the dependency in the closest node_modules."""
    base = location
    while (target := f"{base}/node_modules/{name}".lstrip("/")) not in packages:
        if not base:
            return None
        base = base.rpartition("/")[0]
    return target


def own_packages(packages: dict) -> list[str]:
    """List the app itself and its local packages, such as workspaces."""
    return [path for path in packages if "node_modules" not in path.split("/")]


def dependency_paths(packages: dict) -> dict[str, list[str]]:
    """Map each lockfile location to the shortest chain of dependency names from the app."""
    own = own_packages(packages)
    paths = {path: [] for path in own}
    queue = deque(own)
    while queue:
        location = queue.popleft()
        entry = packages[location]
        groups = ["dependencies", "optionalDependencies", "peerDependencies"]
        if location in own:
            groups.append("devDependencies")
        for name in (name for group in groups for name in entry.get(group, {})):
            target = resolve(packages, location, name)
            if target and target not in paths:
                paths[target] = [*paths[location], name]
                queue.append(target)
    return paths


def add_installations(cves: list[dict], lock: dict) -> None:
    packages = lock.get("packages", {})
    paths = dependency_paths(packages)
    for cve in cves:
        cve["installations"] = [
            {"path": path, "direct": len(paths.get(path, [])) == 1, "via": paths.get(path, [])}
            for path, entry in sorted(packages.items())
            if "node_modules/" in path and entry.get("version") == cve["installedVersion"]
            # npm records the real name only when it differs from the folder, as in aliases.
            and entry.get("name", path.rpartition("node_modules/")[2]) == cve["package"]
        ]


def scan(checkout: Path) -> list[dict]:
    raw = subprocess.check_output(["trivy", "fs", "--format", "json", "."], cwd=checkout)
    cves = normalize(json.loads(raw))
    # shortcut: only the root npm lockfile is read, use Trivy's Target when checkouts have several
    lock = checkout / "package-lock.json"
    add_installations(cves, json.loads(lock.read_text(encoding="utf-8")) if lock.is_file() else {})
    return cves


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(scan(args.checkout), indent=2))
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError, TypeError) as exc:
        parser.exit(1, f"Scan failed: {exc}\n")


if __name__ == "__main__":
    main()
