"""Scan a local checkout and write normalized Trivy CVEs to stdout."""

import argparse
import json
import re
import subprocess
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
            cve_id = finding["VulnerabilityID"]
            if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
                continue
            key = (cve_id, finding["PkgName"], finding["InstalledVersion"])
            cve = findings.setdefault(key, {
                "id": key[0],
                "package": key[1],
                "installedVersion": key[2],
                "fixedVersion": None,
                "description": "",
                "patchLinks": [],
            })
            fixed = finding.get("FixedVersion") or ""
            cve["fixedVersion"] = cve["fixedVersion"] or fixed.split(",")[0].strip() or None
            cve["description"] = cve["description"] or finding.get("Description") or ""
            refs = finding.get("References") or []
            # shortcut: recognize GitHub commit references, extend when other patch hosts are needed
            for link in refs:
                match = GITHUB_COMMIT.fullmatch(link)
                if match:
                    commit = match[0].removesuffix(".patch").removesuffix(".diff")
                    if commit not in cve["patchLinks"]:
                        cve["patchLinks"].append(commit)
    return list(findings.values())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    args = parser.parse_args()
    try:
        raw = subprocess.check_output(
            ["trivy", "fs", "--format", "json", "."], cwd=args.checkout
        )
        print(json.dumps(normalize(json.loads(raw)), indent=2))
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError, TypeError) as exc:
        parser.exit(1, f"Scan failed: {exc}\n")


if __name__ == "__main__":
    main()
