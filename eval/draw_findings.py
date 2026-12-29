"""Draw the findings of the selected applications and extract their functions into new-functions.json.

draw_findings.py WORK_DIR, after select_apps.py WORK_DIR. See the selection rule in precision.md.
"""

import json
import random
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from select_apps import EVAL, MAX_PER_APP, npm_findings
from vf_extract.extract import extract


def extract_one(cve: dict) -> dict:
    try:
        return extract(cve, True)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as error:
        # As in run.sh, a failed extraction stays in the results.
        return {**{key: cve[key] for key in ("id", "package", "installedVersion")}, "error": f"Extraction failed: {error}"}


def main() -> None:
    work = Path(sys.argv[1]).resolve()
    apps = {}
    for item in json.loads((EVAL / "selection.json").read_text(encoding="utf-8")):
        if "entry" not in item:
            continue
        findings = npm_findings(work / item["repository"].replace("/", "__"))
        if len(findings) != item["findings"]:
            raise SystemExit(f"{item['repository']} has {len(findings)} findings, not {item['findings']}")
        if len(findings) > MAX_PER_APP:
            findings = random.Random(86).sample(findings, MAX_PER_APP)
        apps[item["repository"]] = findings
    with ThreadPoolExecutor(8) as pool:
        functions = {app: list(pool.map(extract_one, findings)) for app, findings in apps.items()}
    (EVAL / "new-functions.json").write_text(json.dumps(functions, indent=2) + "\n", encoding="utf-8")
    (work / "drawn.json").write_text(json.dumps(apps, indent=2), encoding="utf-8")
    print({app: len(found) for app, found in functions.items()})


if __name__ == "__main__":
    main()
