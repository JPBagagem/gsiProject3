"""Apply the selection rule of precision.md to candidates.json, in order, and save selection.json.

select_apps.py WORK_DIR: the applications are cloned into WORK_DIR, and only the selected ones are kept.
It installs and tests third-party code, always inside a container without credentials.
"""

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from vf_extract.scan import normalize

EVAL = Path(__file__).resolve().parent
IMAGE = "node:22-bookworm"
FIRST_FINDINGS, GOAL, MIN_APPS, MAX_PER_APP = 51, 120, 3, 40
PARALLEL = 2
SCRIPT = re.compile(r"\.[cm]?js$")


def fetch_manifests(candidates: list[dict]) -> None:
    """Add the text of package.json, and whether there is a lockfile, to each candidate."""
    def fetch(start: int) -> None:
        batch = candidates[start:start + 25]
        parts = []
        for i, item in enumerate(batch):
            owner, name = item["repository"].split("/")
            parts.append(
                f'r{i}: repository(owner: "{owner}", name: "{name}") {{'
                f' manifest: object(expression: "{item["commit"]}:package.json") {{ ... on Blob {{ text }} }}'
                f' lock: object(expression: "{item["commit"]}:package-lock.json") {{ oid }} }}'
            )
        output = subprocess.run(["gh", "api", "graphql", "-f", f"query={{ {' '.join(parts)} }}"],
                                check=True, stdout=subprocess.PIPE, encoding="utf-8").stdout
        data = json.loads(output)["data"]
        for i, item in enumerate(batch):
            item["manifest"] = (data[f"r{i}"]["manifest"] or {}).get("text")
            item["lock"] = bool(data[f"r{i}"]["lock"])

    # Mostly waits on GitHub.
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(fetch, range(0, len(candidates), 25)))


def static_reason(item: dict) -> str | None:
    """Checks 1 to 3, except for the entry file, which needs the clone."""
    if not item["manifest"] or not item["lock"]:
        return "1: no root package.json or package-lock.json"
    try:
        manifest = json.loads(item["manifest"].removeprefix("\ufeff"))
    except ValueError:
        return "1: package.json is not valid JSON"
    if manifest.get("workspaces"):
        return "1: has workspaces"
    scripts = manifest.get("scripts") or {}
    if not scripts.get("test") or "no test specified" in scripts["test"]:
        return "2: no test script"
    if scripts.get("build"):
        return "2: has a build script"
    if not manifest.get("bin") and not scripts.get("start"):
        return "3: no bin or start script"
    return None


def resolve(app: Path, name: str) -> str | None:
    """Resolve a file of the repository as Node.js does."""
    path = (app / name).resolve()
    if not path.is_relative_to(app) or "node_modules" in path.relative_to(app).parts:
        return None
    options = [path, path.with_name(path.name + ".js")]
    if path.is_dir():
        options = [path / "index.js"]
        if (path / "package.json").is_file():
            main = json.loads((path / "package.json").read_text(encoding="utf-8-sig")).get("main")
            options = [path / main, path / f"{main}.js", path / main / "index.js", *options] if main else options
    return next((str(option.resolve().relative_to(app)) for option in options if option.is_file()), None)


def entry_file(app: Path) -> str | None:
    manifest = json.loads((app / "package.json").read_text(encoding="utf-8-sig"))
    if command := manifest.get("bin"):
        return resolve(app, command if isinstance(command, str) else next(iter(command.values())))
    words = shlex.split(manifest["scripts"]["start"])
    for i, word in enumerate(words):
        # `node server` and `node .` also name a file.
        if SCRIPT.search(word) or (i and words[i - 1] == "node" and not word.startswith("-")):
            if file := resolve(app, word):
                return file
    return None


def in_container(app: Path, name: str, command: str) -> str | None:
    """Run the command on the app and return why it failed, if it did."""
    log = app.parent / f"{app.name}.{name}.log"
    container = f"ctpr-eval-{app.name}-{name}".lower()
    with log.open("wb") as output:
        code = subprocess.run([
            "docker", "run", "--rm", "--init", "--name", container, "--user", f"{os.getuid()}:{os.getgid()}",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "2500m", "--pids-limit", "1024",
            "--env", "HOME=/tmp", "--env", "CI=true", "--volume", f"{app}:/app", "--workdir", "/app",
            IMAGE, "timeout", "--kill-after=10", "600", "sh", "-c", command,
        ], stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT).returncode
    if code == 125:
        raise RuntimeError(f"Docker could not start the container, see {log}")
    if not code:
        return None
    return "timed out after 10 minutes" if code in (124, 137) else f"failed with exit code {code}"


def npm_findings(app: Path) -> list[dict]:
    report = json.loads(subprocess.check_output(["trivy", "fs", "--quiet", "--format", "json", "."], cwd=app))
    report["Results"] = [result for result in report.get("Results") or [] if result.get("Type") == "npm"]
    return sorted(normalize(report), key=lambda cve: (cve["package"], cve["installedVersion"], cve["id"]))


def examine(item: dict, work: Path) -> dict:
    result = {key: item[key] for key in ("repository", "stars", "commit")}
    if reason := static_reason(item):
        return {**result, "skipped": reason}
    app = work / item["repository"].replace("/", "__")
    if app.exists():
        shutil.rmtree(app)
    app.mkdir()

    def skip(reason: str) -> dict:
        shutil.rmtree(app)
        return {**result, "skipped": reason}

    for command in (["init", "-q"], ["fetch", "-q", "--depth", "1", f"https://github.com/{item['repository']}",
                                     item["commit"]], ["checkout", "-q", "FETCH_HEAD"]):
        subprocess.run(["git", "-c", "advice.detachedHead=false", *command], cwd=app, check=True)
    try:
        entry = entry_file(app)
    except ValueError:
        entry = None
    if not entry:
        return skip("3: no JavaScript entry file")
    if reason := in_container(app, "install", "npm ci --ignore-scripts"):
        return skip(f"4: npm ci {reason}")
    if reason := in_container(app, "test", "npm test"):
        return skip(f"4: npm test {reason}")
    findings = npm_findings(app)
    if not findings:
        return skip("5: no Trivy npm finding")
    return {**result, "entry": entry, "findings": len(findings)}


def main() -> None:
    work = Path(sys.argv[1]).resolve()
    work.mkdir(parents=True, exist_ok=True)
    candidates = json.loads((EVAL / "candidates.json").read_text(encoding="utf-8"))
    fetch_manifests(candidates)
    tried, total, apps = [], FIRST_FINDINGS, 0
    with ThreadPoolExecutor(PARALLEL) as pool:
        futures = [pool.submit(examine, item, work) for item in candidates]
        # In the order of the rule, so running two at once does not change what is selected.
        for future in futures:
            result = future.result()
            tried.append(result)
            print(result["repository"], result.get("skipped") or f"SELECTED, {result['findings']} findings", flush=True)
            (EVAL / "selection.json").write_text(json.dumps(tried, indent=2) + "\n", encoding="utf-8")
            if "entry" in result:
                apps += 1
                total += min(result["findings"], MAX_PER_APP)
            if total >= GOAL and apps >= MIN_APPS:
                break
        pool.shutdown(cancel_futures=True)
    print(f"{apps} applications, {total} findings with the first {FIRST_FINDINGS}, {len(tried)} candidates tried")


if __name__ == "__main__":
    main()
