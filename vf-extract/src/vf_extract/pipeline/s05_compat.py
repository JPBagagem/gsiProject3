"""Group CVEs into upgrades and try each one in an isolated copy of the app."""

import hashlib
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
from functools import cache
from pathlib import Path

from vf_extract.helpers.metrics import upgrade_metrics
from vf_extract.pipeline.s01_scan import add_installations, own_packages, resolve
from vf_extract.helpers.store import cache_file, read, save

ROOT = Path(__file__).resolve().parents[4]
TIMEOUT = 600
NPM_FLAGS = ["--ignore-scripts", "--include=dev", "--no-audit", "--no-fund"]


def version_key(version: str) -> tuple:
    """Sort key that follows SemVer precedence, including prereleases."""
    match = re.fullmatch(
        r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?",
        version, re.ASCII,
    )
    if not match:
        raise ValueError(f"Cannot compare version {version!r}")
    release = tuple(int(part or 0) for part in match.groups()[:3])
    prerelease = [
        (0, int(part), "") if part.isdigit() else (1, 0, part)
        for part in (match[4] or "").split(".") if part
    ]
    return *release, not prerelease, prerelease


@cache
def release_files(app: Path, package: str, version: str) -> dict[str, bytes] | None:
    """Download the JavaScript files that the package published for a version, without installing it."""
    try:
        version_key(version)  # npm would also accept a URL or a folder here.
        with tempfile.TemporaryDirectory(prefix="ctpr-release-") as directory:
            # Run in the app, so that npm uses its registry settings.
            subprocess.run(
                ["npm", "pack", "--loglevel", "error", "--ignore-scripts", "--pack-destination", directory,
                 "--", f"{package}@{version}"],
                cwd=app, stdout=subprocess.DEVNULL, check=True, timeout=120,
            )
            archive, = Path(directory).iterdir()
            with tarfile.open(archive) as tar:
                return {
                    # npm ignores the name of the top folder.
                    member.name.partition("/")[2]: tar.extractfile(member).read()
                    for member in tar if member.isfile() and member.name.endswith((".js", ".cjs", ".mjs"))
                }
    except (OSError, subprocess.SubprocessError, tarfile.TarError, ValueError) as error:
        print(f"Cannot read the published {package}@{version}: {error}", file=sys.stderr)
        return None


def covers(version: str, fixes: list[str]) -> bool:
    """Tell whether a version includes a fix that was released on one or more release lines."""
    target = version_key(version)
    keys = [version_key(fix) for fix in fixes]
    later = [key for key in keys if key > target]
    if not later:
        return bool(keys)
    # A later fix means some newer line was patched separately. The target is only safe if its
    # own line has an earlier fix: same major, or same minor when both fixes share the major.
    following = min(later)
    size = 1 if following[0] != target[0] else 2
    return following[:size] != target[:size] and any(
        key <= target and key[:size] == target[:size] for key in keys
    )


def group_upgrades(cves: list) -> list[dict]:
    """Choose one target version per package and installed version."""
    if not isinstance(cves, list):
        raise ValueError("Expected a JSON array of Phase 1 scan results")
    groups = {}
    for cve in cves:
        if not isinstance(cve.get("fixedVersions"), list):
            raise ValueError(f"{cve['id']} has no fixedVersions list, run ctpr-scan again")
        groups.setdefault((cve["package"], cve["installedVersion"]), []).append(cve)
    results = []
    for (package, installed), members in groups.items():
        fixable = []
        candidates = set()
        for cve in members:
            try:
                current = version_key(installed)
                newer = {fix for fix in cve["fixedVersions"] if version_key(fix) > current}
            except ValueError as error:
                print(f"{cve['id']} ({package}) left out of the target: {error}", file=sys.stderr)
                continue
            if newer:
                fixable.append(cve["fixedVersions"])
                candidates |= newer
        # The highest candidate covers every fixable CVE, so one always qualifies.
        target = min(
            (fix for fix in candidates if all(covers(fix, fixes) for fixes in fixable)),
            key=version_key, default=None,
        )
        results.append({
            "package": package,
            "installedVersion": installed,
            "targetVersion": target,
            "cves": [{
                "id": cve["id"],
                "fixedVersions": cve["fixedVersions"],
                "fixedByTarget": cve["fixedVersions"] in fixable,
            } for cve in members],
        })
    return results


def change_type(installed: str, target: str) -> str:
    """Name the first SemVer part that changes."""
    pairs = zip(("major", "minor", "patch"), version_key(installed), version_key(target))
    return next((name for name, old, new in pairs if old != new), "prerelease")


def run(command: list[str], cwd: Path, extra_env: dict[str, str] | None = None) -> tuple[bool, str]:
    """Run a command and return whether it passed, with the end of its output."""
    # An outer npm exports its own prefix, which would send this npm to another folder.
    env = {
        key: value for key, value in os.environ.items()
        if key.lower() not in {"npm_config_prefix", "npm_config_local_prefix"}
    }
    process = subprocess.Popen(
        command, cwd=cwd, env={**env, "CI": "true", **(extra_env or {})}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, errors="replace", start_new_session=True,
    )
    try:
        output, _ = process.communicate(timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        # npm starts child processes, so stop the whole group.
        os.killpg(process.pid, signal.SIGKILL)
        output = process.communicate()[0] + f"\nStopped after {TIMEOUT} seconds"
    return process.returncode == 0, "\n".join(output.strip().splitlines()[-40:])


def usable_script(app: Path, name: str) -> bool:
    script = json.loads((app / "package.json").read_text(encoding="utf-8")).get("scripts", {}).get(name)
    # npm init writes a test script that only prints this message and fails.
    return bool(script) and "no test specified" not in script


CONFIG = "ctpr.json"


def step_command(app: Path, step: str, commands: dict | None = None) -> list[str] | None:
    """The command for the step ("build" or "tests"): the one given, else the app's ctpr.json, else its npm script."""
    script = "test" if step == "tests" else "build"
    command = (commands or {}).get(step)
    config = app / CONFIG
    if not command and config.is_file():
        command = json.loads(config.read_text(encoding="utf-8")).get(script)
        if command is not None and not isinstance(command, str):
            raise ValueError(f"{config}: {script} must be a shell command string")
    if command:
        return ["sh", "-c", command]
    return ["npm", "run", script] if usable_script(app, script) else None


def build_and_test(app: Path, commands: dict | None = None) -> dict:
    result = {"build": "missing", "tests": "missing"}
    for step in ("build", "tests"):
        if not (command := step_command(app, step, commands)):
            continue
        passed, output = run(command, app)
        result[step] = "passed" if passed else "failed"
        if not passed:
            if step == "build":
                result["tests"] = "not-run"
            return {**result, "output": output}
    return result


def installed_copies(lock: dict, package: str, version: str) -> list[str]:
    cve = {"package": package, "installedVersion": version}
    add_installations([cve], lock)
    return [item["path"] for item in cve["installations"]]


def package_versions(lock: dict, package: str) -> dict[str, str]:
    """The version of each installed copy of a package, by path."""
    return {path: entry["version"] for path, entry in lock["packages"].items()
            if "node_modules/" in path and "version" in entry
            and entry.get("name", path.rpartition("node_modules/")[2]) == package}


def replacement(lock: dict, original: dict, package: str, target: str) -> str | None:
    """The copy at the target, or else the lowest one above it that the original lockfile did not have."""
    if exact := installed_copies(lock, package, target):
        return exact[0]
    known = set(package_versions(original, package).values())
    newer = [(version_key(version), path) for path, version in package_versions(lock, package).items()
             if version not in known and version_key(version) > version_key(target)]
    return min(newer)[1] if newer else None


def outdated_copies(lock: dict, original: dict, package: str, installed: str, target: str) -> list[str]:
    """Copies of the installed version, and copies below the target that the original lockfile did not have."""
    known = set(package_versions(original, package).values()) - {installed}
    low, high = version_key(installed), version_key(target)
    return [path for path, version in package_versions(lock, package).items()
            if version not in known and low <= version_key(version) < high]


def declare_target(app: Path, packages: dict, copies: list[str], package: str, target: str) -> None:
    """Ask for the target wherever the vulnerable copies are used, and unlock those copies."""
    def update(entry: dict, location: str) -> None:
        # Peer ranges stay as they are, so npm can still report a real conflict.
        for group in ("dependencies", "devDependencies", "optionalDependencies"):
            for name in entry.get(group, {}):
                if resolve(packages, location, name) in copies:
                    entry[group][name] = target if name == package else f"npm:{package}@{target}"

    for location in own_packages(packages):
        path = app / location / "package.json"
        manifest = json.loads(path.read_text(encoding="utf-8"))
        update(manifest, location)
        path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    # npm overrides do not reliably replace locked copies, so edit what the lockfile asks for.
    path = app / "package-lock.json"
    lock = json.loads(path.read_text(encoding="utf-8"))
    for location, entry in list(lock["packages"].items()):
        if any(location == copy or location.startswith(f"{copy}/") for copy in copies):
            del lock["packages"][location]
        else:
            update(entry, location)
    path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")


def exclude_flag(exclude: tuple[str, ...]) -> list[str]:
    return ["--exclude-packages", *exclude] if exclude else []


def call_graph(app: Path, entry: Path, exclude: tuple[str, ...] = ()) -> dict | None:
    """Run Jelly on a built app. The risk metrics are extra evidence, so a failure does not stop the check."""
    target = (app / entry).resolve()
    if not target.is_relative_to(app.resolve()) or not target.exists():
        print(f"No risk metrics: the built app has no {entry}", file=sys.stderr)
        return None
    with tempfile.TemporaryDirectory(prefix="ctpr-graph-") as directory:
        graph = Path(directory) / "graph.json"
        try:
            passed, output = run([
                str(ROOT / "node_modules/.bin/jelly"), "--basedir", str(app), *exclude_flag(exclude),
                "--no-tty", "--loglevel", "error",
                "--callgraph-json", str(graph), "--", str(entry),
            ], app)
            if passed:
                return json.loads(graph.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            output = error
    print(f"No risk metrics: Jelly failed: {output}", file=sys.stderr)
    return None


def try_upgrades(clean: Path, copy: Path, groups: list[dict], graph: dict | None, commands: dict | None = None) -> dict:
    """Install the target versions in one new copy of the app, then measure the changes, build and test them."""
    result = {"status": "inconclusive", "install": "not-run", "build": "not-run", "tests": "not-run"}
    original = json.loads((clean / "package-lock.json").read_text(encoding="utf-8"))
    upgrades = []
    for group in groups:
        package, installed, target = (group[key] for key in ("package", "installedVersion", "targetVersion"))
        copies = installed_copies(original, package, installed)
        if not copies:
            return {**result, "reason": f"{package}@{installed} is not in package-lock.json"}
        upgrades.append((group, package, installed, target, copies))
    shutil.copytree(clean, copy, symlinks=True)
    for _, package, _, target, copies in upgrades:
        declare_target(copy, original["packages"], copies, package, target)
    # An upgraded package can ask for a version of another one below its target, so ask again for those.
    for _ in range(3):
        passed, output = run(["npm", "install", *NPM_FLAGS], copy)
        if not passed:
            # Other failures, such as a registry error, say nothing about compatibility.
            conflict = "ERESOLVE" in output
            return {
                **result, "status": "incompatible" if conflict else "inconclusive", "install": "failed",
                "reason": "npm found a dependency conflict" if conflict else "The install failed", "output": output,
            }
        lock = json.loads((copy / "package-lock.json").read_text(encoding="utf-8"))
        outdated = [(outdated_copies(lock, original, package, installed, target), package, target)
                    for _, package, installed, target, _ in upgrades]
        if not any(paths for paths, _, _ in outdated):
            break
        for paths, package, target in outdated:
            if paths:
                declare_target(copy, lock["packages"], paths, package, target)
    for (group, package, installed, target, copies), (paths, _, _) in zip(upgrades, outdated):
        # Another upgrade can bring in a version above the target, which has the fix too.
        replaced = replacement(lock, original, package, target)
        if paths or not replaced:
            return {**result, "install": "failed", "reason": f"npm did not replace every copy with {target}"}
        if graph:
            group["metrics"] = upgrade_metrics(graph, clean, copies, copy, replaced)
    result = {**result, "install": "passed", **build_and_test(copy, commands)}
    if "failed" in (result["build"], result["tests"]):
        step = "build" if result["build"] == "failed" else "tests"
        return {**result, "status": "incompatible", "reason": f"The {step} failed after the upgrade"}
    if result["tests"] == "missing":
        return {**result, "status": "no-tests", "reason": "The app has no test script"}
    return {**result, "status": "compatible", "reason": "The tests passed after the upgrade"}


def app_state(app: Path, entry: Path, commands: dict | None, exclude: tuple[str, ...] = ()) -> str:
    """Hash all that decides whether an upgrade passes: the app, the commands, the tools and this package."""
    digest = hashlib.sha256()

    def add(*parts: object) -> None:
        digest.update(json.dumps([str(part) for part in parts]).encode())

    versions = [subprocess.run([tool, "--version"], cwd=app, capture_output=True, text=True, check=True).stdout
                for tool in ("node", "npm")]
    add(*versions, platform.system(), platform.machine(), entry, sorted((commands or {}).items()), exclude)
    for file in (*sorted(Path(__file__).parents[1].rglob("*.py")), ROOT / "package-lock.json"):
        add(file.name, hashlib.sha256(file.read_bytes()).hexdigest())
    for folder, folders, files in os.walk(app):
        # .git changes with every commit, and the check installs its own node_modules.
        folders[:] = sorted(set(folders) - {".git", "node_modules"})
        for name in sorted([*folders, *files]):
            path = Path(folder) / name
            if path.is_symlink():
                add(path.relative_to(app), "link", os.readlink(path))
            elif path.is_file():
                add(path.relative_to(app), path.stat().st_mode & 0o111, hashlib.sha256(path.read_bytes()).hexdigest())
    return digest.hexdigest()


def upgrade_file(state: str, group: dict) -> Path:
    key = json.dumps([state, group["package"], group["installedVersion"], group["targetVersion"]])
    return cache_file("compat", hashlib.sha256(key.encode()).hexdigest())


def tested_with(group: dict, upgrades: list[dict]) -> list[str]:
    return [f"{other['package']}@{other['targetVersion']}" for other in upgrades if other is not group]


def check_upgrades(app: Path, groups: list[dict], entry: Path = Path("dist"), commands: dict | None = None,
                   exclude: tuple[str, ...] = ()) -> list[dict]:
    """Add the SemVer change, the risk metrics and the result of trying the upgrades.

    All upgrades are tried together first. Only if that does not pass is each one tried on its own.
    An upgrade that passed is not tried again until something in app_state changes.

    commands maps "build" and "tests" to shell commands that replace the app's npm scripts.
    """
    results = [{
        **group,
        "changeType": change_type(group["installedVersion"], group["targetVersion"])
        if group["targetVersion"] else None,
        "metrics": None,
        "compatibility": None,
    } for group in groups]
    upgrades = [group for group in results if group["targetVersion"]]
    if not upgrades:
        return results
    state = None
    if (app / "package-lock.json").is_file():
        state = app_state(app, entry, commands, exclude)
        saved = [json.loads(body) if (body := read(upgrade_file(state, group))) else None for group in upgrades]
        # A pass together with others only holds for the same others. Those that passed alone are not tried again.
        pending = [group for group, old in zip(upgrades, saved) if not old or "testedWith" in old["compatibility"]]
        for group, old in zip(upgrades, saved):
            if old and old["compatibility"].get("testedWith") in (None, tested_with(group, pending)):
                group.update(old)
                print(f"Reusing the passed check of {group['package']} {group['installedVersion']} -> "
                      f"{group['targetVersion']}", file=sys.stderr)
        upgrades = [group for group in upgrades if group["compatibility"] is None]
        if not upgrades:
            return results
    blocked = {"status": "inconclusive", "install": "not-run", "build": "not-run", "tests": "not-run"}
    with tempfile.TemporaryDirectory(prefix="ctpr-compat-") as directory:
        clean = Path(directory) / "clean"
        if state is None:
            blocked["reason"] = "The app has no package-lock.json"
        else:
            print("Checking the app before any upgrade", file=sys.stderr)
            shutil.copytree(app, clean, symlinks=True, ignore=shutil.ignore_patterns("node_modules"))
            passed, output = run(["npm", "ci", *NPM_FLAGS], clean)
            if not passed:
                blocked |= {"reason": "The install failed before the upgrade", "output": output}
            else:
                baseline = Path(directory) / "baseline"
                shutil.copytree(clean, baseline, symlinks=True)
                before = build_and_test(baseline, commands)
                graph = None if "output" in before else call_graph(baseline, entry, exclude)
                shutil.rmtree(baseline)
                if "output" in before:
                    blocked |= {"reason": "The build or tests failed before the upgrade", "output": before["output"]}
        copy = Path(directory) / "upgrade"
        together = None
        if len(upgrades) > 1 and "reason" not in blocked:
            print(f"Trying {len(upgrades)} upgrades together", file=sys.stderr)
            together = try_upgrades(clean, copy, upgrades, graph, commands)
            shutil.rmtree(copy, ignore_errors=True)
            if together["status"] != "compatible":
                print(f"Trying each upgrade on its own, because together: {together['reason']}", file=sys.stderr)
                together = None
                for group in upgrades:
                    group["metrics"] = None
        for group in upgrades:
            if "reason" in blocked:
                group["compatibility"] = blocked
                continue
            if together:
                group["compatibility"] = {**together, "testedWith": tested_with(group, upgrades)}
            else:
                print(f"Trying {group['package']} {group['installedVersion']} -> {group['targetVersion']}",
                      file=sys.stderr)
                # One at a time, because test suites can share ports or other resources.
                group["compatibility"] = try_upgrades(clean, copy, [group], graph, commands)
                shutil.rmtree(copy, ignore_errors=True)
            # Only passes, so that a flaky failure is tried again. Without metrics, Jelly may have failed.
            if group["compatibility"]["status"] == "compatible" and group["metrics"]:
                save(upgrade_file(state, group),
                     json.dumps({key: group[key] for key in ("metrics", "compatibility")}).encode())
    return results
