"""Apply the compatible upgrades that ctpr decide chose, in the app's own checkout."""

import json
from pathlib import Path

from vf_extract.pipeline.s05_compat import NPM_FLAGS, installed_copies, run, version_key
from vf_extract.pipeline.s01_scan import add_installations


def read_lock(app: Path) -> dict:
    return json.loads((app / "package-lock.json").read_text(encoding="utf-8"))


def vulnerable_copies(app: Path, package: str, installed: str, target: str) -> list[str]:
    """Copies of the package from the installed version up to, but not including, the target."""
    low, high = version_key(installed), version_key(target)
    return sorted(
        path for path, entry in read_lock(app)["packages"].items()
        if "node_modules/" in path and entry.get("name", path.rpartition("node_modules/")[2]) == package
        and low <= version_key(entry.get("version", "0")) < high
    )


def apply_upgrade(app: Path, group: dict, was_installed: bool = False) -> dict:
    """Install the target version. was_installed: the app had the installed version before the upgrades of this run."""
    package, installed, target = (group[key] for key in ("package", "installedVersion", "targetVersion"))
    result = {"package": package, "installedVersion": installed, "targetVersion": target, "steps": []}
    cve = {"package": package, "installedVersion": installed}
    add_installations([cve], read_lock(app))
    if not cve["installations"]:
        # An earlier upgrade can replace this package too, for example as its dependency.
        if was_installed and not vulnerable_copies(app, package, installed, target):
            return {**result, "status": "upgraded"}
        return {**result, "status": "failed", "reason": f"{package}@{installed} is not in package-lock.json"}
    # via is the chain of names from the app, so its second to last name is the nearest parent.
    parents = sorted({i["via"][-2] for i in cve["installations"] if len(i["via"]) > 1})

    def step(name: str, command: list[str]) -> bool:
        passed, output = run([*command, *NPM_FLAGS], app)
        result["steps"].append({"step": name, "passed": passed, **({} if passed else {"output": output})})
        return passed and not vulnerable_copies(app, package, installed, target)

    if any(i["direct"] for i in cve["installations"]):
        if step("direct", ["npm", "install", f"{package}@{target}"]):
            return {**result, "status": "upgraded"}
    if parents:
        # Updates each parent, and the package under it, as far as the declared ranges allow.
        if step("parent", ["npm", "update", *parents, package]):
            return {**result, "status": "upgraded"}
        manifest_path = app / "package.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        # Scoped to each parent, so a direct dependency on the package does not conflict with the override.
        for parent in parents:
            manifest.setdefault("overrides", {}).setdefault(parent, {})[package] = target
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        # npm keeps locked copies even when an override asks for another version, so unlock them.
        lock = read_lock(app)
        for path in vulnerable_copies(app, package, installed, target):
            del lock["packages"][path]
        (app / "package-lock.json").write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
        if step("override", ["npm", "install"]):
            return {**result, "status": "upgraded"}
    left = vulnerable_copies(app, package, installed, target)
    return {**result, "status": "failed", "reason": "Vulnerable copies are left: " + ", ".join(left)}


def apply_upgrades(app: Path, decisions: list) -> list[dict]:
    if not isinstance(decisions, list):
        raise ValueError("Expected the JSON array of ctpr decide")
    if not (app / "package-lock.json").is_file():
        raise ValueError(f"{app} has no package-lock.json")
    before = read_lock(app)
    return [apply_upgrade(app, group, bool(installed_copies(before, group["package"], group["installedVersion"])))
            for group in decisions if group["action"] == "upgrade"]
