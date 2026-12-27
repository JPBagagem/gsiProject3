"""Do npm audit de uma app às funções candidatas a vulneráveis.
Uso: uv run --project ../../vf-extract python audit.py <app_dir> [--out specs/auto]
Abordagem antiga, não usada pelo pipeline: ver AUDIT.md.
"""
import argparse
import filecmp
import json
import re
import subprocess
import tarfile
import tempfile
import urllib.request
from collections import Counter
from pathlib import Path

from vf_extract.helpers.changed_fns import old_hunk_lines, source_functions


def changed_lines(old_file: str, new_file: str) -> list[int]:
    result = subprocess.run(
        ["git", "diff", "--no-index", "--no-ext-diff", "--no-color", "-U0", "--", old_file, new_file],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if result.returncode not in (0, 1):
        raise RuntimeError(f"git diff failed: {result.stderr.strip()}")

    return old_hunk_lines(result.stdout)


def named_functions(path: str) -> list[tuple[str, int, int]]:
    return source_functions(Path(path).read_bytes())


def npm_audit(app_dir: str) -> list[dict]:
    """Advisories do npm audit: package, ghsa, url, title, range."""
    result = subprocess.run(["npm", "audit", "--json"], cwd=app_dir,
                            capture_output=True, text=True)
    try:
        data = json.loads(result.stdout)
    except ValueError:
        raise SystemExit(f"npm audit failed: {result.stderr.strip() or 'invalid JSON'}") from None
    # npm also exits with 1 when the report contains valid findings.
    if (result.returncode not in (0, 1) or not isinstance(data, dict)
            or "error" in data or not isinstance(data.get("vulnerabilities"), dict)):
        detail = data.get("message") if isinstance(data, dict) else None
        raise SystemExit(f"npm audit failed: {detail or result.stderr.strip() or 'invalid report'}")
    found = {}
    for vuln in data.get("vulnerabilities", {}).values():
        for via in vuln.get("via", []):
            # strings em "via" são pacotes intermédios; os dicts são os advisories reais
            if isinstance(via, dict) and via.get("url"):
                ghsa = via["url"].rstrip("/").split("/")[-1]
                found[(via["name"], ghsa)] = {
                    "package": via["name"], "ghsa": ghsa, "url": via["url"],
                    "title": via.get("title", ""), "range": via.get("range", ""),
                }
    return list(found.values())


def installed_version(app_dir: str, pkg: str) -> str | None:
    p = Path(app_dir, "node_modules", pkg, "package.json")
    return json.loads(p.read_text())["version"] if p.exists() else None


def vkey(v: str) -> tuple[int, int, int]:
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", v or "")
    return tuple(map(int, m.groups())) if m else (0, 0, 0)


def first_patched(ghsa: str, pkg: str, installed: str) -> str | None:
    """Menor versão corrigida, acima da instalada, segundo o GitHub Advisory DB."""
    req = urllib.request.Request(f"https://api.github.com/advisories/{ghsa}",
                                 headers={"Accept": "application/vnd.github+json",
                                          "User-Agent": "vf-extract"})
    with urllib.request.urlopen(req) as r:
        adv = json.load(r)
    fixes = [v["first_patched_version"] for v in adv.get("vulnerabilities", [])
             if (v.get("package") or {}).get("name") == pkg and v.get("first_patched_version")]
    later = [f for f in fixes if vkey(f) > vkey(installed)]
    return min(later, key=vkey) if later else None


def unpack(pkg: str, version: str, dest: Path) -> Path:
    """npm pack + extração; devolve a pasta 'package' da versão."""
    dest.mkdir(parents=True, exist_ok=True)
    subprocess.run(["npm", "pack", f"{pkg}@{version}", "--pack-destination", str(dest)],
                   check=True, capture_output=True)
    tgz = next(dest.glob("*.tgz"))
    with tarfile.open(tgz) as t:
        t.extractall(dest, filter="data")
    return dest / "package"


def changed_js_files(old_root: Path, new_root: Path) -> list[Path]:
    files = []
    for p in old_root.rglob("*.js"):
        rel = p.relative_to(old_root)
        q = new_root / rel
        if not p.name.endswith(".min.js") and q.exists() and not filecmp.cmp(p, q, shallow=False):
            files.append(rel)
    return sorted(files)


def changed_functions(old_file: Path, new_file: Path) -> Counter:
    fns = named_functions(str(old_file))
    hits = Counter()
    for line in changed_lines(str(old_file), str(new_file)):
        containing = [f for f in fns if f[1] <= line <= f[2]]
        hits[min(containing, key=lambda f: f[2] - f[1])[0] if containing else "<top-level>"] += 1
    return hits


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("app_dir")
    ap.add_argument("--out", default="specs/auto")
    args = ap.parse_args()
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    for adv in npm_audit(args.app_dir):
        pkg = adv["package"]
        installed = installed_version(args.app_dir, pkg)
        fixed = first_patched(adv["ghsa"], pkg, installed) if installed else None
        print(f"\n{adv['ghsa']}  {pkg}@{installed} -> {fixed}  ({adv['title']})")
        if not fixed:
            print("  sem versão corrigida conhecida: só dá para avaliar ao nível do pacote")
            continue

        with tempfile.TemporaryDirectory() as tmp:
            old = unpack(pkg, installed, Path(tmp, "old"))
            new = unpack(pkg, fixed, Path(tmp, "new"))
            candidates = []
            for rel in changed_js_files(old, new):
                fns = changed_functions(old / rel, new / rel)
                if fns:
                    candidates.append({"file": str(rel), "functions": [
                        {"name": n, "changedLines": c} for n, c in fns.most_common()]})

        for c in candidates:
            print(f"  {c['file']}: " + ", ".join(f["name"] for f in c["functions"][:8]))
        spec = {**adv, "installed": installed, "firstPatched": fixed,
                "source": "tarball-diff", "confidence": "low", "candidates": candidates}
        (out_dir / f"{adv['ghsa']}.json").write_text(json.dumps(spec, indent=2))
        print(f"  -> {out_dir / (adv['ghsa'] + '.json')}")


if __name__ == "__main__":
    main()
