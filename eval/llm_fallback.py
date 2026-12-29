"""Grade the LLM fallback of vf-extract on CVEs whose changed functions are known. See llm-fallback.md.

Without arguments, grade the saved answers. Pass --ask to first replace them with new ones
from the model in VF_EXTRACT_LLM_COMMAND.
"""

import json
import os
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

from vf_extract.pipeline.s02_extract import ask_llm, parse_names

EVAL = Path(__file__).resolve().parent
RUNS = 3
GRADES = ["correct", "partly wrong", "wrong", "empty, correct", "empty, missed", "unreadable"]


def grade(answer: str | None, named: list[str]) -> tuple[str, list[str]]:
    """Compare an answer with the functions that the description names as vulnerable."""
    try:
        names = parse_names(answer or "")
    except ValueError:
        return "unreadable", []
    if not names:
        return "empty, missed" if named else "empty, correct", names
    right = len(set(names) & set(named))
    return "correct" if right == len(names) else "partly wrong" if right else "wrong", names


def ask(description: str) -> str | None:
    try:
        return ask_llm(description)
    except (OSError, subprocess.SubprocessError) as error:
        print(f"The model command failed: {error}", file=sys.stderr)
        return None


def main() -> None:
    path = EVAL / "llm-fallback.json"
    saved = json.loads(path.read_text(encoding="utf-8"))
    if "--ask" in sys.argv[1:]:
        with ThreadPoolExecutor(4) as pool:
            answers = list(pool.map(ask, [cve["description"] for cve in saved["cves"] for _ in range(RUNS)]))
        for index, cve in enumerate(saved["cves"]):
            cve["answers"] = answers[index * RUNS:(index + 1) * RUNS]
        command = [os.environ.get("VF_EXTRACT_LLM_COMMAND", ""), os.environ.get("VF_EXTRACT_LLM_MODEL", "")]
        saved.update(command=" -m ".join(filter(None, command)), date=date.today().isoformat())
        path.write_text(json.dumps(saved, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    changed = {}
    for findings in json.loads((EVAL / "functions.json").read_text(encoding="utf-8")).values():
        for finding in findings:
            changed.setdefault(finding["id"], set()).update(item["name"] for item in finding.get("functions", []))

    counts, in_fix, total = Counter(), 0, 0
    print(f"Model command, {saved['date']}: {saved['command']}\n")
    print("| CVE | Package | Named in the description | Answers | Grades | In the fix |")
    print("| --- | --- | --- | --- | --- | --- |")
    for cve in saved["cves"]:
        results = [grade(answer, cve["named"]) for answer in cve["answers"]]
        grades = Counter(name for name, _ in results)
        matches = sum(bool(set(names) & changed[cve["id"]]) for _, names in results)
        counts += grades
        in_fix += matches
        total += len(results)
        answers = dict.fromkeys(", ".join(names) or "none" for _, names in results)
        print("|", " | ".join([
            cve["id"], cve["package"], ", ".join(cve["named"]) or "none", " / ".join(answers),
            ", ".join(f"{count} {name}" for name, count in grades.items()), f"{matches}/{len(results)}",
        ]), "|")
    print("\n| Grade | Answers |\n| --- | --- |")
    for name in GRADES:
        print(f"| {name} | {counts[name]}/{total} |")
    print(f"\nAnswers with at least one function that the fix changes: {in_fix}/{total}")


if __name__ == "__main__":
    main()
