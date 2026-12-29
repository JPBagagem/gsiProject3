"""Compare the labels of a person, in human-labels.json, with those in new-expected.json. See precision.md."""

import json
from pathlib import Path

from precision import share

EVAL = Path(__file__).resolve().parent


def kappa(pairs: list[tuple[str, str]]) -> float | None:
    """Cohen's kappa, or None when both sides always give the same single label."""
    agreed = sum(a == b for a, b in pairs) / len(pairs)
    labels = {label for pair in pairs for label in pair}
    chance = sum(sum(a == label for a, _ in pairs) * sum(b == label for _, b in pairs) for label in labels) / len(pairs) ** 2
    return None if chance == 1 else (agreed - chance) / (1 - chance)


def main() -> None:
    existing = {
        (case["app"], case["package"], case["installedVersion"], cve["id"]): cve["expectedStatus"]
        for case in json.loads((EVAL / "new-expected.json").read_text(encoding="utf-8"))
        for cve in case["cves"]
    }
    pairs = []
    for item in json.loads((EVAL / "human-labels.json").read_text(encoding="utf-8")):
        key = (item["app"], item["package"], item["installedVersion"], item["id"])
        if item["expectedStatus"] not in ("reachable", "unreachable"):
            raise SystemExit(f"Set expectedStatus to reachable or unreachable: {' '.join(key)}")
        pairs.append((item["expectedStatus"], existing[key]))
        if item["expectedStatus"] != existing[key]:
            print(f"- {' '.join(key)}: person {item['expectedStatus']}, existing label {existing[key]}")
    print("Agreement:", share(sum(a == b for a, b in pairs), len(pairs)))
    value = kappa(pairs)
    print("Cohen's kappa:", "not defined, only one label was used" if value is None else f"{value:.2f}")


if __name__ == "__main__":
    main()
