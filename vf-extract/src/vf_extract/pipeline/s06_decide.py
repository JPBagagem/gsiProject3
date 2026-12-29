"""Choose one action per upgrade group from the ctpr check and ctpr compat results."""

from vf_extract.helpers.halted import estimate, release_dates

# The README's reachability rule, for a group whose upgrade is breaking or that has no fixed version.
NOT_COMPATIBLE = {
    "breaking-upgrade": {"reachable": "migrate", "unreachable": "defer", "inconclusive": "manual-review"},
    "no-fixed-version": {"reachable": "mitigate", "unreachable": "defer", "inconclusive": "manual-review"},
}


def group_status(statuses: list[str]) -> str:
    """One reachable CVE makes the group reachable. Only all unreachable makes it unreachable."""
    if "reachable" in statuses:
        return "reachable"
    return "unreachable" if statuses and all(s == "unreachable" for s in statuses) else "inconclusive"


def decide(reachability: list, compat: list, releases=release_dates) -> tuple[list[dict], list[dict]]:
    """Return the decision for each group and the deferred-cves.json entries.

    releases(package) gives the package's release dates, for the halted estimate of groups with no fix.
    """
    if not isinstance(reachability, list) or not isinstance(compat, list):
        raise ValueError("Expected the JSON arrays of ctpr check and ctpr compat")
    found = {(r["id"], r["package"], r["installedVersion"]): r for r in reachability}
    decisions, deferred = [], []
    for group in compat:
        package, installed, target = group["package"], group["installedVersion"], group["targetVersion"]
        fixed = [c["id"] for c in group["cves"] if target and c["fixedByTarget"]]
        unfixed = [c["id"] for c in group["cves"] if c["id"] not in fixed]
        # The upgrade does not fix the unfixed CVEs, so they are decided as a group with no fixed version.
        for ids, version in ((fixed, target), (unfixed, None)):
            if not ids:
                continue
            # A CVE that ctpr check did not report was never checked, so it counts as inconclusive.
            rows = [found.get((i, package, installed), {"status": "inconclusive"}) for i in ids]
            status = group_status([row["status"] for row in rows])
            compatibility = group["compatibility"]["status"] if version else None
            if compatibility == "compatible":
                action, reason = "upgrade", "The tests passed after the upgrade"
            elif compatibility in ("no-tests", "inconclusive"):
                action, reason = "manual-review", f"Upgrade compatibility is {compatibility}"
            else:
                kind = "breaking-upgrade" if version else "no-fixed-version"
                action, reason = NOT_COMPATIBLE[kind][status], kind
                if action == "mitigate" and any(r["status"] == "reachable" and not r.get("entryCalls") for r in rows):
                    # Only the tests showed that the CVE is reachable, so no app call is known to be removed.
                    action, reason = "manual-review", "no-entry-call"
            # With no fix, a halted package will likely never get one, so it needs mitigation or replacement.
            release = None if version else estimate(releases(package))
            decisions.append({
                "package": package, "installedVersion": installed, "targetVersion": version,
                "cves": ids, "status": status, "action": action, "reason": reason,
                "release": release, "halted": bool(release and release["halted"]),
            })
            if action == "defer":
                deferred += [{
                    "cve": i, "package": package, "installedVersion": installed,
                    "fixedVersion": version, "reachable": False, "reason": reason,
                } for i in ids]
    return decisions, deferred
