"""Estimate whether a package is halted, from its npm release dates (Pashchenko et al. 2018, section 4.2)."""

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from functools import cache

ALPHA = 0.6
# The paper's interval for libraries with fewer than 3 releases.
FEW_RELEASES = timedelta(days=91)


@cache
def release_dates(package: str) -> list[datetime] | None:
    """Publication dates of every version, oldest first, or None if the registry cannot be read."""
    try:
        process = subprocess.run(["npm", "view", package, "time", "--json"],
                                 capture_output=True, text=True, timeout=60)
        times = json.loads(process.stdout) if process.returncode == 0 else None
        dates = [datetime.fromisoformat(value.replace("Z", "+00:00"))
                 for key, value in times.items() if key not in ("created", "modified")]
    except (OSError, subprocess.TimeoutExpired, ValueError, AttributeError, TypeError) as error:
        print(f"No release dates for {package}: {error}", file=sys.stderr)
        return None
    return sorted(dates) or None


def estimate(dates: list[datetime] | None, now: datetime | None = None) -> dict | None:
    """Expected next release: the last release plus an exponentially smoothed gap between releases."""
    if not dates:
        return None
    gaps = [later - earlier for earlier, later in zip(dates, dates[1:])]
    if len(dates) < 3:
        interval = FEW_RELEASES
    else:
        # The most recent gap weighs the most, as in the paper's formula.
        interval = ALPHA * sum((gap * (1 - ALPHA) ** i for i, gap in enumerate(reversed(gaps))), timedelta())
    expected = dates[-1] + interval
    return {
        "lastRelease": dates[-1].date().isoformat(),
        "expectedRelease": expected.date().isoformat(),
        "halted": expected < (now or datetime.now(timezone.utc)),
    }
