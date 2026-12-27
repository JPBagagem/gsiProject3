import unittest
from datetime import datetime, timedelta, timezone

from vf_extract.pipeline.s06_decide import decide
from vf_extract.helpers.halted import estimate, release_dates

NOW = datetime(2026, 12, 21, tzinfo=timezone.utc)


def days(*offsets):
    return [datetime(2020, 1, 1, tzinfo=timezone.utc) + timedelta(days=d) for d in offsets]


class HaltedTest(unittest.TestCase):
    def test_smoothed_interval_weighs_recent_gaps_most(self):
        # Gaps 100 and 10 days: 0.6 * (10 + 0.4 * 100) = 30 days after the last release.
        self.assertEqual(estimate(days(0, 100, 110), NOW)["expectedRelease"], "2020-05-20")

    def test_fewer_than_three_releases_wait_three_months(self):
        self.assertEqual(estimate(days(0, 10), NOW)["expectedRelease"], "2020-04-11")

    def test_overdue_package_is_halted(self):
        self.assertTrue(estimate(days(0, 100, 110), NOW)["halted"])
        self.assertFalse(estimate(days(0, 100, 110), datetime(2020, 5, 1, tzinfo=timezone.utc))["halted"])

    def test_no_dates_gives_no_estimate(self):
        self.assertIsNone(estimate(None, NOW))

    def test_only_groups_with_no_fix_are_flagged(self):
        compat = [
            {"package": "old", "installedVersion": "1.0.0", "targetVersion": None,
             "cves": [{"id": "CVE-2099-0001", "fixedByTarget": False}], "compatibility": None},
            {"package": "new", "installedVersion": "1.0.0", "targetVersion": "2.0.0",
             "cves": [{"id": "CVE-2099-0002", "fixedByTarget": True}], "compatibility": {"status": "incompatible"}},
        ]
        asked = []
        decisions, _ = decide([], compat, lambda package: asked.append(package) or days(0, 100, 110))
        self.assertEqual(asked, ["old"])
        self.assertEqual([(d["package"], d["halted"]) for d in decisions], [("old", True), ("new", False)])
        self.assertIsNone(decisions[1]["release"])


class RegistryTest(unittest.TestCase):
    """Reads release dates from the npm registry."""

    def test_request_is_halted(self):
        dates = release_dates("request")
        self.assertGreater(len(dates), 100)
        self.assertTrue(estimate(dates)["halted"])

    def test_missing_package_has_no_dates(self):
        self.assertIsNone(release_dates("ctpr-no-such-package-0d88e3b"))


if __name__ == "__main__":
    unittest.main()
