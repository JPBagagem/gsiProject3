import unittest
from contextlib import redirect_stderr
from io import StringIO

from vf_extract.check import group_upgrades


def cve(number, *fixes, package="pkg", installed="1.0.0"):
    return {"id": f"CVE-2099-{number:04}", "package": package,
            "installedVersion": installed, "fixedVersions": list(fixes)}


class CompatTest(unittest.TestCase):
    def test_lodash_cves_share_one_upgrade(self):
        fixes = {"CVE-2021-23337": "4.17.21", "CVE-2020-28500": "4.17.21",
                 "CVE-2025-13465": "4.17.23", "CVE-2026-4800": "4.18.0"}
        cves = [{"id": key, "package": "lodash", "installedVersion": "4.17.20",
                 "fixedVersions": [fix]} for key, fix in fixes.items()]
        self.assertEqual(group_upgrades(cves), [{
            "package": "lodash",
            "installedVersion": "4.17.20",
            "targetVersion": "4.18.0",
            "cves": [{"id": key, "fixedVersions": [fix], "fixedByTarget": True}
                     for key, fix in fixes.items()],
        }])

    def test_packages_and_installed_versions_stay_separate(self):
        groups = group_upgrades([
            cve(1, "1.0.1"), cve(2, "2.0.1", installed="2.0.0"), cve(3, "3.0.0", package="other"),
        ])
        self.assertEqual(
            [(g["package"], g["installedVersion"], g["targetVersion"]) for g in groups],
            [("pkg", "1.0.0", "1.0.1"), ("pkg", "2.0.0", "2.0.1"), ("other", "1.0.0", "3.0.0")],
        )

    def test_target_covers_every_fixable_cve(self):
        for installed, fixes, target in (
            ("1.0.0", [["1.2.3", "2.0.1"]], "1.2.3"),
            ("2.0.0", [["1.2.3", "2.0.1"]], "2.0.1"),
            ("1.0.0", [["1.9.0"], ["1.10.0"]], "1.10.0"),
            # 2.0.0 lacks the first fix, which reached the 2.x line in 2.0.1.
            ("1.0.0", [["1.2.3", "2.0.1"], ["2.0.0"]], "2.0.1"),
            ("1.0.0", [["1.2.3", "2.0.1"], ["1.3.0"]], "1.3.0"),
            ("1.2.0", [["1.2.3", "1.3.1"], ["1.3.0"]], "1.3.1"),
            ("5.0.0-beta.2", [["5.0.0-beta.10"], ["5.0.0"]], "5.0.0"),
            ("5.0.0-beta.2", [["5.0.0-beta.10"]], "5.0.0-beta.10"),
        ):
            with self.subTest(installed=installed, fixes=fixes):
                group, = group_upgrades([
                    cve(i, *listed, installed=installed) for i, listed in enumerate(fixes)
                ])
                self.assertEqual(group["targetVersion"], target)
                self.assertTrue(all(item["fixedByTarget"] for item in group["cves"]))

    def test_unfixable_cves_do_not_block_the_upgrade(self):
        # The third CVE was fixed only in an older release line.
        group, = group_upgrades([
            cve(1, "2.0.1", installed="2.0.0"), cve(2, installed="2.0.0"),
            cve(3, "1.2.3", installed="2.0.0"),
        ])
        self.assertEqual(group["targetVersion"], "2.0.1")
        self.assertEqual([item["fixedByTarget"] for item in group["cves"]], [True, False, False])
        group, = group_upgrades([cve(1)])
        self.assertIsNone(group["targetVersion"])

    def test_unreadable_version_only_affects_its_own_cve(self):
        with redirect_stderr(StringIO()) as log:
            group, other = group_upgrades([
                cve(1, "1.0.1"), cve(2, "latest", "1.0.2"),
                cve(3, "1.0.1", package="other", installed="unknown"),
            ])
        self.assertEqual(group["targetVersion"], "1.0.1")
        self.assertEqual([item["fixedByTarget"] for item in group["cves"]], [True, False])
        self.assertIsNone(other["targetVersion"])
        self.assertFalse(other["cves"][0]["fixedByTarget"])
        self.assertIn("CVE-2099-0002", log.getvalue())
        self.assertIn("CVE-2099-0003", log.getvalue())

    def test_old_scan_file_asks_for_a_new_scan(self):
        old = {"id": "CVE-2099-0001", "package": "pkg", "installedVersion": "1.0.0",
               "fixedVersion": "1.0.1"}
        with self.assertRaisesRegex(ValueError, "run ctpr-scan again"):
            group_upgrades([old])
