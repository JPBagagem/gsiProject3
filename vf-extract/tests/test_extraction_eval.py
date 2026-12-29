import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "eval"))

import extraction

KEY = ("index.js", "f")


def finding(before="old", after=("new",), **extra):
    return {"id": "CVE-1", "package": "p", "installedVersion": "1.0.0", **extra,
            "functions": [{"file": "index.js", "name": "f", "preFix": before, "postFix": list(after)}]}


class ExtractionTest(unittest.TestCase):
    def grade(self, item, vulnerable, fixed):
        releases = {"1.0.0": vulnerable, "1.0.1": vulnerable, "1.1.0": fixed}
        with patch("vf_extract.helpers.release.releases", return_value=["1.0.0", "1.0.1", "1.1.0", "2.0.0"]), \
                patch.object(extraction, "code", side_effect=lambda _, version: releases[version]):
            return extraction.grade(item, ["2.0.0", "1.1.0"])

    def test_the_releases_confirm_or_contradict_the_linked_commit(self):
        for vulnerable, fixed, result in (
            ({KEY: {"old"}}, {KEY: {"new"}}, "confirmed"),
            ({KEY: {"new"}}, {KEY: {"newer"}}, "already-in-the-vulnerable-release"),
            ({KEY: {"old"}}, {KEY: {"old"}}, "not-in-the-fixed-release"),
            ({KEY: {"other"}}, {KEY: {"another"}}, "changed-but-other-code"),
            ({}, {}, "not-found"),
        ):
            with self.subTest(result=result):
                row = self.grade(finding(), vulnerable, fixed)
                self.assertEqual((row["result"], row["before"], row["fixed"]), (result, "1.0.1", "1.1.0"))

    def test_a_function_that_the_commit_did_not_change_confirms_nothing(self):
        self.assertNotEqual(self.grade(finding("same", ["same"]), {KEY: {"same"}}, {KEY: {"same"}})["result"], "confirmed")

    def test_an_incomplete_or_missing_function_is_not_usable(self):
        self.assertTrue(self.grade(finding(), {KEY: {"old"}}, {KEY: {"new"}})["usable"])
        self.assertFalse(self.grade(finding(incomplete=["x"]), {KEY: {"old"}}, {KEY: {"new"}})["usable"])
        self.assertFalse(self.grade(finding(), {}, {KEY: {"new"}})["usable"])

    def test_the_fixed_release_can_make_a_finding_usable(self):
        release = {"functions": [{"file": "index.js", "name": "f"}], "incomplete": []}
        for change, usable in (({}, True), ({"incomplete": ["x"]}, False), ({"functions": []}, False),
                               ({"functions": [{"file": "index.js", "name": "g"}]}, False)):
            with self.subTest(change=change):
                item = finding(release={**release, **change})
                item["functions"] = []
                row = self.grade(item, {KEY: {"old"}}, {KEY: {"new"}})
                self.assertEqual((row["result"], row["release_usable"]), ("nothing-extracted", usable))

    def test_no_functions_or_no_fixed_release(self):
        self.assertEqual(extraction.grade({**finding(), "functions": []}, ["1.1.0"])["result"], "nothing-extracted")
        with patch("vf_extract.helpers.release.releases", return_value=["1.0.0"]):
            self.assertEqual(extraction.grade(finding(), ["1.1.0"])["result"], "no-fixed-release")
