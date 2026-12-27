import json
import os
import shutil
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from vf_extract.pipeline.s05_compat import change_type, check_upgrades, declare_target, group_upgrades, outdated_copies, replacement

EVAL = Path(__file__).resolve().parents[2] / "eval"


def cve(number, *fixes, package="pkg", installed="1.0.0"):
    return {"id": f"CVE-2099-{number:04}", "package": package,
            "installedVersion": installed, "fixedVersions": list(fixes)}


def setUpModule():
    # An empty cache, so that no test reuses a result from an earlier run.
    cache = unittest.enterModuleContext(TemporaryDirectory())
    unittest.enterModuleContext(patch.dict(os.environ, {"XDG_CACHE_HOME": cache}))


class CompatTest(unittest.TestCase):
    def test_only_passed_upgrades_are_reused(self):
        passed = {"status": "compatible", "tests": "passed"}
        groups = group_upgrades([cve(1, "1.0.1"), cve(2, "2.0.1", package="other", installed="2.0.0")])
        tried = []

        def check(app, statuses, commands=None, entry=Path("dist"), graph=True):
            """Run check_upgrades with fake installs. Returns the names tried and the results."""
            tried.clear()

            def attempt(clean, copy, groups, graph, commands):
                tried.append("+".join(group["package"] for group in groups))
                if graph:
                    for group in groups:
                        group["metrics"] = {"calleeStability": 1.0}
                failed = [s for group in groups if (s := statuses[group["package"]]) != "compatible"]
                return {**passed, "status": failed[0] if failed else "compatible", "reason": "x"}

            with patch("vf_extract.pipeline.s05_compat.run", return_value=(True, "")), \
                    patch("vf_extract.pipeline.s05_compat.call_graph", return_value={"functions": {}} if graph else None), \
                    patch("vf_extract.pipeline.s05_compat.try_upgrades", side_effect=attempt), redirect_stderr(StringIO()):
                results = check_upgrades(app, groups, entry, commands)
            return list(tried), results

        with TemporaryDirectory() as directory:
            app = Path(directory) / "app"
            app.mkdir()
            (app / "package.json").write_text("{}")
            (app / "package-lock.json").write_text("{}")
            both = {"pkg": "compatible", "other": "compatible"}
            self.assertEqual(check(app, both, graph=False)[0], ["pkg+other"])
            # Nothing was saved without metrics, and a failed upgrade is not saved.
            first = check(app, {"pkg": "compatible", "other": "incompatible"})
            # Together first, then each on its own because one of them failed.
            self.assertEqual(first[0], ["pkg+other", "pkg", "other"])
            self.assertNotIn("testedWith", first[1][0]["compatibility"])
            names, second = check(app, both)
            self.assertEqual(names, ["other"])
            self.assertEqual(second[0], first[1][0])
            self.assertEqual(check(app, both), ([], second))
            # Folders that the check does not use.
            for folder in (".git", "node_modules"):
                (app / folder).mkdir()
                (app / folder / "file").write_text("x")
            self.assertEqual(check(app, both)[0], [])
            # Anything that can change the result starts again.
            self.assertEqual(check(app, both, commands={"tests": "make test"})[0], ["pkg+other"])
            self.assertEqual(check(app, both, entry=Path("lib"))[0], ["pkg+other"])
            (app / "index.js").write_text("code")
            self.assertEqual(check(app, both)[0], ["pkg+other"])
            (app / "package-lock.json").write_text('{"packages": {}}')
            self.assertEqual(check(app, both)[0], ["pkg+other"])
            names, results = check(app, both)
            self.assertEqual(names, [])
            self.assertEqual([r["compatibility"]["testedWith"] for r in results], [["other@2.0.1"], ["pkg@1.0.1"]])
            # A pass together does not count for another set of upgrades.
            pair, groups = groups, groups[:1]
            names, results = check(app, both)
            self.assertEqual(names, ["pkg"])
            self.assertNotIn("testedWith", results[0]["compatibility"])
            # pkg has now passed alone, which holds for any set. other only passed with pkg.
            groups = pair
            self.assertEqual(check(app, both)[0], ["other"])
            self.assertEqual(check(app, both)[0], [])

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

    def test_change_type(self):
        for installed, target, expected in (
            ("8.5.1", "9.0.0", "major"), ("4.17.20", "4.18.0", "minor"), ("0.0.8", "0.2.4", "minor"),
            ("2.0.7", "2.0.8", "patch"), ("5.0.0-beta.2", "5.0.0", "prerelease"),
        ):
            with self.subTest(installed=installed, target=target):
                self.assertEqual(change_type(installed, target), expected)

    def test_outdated_copies_are_the_installed_version_and_new_ones_below_the_target(self):
        def lock(**versions):
            return {"packages": {"": {}, **{f"node_modules/{parent}/node_modules/pkg": {"version": version}
                                            for parent, version in versions.items()}}}

        original = lock(a="1.0.0", b="1.5.0")
        # b had 1.5.0 before the upgrade, so it belongs to another group. c is new and below the target.
        after = lock(a="1.0.0", b="1.5.0", c="1.2.0", d="2.0.0", e="2.1.0")
        self.assertEqual(outdated_copies(after, original, "pkg", "1.0.0", "2.0.0"),
                         ["node_modules/a/node_modules/pkg", "node_modules/c/node_modules/pkg"])

    def test_a_new_copy_above_the_target_replaces_the_installed_one(self):
        def lock(*versions):
            return {"packages": {"": {"dependencies": {f"p{n}": "*" for n in range(len(versions))}},
                                 **{f"node_modules/p{n}": {"name": "pkg", "version": version}
                                    for n, version in enumerate(versions)}}}

        original = lock("1.0.0", "3.0.0")
        path = lambda *versions: replacement(lock(*versions), original, "pkg", "1.0.2")
        self.assertEqual(path("1.0.4", "3.0.0", "1.0.3"), "node_modules/p2")
        self.assertEqual(path("1.0.3", "1.0.2"), "node_modules/p1")
        # 3.0.0 was there before, so it does not show that anything replaced 1.0.0.
        self.assertIsNone(path("3.0.0"))

    def test_target_is_declared_only_where_the_vulnerable_copy_is_used(self):
        with TemporaryDirectory() as directory:
            app = Path(directory)
            (app / "packages/old").mkdir(parents=True)
            (app / "packages/new").mkdir(parents=True)
            root = {"devDependencies": {"renamed": "npm:lodash@4.17.20"}}
            old = {"dependencies": {"lodash": "^4.17.0"}}
            new = {"dependencies": {"lodash": "^3.0.0"}}
            packages = {
                "": root, "packages/old": old, "packages/new": new,
                "node_modules/renamed": {"name": "lodash", "version": "4.17.20"},
                "node_modules/lodash": {"version": "4.17.20"},
                "packages/new/node_modules/lodash": {"version": "3.10.1"},
            }
            for folder, manifest in (("", root), ("packages/old", old), ("packages/new", new)):
                (app / folder / "package.json").write_text(json.dumps(manifest))
            (app / "package-lock.json").write_text(json.dumps({"packages": packages}))
            copies = ["node_modules/lodash", "node_modules/renamed"]
            declare_target(app, packages, copies, "lodash", "4.18.0")
            read = lambda folder: json.loads((app / folder / "package.json").read_text())
            self.assertEqual(read(""), {
                "devDependencies": {"renamed": "npm:lodash@4.18.0"},
            })
            self.assertEqual(read("packages/old"), {"dependencies": {"lodash": "4.18.0"}})
            self.assertEqual(read("packages/new"), new)


class NestedCopyTest(unittest.TestCase):
    def test_only_dependents_of_the_vulnerable_copy_change(self):
        with TemporaryDirectory() as directory:
            app = Path(directory)
            root = {"dependencies": {"pkg": "^1.0.0", "parent": "1.0.0"}}
            nested = "node_modules/parent/node_modules/pkg"
            packages = {
                "": root, "node_modules/pkg": {"version": "1.0.2"},
                "node_modules/parent": {
                    "version": "1.0.0", "dependencies": {"pkg": "1.0.1"}, "peerDependencies": {"pkg": "1.0.1"},
                },
                nested: {"version": "1.0.1"}, f"{nested}/node_modules/child": {"version": "1.0.0"},
            }
            (app / "package.json").write_text(json.dumps(root))
            (app / "package-lock.json").write_text(json.dumps({"packages": packages}))
            declare_target(app, packages, [nested], "pkg", "1.0.9")
            self.assertEqual(json.loads((app / "package.json").read_text()), root)
            self.assertEqual(json.loads((app / "package-lock.json").read_text())["packages"], {
                "": root, "node_modules/pkg": {"version": "1.0.2"},
                # The peer range stays, so npm can still report a real conflict.
                "node_modules/parent": {
                    "version": "1.0.0", "dependencies": {"pkg": "1.0.9"}, "peerDependencies": {"pkg": "1.0.1"},
                },
            })


class IsolatedUpgradeTest(unittest.TestCase):
    """Installs packages from the npm registry."""

    def check(self, app, name):
        case = next(item for item in json.loads((EVAL / "expected.json").read_text()) if item["app"] == name)
        cves = [{**item, "package": case["package"], "installedVersion": case["installedVersion"]}
                for item in case["cves"]]
        with redirect_stderr(StringIO()):
            result, = check_upgrades(app, group_upgrades(cves))
        return result

    def test_evaluation_apps(self):
        for name, change, status, tests, metrics in (
            ("jsonwebtoken-breaking", "major", "incompatible", "failed", (1.0, 0, 0.65)),
            ("minimist-transitive", "minor", "compatible", "passed", (None, None, None)),
            ("lodash-reachable", "minor", "no-tests", "missing", (1.0, 0, 0.984)),
        ):
            with self.subTest(app=name):
                app = EVAL / "apps" / name
                files = [path for path in app.rglob("*") if path.is_file()]
                before = {path: path.read_bytes() for path in files}
                result = self.check(app, name)
                self.assertEqual(result["changeType"], change)
                self.assertEqual(tuple(result["metrics"].values())[:3], metrics)
                found = result["compatibility"]
                self.assertEqual(
                    (found["status"], found["install"], found["build"], found["tests"]),
                    (status, "passed", "passed", tests),
                )
                self.assertEqual({path: path.read_bytes() for path in app.rglob("*") if path.is_file()}, before)
                if status == "incompatible":
                    self.assertIn("2048 bits", found["output"])

    def test_app_that_already_fails_is_inconclusive(self):
        with TemporaryDirectory() as directory:
            app = Path(directory) / "app"
            shutil.copytree(EVAL / "apps/minimist-transitive", app, ignore=shutil.ignore_patterns("node_modules"))
            manifest = json.loads((app / "package.json").read_text())
            manifest["scripts"]["test"] = "exit 1"
            (app / "package.json").write_text(json.dumps(manifest))
            found = self.check(app, "minimist-transitive")["compatibility"]
            self.assertEqual(found["status"], "inconclusive")
            self.assertIn("before the upgrade", found["reason"])

    def test_no_target_or_lockfile_needs_no_install(self):
        self.assertIsNone(self.check(EVAL / "apps/request-no-fix", "request-no-fix")["compatibility"])
        with TemporaryDirectory() as directory:
            found = self.check(Path(directory), "lodash-reachable")["compatibility"]
            self.assertEqual(found["status"], "inconclusive")
            self.assertIn("package-lock.json", found["reason"])
