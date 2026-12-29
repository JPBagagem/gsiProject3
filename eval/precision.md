# Precision of `ctpr check` against Trivy alone

Trivy reports a CVE whenever a vulnerable version is installed. `ctpr check` also asks whether the app can run the vulnerable function. This evaluation measures how many alerts that removes, and whether it hides real ones.

Two meanings of "the alert matters" are reported:

1. **Reachable:** the app can run a function that the fix changes. This is what `ctpr check` tries to decide.
2. **Exploitable:** the bug can actually happen in the app, which also depends on options and inputs. `ctpr check` does not decide this.

**Result on new applications:** the sections up to [New applications](#new-applications) describe the first 51 findings. A [documented rule](#selection-rule-for-new-applications) then chose six real applications with 78 more. There, `ctpr check` leaves 75 of the 78 findings `inconclusive`, reports 2 of the 12 findings labeled `reachable`, and hides nothing. With all 129 findings, the precision of `reachable` is 70.8% against 28.7% for Trivy alone, and the intervals no longer overlap, but 21 of the 24 `reachable` results come from the first applications.

**Result on the first 51 findings:** hiding `unreachable` findings would remove 11 of the 51 Trivy alerts, but 3 of those 11 are labeled `reachable`. The current results do not show that reachability reduces alerts without hiding real ones. Under the stricter exploitable meaning, only 1 of the 51 alerts was confirmed exploitable, and `ctpr check` reported that one as `inconclusive`, not `reachable`.

## Method

- Run with Jelly 0.13.0 and Trivy 0.76.2, on the six apps in `eval/apps`. `vf-extract` reports fixes that it cannot fully check ([issue #29](https://github.com/STojal/gsiProject3/issues/29)), and compares the files of each fix with the published package ([issue #48](https://github.com/STojal/gsiProject3/issues/48)). It also finds functions by what they are assigned to, and compares the published releases when the linked commit does not cover the fix ([issue #84](https://github.com/STojal/gsiProject3/issues/84)).
- A finding is one CVE in one installed package version of one app. Trivy reports 51, the same ones as in `eval/functions.json`.
- The method follows section 5 of Ponta et al. (2020): review about 30 findings per category, or all of them if there are fewer, and report Wilson score intervals at 95%. The categories here are the three `ctpr check` statuses. Each has fewer than 30 findings, so all 51 are labeled.
- A finding is labeled `reachable` if the app can run a function that the fix changes, and `unreachable` otherwise. This is what `ctpr check` tries to decide. It does not mean that the CVE can be exploited.
- Each `reachable` finding also carries `expectedExploitable` (`yes`, `no` or `unknown`) and `exploitCondition`, the condition the bug needs. A finding that is not reachable has `expectedExploitable: "no"`, because the bug cannot happen through a function that never runs. `yes` means a local run triggered the bug; `no` means the needed condition is absent in the app; `unknown` means the function runs but the harm was not shown.
- The labels and their reasons are in `eval/expected.json`. Claude Code assigned all 51 reachability labels and all 51 exploitability labels. It read the fixes and the code that calls them, and ran each app in a temporary copy with V8 coverage. For `json-server`, that was 26 requests to its command line server: the CRUD routes, query strings with arrays and objects, JSON, form, gzip and deflate bodies, the custom routes, a static directory without a trailing slash, and an aborted compressed download. Where the tool could not locate a function when the labels were made, such as the anonymous `jwt.verify`, the label uses block coverage of the lines that the fix changes. For each `unreachable` label, a search of the app and its middleware found no call that the run missed. For the exploitability labels, it tried to trigger each bug on a local copy of the app.
- CVE-2026-87859 in `morgan` 1.10.0 is labeled `reachable`, although its fix only changes `escapeLogField`, which 1.10.0 does not have. That version writes every token unescaped, and the token functions run on each request.

## Selection rule for new applications

The first 51 findings come from few applications, and `json-server` was not chosen by a documented rule ([issue #86](https://github.com/JPBagagem/gsiProject3/issues/86)). This rule chooses the next ones. It was written before running Trivy, `vf-extract` or `ctpr check` on any candidate, and before looking at the list of candidates. It must not change after that.

**Candidates.** `eval/candidates.json` has the 200 most starred public JavaScript repositories with over 200 stars of each of the GitHub topics `express`, `expressjs`, `self-hosted`, `cli` and `server`, with the commit of the default branch on the day of the search. `eval/candidates.py` creates it. Forks, `typicode/json-server` and the repositories in `eval/extraction-sample.json` are left out, because the extraction was improved after looking at them. Candidates are tried by stars, highest first, and by name when equal.

**Checks.** A candidate is selected if it passes all of these, in this order. The first one that fails is the reason to skip it:

1. The root has a `package.json` and a `package-lock.json`, without `workspaces`.
2. It has a `test` script that is not the npm placeholder, and no `build` script, so that the code in the repository is the code that runs.
3. It is an application: it has a `bin` or a `start` script. The Jelly entry is the first file in `bin`. Without `bin`, it is the first argument of `start` that is a JavaScript file in the repository. If there is no such file, the candidate is skipped.
4. `npm ci --ignore-scripts` works, and `npm test` then passes in one run of at most 10 minutes. Both use Node.js 22 in a container with network access, but without credentials or other services.
5. Trivy 0.76.2, run as `ctpr-scan` does, reports at least one npm finding.

**When to stop.** Applications are added in order until there are at least 120 findings with the first 51, and at least three new applications. The last application is added whole. An application with more than 40 findings gives 40, drawn with `random.Random(86).sample` from its findings sorted by package, version and CVE, so that no application dominates again.

**Labels.** They mean the same as those of the first 51 findings. They are written and committed before `ctpr check` runs on the application. A person then labels 30 of the new findings, drawn with `random.Random(86).sample` in the same order, without seeing the existing labels or the results. The agreement and Cohen's kappa are reported, also if they are low.

**What is reported.** Every candidate that was tried, with the reason if it was skipped, and every selected application. `ctpr check` runs with its default settings and at most 10 minutes per application. If it fails, the application stays in the sample and its findings count as `inconclusive`, with the failure stated. The new applications have their own results, next to those of the first 51 findings and the total.

**Details settled while applying the rule**, all before `ctpr check` ran on any new application:

- `start` is read as Node.js does, so `node server` and `node .` also name a file. When `bin` names a file that does not exist, as with a build output, the candidate is skipped.
- The containers set `CI=true`, so that test runners do not wait for changes, and have 2.5 GB of memory. Two ran at a time. One candidate, `xiufengsun/TokenTracker`, reached that limit, but its tests also failed for other reasons.
- A finding is labeled for what the entry of the rule runs, not for what the package offers to other programs that import it.
- Code of a package that is bundled into another file still counts as that package. This decides the seven labels of `janus-sh/Janus`.
- The labels are in `eval/new-expected.json`, one reason per CVE. Claude Code assigned them, from the fixes, the code and runs with V8 coverage in containers without network. The 30 findings for a person are in `eval/human-labels.json`.

## Results of the first 51 findings

| App | Trivy alerts | Reachable | Unreachable | Inconclusive |
| --- | --- | --- | --- | --- |
| `json-server` | 31 | 9 | 9 | 13 |
| `jsonwebtoken-breaking` | 3 | 3 | 0 | 0 |
| `lodash-reachable` | 4 | 4 | 0 | 0 |
| `lodash-unreachable` | 4 | 2 | 2 | 0 |
| `minimist-transitive` | 2 | 0 | 0 | 2 |
| `request-no-fix` | 7 | 3 | 0 | 4 |
| **Total** | 51 | 21 | 11 | 19 |

| Measure | Result (95% Wilson interval) |
| --- | --- |
| Trivy only: alerts labeled `reachable` | 25/51 = 49.0% (35.9% to 62.3%) |
| Precision of `reachable` | 15/21 = 71.4% (50.0% to 86.2%) |
| Precision of `unreachable` | 8/11 = 72.7% (43.4% to 90.3%) |
| Recall: findings labeled `reachable` that are reported `reachable` | 15/25 = 60.0% (40.7% to 76.6%) |
| Findings labeled `reachable` that stay visible | 22/25 = 88.0% (70.0% to 95.8%) |
| `inconclusive` findings labeled `reachable` | 7/19 = 36.8% (19.1% to 59.0%) |
| `reachable` or `inconclusive` findings labeled `reachable` | 22/40 = 55.0% (39.8% to 69.3%) |
| Alerts removed by hiding `unreachable` | 11/51 = 21.6% (12.5% to 34.6%) |
| Findings labeled `reachable` that this would hide | 3/25 = 12.0% (4.2% to 30.0%) |

A cheaper filter only asks whether the app loads the package at all:

| Filter | Alerts hidden | Of these, labeled `reachable` |
| --- | --- | --- |
| None (Trivy only) | 0 | 0 |
| Hide packages that the app never loads | 2 | 0 |
| Hide `unreachable` (function level) | 11 | 3 |

## What the results mean

**The tool finds more than half of the reachable findings.** It reports 15 of 25 as `reachable` (60.0%), leaves 7 `inconclusive`, and gets 3 wrong. The first 22 stay visible.

**The function level hides more than the package level, with errors.** The app loads the package of 49 of the 51 findings, so the cheaper filter hides only 2, both correctly.

**A `reachable` result is more precise than a Trivy alert in this sample**, 71.4% against 49.0%, but the intervals overlap. Four of the six false alarms are in lodash. The others are CVE-2025-15284 in `qs` 6.5.6 and CVE-2025-7783 in `form-data` 2.3.3.

**An `unreachable` result is not safe to trust yet.** All three wrong ones are in `json-server`:

| Finding | What runs |
| --- | --- |
| CVE-2026-111181, `body-parser` 1.20.2 | `read`, on each request with a body |
| CVE-2024-43800, `serve-static` 1.15.0 | `redirect`, for a static directory without a trailing slash |
| CVE-2024-43799, `send` 0.18.0 | `redirect`, for the same request. It returns before the line that the fix changes |

The pipeline would not defer these three, because it only defers a CVE when its upgrade is breaking or does not exist, and `json-server` passed its tests with all its upgrades. The same error in an app with a breaking upgrade would hide the CVE.

A fourth one, CVE-2024-29041 in `express` 4.18.2, is now `inconclusive`. Its fix also adds `require('url').parse` outside any function, so `vf-extract` lists it in `incomplete`, and no path to `res.location` is no longer enough.

**More than a third of the findings are `inconclusive`** (19 of 51), and 7 of them are labeled `reachable`. They must stay visible, so the alerts left to handle drop from 51 to 40.

## Effect of a better extraction

Two changes to `vf-extract` ([issue #84](https://github.com/STojal/gsiProject3/issues/84)) give these results. The findings, the labels and Jelly are the same:

| Status | Before | After |
| --- | --- | --- |
| `reachable` | 17, of which 12 correct | 21, of which 15 correct |
| `unreachable` | 10, of which 7 correct | 11, of which 8 correct |
| `inconclusive` | 24 | 19 |

- **Functions named by what they are assigned to**, such as `module.exports = function () {}`, change four results from `inconclusive` to `reachable`. The three of `jsonwebtoken` are correct. CVE-2025-7783 in `form-data` is a new false alarm.
- **The comparison of the published releases** changes one result from `inconclusive` to `unreachable`, correctly: CVE-2026-12590 in `body-parser` 1.20.1. It never makes a result `reachable`. In a trial that also allowed this, it gave one correct result and four false alarms, because a release also has changes that have nothing to do with the CVE.
- **The three wrong `unreachable` results stay**, because they are errors in the call graph.
- **This is not an independent test.** The changes were designed after looking at these findings. The larger effect is on [the random sample](extraction.md), which has no labels.

## Without labels: functions that the tests execute

The labels above are made by an AI assistant. A function that runs during the app's own tests is reachable whatever the label says, so this check needs none. It counts the findings with an executed vulnerable function, and looks at what static analysis alone says about them:

| App | Findings | Executed by the tests | Static: `reachable` | Static: `unreachable` | Static: `inconclusive` |
| --- | --- | --- | --- | --- | --- |
| `json-server` | 31 | 11 | 8 | 1 | 2 |
| `jsonwebtoken-breaking` | 3 | 3 | 3 | 0 | 0 |
| `request-no-fix` | 7 | 1 | 1 | 0 | 0 |
| `paper_test` | 88 | 34 | 31 | 3 | 0 |

The other three apps have no executed vulnerable function. `paper_test` is a React front end in its own repository, to which some vulnerable packages were added on purpose. It is not part of the 51 findings of this evaluation.

- **Evaluation apps:** static analysis finds 12 of 15 (80.0%, 54.8% to 93.0%), and calls 1 `unreachable`.
- **`paper_test`:** it finds 31 of 34 (91.2%, 77.0% to 97.0%), and calls 3 `unreachable`, all in `follow-redirects`: CVE-2026-111755, CVE-2026-111756 and CVE-2026-116689. The last two were `inconclusive` before the extraction improved, so a better extraction also exposes more errors of the call graph. 22 of the 34 are in `axios`, so they are not independent.
- **Limits:** this only covers code that the tests run, which is probably easier to find. It says nothing about false alarms. The tests of `paper_test` run in Node.js, where `axios` uses `follow-redirects`. In a browser it does not.

```sh
uv run --locked --project vf-extract python eval/executed.py
uv run --locked --project vf-extract python eval/executed.py paper_test ../paper_test src/App.jsx eval/paper-test-functions.json
```

### `unreachable` results in `paper_test`

The app uses four packages on purpose without calling their vulnerable function: `flat`, `deeps`, `node-forge` and `@xmldom/xmldom`. For each `unreachable` result, we looked for a call path in the source and checked that the tests do not execute the function:

| Package | What the app uses | `unreachable` CVEs | Vulnerable function | Correct |
| --- | --- | --- | --- | --- |
| `@xmldom/xmldom` 0.8.11 | Parses markup and reads its text | CVE-2026-41672, CVE-2026-41675 | `serializeToString` | Yes |
| `node-forge` 1.4.0 | SHA-256 | CVE-2026-118775, CVE-2026-118778, CVE-2026-118779, CVE-2026-118780, CVE-2026-118782, CVE-2026-119187 to CVE-2026-119191, CVE-2026-125332, CVE-2026-125334, CVE-2026-125335, CVE-2026-140099 | In the TLS, X.509, PKCS #12, PEM, ASN.1, RSA key and Ed25519 code, such as `verifyCertificateChain` | Yes |
| `flat` 5.0.0 | `flatten` | CVE-2020-36632 | `unflatten` | Yes |
| `deeps` 1.4.5 | `get` | CVE-2020-7716 | `set` | Yes |
| `follow-redirects` 1.16.0 | Through `axios` | CVE-2026-111755, CVE-2026-111756, CVE-2026-116689 | `escapeRegex`, `_sanitizeOptions`, `isArray` | No, the tests execute them |

- **Static analysis:** 18 of 21 are correct (85.7%, 65.4% to 95.0%). With `--dynamic`, the three of `follow-redirects` become `reachable`, and all 18 that remain are correct (100%, 82.4% to 100%). 14 of the 18 are in `node-forge`, so they are not independent.
- **Effect of the better extraction:** before it, 9 of 10 were correct. 13 more findings are now `unreachable`, and two of `@xmldom/xmldom`, CVE-2026-83605 and CVE-2026-83607, are now `inconclusive`, because one function that their fix changes is not in the installed version.
- **These cases were built to be unreachable.** They show that the tool can hide alerts correctly, not how often it does so in a normal app. Only the `unreachable` results have a label, and Claude Code assigned it.
- **The packages were not chosen at random.** The first five that we tried, `validator`, `object-path`, `date-and-time`, `jszip` and `jsonpointer`, gave no `unreachable` result. Of their 10 CVEs, 7 were `inconclusive`, 2 were `reachable` and the fix of 1 could not be read. `jszip` was a false alarm, because the app never opens a ZIP file. We then chose `node-forge` and `@xmldom/xmldom`, because the [extraction evaluation](extraction.md) shows a complete extraction for some of their CVEs. We did not look at their reachability results first.
- **Many of the new alerts stay visible.** Of the 37 CVEs in the last two packages, 16 are `unreachable`, 8 are `reachable` and 13 are `inconclusive`. One of the `reachable` ones is a false alarm: CVE-2026-118781 in `node-forge`, whose function only runs for RSA keys.

## With `--verify-code`

The results above use the default settings. [`--verify-code`](../README.md#check-the-installed-code-optional) also compares the installed functions with the fix and with the published release:

| Status | Default | With `--verify-code` |
| --- | --- | --- |
| `reachable` | 21, of which 15 correct | 20, of which 14 correct |
| `unreachable` | 11, of which 8 correct | 10, of which 7 correct |
| `inconclusive` | 19 | 21 |

**It does not improve precision in this sample.** It changes two correct results to `inconclusive`: CVE-2026-4800 in `lodash` 4.17.21, whose linked commit is an earlier fix, and CVE-2026-15603 in `morgan` 1.10.0, where one function matches each side of the fix. The wrong results stay, because in all of them the installed code is vulnerable or as published, and the error is in the call graph. No app here has a locally patched package, which is the main case for this option.

Of the 51 findings, 25 are `vulnerable`, 8 `published`, 1 `fixed`, 1 `unclear`, and 16 `not-compared`.

## With `--dynamic`

[`--dynamic`](../README.md#add-evidence-from-the-apps-tests-optional) also runs the app's tests and counts as reachable the functions they execute, and those that Jelly's call graph links to an executed function (`dynamic-path`):

| Status | Default | Executed functions only | With `--dynamic` |
| --- | --- | --- | --- |
| `reachable` | 21, of which 15 correct | 24, of which 18 correct | 29, of which 20 correct |
| `unreachable` | 11, of which 8 correct | 10, of which 8 correct | 6, all correct |
| `inconclusive` | 19 | 17 | 16 |

**Executed functions correct one of the three wrong `unreachable` results and add no false alarm in this sample.** The three changed findings are in `json-server`, all with dynamic evidence only: CVE-2026-111181 in `body-parser` was `unreachable`, and CVE-2024-29041 in `express` and CVE-2026-87776 in `compression`, the one labeled exploitable, were `inconclusive`. The wrong results for `serve-static` and `send` stay, because the tests never request a static directory without a trailing slash.

**Paths from executed functions correct the other two, and add three false alarms.** CVE-2024-43800 in `serve-static` and CVE-2024-43799 in `send` become `reachable`. So do CVE-2024-45590 and CVE-2026-111181 in `body-parser` 1.20.1 and CVE-2025-7339 in `on-headers`, which are labeled `unreachable`. Their paths start at functions that did run, in `on-finished` and `on-headers`, but then follow possible calls that do not happen in this app. No finding labeled `reachable` is reported as `unreachable` any more, at the cost of lower precision of `reachable`: 20/29 instead of 18/24. The evaluation took 44.3 s with the paths and 45.7 s without them (one run each), so the added time is within the noise.

The labels came partly from the same kind of coverage, so this is not independent evidence. The two lodash apps have no tests.

## Second meaning: can the bug happen

Of the 25 findings labeled `reachable`, only 1 is labeled exploitable (`yes`), and 24 are `no`. The one `yes` is CVE-2026-87776 in `compression`: 20 aborted compressed downloads left 20 zlib streams not destroyed.

| ctpr status | Exploitable `yes` | `unknown` | `no` |
| --- | --- | --- | --- |
| `reachable` | 0 | 0 | 21 |
| `unreachable` | 0 | 0 | 11 |
| `inconclusive` | 1 | 0 | 18 |

| Measure | Result (95% Wilson interval) |
| --- | --- |
| Trivy only: alerts that are exploitable (`yes`) | 1/51 = 2.0% (0.3% to 10.3%) |
| Trivy only: exploitable or `unknown` | 1/51 = 2.0% (0.3% to 10.3%) |
| `reachable` results that are exploitable (`yes`) | 0/21 = 0.0% (0.0% to 15.5%) |
| `reachable` results that are exploitable or `unknown` | 0/21 = 0.0% (0.0% to 15.5%) |

**Reachability does not predict exploitability in this sample.** The one confirmed-exploitable CVE was reported `inconclusive`, not `reachable`, because `ctpr check` could not match `compression`'s function. None of the 21 `reachable` results is confirmed exploitable: the function runs, but with safe inputs or with the vulnerable option off. This is expected, because five of the six apps call the function only to demonstrate reachability. It shows that a `reachable` result is not a reason to treat a CVE as urgent on its own, and that a separate exploitability check would be needed to rank alerts ([issue #39](https://github.com/STojal/gsiProject3/issues/39)).

**A `no` is weaker evidence than a `yes`.** Proving that a bug cannot happen is harder than triggering it, and the condition can come from config or input that this evaluation did not exercise. So the exploitability labels are weaker evidence than the reachability ones, and a pipeline must not defer a CVE on an exploitability judgement alone.

## Priority: `ctpr exploit`

[`ctpr exploit`](../README.md#judge-whether-a-reachable-cve-can-be-exploited) rates each finding that is not `unreachable` as `not-exploitable` or `unknown`, to set the PR priority. It rates `not-exploitable` only when the app calls the vulnerable function itself and every such call passes only literal arguments.

| Labeled exploitable | `not-exploitable` | `unknown` |
| --- | --- | --- |
| `yes` | 0 | 1 |
| `unknown` | 0 | 0 |
| `no` | 2 | 37 |

| Measure | Result (95% Wilson interval) |
| --- | --- |
| `not-exploitable` results that are labeled `no` | 2/2 = 100.0% (34.2% to 100.0%) |
| `reachable` or `inconclusive` findings lowered to `not-exploitable` | 2/40 = 5.0% (1.4% to 16.5%) |
| Findings labeled `yes` or `unknown` that were lowered (must be 0) | 0/1 = 0.0% (0.0% to 79.3%) |

**It is safe in this sample, but it lowers almost nothing.** Both lowered findings are the `lodash` `template` calls with a static string (CVE-2021-23337 and CVE-2026-4800). The other 38 stay `unknown`, so their PRs keep `high-priority`. Findings where the app reaches the vulnerable function through another function, such as `request`, are not lowered on purpose: a literal argument says nothing about input that an inner function reads elsewhere. The one finding labeled `yes` has no entry call, so it stays `unknown`. With a single `yes`, the third row cannot show that the check never lowers an exploitable one.

## New applications

The [selection rule](#selection-rule-for-new-applications) tried 318 candidates. It selected six and stopped at 129 findings. The labels were committed before `ctpr check` ran.

| Reason to skip | Candidates |
| --- | --- |
| 1: no root `package.json` or `package-lock.json` | 188 |
| 1: has `workspaces` | 9 |
| 2: no `test` script | 28 |
| 2: has a `build` script | 24 |
| 3: no `bin` or `start` script | 14 |
| 3: no JavaScript entry file | 7 |
| 4: `npm ci` fails | 2 |
| 4: `npm test` fails | 28 |
| 4: `npm test` takes more than 10 minutes | 3 |
| 5: no Trivy npm finding | 9 |

`eval/selection.json` lists every candidate that was tried, with its commit and its reason. Most of the test failures that we read need a database, a browser, a native module or a newer Node.js.

| App | Trivy alerts | Used | Labeled `reachable` | Reachable | Unreachable | Inconclusive |
| --- | --- | --- | --- | --- | --- | --- |
| `restify/node-restify` | 4 | 4 | 0 | 0 | 0 | 4 |
| `janus-sh/Janus` | 7 | 7 | 7 | 0 | 0 | 7 |
| `0xranx/OpenContext` | 392 | 40 | 0 | 0 | 0 | 40 |
| `ericrisco/rsc-harness` | 5 | 5 | 0 | 0 | 0 | 5 |
| `sheerun/graphqlviz` | 7 | 7 | 3 | 3 | 0 | 4 |
| `only-cli/oc` | 15 | 15 | 2 | 0 | 0 | 15 |
| **Total** | 430 | 78 | 12 | 3 | 0 | 75 |

The analysis did not fail in any of them.

| Measure (95% Wilson interval) | First 51 | New 78 | All 129 |
| --- | --- | --- | --- |
| Trivy only: alerts labeled `reachable` | 25/51 = 49.0% (35.9% to 62.3%) | 12/78 = 15.4% (9.0% to 25.0%) | 37/129 = 28.7% (21.6% to 37.0%) |
| Precision of `reachable` | 15/21 = 71.4% (50.0% to 86.2%) | 2/3 = 66.7% (20.8% to 93.9%) | 17/24 = 70.8% (50.8% to 85.1%) |
| Precision of `unreachable` | 8/11 = 72.7% (43.4% to 90.3%) | - | 8/11 = 72.7% (43.4% to 90.3%) |
| Recall of `reachable` | 15/25 = 60.0% (40.7% to 76.6%) | 2/12 = 16.7% (4.7% to 44.8%) | 17/37 = 45.9% (31.0% to 61.6%) |
| Findings labeled `reachable` that stay visible | 22/25 = 88.0% (70.0% to 95.8%) | 12/12 = 100.0% (75.8% to 100.0%) | 34/37 = 91.9% (78.7% to 97.2%) |
| `inconclusive` findings | 19/51 = 37.3% (25.3% to 51.0%) | 75/78 = 96.2% (89.3% to 98.7%) | 94/129 = 72.9% (64.6% to 79.8%) |
| Alerts removed by hiding `unreachable` | 11/51 = 21.6% (12.5% to 34.6%) | 0/78 = 0.0% (0.0% to 4.7%) | 11/129 = 8.5% (4.8% to 14.6%) |

**On the new applications, the tool decides almost nothing.** It hides no alert and finds 2 of the 12 findings labeled `reachable`. The third `reachable` result is a false alarm: CVE-2025-13465 in `lodash`, as in the first apps. The 75 `inconclusive` results have four causes:

| Cause | Findings |
| --- | --- |
| No unique installed function matched. For example, the fix changes TypeScript source and npm gets the compiled file, or the package is not installed | 38 |
| The fix also changes code that the function check does not cover | 21 |
| No linked commit, and no LLM was configured | 9 |
| The functions are known, but Jelly never loads their file. `ctpr check` only reports `unreachable` when Jelly finds the function | 7 |

**The intervals of all 129 findings do not overlap, but this is weak evidence for the tool.** The added findings lower the share of Trivy alerts that are `reachable`, and add only 3 `reachable` results. On the new applications alone, the intervals still overlap. The gain from the first apps is therefore neither confirmed nor refuted there.

**The package level is not safe either.** Hiding the packages that Jelly never loads would hide 54 of the 78 findings, but 7 of them are labeled `reachable`. All 7 are in `janus-sh/Janus`, which starts its engine with an `import()` of a computed path that Jelly cannot follow. In the first apps this filter made no error.

**None is confirmed exploitable.** Of the 12 findings labeled `reachable`, 11 are labeled `no` and 1 `unknown`: CVE-2026-140008 in `minimatch`. `ctpr exploit` lowers one finding, CVE-2026-4800 in `graphqlviz`, correctly.

**With `--dynamic`, the new applications do not improve.** `precision.py` runs their tests in a container:

| Measure (95% Wilson interval) | First 51 | New 78 | All 129 |
| --- | --- | --- | --- |
| Precision of `reachable` | 20/29 = 69.0% (50.8% to 82.7%) | 2/6 = 33.3% (9.7% to 70.0%) | 22/35 = 62.9% (46.3% to 76.8%) |
| Precision of `unreachable` | 6/6 = 100.0% (61.0% to 100.0%) | - | 6/6 = 100.0% (61.0% to 100.0%) |
| Recall of `reachable` | 20/25 = 80.0% (60.9% to 91.1%) | 2/12 = 16.7% (4.7% to 44.8%) | 22/37 = 59.5% (43.5% to 73.7%) |

Three more findings become `reachable`, and all three are labeled `unreachable`: CVE-2026-82562 in `qs` and CVE-2026-137201 in `semver`, both in `node-restify`, and CVE-2022-25883 in `semver` 5.7.1, in `graphqlviz`. The functions did run, but only in the tests. The tests of `node-restify` use the library and not its entry, `bin/report-latency`, and a test tool of `graphqlviz` runs the other one.

**What to know about these applications:**

- `node-restify` is a library. The rule selected it for `bin/report-latency`, which cannot start because it requires `nopt`, which is not a dependency.
- 22 of the 40 findings drawn from `OpenContext` are only in the lockfile of a separate iOS app, `src-ios`. Trivy reports them for the repository, and the entry never uses them.
- `Janus` has 7 of the 12 findings labeled `reachable`, all in code that is bundled into its engine. Without the rule that bundled code counts, 5 of 78 would be labeled `reachable`.
- `--verify-code` was not evaluated here.

**No person checked the labels.** The selection rule asks a person to label 30 of the findings, and this was not done, so there is no agreement to report. All the new labels come from one AI assistant. The 30 findings are in `eval/human-labels.json`, without labels. Once a person fills them in, `eval/agreement.py` gives the agreement and Cohen's kappa.

## Limits

- The first sample is small, and five of its six apps were written to show one case each. The new sample is real, but one application gives 40 of its 78 findings, and the rule leaves out applications with a build step or that need a service to run their tests. The figures describe these apps, not Node.js projects in general.
- Wilson intervals assume independent findings. Here the same CVE or function can appear in several, so the real uncertainty is larger.
- One AI assistant, Claude Code, assigned every label, and no person checked them, and it was also used to develop the tool. Coverage proves that a function runs, but `unreachable` labels depend on reading the code correctly.
- The sample only has CVEs that Trivy reports, so it says nothing about the ones Trivy misses.
- A triggered bug proves `yes`, but a failed attempt does not prove `no`. The `no` and `unknown` exploitability labels are weaker than the `yes` one.

## Run it again

Install Jelly and build the apps as described in [Run the tests](../README.md#run-the-tests), then run from the repository's root:

```sh
uv run --locked --project vf-extract python eval/precision.py
```

It runs `ctpr check` and `ctpr exploit` on the saved findings, compares the results with the labels, and prints the result tables and each wrong result. Add `--verify-code` to test that option, which also needs npm and access to its registry, or `--dynamic` to also run the tests of the apps. It does not run Trivy again. If `eval/functions.json` gains a finding, label it in `eval/expected.json` first.

For the new applications, pass a folder with their clones. `select_apps.py` creates it, but it repeats the whole selection, which took 30 minutes and runs third-party code in Docker. It also writes `eval/selection.json` again. The second command prints the results of the first apps, the new ones and all of them. Add `--dynamic` to also run their tests, in Docker, which took 4.5 minutes:

```sh
uv run --locked --project vf-extract python eval/select_apps.py eval/results/new-apps
uv run --locked --project vf-extract python eval/precision.py --new eval/results/new-apps
uv run --locked --project vf-extract python eval/agreement.py
```

## Source

Ponta, S. E., Plate, H., and Sabetta, A. (2020). Detection, assessment and mitigation of vulnerabilities in open source dependencies. *Empirical Software Engineering* 25, 3175–3215.
