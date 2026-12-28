# Precision of `ctpr check` against Trivy alone

Trivy reports a CVE whenever a vulnerable version is installed. `ctpr check` also asks whether the app can run the vulnerable function. This evaluation measures how many alerts that removes, and whether it hides real ones.

Two meanings of "the alert matters" are reported:

1. **Reachable:** the app can run a function that the fix changes. This is what `ctpr check` tries to decide.
2. **Exploitable:** the bug can actually happen in the app, which also depends on options and inputs. `ctpr check` does not decide this.

**Result:** hiding `unreachable` findings would remove 10 of the 51 Trivy alerts, but 3 of those 10 are labeled `reachable`. The current results do not show that reachability reduces alerts without hiding real ones. Under the stricter exploitable meaning, only 1 of the 51 alerts was confirmed exploitable, and `ctpr check` reported that one as `inconclusive`, not `reachable`.

## Method

- Run with Jelly 0.13.0 and Trivy 0.76.2, on the six apps in `eval/apps`. `vf-extract` reports fixes that it cannot fully check ([issue #29](https://github.com/STojal/gsiProject3/issues/29)), and compares the files of each fix with the published package ([issue #48](https://github.com/STojal/gsiProject3/issues/48)).
- A finding is one CVE in one installed package version of one app. Trivy reports 51, the same ones as in `eval/functions.json`.
- The method follows section 5 of Ponta et al. (2020): review about 30 findings per category, or all of them if there are fewer, and report Wilson score intervals at 95%. The categories here are the three `ctpr check` statuses. Each has fewer than 30 findings, so all 51 are labeled.
- A finding is labeled `reachable` if the app can run a function that the fix changes, and `unreachable` otherwise. This is what `ctpr check` tries to decide. It does not mean that the CVE can be exploited.
- Each `reachable` finding also carries `expectedExploitable` (`yes`, `no` or `unknown`) and `exploitCondition`, the condition the bug needs. A finding that is not reachable has `expectedExploitable: "no"`, because the bug cannot happen through a function that never runs. `yes` means a local run triggered the bug; `no` means the needed condition is absent in the app; `unknown` means the function runs but the harm was not shown.
- The labels and their reasons are in `eval/expected.json`. 26 reachability labels existed before this evaluation. Claude Code assigned the other 25 reachability labels and all 51 exploitability labels. It read the fixes and the code that calls them, and ran each app in a temporary copy with V8 coverage. For `json-server`, that was 26 requests to its command line server: the CRUD routes, query strings with arrays and objects, JSON, form, gzip and deflate bodies, the custom routes, a static directory without a trailing slash, and an aborted compressed download. Where `ctpr check` cannot locate a function, such as the anonymous `jwt.verify`, the label uses block coverage of the lines that the fix changes. For each `unreachable` label, a search of the app and its middleware found no call that the run missed. For the exploitability labels, it tried to trigger each bug on a local copy of the app.
- CVE-2026-87859 in `morgan` 1.10.0 is labeled `reachable`, although its fix only changes `escapeLogField`, which 1.10.0 does not have. That version writes every token unescaped, and the token functions run on each request.

## Results

| App | Trivy alerts | Reachable | Unreachable | Inconclusive |
| --- | --- | --- | --- | --- |
| `json-server` | 31 | 9 | 8 | 14 |
| `jsonwebtoken-breaking` | 3 | 0 | 0 | 3 |
| `lodash-reachable` | 4 | 4 | 0 | 0 |
| `lodash-unreachable` | 4 | 2 | 2 | 0 |
| `minimist-transitive` | 2 | 0 | 0 | 2 |
| `request-no-fix` | 7 | 2 | 0 | 5 |
| **Total** | 51 | 17 | 10 | 24 |

| Measure | Result (95% Wilson interval) |
| --- | --- |
| Trivy only: alerts labeled `reachable` | 25/51 = 49.0% (35.9% to 62.3%) |
| Precision of `reachable` | 12/17 = 70.6% (46.9% to 86.7%) |
| Precision of `unreachable` | 7/10 = 70.0% (39.7% to 89.2%) |
| Recall: findings labeled `reachable` that are reported `reachable` | 12/25 = 48.0% (30.0% to 66.5%) |
| Findings labeled `reachable` that stay visible | 22/25 = 88.0% (70.0% to 95.8%) |
| `inconclusive` findings labeled `reachable` | 10/24 = 41.7% (24.5% to 61.2%) |
| `reachable` or `inconclusive` findings labeled `reachable` | 22/41 = 53.7% (38.7% to 67.9%) |
| Alerts removed by hiding `unreachable` | 10/51 = 19.6% (11.0% to 32.5%) |
| Findings labeled `reachable` that this would hide | 3/25 = 12.0% (4.2% to 30.0%) |

A cheaper filter only asks whether the app loads the package at all:

| Filter | Alerts hidden | Of these, labeled `reachable` |
| --- | --- | --- |
| None (Trivy only) | 0 | 0 |
| Hide packages that the app never loads | 2 | 0 |
| Hide `unreachable` (function level) | 10 | 3 |

## What the results mean

**The tool finds about half of the reachable findings.** It reports 12 of 25 as `reachable` (48.0%), leaves 10 `inconclusive`, and gets 3 wrong. The first 22 stay visible.

**The function level hides more than the package level, with errors.** The app loads the package of 49 of the 51 findings, so the cheaper filter hides only 2, both correctly.

**A `reachable` result is more precise than a Trivy alert in this sample**, 70.6% against 49.0%, but the intervals overlap. Four of the five false alarms are in lodash. The other is CVE-2025-15284 in `qs` 6.5.6.

**An `unreachable` result is not safe to trust yet.** All three wrong ones are in `json-server`:

| Finding | What runs |
| --- | --- |
| CVE-2026-111181, `body-parser` 1.20.2 | `read`, on each request with a body |
| CVE-2024-43800, `serve-static` 1.15.0 | `redirect`, for a static directory without a trailing slash |
| CVE-2024-43799, `send` 0.18.0 | `redirect`, for the same request. It returns before the line that the fix changes |

The pipeline would not defer these three, because it only defers a CVE when its upgrade is breaking or does not exist, and `json-server` passed its tests with all its upgrades. The same error in an app with a breaking upgrade would hide the CVE.

A fourth one, CVE-2024-29041 in `express` 4.18.2, is now `inconclusive`. Its fix also adds `require('url').parse` outside any function, so `vf-extract` lists it in `incomplete`, and no path to `res.location` is no longer enough.

**Almost half of the findings are `inconclusive`** (24 of 51), and 10 of them are labeled `reachable`. They must stay visible, so the alerts left to handle drop from 51 to 41.

## Without labels: functions that the tests execute

The labels above are partly made by an AI assistant. A function that runs during the app's own tests is reachable whatever the label says, so this check needs none. It counts the findings with an executed vulnerable function, and looks at what static analysis alone says about them:

| App | Findings | Executed by the tests | Static: `reachable` | Static: `unreachable` | Static: `inconclusive` |
| --- | --- | --- | --- | --- | --- |
| `json-server` | 31 | 11 | 8 | 1 | 2 |
| `request-no-fix` | 7 | 1 | 1 | 0 | 0 |
| `paper_test` | 51 | 28 | 26 | 1 | 1 |

The other four apps have no executed vulnerable function. `paper_test` is a React front end in its own repository, to which some vulnerable packages were added on purpose. It is not part of the 51 findings of this evaluation, although it also has 51.

- **Evaluation apps:** static analysis finds 9 of 12 (75.0%, 46.8% to 91.1%), and calls 1 `unreachable`.
- **`paper_test`:** it finds 26 of 28 (92.9%, 77.4% to 98.0%), and calls 1 `unreachable`: CVE-2026-111755 in `follow-redirects`. 22 of the 28 are in `axios`, so they are not independent.
- **Limits:** this only covers code that the tests run, which is probably easier to find. It says nothing about false alarms. The tests of `paper_test` run in Node.js, where `axios` uses `follow-redirects`. In a browser it does not.

```sh
uv run --locked --project vf-extract python eval/executed.py
uv run --locked --project vf-extract python eval/executed.py paper_test ../paper_test src/App.jsx eval/paper-test-functions.json
```

## With `--verify-code`

The results above use the default settings. [`--verify-code`](../README.md#check-the-installed-code-optional) also compares the installed functions with the fix and with the published release:

| Status | Default | With `--verify-code` |
| --- | --- | --- |
| `reachable` | 17, of which 12 correct | 16, of which 11 correct |
| `unreachable` | 10, of which 7 correct | 9, of which 6 correct |
| `inconclusive` | 24 | 26 |

**It does not improve precision in this sample.** It changes two correct results to `inconclusive`: CVE-2026-4800 in `lodash` 4.17.21, whose linked commit is an earlier fix, and CVE-2026-15603 in `morgan` 1.10.0, where one function matches each side of the fix. The wrong results stay, because in all of them the installed code is vulnerable or as published, and the error is in the call graph. No app here has a locally patched package, which is the main case for this option.

Of the 51 findings, 25 are `vulnerable`, 8 `published`, 1 `fixed`, 1 `unclear`, and 16 `not-compared`.

## With `--dynamic`

[`--dynamic`](../README.md#add-evidence-from-the-apps-tests-optional) also runs the app's tests and counts as reachable the functions they execute, and those that Jelly's call graph links to an executed function (`dynamic-path`):

| Status | Default | Executed functions only | With `--dynamic` |
| --- | --- | --- | --- |
| `reachable` | 17, of which 12 correct | 20, of which 15 correct | 25, of which 17 correct |
| `unreachable` | 10, of which 7 correct | 9, of which 7 correct | 5, all correct |
| `inconclusive` | 24 | 22 | 21 |

**Executed functions correct one of the three wrong `unreachable` results and add no false alarm in this sample.** The three changed findings are in `json-server`, all with dynamic evidence only: CVE-2026-111181 in `body-parser` was `unreachable`, and CVE-2024-29041 in `express` and CVE-2026-87776 in `compression`, the one labeled exploitable, were `inconclusive`. The wrong results for `serve-static` and `send` stay, because the tests never request a static directory without a trailing slash.

**Paths from executed functions correct the other two, and add three false alarms.** CVE-2024-43800 in `serve-static` and CVE-2024-43799 in `send` become `reachable`. So do CVE-2024-45590 and CVE-2026-111181 in `body-parser` 1.20.1 and CVE-2025-7339 in `on-headers`, which are labeled `unreachable`. Their paths start at functions that did run, in `on-finished` and `on-headers`, but then follow possible calls that do not happen in this app. No finding labeled `reachable` is reported as `unreachable` any more, at the cost of lower precision of `reachable`: 17/25 instead of 15/20. The evaluation took 44.3 s with the paths and 45.7 s without them (one run each), so the added time is within the noise.

The labels came partly from the same kind of coverage, so this is not independent evidence. The two lodash apps have no tests.

## Second meaning: can the bug happen

Of the 25 findings labeled `reachable`, only 1 is labeled exploitable (`yes`), and 24 are `no`. The one `yes` is CVE-2026-87776 in `compression`: 20 aborted compressed downloads left 20 zlib streams not destroyed.

| ctpr status | Exploitable `yes` | `unknown` | `no` |
| --- | --- | --- | --- |
| `reachable` | 0 | 0 | 17 |
| `unreachable` | 0 | 0 | 10 |
| `inconclusive` | 1 | 0 | 23 |

| Measure | Result (95% Wilson interval) |
| --- | --- |
| Trivy only: alerts that are exploitable (`yes`) | 1/51 = 2.0% (0.3% to 10.3%) |
| Trivy only: exploitable or `unknown` | 1/51 = 2.0% (0.3% to 10.3%) |
| `reachable` results that are exploitable (`yes`) | 0/17 = 0.0% (0.0% to 18.4%) |
| `reachable` results that are exploitable or `unknown` | 0/17 = 0.0% (0.0% to 18.4%) |

**Reachability does not predict exploitability in this sample.** The one confirmed-exploitable CVE was reported `inconclusive`, not `reachable`, because `ctpr check` could not match `compression`'s function. None of the 17 `reachable` results is confirmed exploitable: the function runs, but with safe inputs or with the vulnerable option off. This is expected, because five of the six apps call the function only to demonstrate reachability. It shows that a `reachable` result is not a reason to treat a CVE as urgent on its own, and that a separate exploitability check would be needed to rank alerts ([issue #39](https://github.com/STojal/gsiProject3/issues/39)).

**A `no` is weaker evidence than a `yes`.** Proving that a bug cannot happen is harder than triggering it, and the condition can come from config or input that this evaluation did not exercise. So the exploitability labels are weaker evidence than the reachability ones, and a pipeline must not defer a CVE on an exploitability judgement alone.

## Priority: `ctpr exploit`

[`ctpr exploit`](../README.md#judge-whether-a-reachable-cve-can-be-exploited) rates each finding that is not `unreachable` as `not-exploitable` or `unknown`, to set the PR priority. It rates `not-exploitable` only when the app calls the vulnerable function itself and every such call passes only literal arguments.

| Labeled exploitable | `not-exploitable` | `unknown` |
| --- | --- | --- |
| `yes` | 0 | 1 |
| `unknown` | 0 | 0 |
| `no` | 2 | 38 |

| Measure | Result (95% Wilson interval) |
| --- | --- |
| `not-exploitable` results that are labeled `no` | 2/2 = 100.0% (34.2% to 100.0%) |
| `reachable` or `inconclusive` findings lowered to `not-exploitable` | 2/41 = 4.9% (1.3% to 16.1%) |
| Findings labeled `yes` or `unknown` that were lowered (must be 0) | 0/1 = 0.0% (0.0% to 79.3%) |

**It is safe in this sample, but it lowers almost nothing.** Both lowered findings are the `lodash` `template` calls with a static string (CVE-2021-23337 and CVE-2026-4800). The other 39 stay `unknown`, so their PRs keep `high-priority`. Findings where the app reaches the vulnerable function through another function, such as `request`, are not lowered on purpose: a literal argument says nothing about input that an inner function reads elsewhere. The one finding labeled `yes` has no entry call, so it stays `unknown`. With a single `yes`, the third row cannot show that the check never lowers an exploitable one.

## Limits

- The sample is small, and five of the six apps were written to show one case each. The figures describe these apps, not Node.js projects in general.
- Wilson intervals assume independent findings. Here the same CVE or function can appear in several, so the real uncertainty is larger.
- One reviewer assigned each label. Coverage proves that a function runs, but `unreachable` labels depend on reading the code correctly.
- The sample only has CVEs that Trivy reports, so it says nothing about the ones Trivy misses.
- A triggered bug proves `yes`, but a failed attempt does not prove `no`. The `no` and `unknown` exploitability labels are weaker than the `yes` one.

## Run it again

Install Jelly and build the apps as described in [Run the tests](../README.md#run-the-tests), then run from the repository's root:

```sh
uv run --locked --project vf-extract python eval/precision.py
```

It runs `ctpr check` and `ctpr exploit` on the saved findings, compares the results with the labels, and prints the result tables and each wrong result. Add `--verify-code` to test that option, which also needs npm and access to its registry, or `--dynamic` to also run the tests of the apps. It does not run Trivy again. If `eval/functions.json` gains a finding, label it in `eval/expected.json` first.

## Source

Ponta, S. E., Plate, H., and Sabetta, A. (2020). Detection, assessment and mitigation of vulnerabilities in open source dependencies. *Empirical Software Engineering* 25, 3175–3215.
