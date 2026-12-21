# Precision of `ctpr check` against Trivy alone

Trivy reports a CVE whenever a vulnerable version is installed. `ctpr check` also asks whether the app can run the vulnerable function. This evaluation measures how many alerts that removes, and whether it hides real ones.

Two meanings of "the alert matters" are reported:

1. **Reachable:** the app can run a function that the fix changes. This is what `ctpr check` tries to decide.
2. **Exploitable:** the bug can actually happen in the app, which also depends on options and inputs. `ctpr check` does not decide this.

**Result:** hiding `unreachable` findings would remove 10 of the 51 Trivy alerts, but 3 of those 10 are labeled `reachable`. The current results do not show that reachability reduces alerts without hiding real ones. Under the stricter exploitable meaning, only 1 of the 51 alerts was confirmed exploitable, and `ctpr check` reported that one as `inconclusive`, not `reachable`.

## Method

- Run on 2026-12-20 with Jelly 0.13.0 and Trivy 0.76.2, on the six apps in `eval/apps`. The Trivy database is from 2026-12-18. The default results and those with `--verify-code` were run again on 2026-12-21, after `vf-extract` started to report fixes that it cannot fully check ([issue #29](https://github.com/STojal/gsiProject3/issues/29)). The Trivy database was updated that day, and it reports the same 51 findings. The extraction ran once more after `vf-extract` started to compare the files of each fix with the published package ([issue #48](https://github.com/STojal/gsiProject3/issues/48)). Six `qs` findings gained `incomplete` entries, because `qs` publishes its tests, and one `body-parser` finding gained one for a file that its 1.20.2 release does not have. No status changed, with or without `--verify-code` and `--dynamic`.
- A finding is one CVE in one installed package version of one app. Trivy reports 51, the same ones as in `eval/functions.json`.
- The method follows section 5 of Ponta et al. (2020): review about 30 findings per category, or all of them if there are fewer, and report Wilson score intervals at 95%. The categories here are the three `ctpr check` statuses. Each has fewer than 30 findings, so all 51 are labeled.
- A finding is labeled `reachable` if the app can run a function that the fix changes, and `unreachable` otherwise. This is what `ctpr check` tries to decide. It does not mean that the CVE can be exploited.
- Each `reachable` finding also carries `expectedExploitable` (`yes`, `no` or `unknown`) and `exploitCondition`, the condition the bug needs. A finding that is not reachable has `expectedExploitable: "no"`, because the bug cannot happen through a function that never runs. `yes` means a local run triggered the bug; `no` means the needed condition is absent in the app; `unknown` means the function runs but the harm was not shown.
- The labels and their reasons are in `eval/expected.json`. 26 reachability labels existed before this evaluation. **Claude Code assigned the other 25 reachability labels and all 51 exploitability labels on 2026-12-20, and nobody has reviewed them yet.** It read the fixes and the code that calls them, ran the apps with V8 coverage to see which functions run, and for the exploitability labels tried to trigger each bug on a local copy of the app. For `json-server`, that was 31 varied requests to its command line server, with custom routes and a static directory.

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
| `inconclusive` findings labeled `reachable` | 10/24 = 41.7% (24.5% to 61.2%) |
| `reachable` or `inconclusive` findings labeled `reachable` | 22/41 = 53.7% (38.7% to 67.9%) |
| Alerts removed by hiding `unreachable` | 10/51 = 19.6% (11.0% to 32.5%) |
| Findings labeled `reachable` that this would hide | 3/25 = 12.0% (4.2% to 30.0%) |

## What the results mean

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

[`--dynamic`](../README.md#add-evidence-from-the-apps-tests-optional) also runs the app's tests and counts the functions they execute as reachable:

| Status | Default | With `--dynamic` |
| --- | --- | --- |
| `reachable` | 17, of which 12 correct | 20, of which 15 correct |
| `unreachable` | 10, of which 7 correct | 9, of which 7 correct |
| `inconclusive` | 24 | 22 |

**It corrects one of the three wrong `unreachable` results and adds no false alarm in this sample.** The three changed findings are in `json-server`, all with dynamic evidence only: CVE-2026-111181 in `body-parser` was `unreachable`, and CVE-2024-29041 in `express` and CVE-2026-87776 in `compression`, the one labeled exploitable, were `inconclusive`. The wrong results for `serve-static` and `send` stay, because the tests never request a static directory without a trailing slash. The labels came partly from the same kind of coverage, so this is not independent evidence. The two lodash apps have no tests.

## Second meaning: can the bug happen

Of the 25 findings labeled `reachable`, only 1 is labeled exploitable (`yes`), 5 are `unknown`, and 19 are `no`. The one `yes` is CVE-2026-87776 in `compression`: 20 aborted compressed downloads left 20 zlib streams not destroyed. The 5 `unknown` are CVE-2022-23539 and CVE-2022-23540 in `jsonwebtoken`, CVE-2023-28155 in `request`, CVE-2024-45590 in `body-parser`, and CVE-2024-43800 in `serve-static`.

| ctpr status | Exploitable `yes` | `unknown` | `no` |
| --- | --- | --- | --- |
| `reachable` | 0 | 2 | 15 |
| `unreachable` | 0 | 1 | 9 |
| `inconclusive` | 1 | 2 | 21 |

| Measure | Result (95% Wilson interval) |
| --- | --- |
| Trivy only: alerts that are exploitable (`yes`) | 1/51 = 2.0% (0.3% to 10.3%) |
| Trivy only: exploitable or `unknown` | 6/51 = 11.8% (5.5% to 23.4%) |
| `reachable` results that are exploitable (`yes`) | 0/17 = 0.0% (0.0% to 18.4%) |
| `reachable` results that are exploitable or `unknown` | 2/17 = 11.8% (3.3% to 34.3%) |

**Reachability does not predict exploitability in this sample.** The one confirmed-exploitable CVE was reported `inconclusive`, not `reachable`, because `ctpr check` could not match `compression`'s function. None of the 17 `reachable` results is confirmed exploitable: the function runs, but with safe inputs or with the vulnerable option off. This is expected, because five of the six apps call the function only to demonstrate reachability. It shows that a `reachable` result is not a reason to treat a CVE as urgent on its own, and that a separate exploitability check would be needed to rank alerts ([issue #39](https://github.com/STojal/gsiProject3/issues/39)), after the labels used here are reviewed ([issue #40](https://github.com/STojal/gsiProject3/issues/40)).

**`unknown` is the honest answer more often than `yes`.** Proving that a bug cannot happen is harder than triggering it, and the condition can come from config or input that this evaluation did not exercise. So the exploitability labels are weaker evidence than the reachability ones, and a pipeline must not defer a CVE on an exploitability judgement alone.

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

It runs `ctpr check` on the saved findings, compares the statuses with the labels, and prints both result tables and each wrong result. Add `--verify-code` to test that option, which also needs npm and access to its registry, or `--dynamic` to also run the tests of the apps. It does not run Trivy again. If `eval/functions.json` gains a finding, label it in `eval/expected.json` first.

## Source

Ponta, S. E., Plate, H., and Sabetta, A. (2020). Detection, assessment and mitigation of vulnerabilities in open source dependencies. *Empirical Software Engineering* 25, 3175–3215.
