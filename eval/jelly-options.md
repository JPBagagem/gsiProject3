# Jelly options tested against false positives

`ctpr check` reports CVE-2025-13465 (`baseUnset`) as `reachable` in `lodash-unreachable`, but the app never calls it. `eval/expected.json` explains why. This test looked for a Jelly option that removes such false positives without hiding real vulnerabilities.

**Result:** no tested option does this safely, so `ctpr check` keeps its current settings.

## Method

- Tested on 2026-12-19 with Jelly 0.13.0 and Node.js 22.13.1, on an 8-thread Intel i7-1165G7 with 11 GB of memory.
- Each configuration adds its options to the ones `ctpr check` already uses, and runs on the six apps in `eval/apps`.
- Results are compared with `expectedStatus` in `eval/expected.json`: 19 CVEs were `reachable` and 7 were `unreachable`. The other 25 had no label and are not counted. They were labeled on 2026-12-20 for the [precision evaluation](precision.md), so a new run gives different counts.
- Times cover the check only, without the scan or function extraction. Each is from one run, one app at a time, so small differences mean nothing. A second full run gave the same counts and similar times.

## Run it again

Install Jelly and build the apps as described in [Run the tests](../README.md#run-the-tests), then run from the repository's root:

```sh
uv run --locked --project vf-extract python eval/bench_jelly_options.py
```

It took about 10 minutes and prints one table row per configuration. To test only some options, pass each set as one argument, for example `"--proto" "--max-indirections 2"`. `--approx` runs code from the app's dependencies, so do not use it on packages you do not trust.

`eval/functions.json` holds the functions that `vf-extract` found for each app on 2026-12-19. The hashes for `--verify-code` were added on 2026-12-20, and this test does not use them. On 2026-12-21 the extraction ran again, which added `cweIds` and `incomplete` and dropped the functions of test files. This test does not use them either. They are saved because extraction for `json-server` exceeds GitHub's anonymous rate limit. Three of its CVEs have no patch link and stay `inconclusive`.

## Results

- **Found:** expected `reachable`, reported `reachable`.
- **False alarms:** expected `unreachable`, reported `reachable`.
- **Missed:** expected `reachable`, reported `unreachable`. This is the worst error, because the CVE could be deferred.
- **Inconclusive:** expected `reachable`, reported `inconclusive`.

| Options | Found | False alarms | Missed | Inconclusive | Time, all apps | Time, `json-server` |
| --- | --- | --- | --- | --- | --- | --- |
| Current settings | 12 | 3 | 2 | 5 | 16.0 s | 7.8 s |
| `--proto` | 13 | 3 | 1 | 5 | 51.8 s | 43.4 s |
| `--max-indirections 1 --full-indirection-bounding` | 6 | 0 | 3 | 10 | 7.5 s | 2.8 s |
| `--max-indirections 3 --full-indirection-bounding` | 10 | 3 | 3 | 6 | 9.8 s | 3.6 s |
| `--max-indirections 1` | 9 | 3 | 3 | 7 | 8.3 s | 3.2 s |
| `--no-natives` | 7 | 1 | 3 | 9 | 9.7 s | 3.6 s |
| `--ignore-imprecise-native-calls` | 9 | 3 | 3 | 7 | 12.6 s | 4.9 s |
| `--no-patch-this` | 10 | 3 | 3 | 6 | 16.0 s | 7.7 s |
| `--max-indirections 2` | 12 | 3 | 2 | 5 | 11.4 s | 4.5 s |
| `--max-indirections 3` | 12 | 3 | 2 | 5 | 16.4 s | 7.8 s |
| `--no-patch-escaping` | 12 | 3 | 2 | 5 | 15.1 s | 7.1 s |
| `--native-overwrites` | 12 | 3 | 2 | 5 | 16.3 s | 7.8 s |
| `--patch-dynamics` | 12 | 3 | 2 | 5 | 16.1 s | 7.8 s |
| `--obj-spread` | 12 | 3 | 2 | 5 | 16.2 s | 7.9 s |
| `--no-callgraph-implicit` | 12 | 3 | 2 | 5 | 16.4 s | 7.9 s |
| `--no-callgraph-native` | 12 | 3 | 2 | 5 | 16.0 s | 7.8 s |
| `--no-callgraph-external` | 12 | 3 | 2 | 5 | 16.1 s | 7.8 s |
| `--no-callgraph-require` | 12 | 3 | 2 | 5 | 16.1 s | 7.8 s |

Two configurations did not finish on every app, so their counts cannot be compared with the table:

| Options | What happened | Time, all apps | Time, `json-server` |
| --- | --- | --- | --- |
| `--approx` | Stopped at the test's 90 s limit on `json-server` and `request-no-fix`. Added two false alarms in `lodash-unreachable` | over 215 s | over 90 s |
| `--patch-method-calls` | Jelly ran out of memory on `json-server`, at its default limit of about 2 GB. The lodash results did not change | 52.2 s, including the crash | crashed after 43.4 s |

Jelly's dynamic mode (`-d`) was not tested. It needs GraalVM's Node.js, which was not installed.

## What the results mean

**Removing the false alarms hides real vulnerabilities.** `--max-indirections 1 --full-indirection-bounding` is the only configuration with no false alarms, but it finds 6 of the 19 reachable CVEs instead of 12. `--no-natives` finds 7. Both report CVE-2026-2391 (`qs`) as `unreachable`, although it is reachable. They also change `baseUnset` to `inconclusive`, not to `unreachable`.

**`--proto` finds one more real vulnerability.** It reports CVE-2026-111181 in `body-parser` 1.20.2 as `reachable`, which the current settings miss. `json-server` takes about 5.6 times as long. It also changes three results that had no label to `reachable`. By the labels added later, CVE-2024-43799 in `send` 0.18.0 is correct, and CVE-2024-45590 and CVE-2026-111181 in `body-parser` 1.20.1 are false alarms.

**`--max-indirections 2` gives the same results in less time**, 11.4 s instead of 16.0 s. A limit can hide longer call paths in other apps, so this is not enough evidence to enable it.

## Recommendation

1. Keep the current settings.
2. To detect false alarms, use the app's tests to see which functions run ([issue #14](https://github.com/STojal/gsiProject3/issues/14)). A function that did not run in the tests can still be reachable, so do not change its status to `unreachable` automatically.
3. Consider `--proto` separately, to reduce missed vulnerabilities. Run this test again with the new labels first.

The sample is small, and all three false alarms counted here come from lodash.
