# The old `audit.py` approach

`audit.py` was the first version of the function extraction. **The current pipeline does not use it.** It stays in the repository as a reference, so do not build new features on it. Use `ctpr-scan` and `vf-extract`, described in the [main README](../../README.md).

## What it does

For each advisory in an installed npm app, it guesses the vulnerable functions by comparing two releases of the package:

1. Run `npm audit --json` and collect the advisories.
2. Read the installed version from `node_modules/<package>/package.json`.
3. Ask the GitHub Advisory API for the lowest fixed version above the installed one.
4. Download both versions with `npm pack`.
5. Compare the `.js` files that exist in both versions, and map each changed line to the function that contains it.
6. Write one `<GHSA>.json` file with the candidate functions.

Run it from `legacy/audit`, with the app's dependencies installed:

```sh
uv run --locked --project ../../vf-extract python audit.py ../../eval/apps/lodash-unreachable --out /tmp/audit
```

Without `--out`, it overwrites the files in `specs/auto`. Those four files are its saved output for lodash 4.17.20.

| | `audit.py` | Current pipeline |
| --- | --- | --- |
| Vulnerability source | `npm audit` | Trivy |
| Compares | Two published releases | The commit that fixes the CVE and its parent |
| No fixed version | No candidates | Uses the fix commit if there is one, or an LLM |
| Nested copies | Ignored | Listed from `package-lock.json` |
| Output | One file per GHSA | One result per CVE, read by `ctpr check` |

## Problems

All examples come from running it on the apps in `eval/apps` on 2026-12-19.

### Wrong results

- **It reports functions unrelated to the vulnerability.** A release contains many changes besides the fix. For CVE-2021-23337, the fix commit changes one function, `template`. `audit.py` lists 16 entries in 8 files, including `toNumber` and `trim`. It also gives exactly the same candidates for CVE-2020-28500, because both are fixed in 4.17.21. This is why every file has `"confidence": "low"`.
- **It can check the wrong copy of a package.** It only reads the copy at the top of `node_modules`. In `minimist-transitive` the vulnerable copy is 0.0.8, under `mkdirp`, but it reads the safe 1.2.8 and reports that no fix is known. In `request-no-fix` it analyzes `form-data` 2.5.7, which is already fixed, instead of the vulnerable 2.3.3 under `request`.
- **It loses results.** Files are named only by GHSA, so two packages with the same advisory overwrite each other. In `json-server`, the result for `@babel/runtime` replaces the one for `@babel/helpers`.
- **It misses code.** It skips `.cjs` and `.mjs` files, and files that the fix adds or deletes. Changes outside a named function become `<top-level>`, which cannot be checked for reachability. In `jsonwebtoken`, all 35 changed lines in `verify.js` are `<top-level>`.

### It does not fit the pipeline

- `ctpr check` cannot read its output. The format is different, and it identifies advisories by GHSA instead of CVE.
- `npm audit` includes development dependencies. `json-server` has 82 advisories with them and 27 without.

### Failures

- **One network error stops the whole run.** Errors from the Advisory API and `npm pack` are not handled. On `json-server` it stopped with `HTTP Error 403: rate limit exceeded`.
- **The API request has no timeout**, so a stalled connection can block it.

## Bottlenecks

Time per step on 2026-12-19, from one run each. The steps run one after the other.

`bench_audit.py` measures these times. With the apps' dependencies installed, run it from the repository's root:

```sh
uv run --locked --project vf-extract python legacy/audit/bench_audit.py
```

To test only some apps, pass their names as arguments. A full run uses all 60 anonymous GitHub API requests for the hour, so `vf-extract` fails until the limit resets. New advisories and the requests already used that hour change the results.

| App | Advisories analyzed | Total | `npm audit` | Advisory API | `npm pack` and unpacking | Comparison |
| --- | --- | --- | --- | --- | --- | --- |
| `lodash-unreachable` | 4 | 6.2 s | 0.9 s | 2.1 s | 2.7 s | 0.5 s |
| `minimist-transitive` | 2 | 1.7 s | 0.5 s | 1.2 s | none | none |
| `jsonwebtoken-breaking` | 3 | 3.7 s | 0.5 s | 2.0 s | 1.2 s | under 0.1 s |
| `request-no-fix` | 7 | 7.5 s | 0.7 s | 3.8 s | 2.9 s | 0.1 s |
| `json-server` | 44 of 82, then it failed | 51.9 s | 6.7 s | 22.3 s | 21.5 s | 1.3 s |

1. **GitHub's rate limit is the main one.** It makes one anonymous request per advisory, and GitHub allows 60 per hour. The five runs above used all 60. The current pipeline also uses the anonymous API and has the same limit.
2. **Network time.** The Advisory API and the downloads take 84% of the `json-server` time. Comparing the code takes about 3%.
3. **Repeated downloads.** It downloads both versions again for every advisory. `json-server` needed 63 different packages but downloaded 86. For `jsonwebtoken` it downloaded 6 instead of 2.
4. **No parallel work.** Each request and download waits for the previous one.

A cache and parallel downloads would make it faster, but the results would still be wrong. Comparing releases instead of fix commits is the main problem, and the current pipeline already solves it.

## If the team removes it later

Delete the `legacy/audit` folder, its paragraph in the main README, and the second command in the `test` script in `package.json`. It only imports `changed_fns.py` from the pipeline, and the pipeline imports nothing from it.
