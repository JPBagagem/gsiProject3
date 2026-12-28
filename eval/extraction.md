# Does `vf-extract` find the right functions?

The [precision evaluation](precision.md) starts from the functions in `eval/functions.json`. Its labels trust the linked commit, as the tool does, so a wrong commit does not show up there as an error. This evaluation checks the extraction against another source: the code published on npm.

**Result:** the published releases confirm the linked fix for 28 of 37 findings of the evaluation apps, and for 55 of 84 in a random sample from real apps. In that sample, only 28 of 149 CVEs give functions that `ctpr check` can fully use. For the others it can never report `unreachable`.

## Method

For each finding, the script takes the first fixed release above the installed version, and the release just before it. It then compares the hash of each extracted function with both. No person or model labels anything.

| Result | Meaning |
| --- | --- |
| `confirmed` | At least one function has the code from before the commit in the older release, and the code from after it in the fixed one |
| `changed-but-other-code` | The fixed release changes the function, but its code is not the one in the commit. For example, the fix was backported, or the release changes the function again |
| `already-in-the-vulnerable-release` | The code from after the commit is in the release before the fix, so the commit is not the whole fix |
| `not-found` | None of the above. The releases do not show the change |
| `nothing-extracted` | The linked change has no named JavaScript function |
| `extraction-failed` | No linked commit and no LLM configured, or the commit could not be read |
| `no-fixed-release` | npm has no fixed release to compare with |

Two sets of findings:

- **Evaluation apps:** the 47 different findings in `eval/functions.json`.
- **Random sample:** 149 CVEs, saved in `eval/extraction-sample.json`. They come from the lockfiles of 44 public repositories, found on 2026-12-28 with GitHub searches for the topics `express`, `expressjs`, `self-hosted`, `cli` and `server` (JavaScript, over 200 stars, the 200 most starred of each). We kept those with a root `package-lock.json`, a test script, at least four dependencies, a `bin` or `start` script, no build script, no workspaces, no database or browser dependency, and at least one Trivy finding. From their 538 different CVE and package pairs that are not in the evaluation apps, 150 were drawn at random with a fixed seed. One was a Rust crate and was removed. The code of these repositories was never run.

## Results

| Measure (95% Wilson interval) | Evaluation apps | Random sample |
| --- | --- | --- |
| At least one function extracted | 38/47 = 80.9% (67.5% to 89.6%) | 84/149 = 56.4% (48.4% to 64.1%) |
| Fix confirmed, of the findings that could be compared | 28/37 = 75.7% (59.9% to 86.6%) | 55/84 = 65.5% (54.8% to 74.8%) |
| Usable: every function is in the installed release, and nothing is `incomplete` | 16/47 = 34.0% (22.2% to 48.3%) | 28/149 = 18.8% (13.3% to 25.8%) |
| Fix confirmed, of the usable findings | 12/16 = 75.0% (50.5% to 89.8%) | 23/28 = 82.1% (64.4% to 92.1%) |
| All changed functions extracted, when the release changes 1 to 5 | 19/25 = 76.0% (56.6% to 88.5%) | 21/45 = 46.7% (32.9% to 60.9%) |

| Result | Evaluation apps | Random sample |
| --- | --- | --- |
| `confirmed` | 28 | 55 |
| `changed-but-other-code` | 5 | 15 |
| `already-in-the-vulnerable-release` | 4 | 0 |
| `not-found` | 0 | 14 |
| `nothing-extracted` | 6 | 43 |
| `extraction-failed` | 3 | 22 |
| `no-fixed-release` | 1 | 0 |

- **The linked commit can be the wrong one.** For CVE-2026-4800 in `lodash` and CVE-2026-82417 in `qs`, the release before the fix already has the code from after the commit. The `lodash` commit is the fix of an earlier CVE. Its function name, `template`, is still right, so the reachability result does not change. The `qs` finding is `inconclusive` for another reason.
- **Most errors stay visible.** All 14 `not-found` results of the sample have functions that are in neither release, for example because the commit changes the source and npm gets a built file. `ctpr check` then reports `inconclusive`. For CVE-2026-145156 in `sanitize-html`, the commit belongs to a large monorepo and gives 109 names, none of them in the package.
- **Some could be silent.** Five usable findings of the sample and four of the evaluation apps are not confirmed. In all nine, the fixed release does change the extracted function.

## Limits

- A confirmed commit is part of the fix. It does not prove that every extracted function is vulnerable, or that none is missing. The last measure in the table is only a hint, because a release can also change functions that have nothing to do with the CVE.
- "Usable" is an upper limit. `ctpr check` also needs a function name to be unique in its file.
- The LLM fallback was not configured, so 17 CVEs of the sample without a linked commit count as `extraction-failed`. [Its own evaluation](llm-fallback.md) covers it.
- The sample describes these repositories. Many are old, and popular packages appear in several of them.

## Reproduce

```sh
uv run --locked --project vf-extract python eval/extraction.py
uv run --locked --project vf-extract python eval/extraction.py --sample
```

It needs npm and access to its registry, and takes under a minute. Add `--json` for all the details.

## Findings of the evaluation apps

| CVE | Package | Compared releases | Names | In the installed release | Changed by the fixed release | Functions the release changes | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CVE-2024-45590 | body-parser 1.20.1 | 1.20.2, 1.20.3 | 4 | 4 | 4 | 4 | confirmed |
| CVE-2024-45590 | body-parser 1.20.2 | 1.20.2, 1.20.3 | 4 | 4 | 4 | 4 | confirmed |
| CVE-2026-111181 | body-parser 1.20.1 | 1.20.8, 1.20.9 | 1 | 1 | 1 | 1 | confirmed |
| CVE-2026-111181 | body-parser 1.20.2 | 1.20.8, 1.20.9 | 1 | 1 | 1 | 1 | confirmed |
| CVE-2026-12590 | body-parser 1.20.1 | 1.20.5, 1.20.6 | 5 | 4 | 4 | 4 | confirmed |
| CVE-2026-12590 | body-parser 1.20.2 | 1.20.5, 1.20.6 | 5 | 4 | 4 | 4 | confirmed |
| CVE-2026-87776 | compression 1.7.4 | 1.8.1, 1.8.2 | 2 | 2 | 2 | 2 | confirmed |
| CVE-2024-47764 | cookie 0.5.0 | 0.6.0, 0.7.0 | 1 | 1 | 1 | 2 | changed-but-other-code |
| CVE-2024-29041 | express 4.18.2 | 4.19.1, 4.19.2 | 1 | 1 | 1 | 1 | confirmed |
| CVE-2024-43796 | express 4.18.2 | 4.19.2, 4.20.0 | 1 | 1 | 1 | 3 | confirmed |
| CVE-2025-7783 | form-data 2.3.3 | - | 0 | - | - | - | nothing-extracted |
| CVE-2026-12143 | form-data 2.3.3 | - | 0 | - | - | - | nothing-extracted |
| CVE-2022-23539 | jsonwebtoken 8.5.1 | - | 0 | - | - | - | nothing-extracted |
| CVE-2022-23540 | jsonwebtoken 8.5.1 | - | 0 | - | - | - | nothing-extracted |
| CVE-2022-23541 | jsonwebtoken 8.5.1 | - | 0 | - | - | - | nothing-extracted |
| CVE-2020-28500 | lodash 4.17.20 | 4.17.20, 4.17.21 | 3 | 3 | 3 | 9 | confirmed |
| CVE-2021-23337 | lodash 4.17.20 | 4.17.20, 4.17.21 | 1 | 1 | 1 | 9 | confirmed |
| CVE-2025-13465 | lodash 4.17.20 | 4.17.21, 4.17.23 | 2 | 1 | 1 | 4 | confirmed |
| CVE-2025-13465 | lodash 4.17.21 | 4.17.21, 4.17.23 | 2 | 1 | 1 | 4 | confirmed |
| CVE-2026-4800 | lodash 4.17.20 | 4.17.23, 4.18.0 | 1 | 1 | 1 | 8 | already-in-the-vulnerable-release |
| CVE-2026-4800 | lodash 4.17.21 | 4.17.23, 4.18.0 | 1 | 1 | 1 | 8 | already-in-the-vulnerable-release |
| CVE-2020-7598 | minimist 0.0.8 | 0.2.0, 0.2.1 | 1 | 1 | 1 | 1 | confirmed |
| CVE-2021-44906 | minimist 0.0.8 | 0.2.3, 0.2.4 | 2 | 1 | 2 | 2 | confirmed |
| CVE-2026-15603 | morgan 1.10.0 | 1.11.0, 1.12.0 | 3 | 2 | 3 | 6 | confirmed |
| CVE-2026-5078 | morgan 1.10.0 | - | 0 | - | - | - | extraction-failed |
| CVE-2026-87859 | morgan 1.10.0 | 1.12.0, 1.12.1 | 1 | 0 | 1 | 1 | confirmed |
| CVE-2024-55565 | nanoid 3.3.6 | - | 0 | - | - | - | extraction-failed |
| CVE-2026-67213 | nanoid 3.3.6 | 3.3.17, 3.3.18 | 9 | 9 | 1 | 1 | confirmed |
| CVE-2026-67214 | nanoid 3.3.6 | 3.3.15, 3.3.16 | 4 | 4 | 4 | 4 | confirmed |
| CVE-2026-73086 | nanoid 3.3.6 | 3.3.11, 3.3.12 | 2 | 2 | 2 | 2 | confirmed |
| CVE-2025-7339 | on-headers 1.0.2 | 1.0.2, 1.1.0 | 1 | 1 | 1 | 1 | changed-but-other-code |
| CVE-2024-45296 | path-to-regexp 0.1.7 | 0.1.9, 0.1.10 | 2 | 1 | 1 | 1 | changed-but-other-code |
| CVE-2024-45296 | path-to-regexp 1.8.0 | 1.8.0, 1.9.0 | 2 | 1 | 1 | 1 | confirmed |
| CVE-2024-52798 | path-to-regexp 0.1.7 | 0.1.11, 0.1.12 | 1 | 0 | 1 | 1 | confirmed |
| CVE-2026-4867 | path-to-regexp 0.1.7 | - | 0 | - | - | - | extraction-failed |
| CVE-2026-90711 | proxy-addr 2.0.7 | 2.0.7, 2.0.8 | 1 | 1 | 1 | 3 | confirmed |
| CVE-2025-15284 | qs 6.11.0 | 6.14.0, 6.14.1 | 4 | 4 | 4 | 32 | confirmed |
| CVE-2025-15284 | qs 6.5.6 | 6.14.0, 6.14.1 | 4 | 3 | 4 | 32 | confirmed |
| CVE-2026-110816 | qs 6.11.0 | 6.16.0, 6.16.1 | 2 | 2 | 2 | 20 | changed-but-other-code |
| CVE-2026-2391 | qs 6.11.0 | 6.14.1, 6.14.2 | 1 | 1 | 1 | 20 | changed-but-other-code |
| CVE-2026-82417 | qs 6.11.0 | 6.15.5, 6.16.0 | 1 | 1 | 0 | 113 | already-in-the-vulnerable-release |
| CVE-2026-82417 | qs 6.5.6 | 6.15.5, 6.16.0 | 1 | 1 | 0 | 113 | already-in-the-vulnerable-release |
| CVE-2023-28155 | request 2.88.2 | - | 0 | - | - | - | no-fixed-release |
| CVE-2024-43799 | send 0.18.0 | 0.18.0, 0.19.0 | 1 | 1 | 1 | 1 | confirmed |
| CVE-2024-43800 | serve-static 1.15.0 | 1.15.0, 1.16.0 | 1 | 1 | 1 | 2 | confirmed |
| CVE-2023-26136 | tough-cookie 2.5.0 | 4.1.2, 4.1.3 | 6 | 0 | 6 | 6 | confirmed |
| CVE-2026-41907 | uuid 3.4.0 | - | 0 | - | - | - | nothing-extracted |

## Repositories of the sample

`http-party/http-server` (0d3b7bb5b6), `plankanban/planka` (b899c99ab4), `kefranabg/readme-md-generator` (f0370c8efe), `restify/node-restify` (71e09da528), `EvoMap/evolver` (db8a47701a), `transitive-bullshit/create-react-library` (43c4f5bcf9), `iterative/cml` (a3a66c74b2), `waylaidwanderer/node-chatgpt-api` (a424398bd1), `lirantal/dockly` (da4c815ab0), `hasura/graphqurl` (1d142d21a7), `IrosTheBeggar/mStream` (17fc5fe7e7), `xiufengsun/TokenTracker` (1a4962ab94), `YouTransfer/YouTransfer` (06b699ad30), `WeiChiaChang/stacks-cli` (34a3b344b4), `express-vue/express-vue` (79d4b6cb5a), `webpack-contrib/webpack-serve` (edaf28c6c9), `ruyadorno/ntl` (7f4126c3a2), `sagarkarira/coronavirus-tracker-cli` (1d515fbe0b), `ruyadorno/ipt` (a3c931f6a7), `webpro/dyson` (a05906fd13), `sinedied/backslide` (fdaf584fcc), `sheerun/graphqlviz` (95851ab964), `rajasegar/alacritty-themes` (a6f1cbc9c6), `ehmicky/nve` (8e5128a48a), `nadimtuhin/claude-token-optimizer` (0c3da592ce), `absolute-version/commit-and-tag-version` (9c49760e42), `hcodes/yaspeller` (999b92eaaf), `BalliAsghar/Mailsy` (a495513af3), `httptoolkit/httptoolkit-server` (c603cd4845), `APIDevTools/swagger-express-middleware` (fcf54cca0e), `addyosmani/git2txt` (e8db771b97), `gribnoysup/wunderbar` (7a8c081b02), `anmol098/npx_card` (ee63e3bae2), `Adamant-im/adamant-console` (efc412f00f), `APIDevTools/swagger-cli` (3657ea9d71), `contentful/the-example-app.nodejs` (d3a5e48bd2), `cube-root/directory-serve` (bf25cf7d65), `scottcorgan/pushstate-server` (0c1119e548), `Zara-1052/GPTPortal` (eb320cd276), `therealarthur/myrlin-workbook` (d70df18aba), `joeseesun/qmreader` (aaf1dab794), `mrak/stubby4node` (569243290c), `jeffcaldwellca/mkcertWeb` (6d95ff9215), `sinedied/smoke` (3d4972f757).
