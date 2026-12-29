# Context-Aware Third-Party Libraries Remediation

This proof of concept (PoC) scans Node.js repositories for vulnerable dependencies and uses function-level reachability to guide upgrades, mitigations, and deferrals.

## Current status: manual pipeline

Scan, function extraction, Jelly reachability analysis, upgrade compatibility, the decision step, the remediation agents (Agents B and C) and validation are available through the CLI. A GitHub Actions workflow [runs the pipeline daily](#run-the-pipeline-daily).

## Pipeline

Clone the target repository with `git clone`, then run `trivy fs --format json .` from its root. Process each CVE from the Trivy report. Patch availability determines how to identify the vulnerable function. CVEs for the same package and installed version share one upgrade. Trivy's `FixedVersion` values determine whether to try it and which version to target. Inconclusive Jelly results are never deferred automatically, as described in the [reachability rule](#reachability-rule).

```mermaid
flowchart TD
    subgraph scan["Scan"]
        clone["Clone target repository"] --> trivy["Run Trivy filesystem scan (JSON)"]
    end

    subgraph analysis["Analysis"]
        extract["Send each CVE to vf-extract"] --> patch{"Upstream patch available?"}
        patch -->|Yes| diff["Extract vulnerable function from commit diff"]
        patch -->|No| fallback["LLM extracts function name from CVE description"]
        diff --> check["ctpr check runs Jelly and reports reachable"]
        fallback --> check
    end

    subgraph decision["Decision"]
        fixed{"Target version available?"}
        fixed -->|Yes| compat["Run ctpr compat"]
        compat --> compatible{"Upgrade compatible?"}
        compatible -->|No| breakingReach{"Reachability status?"}
        fixed -->|No| noFixReach{"Reachability status?"}
    end

    subgraph remediation["Remediation"]
        install["Install pkg at target version"]
        migrate["Agent B migrates code for the upgrade"]
        mitigate["Agent C removes the app calls that reach the function"]
    end

    subgraph validation["Validation"]
        validate["Build, test, and recheck reachability and compatibility"]
        validate --> passed{"Validation passed?"}
        passed -->|No| attempts{"Three attempts used?"}
        attempts -->|No| retry["Revise remediation"]
        retry --> validate
    end

    subgraph output["Output"]
        defer["Record CVE in deferred-cves.json"]
        pr["Create branch, commit, and open PR with priority label"]
        issue["Open Issue labeled manual-review"]
    end

    trivy --> extract
    check --> group["Group CVEs by package and choose one target version"]
    group --> fixed
    compatible -->|Yes| install
    breakingReach -->|reachable| migrate
    breakingReach -->|unreachable| defer
    breakingReach -->|inconclusive| issue
    noFixReach -->|reachable| mitigate
    noFixReach -->|unreachable| defer
    noFixReach -->|inconclusive| issue
    install --> validate
    migrate --> validate
    mitigate --> validate
    passed -->|Yes| pr
    attempts -->|Yes| issue

    classDef deterministic fill:#dbeafe,stroke:#2563eb,color:#172554
    classDef agent fill:#f3e8ff,stroke:#9333ea,color:#3b0764
    classDef choice fill:#fef3c7,stroke:#b45309,color:#451a03
    classDef deferred fill:#e2e8f0,stroke:#64748b,color:#0f172a
    classDef success fill:#dcfce7,stroke:#15803d,color:#052e16
    classDef failure fill:#fee2e2,stroke:#b91c1c,color:#450a0a

    class clone,trivy,extract,diff,check,group,compat,install,validate,retry deterministic
    class fallback,migrate,mitigate agent
    class patch,fixed,compatible,breakingReach,noFixReach,passed,attempts choice
    class defer deferred
    class pr success
    class issue failure
```

A compatible fix for a direct dependency is applied with `npm install pkg@targetVersion`. For a transitive one, update the nearest parent first and use npm `overrides` as the fallback, because installing the package directly can leave a nested vulnerable copy in place. For a breaking fix, Agent B migrates the application to the fixed version when the vulnerable function is reachable. With no fixed version and a reachable function, Agent C applies a mitigation, or the group goes to `manual-review` if Jelly found no app call that reaches the function. Defer a CVE only when its status is `unreachable` and the fix is breaking or no fixed version is available. In the same situation, an `inconclusive` CVE goes to `manual-review`.

`ctpr validate` runs the build, the tests, a new scan, `ctpr check` and `ctpr compat` on each validation attempt, as described in [Validate the remediations](#validate-the-remediations). Allow at most three attempts per CVE, including the initial attempt. After a pass, create a branch, commit the change, and open a PR labeled `high-priority` if the original analysis was `reachable` or `inconclusive`, `medium-priority` if it was `reachable` but `ctpr exploit` found it not exploitable, or `low-priority` if it was `unreachable`. After three failed attempts, open an Issue labeled `manual-review`.

### Reachability rule

Always read `status`. The `reachable` boolean is `false` for both `unreachable` and `inconclusive`.

| Status | Compatible upgrade | Breaking upgrade | No fixed version |
| --- | --- | --- | --- |
| `reachable` | Install it | Agent B migrates the code | Agent C mitigates |
| `unreachable` | Install it | Defer | Defer |
| `inconclusive` | Install it | `manual-review` | `manual-review` |

Use `unreachable` only when every relevant change in the fix was checked. The result is `inconclusive` if the fix changes code that cannot be checked, or if the vulnerability can have an effect without a function call. Examples are a malicious install script and an insecure default setting. Remove or replace malicious packages urgently.

`ctpr check` applies this rule when Jelly finds no path. The result is `inconclusive`, with a `reason`, if `vf-extract` lists changes in `incomplete` and [the published releases](#phase-1--scan-and-extract-vulnerable-functions) do not settle it, or if Trivy reports CWE-506 (malicious code) or CWE-1188 (insecure defaults). CWE data can be missing or wrong, so it only adds to the check of the fix. A path found by Jelly, or a function that the tests ran, still makes the result `reachable`.

## Phase 1 — Scan and extract vulnerable functions

Run from this repository's root. Use either evaluation app as the checkout, or clone a target repository and pass its path to `ctpr-scan`.

`run.sh` runs the whole pipeline on a built checkout: scan, extraction, `ctpr check`, `ctpr exploit`, `ctpr compat` and `ctpr decide`. With `--apply-upgrades`, it also runs `ctpr upgrade` and `ctpr validate` in the checkout.

```sh
./run.sh --checkout eval/apps/minimist-transitive --apply-upgrades
```

```text
CVEs: cves.json
Extraction results: functions.json
Reachability results: reachability.json
Upgrade results: compat.json
Decisions: decisions.json
Deferred CVEs: deferred-cves.json
Applied upgrades: upgrades.json
Validation: validation/validation.json (passed)
```

Each file contains a JSON array and is written in the current directory. Use the `--*-out` flags to change the paths. If an extraction fails, the script records the CVE with `error` and `exitCode`, continues with the rest, and exits with status 1 after writing the results. It also exits with status 1 if an upgrade is not fully applied or fails validation. Use `--help` for all flags. For the LLM fallback, `--llm-command 'llm'` selects the CLI and `--model MODEL_ID` passes `-m MODEL_ID` to it. Use `--llm-command` on its own for a wrapper that selects its own model.

The script checks and prints the versions of uv, jq, and Trivy. On Linux x86-64 and ARM64, it uses curl to install missing tools under `${XDG_CACHE_HOME:-$HOME/.cache}/ctpr` without sudo. It also checks Node.js 22 or later, npm, and Jelly. It installs missing repo dependencies for Jelly and runs `npm ci --ignore-scripts` for an npm checkout that has a lockfile and no `node_modules`. Build the app before running reachability analysis. Configure the LLM CLI and credentials separately if you use the fallback.

With Trivy, uv, and jq available on your PATH, run the two steps individually for one CVE:

```sh
uv run --locked --project vf-extract ctpr-scan eval/apps/lodash-reachable > /tmp/lodash-cves.json
jq '.[] | select(.id == "CVE-2021-23337")' /tmp/lodash-cves.json > /tmp/lodash-cve.json
uv run --locked --project vf-extract vf-extract /tmp/lodash-cve.json
```

Use `eval/apps/lodash-unreachable` to repeat the scan for the second app. Both apps pin the same lodash version, so they yield the same dependency finding and candidate function. Reachability analysis is Phase 2.

Example entry from `ctpr-scan` (description shortened):

```json
{
  "id": "CVE-2021-23337",
  "package": "lodash",
  "installedVersion": "4.17.20",
  "fixedVersions": ["4.17.21"],
  "description": "The lodash template function is affected.",
  "patchLinks": ["https://github.com/lodash/lodash/commit/3469357cff396a26c363f8c1b5a91dde28ba4b1c"],
  "cweIds": ["CWE-94"],
  "installations": [
    {"path": "node_modules/lodash", "direct": true, "via": ["lodash"]}
  ]
}
```

`installations` lists every copy of that package version in the root `package-lock.json`. `direct` is `true` when the app, or one of its workspaces, declares the package. `via` is the shortest dependency chain, so its first entry is the direct dependency that brings the package in. Other packages can depend on the same copy. The list is empty without a root npm lockfile in version 2 or later.

Example output from `vf-extract`:

```json
{
  "id": "CVE-2021-23337",
  "package": "lodash",
  "installedVersion": "4.17.20",
  "cweIds": ["CWE-94"],
  "source": "commit-diff",
  "functions": [
    {
      "commit": "https://github.com/lodash/lodash/commit/3469357cff396a26c363f8c1b5a91dde28ba4b1c",
      "name": "template",
      "file": "lodash.js",
      "startLine": 14796,
      "endLine": 14905
    }
  ],
  "incomplete": []
}
```

The scanner emits a JSON array and merges duplicate findings by CVE, package, and installed version. `fixedVersions` keeps every version listed by Trivy, and is empty when there is no fix. This phase recognizes direct GitHub commit links in Trivy's references. Extraction uses JavaScript source from the commit's parent, so the reported line ranges are upstream coordinates. Modified functions are candidates. An empty `functions` array means no candidate was identified. A linked commit that cannot be read causes the command to fail.

A function without a name of its own gets the name of what it is assigned to: `verify` for `exports.verify = function () {}`, and `exports` for `module.exports = function () {}`. It then has `"assigned": true`, and `ctpr check` only matches it with a function that is named in the same way.

Sometimes the commit does not cover the fix: it gives no function, a function is not in the installed release, or `incomplete` is not empty. `vf-extract` then compares two published releases: the first fixed one and the one just before it. If a check of the functions that change between them can cover that whole difference, they are in `release`:

```json
"release": {
  "before": "1.20.5",
  "fixed": "1.20.6",
  "functions": [{"name": "json", "file": "lib/types/json.js"}],
  "incomplete": []
}
```

A release also has changes that have nothing to do with the CVE. So `ctpr check` uses `release` only to change `inconclusive` to `unreachable`, when it finds all these functions and no path to any of them. The result then has `ruledOutBy`, with the two versions. A path to one of them proves nothing, and the result stays `inconclusive`.

`incomplete` lists the changes in the fix that a check of the functions would miss: JavaScript outside a named function, an added JavaScript file, or a `package.json` change to dependencies, entry points such as `main`, or install scripts. Some changes are not listed because they run no code: comments, a version number, and declarations or exports that only read values. Examples are the strings and regular expressions that the lodash fix adds, `var join = Array.prototype.join`, and `module.exports = {merge: merge}`. To tell test files from library code, `vf-extract` downloads the published release of the installed version with `npm pack`, without installing it, and compares each changed file with it:

- A file in the release is library code and is checked, even in a folder named `test`. Paths match inside the package, so `packages/foo/lib/x.js` in a monorepo matches `lib/x.js`.
- A file that is not in the release is skipped if its name looks like a test: a folder such as `test` or `__tests__`, or a name such as `test.js` or `*.test.js`. Otherwise it is listed in `incomplete`, because a package can publish built files, such as `src/` compiled into `dist/`.
- A file that the fix adds cannot be in the release from before the fix, so only its name decides.

If the release cannot be downloaded, `vf-extract` uses the names alone and says so on stderr. Run it where npm can reach your registry, because it uses the registry settings of the current folder. `incomplete` is only present when the functions come from a commit diff. `cweIds` repeats the CWE IDs from `ctpr-scan`.

To load these settings from a file, copy `.env.example` to `.env`, edit it, and run `set -a; source ./.env; set +a` in Bash before running the pipeline.

For CVEs with no recognized commit link, set `VF_EXTRACT_LLM_COMMAND` to a configured model CLI or wrapper. The command receives a prompt containing the CVE description on stdin and must print a JSON array of function names on stdout. Configure the model and credentials in that CLI. For example, if the `llm` CLI is already configured:

```sh
export VF_EXTRACT_LLM_COMMAND='llm'
jq '.patchLinks = []' /tmp/lodash-cve.json |
  uv run --locked --project vf-extract vf-extract -
```

This example clears the known patch links to exercise the fallback. The response has `"source": "llm"` and, if the model identifies the function, `"functions": [{"name": "template"}]`.

The LLM is optional. With neither `VF_EXTRACT_LLM_COMMAND` nor `VF_EXTRACT_LLM_MODEL` set, a CVE with no recognized commit link gets `"source": null`, no functions and an `error` with the reason, and `vf-extract` exits with status 0. `ctpr check` then reports it as `inconclusive`. A configured LLM that fails still makes the extraction fail.

Claude Code also works as the command. Give it the model with `--model`, because `VF_EXTRACT_LLM_MODEL` is passed as `-m`:

```sh
export VF_EXTRACT_LLM_COMMAND="claude -p --model claude-haiku-5-5 --safe-mode --tools '' --no-session-persistence --system-prompt 'Follow the instructions in the message.'"
```

[The fallback was tested with this model](eval/llm-fallback.md) on 33 CVEs with known functions, three times each. 87 of the 99 answers were right, including 36 that correctly found no function in the description. A name without a file is often not unique in the package, so `ctpr check` was `inconclusive` for 41 of the 45 findings.

### GitHub rate limit and commit cache

`vf-extract` reads each fix commit from the GitHub API. Without a login, GitHub allows 60 requests per hour, and a CVE past the limit fails with `rate limit exceeded`. Set `GH_TOKEN` to raise the limit, for example with `export GH_TOKEN=$(gh auth token)`. The token is sent only to `api.github.com`.

Commits and the files they change are saved in `${XDG_CACHE_HOME:-$HOME/.cache}/ctpr/commits`, so later runs do not download them again. Only URLs with a full 40-character SHA are saved, because their content never changes. Delete the folder to clear the cache. `ctpr compat` keeps [passed upgrades](#reuse-of-passed-upgrades) next to it.

### What the scan covers

**Advisories without a CVE ID are kept.** Trivy uses another ID, such as `GHSA-5p4m-2wfm-xmqj`, when an advisory has no CVE. The `id` field then holds that ID, and the later steps treat the finding like any other. Where this document says CVE, it includes these findings.

**Development dependencies are left out.** Trivy skips npm packages that only `devDependencies` bring in, unless it runs with `--include-dev-deps`, and `ctpr-scan` does not pass that flag. Vulnerabilities in build and test tools are therefore not reported. Checked with Trivy 0.76.2 on `json-server`: 31 findings by default and 102 with the flag. The other evaluation apps give the same findings either way.

To see what is left out, run `trivy fs --include-dev-deps .` in the checkout.

## Phase 2 — Check function reachability

Install Jelly in this repository, then install and build the app you want to analyze.

```sh
npm ci
npm ci --prefix eval/apps/lodash-reachable
npm run build --prefix eval/apps/lodash-reachable
uv run --locked --project vf-extract ctpr check eval/apps/lodash-reachable \
  --functions /tmp/lodash-functions.json > /tmp/lodash-reachability.json
```

`--functions` takes the extraction results that `run.sh` writes. Use `--entry PATH` to select an entry file or directory within the app. It defaults to `dist`. `run.sh` runs this step too.

Example projection of the result for `CVE-2021-23337`:

```json
{
  "id": "CVE-2021-23337",
  "package": "lodash",
  "installedVersion": "4.17.20",
  "reachable": true,
  "status": "reachable",
  "evidence": "static",
  "targetFunction": "template",
  "path": ["dist/index.js:2"],
  "entryCalls": [{"file": "dist/index.js", "line": 2, "callee": "_.template", "literalArgs": true}]
}
```

`entryCalls` lists the app's calls that start a path to the function, one for each distinct call site that Jelly reports, not only the shortest path. `callee` is the called expression, or `null` when the site is not a call, such as an `import` line. `literalArgs` is `true` when every argument of the call is a literal, and `null` when the site is not a call. It is empty when no path was found, and for dynamic evidence alone. [`ctpr mitigate`](#mitigate-a-cve-that-has-no-fix) and [`ctpr exploit`](#judge-whether-a-reachable-cve-can-be-exploited) use it.

Install, build, and check `eval/apps/lodash-unreachable` in the same way to obtain `"reachable": false` and `"status": "unreachable"` for this CVE. Check `status` alongside the boolean. An extraction failure, ambiguous function name, or missing Jelly match can yield `"reachable": false` with `"status": "inconclusive"`.

The check locates named functions in the installed JavaScript to derive the coordinates Jelly needs. It uses the candidate file when available and searches by name when extraction only provided a name. It checks the installed version from Phase 1 and discovers nested npm installs listed in `package-lock.json`.

`targetFunction` names the Phase 1 candidate at the end of the reported call path. Jelly reports possible calls, including indirect calls, and can overestimate targets of dynamic calls. CVE-specific inputs and exploitability require separate evidence. The two evaluation apps contrast reachability for `lodash.template`. Other lodash CVEs can still have reachable candidates in either app. Some of these are false positives: `ctpr check` reports `baseUnset` (CVE-2025-13465) as reachable in both apps, but neither app calls it. `eval/expected.json` explains why. [Other Jelly options](eval/jelly-options.md) do not remove them safely.

### Leave packages out when Jelly runs out of memory

Large packages, such as UI libraries, can make Jelly run out of memory. `--exclude-packages react-dom,lucide-react` leaves them out of the analysis. `ctpr check`, `ctpr compat` and `ctpr validate` accept it, and `run.sh` passes it to all three.

A call path can go through a package that was left out. So a CVE with no path found is `inconclusive` with this option, never `unreachable`, and a `mitigate` group whose CVE the scan still reports cannot pass validation. A path that Jelly does find still counts as `reachable`. Leave out as few packages as possible, and not the vulnerable ones.

### Check the installed code (optional)

By default, `ctpr check` trusts the version number and finds functions by name and file. With `--verify-code`, it also compares the code of each installed function it located. Use it when the code may not match the version number, for example after a local patch, or when the linked commit may belong to another fix. Pass the flag to the Bash script, or to both commands if you run them individually:

```sh
./run.sh --verify-code --checkout eval/apps/lodash-reachable
```

`vf-extract --verify-code` adds two fields to each function: `preFix`, a hash of its code before the fix, and `postFix`, the hashes of the functions with that name after it. Comments, and spaces and line breaks between tokens, do not change a hash. `ctpr check --verify-code` compares the installed function with them, following the AST equality criterion of Ponta et al. (2020), section 2.2. If that does not settle it, the command downloads the release of the installed version with `npm pack`, without installing it, and compares the function with the published one. The result is in `installedCode`:

| `installedCode` | Meaning | Effect on `status` |
| --- | --- | --- |
| `vulnerable` | A function equals its version before the fix, and none equals only its version after it | None |
| `published` | No function matches one side of the fix, but all equal the published release, so the version number can be trusted | None |
| `fixed` | A function equals its version after the fix, and none equals only its version before it | `inconclusive` |
| `modified` | No function matches one side of the fix, and at least one differs from the published release | `inconclusive` |
| `unclear` | Some functions match each side, or none does and the release could not be downloaded | `inconclusive` |
| `not-compared` | No unique installed function was found, or there are no hashes and the release could not be downloaded | None |

`fixed` is not reported as safe, because the linked commit can belong to an earlier fix. For example, Trivy links CVE-2026-4800 to the commit that fixed CVE-2021-23337, so lodash 4.17.21 matches the fixed code although Trivy lists it as vulnerable. When the comparison makes a result `inconclusive`, `reason` says why, and `path` still shows any call path that Jelly found. `published` does not prove that the code is vulnerable. It only shows that nobody changed it after the release.

### Add evidence from the app's tests (optional)

Jelly can miss calls that are only decided at run time, and then reports `unreachable` for a function that does run. With `--dynamic`, `ctpr check` also runs the app's `test` script and records which of the candidate functions it executes. A function that ran makes the CVE `reachable`, whatever Jelly found. So does a path in Jelly's call graph from any function that ran to the vulnerable one, as in Ponta et al. (2020), section 2.5. **Use it before you defer a CVE as `unreachable`.** Pass the flag to `ctpr check` or to the Bash script:

```sh
uv run --locked --project vf-extract ctpr check eval/apps/json-server --entry lib \
  --functions /tmp/json-server-functions.json --dynamic > /tmp/json-server-reachability.json
```

Example projection of one result, which is `unreachable` without the flag:

```json
{
  "id": "CVE-2026-111181",
  "package": "body-parser",
  "installedVersion": "1.20.2",
  "executedFunctions": [
    {"name": "read", "file": "node_modules/body-parser/lib/read.js", "startLine": 40}
  ],
  "pathStart": null,
  "reachable": true,
  "status": "reachable",
  "evidence": "dynamic",
  "targetFunction": "read",
  "path": []
}
```

`evidence` is in every result, also without the flag:

| `evidence` | Meaning |
| --- | --- |
| `static` | Jelly found a possible call. With `--dynamic`, the tests did not execute the function |
| `dynamic` | The tests executed the function, but Jelly found no call |
| `combined` | Both, each on its own |
| `dynamic-path` | Neither found the function alone, but Jelly's call graph has a path to it from a function that the tests executed |
| `null` | None of these |

For `dynamic-path`, `pathStart` is the executed function where the path starts, with the same fields as `executedFunctions`. Its `name` is `null` for a function without a name or for the code of a whole file. `path` then lists the line where each function on the way starts, not the call sites, and `entryCalls` is empty, because Jelly found no call from the app. With no fixed version, `ctpr decide` therefore sends the group to `manual-review`, as for `dynamic`. `pathStart` is only present with `--dynamic`, and is `null` for other evidence.

- The tests run in a temporary copy of the app, for at most 10 minutes, so the checkout does not change. Install and build the app first. The copy is not a sandbox: the tests run with your permissions.
- If some tests fail, the functions that ran still count. If the app has no test script, only static evidence remains. Both cases print a message on stderr.
- A function that the tests do not execute can still be reachable, so missing dynamic evidence never changes a status.
- Coverage does not show who called a function. A test tool or test helper that shares a package with the app can therefore make it `reachable`.
- Functions in the app's test files, and in packages marked `"dev": true` in `package-lock.json`, do not start a path. A package that both the app and a test tool use is not marked `dev`, so its functions do.
- A path from an executed function can contain calls that never happen, so `dynamic-path` is weaker evidence than `dynamic`. In [the evaluation](eval/precision.md#with---dynamic), 2 of its 5 results were correct.
- A path cannot start in a file that Jelly did not load, such as a plugin found through a computed `require(name)`.
- Some executions are missed: in a process that a signal stops, in code that a bundler or another tool rewrites, and in functions that could not be located by a unique name.
- With `--verify-code`, a result that the code comparison makes `inconclusive` stays so, and keeps its `evidence` and `executedFunctions`.

The functions are recorded with the coverage built into Node.js (`NODE_V8_COVERAGE`), so the app needs no extra package. It was checked with the Node.js test runner and Jest. One check of `json-server` took 29.0 s with the flag and 7.7 s without it (one run each).

### Time for one check

One `ctpr check` runs Jelly once for all CVEs, then splits the result by CVE. Time for the whole command, from one run each on the same machine, with identical JSON output before and after:

| App | CVEs | One Jelly run per CVE | One Jelly run |
| --- | --- | --- | --- |
| `lodash-reachable` | 4 | 9.5 s | 2.7 s |
| `lodash-unreachable` | 4 | 9.6 s | 2.8 s |
| `json-server` | 31 | 139.7 s | 7.6 s |

`--verify-code` adds the download of some releases, once per package version. Median of three runs of `ctpr check`:

| App | CVEs | Default | `--verify-code`, empty npm cache | `--verify-code`, releases in npm cache |
| --- | --- | --- | --- | --- |
| `json-server` | 31 | 7.7 s | 9.5 s | 8.9 s |
| `lodash-reachable` | 4 | 2.7 s | 2.6 s | 2.7 s |
| `lodash-unreachable` | 4 | 2.8 s | 2.7 s | 2.8 s |
| `minimist-transitive` | 2 | 0.5 s | 0.8 s | 0.7 s |
| `request-no-fix` | 7 | 2.5 s | 2.8 s | 2.6 s |

The lodash apps need no download, so their differences are noise. `jsonwebtoken-breaking` was not measured again since its functions can be located. These times leave out `vf-extract --verify-code`, which downloads one more file for each changed file with candidate functions.

### Check whether each upgrade is compatible

`ctpr compat` groups the CVEs that share a package and installed version, and chooses one target version for each group. It then installs all the upgrades together in a temporary copy of the app, so the checkout does not change, and builds and tests them once. If that passes, every upgrade is `compatible`. If not, it tries each one on its own. It needs Node.js, npm, a `package-lock.json` and access to the npm registry. The risk metrics also need Jelly, installed as in Phase 2, and `--entry PATH` if the built app is not in `dist`.

```sh
uv run --locked --project vf-extract ctpr compat eval/apps/jsonwebtoken-breaking \
  --cves /tmp/jsonwebtoken-cves.json
```

Example result, with one of the three CVEs and a shortened output:

```json
[
  {
    "package": "jsonwebtoken",
    "installedVersion": "8.5.1",
    "targetVersion": "9.0.0",
    "cves": [
      {"id": "CVE-2022-23539", "fixedVersions": ["9.0.0"], "fixedByTarget": true}
    ],
    "changeType": "major",
    "metrics": {
      "calleeStability": 1.0,
      "developmentEffort": 0,
      "reachableBodyStability": 0.65,
      "callees": 2,
      "missingCallees": [],
      "appCalls": 2,
      "reachableFunctions": 20
    },
    "compatibility": {
      "status": "incompatible",
      "install": "passed",
      "build": "passed",
      "tests": "failed",
      "output": "Error: secretOrPrivateKey has a minimum key size of 2048 bits for RS256",
      "reason": "The tests failed after the upgrade"
    }
  }
]
```

`targetVersion` is the lowest listed version, above the installed one, that covers every fixable CVE in the group. A fix can be released on several lines. With fixes `1.2.3` and `2.0.1`, version `1.3.0` is covered but `2.0.0` is not.

A CVE with no listed fix above the installed version has `"fixedByTarget": false` and does not block the upgrade for the others. The same applies to a CVE with a version that cannot be compared, such as `latest`, and the command prints a warning on stderr. When no CVE in the group can be fixed, `targetVersion`, `changeType`, `metrics` and `compatibility` are `null`.

`changeType` is `major`, `minor`, `patch` or `prerelease`. It does not affect `status`:

| Status | Meaning |
| --- | --- |
| `compatible` | The build, if there is one, and the tests pass after the upgrade |
| `incompatible` | The build or tests fail after the upgrade, or npm finds a dependency conflict |
| `no-tests` | The app has no test script, so nothing shows that it still works. Do not treat it as compatible |
| `inconclusive` | The upgrade could not be judged. For example, the app already failed before it, or the install failed |

In the copy, the check edits `package.json` and `package-lock.json` so that everything using the old version asks for the target, including transitive dependencies. It then confirms that no copy of the old version is left. It runs the `build` and `test` scripts, each for at most 10 minutes. Install scripts are disabled, so an app that needs them, for example to compile native modules, can be `inconclusive`. The copy protects the checkout, but it is not a sandbox: the build and tests run with your permissions.

An upgrade that passed together with others has `testedWith`, the list of those others. It was not tested on its own, so a problem that another upgrade hides is not seen. This matters if you apply only some of the upgrades. `ctpr validate` still builds and tests what was applied.

An upgraded package can ask for a version of another one that is below its target. The check then asks for the target there too, so that no such copy is left. It can also bring in a version above the target. That counts as upgraded, so the tested version can be newer than `targetVersion`.

#### Reuse of passed upgrades

An upgrade with status `compatible` is saved with its metrics in `${XDG_CACHE_HOME:-$HOME/.cache}/ctpr/compat`. The next run reuses it, and prints `Reusing the passed check`, if all of these are the same:

- The package, its installed version and the target version
- The app's files, including the lockfile and build output, but not `.git` or `node_modules`
- The entry and the build and test commands
- Node.js, npm, the operating system and the code of this pipeline

An upgrade that passed together with others (`testedWith`) is reused only if the same upgrades are to be tried together again. One that passed on its own is always reused.

Every other status is tried again, so a flaky failure does not stay. An upgrade without metrics is also tried again, because Jelly may have failed. When all upgrades are reused, the app itself is not installed or tested either. A saved pass can be out of date if npm would now install newer transitive packages, or if the tests depend on something outside the app, such as a server or the date. `ctpr validate` still builds and tests the upgraded app on every run. Delete the folder to try everything again.

### Estimate the risk of each upgrade

SemVer and the app's tests do not always reveal a breaking change. `metrics` adds three estimates for this app, from Ponta et al. (2020), section 3. They come from Jelly's call graph of the app before the upgrade, and from the code of the package in both versions. They do not change `status`.

| Metric | Meaning |
| --- | --- |
| `calleeStability` | Share of the package's functions that the app calls directly and that still exist in the target version. 1 is best |
| `developmentEffort` | Number of calls in the app that may need a change, because a function they can reach directly is gone. `missingCallees` lists those functions |
| `reachableBodyStability` | Share of the package's functions that the app can reach, directly or not, and that have the same code in the target version. 1 is best |

`callees`, `appCalls` and `reachableFunctions` show how many functions and calls each estimate uses. With only a few, one change moves the share a lot.

- `calleeStability` and `developmentEffort` are `null` when Jelly finds no direct call from the app, as with most transitive dependencies. `reachableBodyStability` is `null` when it finds no reachable function.
- `metrics` is `null` when the upgrade was not installed, the app already failed before it, or Jelly could not analyze the app. In the last case the reason goes to stderr.
- A function is identified by its file and name. If the file is gone, the same name in any other file counts, except for `module.exports`. Functions without a name are left out of the first two metrics. For the third, one is unchanged if the same file has a nameless function with the same code. Comments and formatting do not count as changes.
- Jelly can report calls that never happen, so `developmentEffort` can be too high. It can also miss calls. The metrics do not cover changed parameters, options or return values, or a removed file that the app loads by its path.

The metrics add one Jelly run per app, and a comparison for each upgrade. Jelly took 7.1 s for `json-server` and 0.5 s to 2.9 s for the other apps (median of three runs). The comparison took about 4 s for lodash, which is one large file. The whole `ctpr compat` took 50 s for the 15 upgrades of `json-server` tested together, and about 4.5 minutes when each one was tested on its own (one run each).

**Good values do not prove that an upgrade is safe.** In `jsonwebtoken-breaking`, every function that the app calls still exists, but version 9.0.0 rejects the app's small RSA key and the tests fail. Only `reachableBodyStability`, at 0.65, shows that much of the code changed. Low values do not prove a problem either: in `json-server`, `compression` has 0 because its only reachable function changed, and the tests pass.

### Choose an action for each group

`ctpr decide` reads the results of `ctpr check` and `ctpr compat`, and applies the [reachability rule](#reachability-rule) to each group. It prints one decision per group and writes the deferred CVEs to `--deferred-out` (default `deferred-cves.json`) in the [deferred CVE format](#deferred-cve-format). An existing file is replaced.

```sh
uv run --locked --project vf-extract ctpr decide \
  --reachability reachability.json --compat compat.json
```

```json
[
  {
    "package": "jsonwebtoken",
    "installedVersion": "8.5.1",
    "targetVersion": "9.0.0",
    "cves": ["CVE-2022-23539", "CVE-2022-23540", "CVE-2022-23541"],
    "status": "inconclusive",
    "action": "manual-review",
    "reason": "breaking-upgrade",
    "release": null,
    "halted": false
  }
]
```

`action` is `upgrade`, `migrate`, `mitigate`, `defer` or `manual-review`.

- A group is `reachable` if one of its CVEs is, and `unreachable` only if all of them are. Otherwise it is `inconclusive`. A CVE that `ctpr check` did not report counts as `inconclusive`.
- CVEs that the target version does not fix form a separate group with `targetVersion: null`, decided as having no fixed version.
- An upgrade with compatibility `no-tests` or `inconclusive` goes to `manual-review`, because nothing shows whether it is breaking.
- A group that would be `mitigate` goes to `manual-review` with `reason` `no-entry-call` if one of its reachable CVEs has no `entryCalls`. Only the app's tests showed that it is reachable, so no app call is known to be removed.

For a group with no fixed version, `release` estimates when the package will next be released, from its npm release dates (`npm view PKG time`). The method comes from Pashchenko et al. (2018), section 4.2. The expected date is the last release plus a weighted mean of the gaps between releases, where recent gaps count more (smoothing factor 0.6). With fewer than 3 releases, the gap is 3 months. `halted` is `true` when that date has passed. A halted package will probably never get a fix, so plan to mitigate or replace it, whatever its `action`. For `request`, the last release was on 2020-02-11 and the next was expected by 2021-01-30.

```json
"release": {"lastRelease": "2020-02-11", "expectedRelease": "2021-01-30", "halted": true}
```

`release` is `null` for groups that have a fix, or when the registry cannot be read. The estimate leans toward `halted`: a package with frequent releases is flagged after a short pause. Check the project before you replace it.


### Apply the compatible upgrades

`ctpr upgrade` installs each group whose `action` is `upgrade` in the app's own checkout. It changes `package.json`, `package-lock.json` and `node_modules`, so run it on a clean working tree. A package that an earlier upgrade of the same run already replaced counts as `upgraded`, with no steps. `ctpr migrate` does the same, and still runs the agent.

```sh
uv run --locked --project vf-extract ctpr upgrade eval/apps/minimist-transitive \
  --decisions decisions.json
```

```json
[
  {
    "package": "minimist",
    "installedVersion": "0.0.8",
    "targetVersion": "0.2.4",
    "steps": [
      {"step": "parent", "passed": true},
      {"step": "override", "passed": true}
    ],
    "status": "upgraded"
  }
]
```

It tries these steps in order and stops when `package-lock.json` has no copy left from the installed version up to the target:

| Step | When | Command |
| --- | --- | --- |
| `direct` | The app depends on the package | `npm install pkg@targetVersion` |
| `parent` | A copy is nested under another package | `npm update` for each nearest parent and the package, within their declared ranges |
| `override` | Copies are still left | Adds `overrides: {"parent": {"pkg": "targetVersion"}}` to `package.json`, then `npm install` |

The override is scoped to the parent, so it does not conflict with a direct dependency on another version of the package. `status` is `failed`, with a `reason`, when copies are left. Install scripts are disabled, as in `ctpr compat`. Then build, test and scan the app again: for `minimist-transitive`, a new `ctpr-scan` reports no vulnerabilities.

### Judge whether a reachable CVE can be exploited

`ctpr exploit` reads the results of `ctpr check` and rates each CVE as `not-exploitable` or `unknown`. It sets the PR priority and nothing else: it does not change a `ctpr decide` action, a defer or a `manual-review` Issue.

```sh
uv run --locked --project vf-extract ctpr exploit --reachability reachability.json > exploitability.json
```

```json
[{"id": "CVE-2021-23337", "package": "lodash", "installedVersion": "4.17.20", "status": "reachable",
  "exploitable": "not-exploitable", "reason": "every app call to template passes only literal arguments"}]
```

- `unreachable` is `not-exploitable`, because the bug cannot happen through a function that never runs.
- `reachable` is `not-exploitable` only if every `entryCalls` entry calls the vulnerable function itself (the last part of `callee` is `targetFunction`) and its arguments are all literals: strings, numbers, booleans, `null`, regular expressions, templates without `${}`, and arrays and objects of those. `ctpr check` reports that in `literalArgs`. Anything else, including a call through another function and a call that Jelly did not find, is `unknown`.
- `inconclusive` is always `unknown`.
- It never reports `exploitable`, because nothing here can prove that a bug happens. `unknown` means possibly exploitable.

`ctpr publish --exploitability exploitability.json` then labels the PR `high-priority` if any CVE is `unknown`, `medium-priority` if every reachable CVE is `not-exploitable`, and `low-priority` if all are unreachable. Without the file, the label is as before. `run.sh` writes `exploitability.json` (`--exploit-out`) and passes it to `ctpr publish`.

The check is a heuristic. A literal argument proves nothing when the literal itself is the dangerous value, such as an option set to the unsafe setting, and Jelly can miss calls. A wrong `not-exploitable` lowers a PR to `medium-priority`, and never defers a CVE. It does not read the advisory or the fix to find the condition that the bug needs. [The precision evaluation](eval/precision.md#priority-ctpr-exploit) measures it: it lowers 2 of 41 findings, and none that is labeled exploitable.

### Migrate the code for a breaking upgrade

`ctpr migrate` is Agent B. For each group that `ctpr decide` marks `migrate`, it installs the target version in the checkout, as `ctpr upgrade` does, and runs an agent that edits the app's source. It needs an agent CLI that reads the prompt on stdin and edits files in its working directory, set in `VF_EXTRACT_AGENT_COMMAND` (or `run.sh --agent-command`). This is not the LLM command of the other steps, which only returns text. For example, with Claude Code:

```sh
export VF_EXTRACT_AGENT_COMMAND="claude -p --permission-mode acceptEdits"
uv run --locked --project vf-extract ctpr migrate APP \
  --decisions decisions.json --compat compat.json --reachability reachability.json
```

The prompt holds, as data: the package, the two versions and the CVEs; for each reachable CVE the call `path`, the `entryCalls` and the `targetFunction` from `ctpr check`; `affectedCalls`, the app calls of functions that the target no longer has (from the `ctpr compat` metrics); and the output of the failed build or tests from `ctpr compat`. File names and lines are in the compiled output, so the prompt tells the agent to find the same calls in the source by callee. The agent must not edit `node_modules`, the lockfile, `package.json`, the compiled output or the tests.

Each result has `status` `migrated` or `failed` (the install left a vulnerable copy, or the agent exited with an error or took over 30 minutes). The command exits with status 1 if a group failed. It does not build or test: `ctpr validate` does. With `--retry`, it skips the install and adds the logs of the failed attempt in `CTPR_ATTEMPT_DIR` to the prompt, so it works as `ctpr validate --revise`. `run.sh --apply-upgrades` does both, writes `migrations.json` (`--migrations-out`), and stops before changing anything if a decision is `migrate` and no agent command is set.

**The agent can write to the checkout and to anything your account can reach.** The prompt contains text from advisories and from the app, so run it on a checkout you can discard.

`affectedCalls` is empty when the break is not a removed function. In `jsonwebtoken-breaking`, version 9 rejects the app's 1024-bit key, so the agent only has `entryCalls` and the failing test output. In practice `ctpr check` reports that app as `inconclusive`, because the fix adds files and changes code outside named functions, so `ctpr decide` sends it to `manual-review`. The tests for Agent B force the `reachable` status, and a fake agent that raises the key size to 2048 bits passes `ctpr validate`.

### Mitigate a CVE that has no fix

`ctpr mitigate` is Agent C. For each group that `ctpr decide` marks `mitigate`, it runs the same kind of agent as Agent B (`VF_EXTRACT_AGENT_COMMAND`) on the app's source. The prompt holds the call paths and `entryCalls` of the reachable CVEs, and the failed attempt on a retry. The agent must remove the calls in `entryCalls`, with Node.js built-ins or another installed package instead, or without a replacement. Guarding the arguments is not enough, because validation checks whether the app can still reach the function, not with which arguments. It must not edit `node_modules`, the lockfile, `package.json`, the compiled output or the tests.

```sh
uv run --locked --project vf-extract ctpr mitigate APP \
  --decisions decisions.json --reachability reachability.json
```

Each result has `status` `mitigated` or `failed`. A group with no `entryCalls` fails with `no entry call`, without running the agent. The command exits with status 1 if a group failed. It does not build or test: `ctpr validate` does. `--retry` gives the agent the logs of the failed attempt in `CTPR_ATTEMPT_DIR`, so it works as `ctpr validate --revise`. `run.sh --apply-upgrades` runs it when a decision is `mitigate`, writes `mitigations.json` (`--mitigations-out`), and, like Agent B, needs an agent command. **The agent can write to the checkout and to anything your account can reach**, so run it on a checkout you can discard.

### Validate the remediations

`ctpr validate` checks the groups whose `action` is `upgrade`, `migrate` or `mitigate`, after they were applied in the checkout. Each attempt:

1. Runs the `build` script, if there is one, and the `test` script. An app without a test script fails, because nothing shows that it still works. See [Build and test commands](#build-and-test-commands) for apps that build or test another way.
2. Scans the checkout again with Trivy.
3. Runs `ctpr check` on the group's CVEs that the scan still reports. Each one must now be `unreachable`. A CVE with no extraction result counts as `inconclusive`. For a `mitigate` group, or if the evidence before the remediation was `dynamic`, `combined` or `dynamic-path`, it runs with `--dynamic`, so a function that the tests still execute, or can still reach, fails the group.
4. Runs `ctpr compat` on the CVEs that are left and saves the result as evidence. It does not decide the result.

For a `mitigate` group, `not-loaded` also passes: Jelly found the function before the mitigation, and now the app no longer loads the package. This needs `--reachability`, the `ctpr check` results from before the remediation. It counts only if Jelly alone could see the package then: it matched the function, and the evidence was `static` or `combined`, or the CVE was `unreachable`. It never counts with `--exclude-packages`, or when the vulnerability can act without loading the package, as with malicious code (CWE-506) or a fix that changes `package.json`.

The group's `callsLeft` lists the app calls that still reach the function, as `file:line`, for the next attempt.

**Review every mitigation PR.** Validation misses a call that both Jelly and the tests miss, such as a computed `require(name)` in code that the tests do not run.

An attempt passes when the build and tests pass, and every CVE is fixed, `unreachable` or, for a mitigation, `not-loaded`. After a failed attempt, `--revise CMD` runs a shell command in the app, such as an agent that changes the code. `CTPR_ATTEMPT_DIR` gives it the failed attempt's folder. With no `--revise`, there is nothing to change, so the first failure ends the loop. There are at most three attempts, including the first.

```sh
uv run --locked --project vf-extract ctpr validate eval/apps/minimist-transitive \
  --decisions decisions.json --functions functions.json --reachability reachability.json --out validation
```

`status` is `passed`, `failed` or `nothing-to-validate`. Each attempt saves its files in `validation/attempt-N/`: `result.json`, `build.log`, `tests.log`, `scan.json`, `reachability.json`, `compat.json` and, after a revision, `revise.log`. The logs keep the last 40 lines of each command.

### Open the PR or Issue

`ctpr publish` turns the results into GitHub output. It needs `git` and an authenticated `gh` CLI, and the app must be the root of its own git repository with a GitHub remote. It refuses an app inside a bigger repository, such as the evaluation apps here, so it never opens PRs on that repository.

```sh
uv run --locked --project vf-extract ctpr publish APP \
  --decisions decisions.json --validation validation/validation.json --dry-run
```

| Result | Output |
| --- | --- |
| Validation `passed` | Branch `ctpr/remediation-<hash>`, one commit of the tracked files, and a PR labeled `high-priority` if any group was `reachable` or `inconclusive`, else `low-priority`. With `--exploitability`, a group whose CVEs are all `not-exploitable` counts as `medium-priority` |
| Validation `failed` | Issue labeled `manual-review`, with the last reason and the path of the logs |
| `action` is `manual-review` | One Issue labeled `manual-review` per group |

With `--reachability reachability.json --compat compat.json`, the PR shows the evidence for each group:

- Each CVE with its reachability, and the call path from Jelly or the reason
- The SemVer change and the [risk metrics](#estimate-the-risk-of-each-upgrade), with the number of functions or calls behind each one. When Jelly finds no call from the app to the package and no function that the app can reach, the PR says so instead of showing empty metrics
- The tests of the upgrade from `ctpr compat`, on its own or together with the others, and the build and tests of the last validation attempt
- The GitHub release notes of the target version, cut to 2,000 characters, or links to the releases page and the npm page when there is no GitHub release. They need no login, but they count toward the [GitHub rate limit](#github-rate-limit-and-commit-cache). Past it, the PR links to the npm page

The commit message keeps only the summary. `run.sh --publish` passes both files.

To avoid notification fatigue, ctpr opens no new PR while 5 of its PRs are open: those whose branch starts with `ctpr/`. Other PRs do not count. The result is then `limited`, with a `reason`. Change the limit with `--max-open-prs N`, or with `maxOpenPrs` in the app's [`ctpr.json`](#build-and-test-commands). The flag takes priority.

The branch name and the titles depend only on the packages, versions and actions, so a second run finds what the first one opened. It skips an open PR with the same title, and an open Issue with the same title, and reports them as `exists`. It still rewrites the body of that PR if the evidence changed. A closed PR or Issue is opened again.

GitHub limits titles to 256 characters. When the package names do not fit, the title gives their number and a hash instead, such as `ctpr: remediate 10 packages (3f2a9c1b7e)`. The PR body and the commit message still list them.

A newer remediation replaces an open ctpr PR that fixes the same installed copy (`package@installedVersion` in its title, or in its body if the title was shortened), for example when a new CVE raises the target version. The new commit is force-pushed to that PR's branch, and the PR gets the new title, body and priority label. Its other labels stay. The result is `updated`. Any other open ctpr PR for one of those copies is closed with a `Replaced by #N` comment, and its branch is deleted. These are listed in `closed`. A replacement does not count toward the limit on open PRs. `--dry-run` prints what would be opened and runs no command. The labels are created if they are missing.

The commit holds the changed tracked files. It holds new untracked files only with `--untracked-before FILE`, the output of `git ls-files -z --others --exclude-standard` saved before the remediation. A file that was untracked before, such as a local `.env`, stays out, and so do files that `.gitignore` excludes. Each result lists the committed new files in `added` and the other untracked files in `leftOut`. `run.sh --apply-upgrades --publish` saves this list before `ctpr upgrade` and runs this step after validation.

### Time per stage

`run.sh` prints the time of each stage when it ends, also after a failure. In GitHub Actions, the table is on the page of the run. Times for `json-server` (31 CVEs, 15 upgrades to try) with `--entry lib` and `GH_TOKEN` set, on a machine with 8 logical CPUs:

| Stage | Empty caches | Filled caches |
| --- | ---: | ---: |
| install tools | 0.9 s | not measured |
| scan | 0.3 s | not measured |
| extract | 127.9 s | 11.7 s |
| check | 7.9 s | not measured |
| exploit | under 0.1 s | not measured |
| compat | 50.0 s | under 0.2 s |
| decide | under 0.1 s | not measured |

The empty-cache times come from one run, with the tools already installed. The `compat` time is from a later run of that stage alone, with downloads already in the npm cache. The filled-cache times come from three runs of that stage alone, with the same results as the first run: the median for `extract`, and the limit that all three stayed under for `compat`. `extract` reads the [commit cache](#github-rate-limit-and-commit-cache). Both `extract` times are from before `run.sh` extracted 8 CVEs at once. That change cut `extract` with filled caches from 14.4 s to 5.0 s in a later comparison (median of three runs each, with identical results). `compat` reuses [passed upgrades](#reuse-of-passed-upgrades), and here the app had not changed and all 15 had passed. The other stages use neither cache.

### Build and test commands

`ctpr compat`, `ctpr validate` and `ctpr check --dynamic` run the app's npm `build` and `test` scripts. A build script is optional. A test script that only prints `no test specified`, as written by `npm init`, counts as missing. A command passes when it exits with status 0.

For an app that builds or tests another way, add a `ctpr.json` file to its root folder. Each key is optional:

```json
{"build": "make build", "test": "npm run test:unit", "maxOpenPrs": 3}
```

`maxOpenPrs` is used by [`ctpr publish`](#open-the-pr-or-issue).

You can also pass the commands as flags, which take priority over the file. The order is: flag, then `ctpr.json`, then the npm script. The commands run with `sh -c` in the app's folder, or in its copy:

```sh
uv run --locked --project vf-extract ctpr validate APP --decisions decisions.json --functions functions.json \
  --reachability reachability.json --build "make build" --test "npm run test:unit"
```

`ctpr check` takes only `--test`, because it does not build the app. `run.sh` takes both and passes them on.

## Run the pipeline daily

The daily workflow lives in the repository of the app that it remediates, because [`ctpr publish`](#open-the-pr-or-issue) opens PRs only on an app with its own repository. [`examples/ctpr.yml`](examples/ctpr.yml) is a workflow to copy. It is for npm apps on GitHub with `package.json` and `package-lock.json` at the root of the repository.

Set it up once, in the app's repository:

1. Copy `examples/ctpr.yml` to `.github/workflows/ctpr.yml` on the default branch. Check each part marked `CHANGE`: the schedule, the Node.js version, the build command and the `run.sh` options.
2. Turn on **Settings > Actions > General > Allow GitHub Actions to create and approve pull requests**.
3. Optional, for the LLM steps: run `gh secret set ANTHROPIC_API_KEY`.

The workflow runs `run.sh --apply-upgrades --publish` every day at 06:17 UTC. GitHub runs schedules only from the default branch, and can start them late. To start a run by hand, run `gh workflow run ctpr.yml`.

It checks out a fixed commit of this repository, so later changes here do not reach the app by themselves. To update, review the changes and replace `ref`.

Without `ANTHROPIC_API_KEY`, the workflow still runs and shows a notice. CVEs with no recognized commit link are then `inconclusive`.

**Failures:** a failed run is red in the app's **Actions** tab, and GitHub notifies the user who last changed the schedule, depending on their notification settings. Each run saves its JSON results and validation logs in the `results` artifact, also when it fails.

The app's build, tests and dependencies run in the same job as the API key and a GitHub token that can write to the app's repository, and can read both. Use a separate API key with a low spend limit, and run the workflow only on an app that you trust. PRs that this token opens do not start the app's other workflows automatically.

The workflow keeps the [commit cache](#github-rate-limit-and-commit-cache) and the [passed upgrades](#reuse-of-passed-upgrades) between runs, also after a failed run, and passes the job's token as `GH_TOKEN`. The page of each run shows the [time per stage](#time-per-stage).

The workflow sets no [agent command](#migrate-the-code-for-a-breaking-upgrade). If a decision is `migrate` or `mitigate`, the run fails before it applies any upgrade or opens any PR. To support those decisions, install an agent CLI in the job and pass `--agent-command` to `run.sh`.

## Evaluation apps

`eval/expected.json` records the expected result for each case, with the reason.

| App | Case |
| --- | --- |
| `lodash-reachable`, `lodash-unreachable` | Same direct dependency, with and without a call to the vulnerable function |
| `minimist-transitive` | Vulnerable copy nested under `mkdirp`, next to a safe direct copy |
| `jsonwebtoken-breaking` | The fixed version makes the app's tests fail |
| `request-no-fix` | Direct dependency with no fixed version, and its vulnerable dependencies |
| `json-server` | Real application: unmodified [json-server](https://github.com/typicode/json-server/tree/v0.17.4) v0.17.4 (MIT), with its own tests. Use `--entry lib` |

`expectedStatus` is the reachability found by reading or running the code. `ctprStatus` is what `ctpr check` returned. They differ where the tool cannot decide or is wrong. For `json-server`, `upgradeBreaksApp` comes from one test run with all its vulnerable packages upgraded within their allowed ranges, to the target version or later. New advisories can add CVEs or raise the target version in later scans. These apps are vulnerable on purpose, so do not deploy them.

[The precision evaluation](eval/precision.md) compares these results with Trivy alone. Of the 51 Trivy alerts, `ctpr check` reports 21 as `reachable`, 11 as `unreachable` and 19 as `inconclusive`. Three of the 11 `unreachable` results are wrong. With `--dynamic`, none of 6 are, but 9 of the 29 `reachable` results are wrong. Without it, the check reports 15 of the 25 findings labeled `reachable` as `reachable`, and hides 3.

[The agent runs](eval/agents.md) show Agents B and C with a real model, on one case each.

[The extraction evaluation](eval/extraction.md) checks the extracted functions against the published npm releases. They confirm the linked fix for 64 of 89 CVEs in a random sample from real apps. Only 51 of the 149 sampled CVEs give functions that `ctpr check` can fully use, so the others can never be `unreachable`.

Set `GH_TOKEN` before the first scan of `json-server`, because it can pass the [anonymous rate limit](#github-rate-limit-and-commit-cache).

## Run the tests

With Node.js 22 or later, npm, and uv installed, run from this repository's root. The reachability tests need the lodash evaluation apps installed and built. The compatibility tests download packages from the npm registry.

```sh
npm ci
for app in eval/apps/*/; do
  npm ci --ignore-scripts --prefix "$app"
  npm run build --prefix "$app"
  npm test --if-present --prefix "$app"
done
npm test
```

The root package only installs Jelly and runs the Python tests, so it has no build step.

## Reproduce the results

First install and build everything with the commands in [Run the tests](#run-the-tests). The last one, `npm test`, is not needed here. Set `GH_TOKEN`, because the extraction of the random sample can pass the [anonymous rate limit](#github-rate-limit-and-commit-cache). Then run from this repository's root:

```sh
uv run --locked --project vf-extract python eval/precision.py
uv run --locked --project vf-extract python eval/precision.py --dynamic
uv run --locked --project vf-extract python eval/extraction.py
uv run --locked --project vf-extract python eval/extraction.py --sample
uv run --locked --project vf-extract python eval/llm_fallback.py
```

| Command | Result | Expected figures |
| --- | --- | --- |
| `precision.py` | [Reachability and exploitability](eval/precision.md), static analysis | 21 `reachable`, 11 `unreachable`, 19 `inconclusive` |
| `precision.py --dynamic` | The same, with the apps' tests | 29 `reachable`, 6 `unreachable`, 16 `inconclusive` |
| `extraction.py` | [Extracted functions](eval/extraction.md), evaluation apps | 29 of 41 fixes confirmed, 21 of 47 findings usable |
| `extraction.py --sample` | The same, random sample | 64 of 89 fixes confirmed, 51 of 149 findings usable |
| `llm_fallback.py` | [LLM fallback](eval/llm-fallback.md) | 51 `correct` and 36 `empty, correct`, of 99 answers |

With the apps built and the commits in the cache, each command takes about a minute or less. They use the saved findings and model answers, so they do not run Trivy or call a model. A new scan can find more CVEs, because advisories change.

The [agent runs](eval/agents.md#run-it-again) need a model and an app in a private repository, so only people with access to it can repeat them.

## Components

| Component | Role |
| --- | --- |
| Trivy | Scans the cloned repository and reports vulnerable dependencies, CVE IDs, and fixed versions when available. |
| `vf-extract` | Identifies the vulnerable function from the upstream commit diff or uses an LLM to extract its name from the CVE description when a patch is unavailable. Compares the published releases when the commit does not cover the fix. |
| `ctpr check` | Runs Jelly, and optionally the app's tests, and returns `reachable: true` or `reachable: false` for the vulnerable function. |
| `ctpr compat` | Groups CVEs by package and installed version, and tries one target version for each group in an isolated copy of the app, with metrics for the risk of the upgrade. |
| `ctpr decide` | Chooses upgrade, migrate, mitigate, defer or manual review for each group, and writes `deferred-cves.json`. |
| `ctpr upgrade` | Installs the target version of each compatible upgrade in the app, through the nearest parent or npm `overrides` for transitive dependencies. |
| `ctpr exploit` | Rates each CVE `not-exploitable` or `unknown` from the app's calls, and lowers the PR priority of a reachable CVE that passes only literal arguments. |
| `ctpr validate` | Builds, tests, scans and checks the remediated app, with at most three attempts, and saves the logs of each one. |
| `ctpr publish` | Opens a labeled PR for a validated remediation, or a `manual-review` Issue, without duplicates. |
| `ctpr migrate` (Agent B) | Installs the fixed version of a breaking upgrade, then runs an agent that migrates the application code, given the call paths and the affected calls. |
| `ctpr mitigate` (Agent C) | Runs an agent that removes the app calls that reach the vulnerable function, when the CVE has no fix. |
| `deferred-cves.json` | Records unreachable CVEs whose upgrade is breaking or whose fixed version is unavailable. |

`legacy/audit` holds an older approach that the pipeline does not use. [Its document](legacy/audit/AUDIT.md) explains how it works and why it was replaced.

## Deferred CVE format

`deferred-cves.json` is a JSON array with one entry per deferred CVE, package, and installed version in the target repository. Each entry records the CVE ID (or the other advisory ID when there is no CVE), package name, installed version, known fixed version (or `null`), reachability result, and deferral reason. Use `breaking-upgrade` or `no-fixed-version` for `reason`.

```json
[
  {
    "cve": "CVE-2099-0001",
    "package": "example-package",
    "installedVersion": "1.2.3",
    "fixedVersion": null,
    "reachable": false,
    "reason": "no-fixed-version"
  }
]
```

## Roadmap

1. Implement and exercise the pipeline manually using scripts and CLI commands.
2. Orchestrate the pipeline with GitHub Actions on a [daily schedule](#run-the-pipeline-daily).
