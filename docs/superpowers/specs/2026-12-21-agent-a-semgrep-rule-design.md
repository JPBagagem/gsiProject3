# Agent A: generate and validate Semgrep rules (issue #17)

## Intent
When `ctpr decide` picks `mitigate` (function `reachable`, no fixed version), Agent C needs a way to find the vulnerable usage in the app. Agent A produces that: one Semgrep rule per group that flags the app's calls into the package that Jelly says reach the vulnerable function, and nothing else.

## Goals
- The rule matches every app call site that Jelly reports as an entry to the vulnerable function (`entryCalls`).
- The rule is checked against Jelly's result: it must hit all `entryCalls` sites.
- The rule does not match a safe example.
- Works offline for the plain case (no LLM). The LLM only repairs a failed rule.

## Non-goals
- Agent C, applying a mitigation, the validation loop (#19), PR output.
- Taint tracking or judging exploitability from the arguments. A call that reaches the function is "vulnerable usage", even with a static input (decided: plain call match).
- Changing any existing field of `ctpr check`, `ctpr compat` or `ctpr decide` output. The only change to them is one new field, `entryCalls`.

## Anti-goals
- A rule that matches a same-named call that is not the package's (a local `request` function, `other.template()`).
- A rule that matches the whole package when only some of its APIs reach the vulnerable function.
- Claiming the Jelly check passed when Jelly gave no entry call.

## Why entry calls, not the function name
The vulnerable function is often internal to the package. In `eval/apps/request-no-fix`, CVE-2023-28155 is in `Redirect` and `processRedirect`, which the app never calls. Jelly's path is `dist/index.js:4 → node_modules/request/index.js:53 → node_modules/request/request.js:125`: the app only calls `request(url, cb)`. A rule on `Redirect(...)` would match nothing. The rule must match where the app enters the package. When the app calls the function directly (`_.template`), the entry call is that function, so one mechanism covers both.

## Approaches considered
- **A. Template only.** Cheap and testable, but fails on odd aliasing or ambiguous names.
- **B. LLM writes, code validates.** Flexible, but costs tokens on every run and varies.
- **C. Template first, LLM repairs on failure. (chosen by user)**

## Design

### 1. `ctpr check` adds `entryCalls`
Jelly gives every call stack from the app to the vulnerable function. `summarize()` in `check.py` keeps only the shortest path. It also outputs, for each reachable result, `entryCalls`: a de-duplicated list of the first hop of every stack, where that hop is in app code (not under `node_modules`):

```json
"entryCalls": [{"file": "dist/index.js", "line": 4, "callee": "request"}]
```

- `file` and `line` come from the stack's first `sourceLocation`, relative to the app, as in `path`.
- `callee` is the text of the called expression at that location (`request`, `_.template`, `client.get`). It is read by parsing the file with tree-sitter (already a dependency). If no single call expression is at that location, `callee` is `null`.
- Empty when the result is not reachable, or when the evidence is dynamic only (no Jelly stack).
- Additive: `path`, `status`, `evidence` and every other field are unchanged.

### 2. New command `ctpr rule`
`ctpr rule APP --decisions decisions.json --reachability reachability.json [--entry dist] [--rules-out rules]`. Same JSON-in, JSON-out style as the other commands. New module `vf_extract/rule.py`.

1. Select groups with `action == "mitigate"`. Take the reachable CVEs in each group and their `entryCalls` from the reachability file. A group where no CVE has a usable entry call (empty, or every `callee` is `null`) gets status `failed`, reason `no entry call`.
2. **Template rule (attempt 1).** One pattern per distinct `callee`, anchored to the package: the callee must be the package's own import in that file (`require("pkg")`, `import pkg`, `import {fn}`, namespace forms), so a same-named local or unrelated call does not match.
3. **Checks**, run in order. All must pass:
   - `semgrep --validate` accepts the rule.
   - Jelly check: running the rule on the Jelly entry (`dist`) matches every `entryCalls` site (file and line). A missed site fails the rule.
   - Safe example: a file the tool generates. It has (a) a local function with the same name as an entry callee, with no import of the package, and (b) an import of the package with a call to a member that is not an entry callee. The rule gives zero matches on it.
4. **LLM repair (attempts 2 and 3).** On failure, send the CVE, the entry calls, the failing rule and the failed check to the LLM. It returns Semgrep YAML. Re-run the checks. Reuse the `VF_EXTRACT_LLM_COMMAND` / `VF_EXTRACT_LLM_MODEL` hook. At most 3 attempts in total, template included.
5. **Output.** One rule file per group in `--rules-out`, and a JSON array on stdout with `package`, `installedVersion`, `cves`, `rule` (path), `source` (`template` or `llm`), `attempts`, `checks` (`valid`, `jelly`, `safeExample`) and `status` (`validated` or `failed`, with `reason`). Exit 1 if any group failed.

## Limits (stated in the README section)
- The rule is only as good as Jelly's call graph. A call that Jelly misses (dynamic code) is not flagged. A call Jelly invents (false positive) is flagged.
- The rule flags a call that can reach the function, not the input that triggers the CVE.

## Calls I made (check these)
- The Jelly check runs on `dist`, not `src`: Jelly reports `dist/*.js`, and the eval apps emit no source maps (`tsconfig.json` has no `sourceMap`), so mapping back to TypeScript is not possible. Validation on `src` belongs to #19.
- With no entry call (dynamic-only evidence), the group fails with `no entry call`. It does not pass without a Jelly check. (Earlier draft said `not-available`; changed because the template has nothing to build from.)
- 3 attempts total, to match the #19 limit.
- One rule per package group, with one pattern per distinct entry callee.
- Semgrep is installed by `run.sh` like the other tools and added to `.github/workflows/tests.yml`. Wiring `ctpr rule` into `run.sh` and documenting `entryCalls` and `ctpr rule` in the README are part of the plan.

## Tests
- `ctpr check`: `entryCalls` on `lodash-reachable` (callee is the `template` call at its `dist` line) and `request-no-fix` (callee `request`, `dist/index.js` line 4); empty on `lodash-unreachable`. Existing tests still pass.
- Unit: template output for CJS, ESM, named, aliased and namespace imports. Safe-example generation. Check logic with a fake Semgrep result.
- Integration, on `eval/apps/request-no-fix` (needs Semgrep and Jelly, as the existing tests do): the rule validates, hits `dist/index.js:4`, and misses the safe example.
- LLM repair: a fake LLM command that returns a fixed rule; an LLM that returns bad YAML ends as `failed` after 3 attempts.

## Left to the builder
Exact Semgrep pattern syntax for each import form. Safe-example file layout. How to install Semgrep in `run.sh` (uv tool or pip). Where the shared LLM call helper lives (move `ask_llm` or import it). How to find the call expression at a Jelly location (line and column) in the tree.
