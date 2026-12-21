# Agent A: Semgrep Rule Generation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add `ctpr rule`, which writes one validated Semgrep rule per `mitigate` group, matching the app calls that Jelly says reach the vulnerable function.

**Architecture:** `ctpr check` gains an `entryCalls` field (app call sites that start Jelly's call stacks, with the called expression). `ctpr rule` builds a package-anchored template rule from those callees, validates it (Semgrep syntax, hits every entry call on `dist`, misses a generated safe example), and on failure asks the LLM to repair it, 3 attempts in total.

**Tech Stack:** Python 3.13 (`unittest`, `uv`), tree-sitter-javascript (already a dependency), Jelly 0.13.0, Semgrep (new, CLI only, not a Python dependency).

**Spec:** `docs/superpowers/specs/2026-12-21-agent-a-semgrep-rule-design.md`

## Global Constraints

- At most 3 attempts per group, template included.
- Existing fields of `ctpr check`, `ctpr compat` and `ctpr decide` output do not change. Only `entryCalls` is added.
- The Jelly check runs on the Jelly entry (`dist` by default), not `src`.
- Plain call match only: no taint tracking, no argument conditions.
- No new Python dependencies. Rule files are written as text (JSON is valid YAML, so the template needs no YAML library).
- Run Semgrep with `--metrics=off`.
- LLM access uses `VF_EXTRACT_LLM_COMMAND` and `VF_EXTRACT_LLM_MODEL`, as `vf_extract.extract.ask_llm` does.
- Tests run with `npm test` from the repo root (`unittest discover -s vf-extract/tests`). Tests that need Semgrep skip when `semgrep` is not on `PATH`. CI installs it.

## Review Focus

- A group whose entry calls are all `callee: null` (no call expression at the Jelly location): status `failed`, reason `no entry call`, no rule file, no LLM call. Test in Task 5.
- A group where Jelly's only entry hop is inside `node_modules` (no app call site): `entryCalls` is empty and the group fails with `no entry call`. Test in Task 1.
- Scoped package names (`@scope/pkg`) in import patterns and in rule file names: no path separators in the file name, patterns still match `require("@scope/pkg")`. Test in Tasks 2 and 5.
- The LLM wraps its YAML in a Markdown code block, or returns text that is not a rule: the fence is stripped, bad text counts as a failed attempt, never a traceback. Test in Task 4.
- `semgrep` missing from `PATH`: `ctpr rule` prints one clear line to stderr and exits 1, with no traceback. Test in Task 3.

---

### Task 1: `entryCalls` in `ctpr check`

**Files:**
- Create: `vf-extract/src/vf_extract/calls.py`
- Modify: `vf-extract/src/vf_extract/check.py` (`summarize`, and the branches of `check_findings` that set `"path": []`)
- Test: `vf-extract/tests/test_calls.py`, `vf-extract/tests/test_check.py`

**Interfaces:**
- Produces: `callee_at(source: bytes, line: int, column: int) -> str | None`, in `calls.py`. Returns the source text of the callee of the innermost `call_expression` or `new_expression` that contains the 1-based `line` and `column`, or `None` if there is none.
- Produces: every result of `check_findings` has `"entryCalls": list[{"file": str, "line": int, "callee": str | None}]`. `file` is relative to the app, as in `path`. Entries are unique by `(file, line, callee)` and sorted. Empty when there is no Jelly stack, and in the branches that set `"path": []`.
- Produces: `summarize(...)` returns the same `entryCalls` key.

- [ ] **Step 1: Look at what Jelly reports.** Run `ctpr check` on `eval/apps/lodash-reachable` and `eval/apps/request-no-fix` (see README Phase 2) with a temporary `print` of `stack[0]["sourceLocation"]` in `summarize`. Record the `start.line`, `start.column` and `end` values and whether they point at the call expression or at the callee. Expected: `dist/index.js` line 2 for lodash, line 4 for `request`. Remove the `print`. If the location is the callee and not the call, `callee_at` must accept a position inside the callee. The tests below fix the behavior: a position anywhere inside the call or its callee returns the callee text.

- [ ] **Step 2: Write the failing tests** in `test_calls.py`: `test_member_call` (`b'_.template("Hello!");'`, position at the start of the line → `"_.template"`), `test_bare_call` (`b'request(url, cb);'` → `"request"`), `test_nested_call_returns_innermost` (position inside `a(b(c))` at `b` → `"b"`), `test_new_expression` (`new Foo()` → `"Foo"`), `test_no_call_returns_none` (`const x = 1;` → `None`). In `test_check.py` add `test_entry_calls`: for `lodash-reachable` the result has `entryCalls == [{"file": "dist/index.js", "line": 2, "callee": "_.template"}]`, for `lodash-unreachable` it is `[]`, and for a hand-built stack whose first hop is under `node_modules` it is `[]`.

- [ ] **Step 3: Run `uv run --locked --project vf-extract python -m unittest vf-extract.tests.test_calls`** from the repo root (or `npm test`). Expected: FAIL, `calls` module and `entryCalls` missing.

- [ ] **Step 4: Implement `callee_at`** in `calls.py` with the tree-sitter parser from `changed_fns.py` (reuse `JS`, or import `Parser`/`language` the same way). Walk to the innermost matching node; return `node.child_by_field_name("function")` (or `"constructor"` for `new_expression`) text. Columns follow whatever Step 1 found, converted to a tree-sitter point.

- [ ] **Step 5: Implement `entryCalls` in `summarize`.** For each stack, take the first call. Skip it if its relative path starts with `node_modules` or contains `/node_modules/`. Read the file from `app / relative` and call `callee_at` (an unreadable file gives `None`). Add the key to the dict that `summarize` returns, and to the `"path": []` branches of `check_findings` as `"entryCalls": []`.

- [ ] **Step 6: Run `npm test`.** Expected: all tests pass, including the existing `test_check.py` tests (they do not look at the new key).

- [ ] **Step 7: Commit** `git add vf-extract/src/vf_extract/calls.py vf-extract/src/vf_extract/check.py vf-extract/tests/test_calls.py vf-extract/tests/test_check.py && git commit -m "add entryCalls to ctpr check"`

---

### Task 2: Template rule and safe example

**Files:**
- Create: `vf-extract/src/vf_extract/rule.py`
- Test: `vf-extract/tests/test_rule.py`

**Interfaces:**
- Produces: `build_template(package: str, callees: list[str]) -> str`. Returns Semgrep rule text for one rule with id `ctpr-entry-<package sanitized>`, `languages: [javascript, typescript]`, severity `WARNING`, and one pattern per callee. A callee is a bare name (`request`) or a member call (`_.template`, `client.get`). The binding (`request`, `_`) must come from the package's import in the same file: `import x from "pkg"`, `import * as x from "pkg"`, `import {m} from "pkg"` (for a bare callee `m`), and `const x = require("pkg")`. A local function or an import from another package with the same name must not match.
- Produces: `safe_example(package: str, callees: list[str]) -> str`. Returns JavaScript source with (a) a local function with the same name as each bare entry callee, and a local object with the same name as each member callee's object, with no import of the package, called as the entry callee is; (b) an import of the package that calls a member named `ctprSafeMember` (not an entry callee).

- [ ] **Step 1: Write failing tests** in `test_rule.py`, in a class `TemplateTest` that is skipped unless `shutil.which("semgrep")`. Helper `matches(rule_text, source, suffix=".js") -> list[int]` writes both to a temp dir and returns matched line numbers from `semgrep --config <rule> --json --metrics=off --quiet <dir>`. Tests: `test_default_import_bare_call` (`import request from "request"; request(u, cb);` matches line 2), `test_require_member_call` (`const _ = require("lodash"); _.template("x");` with callee `_.template` matches), `test_named_import` (`import {template} from "lodash"; template("x");` with callee `template`), `test_namespace_import`, `test_scoped_package` (`@scope/pkg`), `test_ignores_local_function` (a local `function request(){}; request()` without import: no match), `test_ignores_other_package` (`import request from "other"`: no match), `test_safe_example_has_no_match` (`safe_example(...)` for each case above: no match).

- [ ] **Step 2: Run `npm test`** with Semgrep installed. Expected: FAIL, `build_template` missing.

- [ ] **Step 3: Implement `build_template` and `safe_example`** in `rule.py`. Build the rule as a dict and write it with `json.dumps(..., indent=2)`. Use Semgrep `patterns` with `pattern-inside` for the import/require line, per import form, grouped with `pattern-either`. The exact pattern syntax per import form is yours to choose, as long as the Step 1 tests pass.

- [ ] **Step 4: Run `npm test`.** Expected: PASS.

- [ ] **Step 5: Commit** `git add vf-extract/src/vf_extract/rule.py vf-extract/tests/test_rule.py && git commit -m "add Semgrep template rule and safe example"`

---

### Task 3: Rule checks

**Files:**
- Modify: `vf-extract/src/vf_extract/rule.py`
- Test: `vf-extract/tests/test_rule.py`

**Interfaces:**
- Consumes: `build_template`, `safe_example` from Task 2.
- Produces: `class SemgrepError(Exception)`.
- Produces: `semgrep_matches(rule: Path, target: Path) -> list[tuple[str, int]]`: runs `semgrep --config <rule> --json --metrics=off --quiet <target>`, returns `(path relative to target, line)` for each match. Raises `SemgrepError` with Semgrep's error text when the rule is invalid or Semgrep fails, and with `"Install semgrep to run ctpr rule"` when `semgrep` is not on `PATH`.
- Produces: `check_rule(rule_text: str, app: Path, entry: Path, entry_calls: list[dict], package: str, callees: list[str]) -> dict` returning `{"valid": bool, "jelly": "passed" | "failed", "safeExample": "passed" | "failed", "reason": str | None}`. Order: `valid` (a `SemgrepError` from the scan of `app / entry` makes `valid` false, with the error as `reason`; the other two are then `"failed"`), then `jelly` (every `entry_calls` item with a non-null callee is a match in `app / entry`, compared as `(file, line)` with `file` relative to `app`), then `safeExample` (zero matches on a temp directory holding `safe_example(...)` as `safe.js`). `reason` names the first failed check, listing the missed sites or the matched safe lines.

- [ ] **Step 1: Write failing tests**: `test_valid_rule_passes_all_checks` (template rule for `eval/apps/lodash-reachable`, `entry_calls` from Task 1's expected value, `entry` `dist`: all passed), `test_missed_entry_call_fails_jelly` (an entry call at a line the rule does not match: `jelly == "failed"`, `reason` names `dist/index.js:<line>`), `test_rule_matching_safe_example_fails` (a rule with a pattern `$X(...)` that matches everything: `safeExample == "failed"`), `test_invalid_rule_fails_valid` (text `"rules: [not a rule"`: `valid is False`), `test_missing_semgrep_raises` (patch `subprocess.run` to raise `FileNotFoundError`: `SemgrepError` with the install message). Skip the first four without Semgrep. Build `lodash-reachable` first as in README (`npm ci --ignore-scripts --prefix`, `npm run build --prefix`).

- [ ] **Step 2: Run `npm test`.** Expected: FAIL, `check_rule` missing.

- [ ] **Step 3: Implement `semgrep_matches` and `check_rule`.** Use `subprocess.run` with a timeout of 120 s. A non-zero Semgrep exit that is not "findings found" raises `SemgrepError` (Semgrep prints errors in the JSON `errors` list and to stderr).

- [ ] **Step 4: Run `npm test`.** Expected: PASS.

- [ ] **Step 5: Commit** `git add vf-extract/src/vf_extract/rule.py vf-extract/tests/test_rule.py && git commit -m "validate Semgrep rules against Jelly and a safe example"`

---

### Task 4: LLM repair loop

**Files:**
- Create: `vf-extract/src/vf_extract/llm.py`
- Modify: `vf-extract/src/vf_extract/extract.py` (`ask_llm` calls the shared helper), `vf-extract/src/vf_extract/rule.py`
- Test: `vf-extract/tests/test_rule.py`; existing `test_phase1.py` must still pass

**Interfaces:**
- Produces: `run_llm(prompt: str) -> str` in `llm.py`: the command-building and `subprocess.run` part of today's `ask_llm` (`VF_EXTRACT_LLM_COMMAND`, `VF_EXTRACT_LLM_MODEL`, `-m`, 120 s timeout). Raises `ValueError("set VF_EXTRACT_LLM_COMMAND ...")` when no command is set. `extract.ask_llm` builds its prompt as before and calls `run_llm`; its behavior and error messages do not change.
- Produces: `make_rule(package: str, cve_ids: list[str], callees: list[str], app: Path, entry: Path, entry_calls: list[dict], ask=run_llm) -> dict` in `rule.py`, returning `{"rule": str, "source": "template" | "llm", "attempts": int, "checks": dict, "status": "validated" | "failed", "reason": str | None}`. Attempt 1 is `build_template`. If `check_rule` does not pass all three, attempts 2 and 3 call `ask(prompt)` with a prompt that has the CVE ids, the package, the entry calls, the previous rule and the failed check's `reason`, and says to treat them as data and return only Semgrep rule YAML. The answer is stripped of a Markdown fence (as `parse_names` does) and checked. If `ask` raises (`ValueError`, `OSError`, `subprocess.CalledProcessError`, `subprocess.TimeoutExpired`), the attempt fails with that message and the loop continues. After 3 attempts, `status` is `failed` and `rule` is the last attempt.

- [ ] **Step 1: Write failing tests** with a fake `ask` and a fake `check_rule` (patch `vf_extract.rule.check_rule`) so no Semgrep is needed: `test_template_passes_first_try` (`attempts == 1`, `source == "template"`, `ask` never called), `test_llm_repairs_on_second_attempt` (`attempts == 2`, `source == "llm"`, the prompt contains the failed `reason`), `test_fenced_answer_is_unwrapped` (answer ```` ```yaml\n<rule>\n``` ```` reaches `check_rule` without the fence), `test_three_failures_end_failed` (`attempts == 3`, `status == "failed"`), `test_ask_error_counts_as_failed_attempt` (fake `ask` raises `ValueError`: loop still ends after 3 attempts, no exception).

- [ ] **Step 2: Run `npm test`.** Expected: FAIL, `make_rule` and `llm` missing.

- [ ] **Step 3: Implement `llm.py`, refactor `ask_llm`, implement `make_rule`.**

- [ ] **Step 4: Run `npm test`.** Expected: PASS, including `test_phase1.py` LLM tests.

- [ ] **Step 5: Commit** `git add vf-extract/src/vf_extract/llm.py vf-extract/src/vf_extract/extract.py vf-extract/src/vf_extract/rule.py vf-extract/tests/test_rule.py && git commit -m "repair failed Semgrep rules with the LLM"`

---

### Task 5: `ctpr rule` command

**Files:**
- Modify: `vf-extract/src/vf_extract/rule.py`, `vf-extract/src/vf_extract/check.py` (`cli`)
- Test: `vf-extract/tests/test_rule.py`

**Interfaces:**
- Consumes: `make_rule` from Task 4; the decision, reachability and compat shapes in `decide.py`.
- Produces: `rule_groups(decisions: list[dict], reachability: list[dict]) -> list[dict]`: for each decision with `action == "mitigate"`, `{"package", "installedVersion", "cves": [ids whose reachability status is "reachable"], "callees": sorted unique non-null callees over those CVEs' entryCalls, "entryCalls": merged list}`. A reachability row is matched by `(id, package, installedVersion)`.
- Produces: `rule_command(app: Path, decisions: list, reachability: list, entry: Path, rules_out: Path) -> tuple[list[dict], bool]`: for each group, if `callees` is empty, the result is `status: "failed"`, `reason: "no entry call"`, no rule file, no LLM call; otherwise `make_rule`, then write the rule to `rules_out / f"{package}-{installedVersion}.yml"` with every character outside `[A-Za-z0-9._-]` replaced by `_` (create `rules_out`). Each result has `package`, `installedVersion`, `cves`, `rule` (file path or `null`), `source`, `attempts`, `checks`, `status`, `reason`. The bool is true when every group is `validated`.
- CLI: `ctpr rule APP --decisions FILE --reachability FILE [--entry PATH, default dist] [--rules-out DIR, default rules]`. Prints the result array as JSON. Returns 1 if any group failed, and on the usual error types (message to stderr, as the other commands do), else 0.

- [ ] **Step 1: Write failing tests**: `test_groups_only_mitigate_and_reachable_cves`, `test_no_entry_call_fails_without_llm` (every callee `None`: failed, reason `no entry call`, fake `ask` not called, no file written), `test_scoped_package_file_name` (package `@scope/pkg`, version `1.0.0`: the rule file is `<rules_out>/_scope_pkg-1.0.0.yml`, with no `/` in its name), `test_cli_exit_code_and_output` (run `cli` through `sys.argv` patched, with a patched `make_rule`; exit 1 when one group failed, JSON array on stdout).

- [ ] **Step 2: Run `npm test`.** Expected: FAIL.

- [ ] **Step 3: Implement `rule_groups`, `rule_command` and the `rule` subparser** in `cli`. `rule.py` must not import `check.py` at module level if that creates a cycle (`check.py` imports `rule`).

- [ ] **Step 4: Run `npm test`.** Expected: PASS.

- [ ] **Step 5: Commit** `git add vf-extract/src/vf_extract/rule.py vf-extract/src/vf_extract/check.py vf-extract/tests/test_rule.py && git commit -m "add ctpr rule command"`

---

### Task 6: End-to-end on `request-no-fix`

**Files:**
- Test: `vf-extract/tests/test_rule.py`

**Interfaces:**
- Consumes: `check_findings`, `make_rule`; fixtures `eval/functions.json` (key `request-no-fix`) and the built app `eval/apps/request-no-fix`.

- [ ] **Step 1: Write `test_request_no_fix_end_to_end`** (skip without Semgrep; needs `request-no-fix` installed and built as in README): run `check_findings` on the app with the `request-no-fix` entries of `eval/functions.json`. Take the `CVE-2023-28155` result. Assert `entryCalls == [{"file": "dist/index.js", "line": 4, "callee": "request"}]`. Call `make_rule` for package `request` with that call and a fake `ask` that raises if called. Assert `status == "validated"`, `source == "template"`, `attempts == 1`, all three checks passed.

- [ ] **Step 2: Run the test.** Expected: PASS. If it fails on the `entryCalls` value, return to Task 1, Step 1 (the Jelly location format).

- [ ] **Step 3: Commit** `git add vf-extract/tests/test_rule.py && git commit -m "test Agent A end to end on request-no-fix"`

---

### Task 7: `run.sh`, CI and README

**Files:**
- Modify: `run.sh`, `.github/workflows/tests.yml`, `README.md`

- [ ] **Step 1: CI.** Add a step before "Run tests" that installs Semgrep with `uv tool install semgrep==<current release>` (pin the version, record it in the README). Add `npm test` coverage of the new tests by this step; no workflow change beyond the install.

- [ ] **Step 2: `run.sh`.** Install Semgrep in `install_tool` as `uv tool install` with `UV_TOOL_BIN_DIR="$tools_dir/bin"` (same pinned version), and check it with `check_tool semgrep` only when some decision has `action == "mitigate"`. After `ctpr decide`, if there is such a decision, run `ctpr rule "$checkout" --decisions "$decisions_out" --reachability "$reachability_out" --entry "$entry" --rules-out "$rules_out"` and write its JSON to `--rules-result-out` (default `rules.json`). Add both flags to `usage`, validate them like the other output paths, and exit 1 if `ctpr rule` fails.

- [ ] **Step 3: Verify.** Run `./run.sh --checkout eval/apps/request-no-fix --help` (usage lists the flags), then the full script on the built `request-no-fix` app. Expected: `rules/request-2.88.2.yml` and `rules.json` with `"status": "validated"`; the script exits 0 for that part (it may exit 1 for unrelated extraction rate limits, as the README says).

- [ ] **Step 4: README.** Add: the `entryCalls` field to the Phase 2 result projection and its meaning; a "Generate a rule for a mitigation" section with the `ctpr rule` command, an example result, the three checks, the 3-attempt LLM repair and the limits from the spec; `rules.json` and `rules/` to the `run.sh` output list and flags; update the `Agent A` and `Semgrep` rows in Components. Leave the "Rule selection for paths that do not run Agent A is TBD" sentence as it is.

- [ ] **Step 5: Commit** `git add run.sh .github/workflows/tests.yml README.md && git commit -m "wire ctpr rule into run.sh, CI and docs"`
