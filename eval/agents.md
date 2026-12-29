# Agents B and C with a real model

These runs show that both agents can work on one case each. They do not give a success rate.

**App:** `paper_test`, a React front end in its own repository. Some vulnerable packages were added to it on purpose.
**Model:** `claude-haiku-5-5`, through Claude Code, with the tools `Read`, `Edit`, `Write`, `Glob` and `Grep`.

| Agent | Case | Runs | Validation passed at the first attempt |
| --- | --- | --- | --- |
| B, `migrate` | `dot-object` 1.9.0 to 2.1.3, CVE-2019-10793 | 3, all local | 3 |
| C, `mitigate` | `merge-deep2` 3.0.6, no fix, CVE-2021-23700 | 7: 3 in GitHub Actions, 4 local | 7 |

- **CI runs:** 51108812280, 51114083736 and 51115522507 of `JPBagagem/paper_test`, on 2026-12-22, with an earlier version of the pipeline that still had Agent A. The first one opened pull request 2. They had no `migrate` or `defer` case.
- **Local runs:** on 2026-12-28, without `--publish`. The first had no `migrate` case. The second ended with exit code 1, because the GitHub rate limit stopped the extraction of six CVEs of another package. Its agents and its validation passed. The last one also had the `node-forge` and `@xmldom/xmldom` cases, and used `--dynamic`.

## Decisions of the last local run

| Action | Groups |
| --- | --- |
| `upgrade` | 10 |
| `migrate` | 1 (`dot-object`) |
| `mitigate` | 1 (`merge-deep2`) |
| `defer` | 1 (`deeps` 1.4.5, CVE-2020-7716: no fix, and the app only calls `get`, not the vulnerable `set`) |
| `manual-review` | 1 (`lodash.set`) |

## Changes to the source

These are from the third local run. In the last run, Agent B made the same change, and Agent C wrote a similar function.

Agent B kept the output of version 1, which writes `tags.0` where version 2 writes `tags[0]`:

```diff
--- a/src/utils/courseSummary.js
+++ b/src/utils/courseSummary.js
@@ -1,6 +1,7 @@
 import Dot from 'dot-object';
 
-const dot = new Dot('.');
+// dot-object 2.x writes array indexes as "tags[0]" by default; useBrackets=false keeps the 1.x "tags.0" form.
+const dot = new Dot('.', false, true, false);
 
 // One "field: value" line for each field that has a value, such as "tags.0: new". The table already shows the hidden ones.
 export const courseSummary = (course, hidden = ['id', 'name', 'code', 'department.name']) => {
```

Agent C replaced the package with its own function:

```diff
--- a/src/utils/courseDefaults.js
+++ b/src/utils/courseDefaults.js
@@ -1,6 +1,24 @@
-import mergeDeep from 'merge-deep2';
-
 const DEFAULTS = { code: '', name: '', department: { name: '' } };
 
+const isPlainObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
+
+// Deep-merges `override` onto a copy of `base`, returning a new object. Plain objects merge
+// key by key; any other value is copied over. Prototype-pollution keys are skipped.
+const mergeDefaults = (base, override) => {
+  const result = structuredClone(base);
+  if (!isPlainObject(override)) return result;
+
+  for (const key of Object.keys(override)) {
+    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
+    const value = override[key];
+    if (isPlainObject(result[key]) && isPlainObject(value)) {
+      result[key] = mergeDefaults(result[key], value);
+    } else {
+      result[key] = structuredClone(value);
+    }
+  }
+  return result;
+};
+
 // The CSV takes its columns from the first course, so every course needs the same fields.
-export const withDefaults = (course) => mergeDeep(DEFAULTS, course);
+export const withDefaults = (course) => mergeDefaults(DEFAULTS, course);
```

Neither agent changed the tests.

## Run it again

`JPBagagem/paper_test` is a private repository, so this needs access to it. It also needs Claude Code, logged in. Run from this repository's root, with a copy of the app next to it that you can discard, because the pipeline and the agents change it:

```sh
npm ci --ignore-scripts --prefix ../paper_test
npm run build --prefix ../paper_test
export GH_TOKEN=$(gh auth token)
./run.sh --checkout ../paper_test --entry src/App.jsx --dynamic --apply-upgrades \
  --agent-command "claude -p --model claude-haiku-5-5 --safe-mode --no-session-persistence --permission-mode acceptEdits --tools Read,Edit,Write,Glob,Grep"
```

`decisions.json` has the action for each group, `migrations.json` and `mitigations.json` have the agent results, and `validation/validation.json` has the validation. Without `--publish`, it opens no PR or Issue. The model's answers vary, so a new run can give other changes.

## Limits

- These runs used the extraction from before [issue #84](https://github.com/STojal/gsiProject3/issues/84), so a new run can give other statuses and actions.
- The `migrate` and `defer` cases were added after trying other packages, and chosen because the pipeline can handle them. With `lodash`, Jelly ran out of memory at a 2 GB heap. With `underscore`, the vulnerable function was not matched, because each file has two functions named `template`.
- Repeated runs of one case are not independent.
- Passing validation is not proof that the change is right. No person has reviewed the changes independently.
