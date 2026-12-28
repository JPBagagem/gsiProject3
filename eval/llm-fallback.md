# The LLM fallback with a real model

`vf-extract` asks a model for the vulnerable function when a CVE has no patch link. This evaluation runs that fallback with a real model on 33 CVEs whose changed functions are already known from the fix.

**Result:** the model read the descriptions well, but the fallback seldom leads to a decision. 87 of 99 answers were right, and only 40 of 99 named a function that the fix changes. With these answers, `ctpr check` is `inconclusive` for 41 of 45 findings.

## Method

- **Model:** `claude-haiku-5-5`, through Claude Code 2.1.353.
- **Command:** it runs without tools, settings, hooks or project files, so the model only sees the prompt of `vf-extract`.

  ```sh
  export VF_EXTRACT_LLM_COMMAND="claude -p --model claude-haiku-5-5 --safe-mode --tools '' --no-session-persistence --system-prompt 'Follow the instructions in the message.'"
  ```

- **CVEs:** all those in `eval/functions.json` with at least one function from the commit diff. The model gets the real Trivy description, without the patch links. Each CVE was asked three times, because answers can vary.
- **Grades:** each answer is compared with the functions that the description names as vulnerable. Claude Code assigned these labels by reading the descriptions, before the 99 answers but after a trial on five of the CVEs. **Nobody has reviewed them yet.** The model is from the same vendor, so it may share the same mistakes.
- The descriptions, labels and raw answers are in `eval/llm-fallback.json`.

## Answers

| Grade | Meaning | Answers |
| --- | --- | --- |
| Correct | Every returned function is named as vulnerable. Some can be missing | 51 |
| Empty, correct | No function returned, and the description names none | 36 |
| Empty, missed | No function returned, but the description names one | 6 |
| Partly wrong | Right and wrong functions together | 3 |
| Wrong | Only wrong functions | 3 |
| Unreadable | Not a JSON array of names | 0 |

- **Wrong:** for CVE-2026-12590 the model returned `bytes.parse`, a function of another package that the description mentions. For CVE-2026-4800 it added `assignInWith`, which the vulnerable function calls.
- **Missed:** `utils.combine` in CVE-2025-15284, and `sign` and `verify` in some runs for two `jsonwebtoken` CVEs.

| CVE | Package | Named in the description | Answers | Grades | In the fix |
| --- | --- | --- | --- | --- | --- |
| CVE-2020-28500 | lodash | toNumber, trim, trimEnd | toNumber, trim, trimEnd | 3 correct | 3/3 |
| CVE-2020-7598 | minimist | none | none | 3 empty, correct | 0/3 |
| CVE-2021-23337 | lodash | template | template | 3 correct | 3/3 |
| CVE-2021-44906 | minimist | setKey | setKey | 3 correct | 3/3 |
| CVE-2022-23539 | jsonwebtoken | sign, verify | none / sign, verify | 2 empty, missed, 1 correct | 0/3 |
| CVE-2022-23540 | jsonwebtoken | verify | verify | 3 correct | 0/3 |
| CVE-2022-23541 | jsonwebtoken | verify | verify / none | 2 correct, 1 empty, missed | 0/3 |
| CVE-2023-26136 | tough-cookie | none | none | 3 empty, correct | 0/3 |
| CVE-2023-28155 | request | none | none | 3 empty, correct | 0/3 |
| CVE-2024-29041 | express | location, redirect | location, redirect | 3 correct | 3/3 |
| CVE-2024-43796 | express | redirect | redirect | 3 correct | 3/3 |
| CVE-2024-43799 | send | redirect | redirect | 3 correct | 3/3 |
| CVE-2024-43800 | serve-static | redirect | redirect | 3 correct | 3/3 |
| CVE-2024-45296 | path-to-regexp | none | none | 3 empty, correct | 0/3 |
| CVE-2024-45590 | body-parser | none | none | 3 empty, correct | 0/3 |
| CVE-2024-47764 | cookie | none | none | 3 empty, correct | 0/3 |
| CVE-2024-52798 | path-to-regexp | none | none | 3 empty, correct | 0/3 |
| CVE-2025-13465 | lodash | unset, omit | unset, omit | 3 correct | 0/3 |
| CVE-2025-15284 | qs | combine | none | 3 empty, missed | 0/3 |
| CVE-2025-7339 | on-headers | none | none | 3 empty, correct | 0/3 |
| CVE-2026-110816 | qs | stringify, encode | stringify, encode | 3 correct | 3/3 |
| CVE-2026-111181 | body-parser | none | none | 3 empty, correct | 0/3 |
| CVE-2026-12590 | body-parser | none | parse | 3 wrong | 0/3 |
| CVE-2026-15603 | morgan | none | none | 3 empty, correct | 0/3 |
| CVE-2026-2391 | qs | parseArrayValue | parseArrayValue | 3 correct | 0/3 |
| CVE-2026-4800 | lodash | template | template, assignInWith | 3 partly wrong | 3/3 |
| CVE-2026-67213 | nanoid | customAlphabet, customRandom | customAlphabet, customRandom | 3 correct | 3/3 |
| CVE-2026-67214 | nanoid | customAlphabet, nanoid | customAlphabet, nanoid | 3 correct | 3/3 |
| CVE-2026-73086 | nanoid | nanoid, fillPool | nanoid, fillPool / nanoid | 3 correct | 1/3 |
| CVE-2026-82417 | qs | isBuffer, stringify | isBuffer | 3 correct | 3/3 |
| CVE-2026-87776 | compression | none | none | 3 empty, correct | 0/3 |
| CVE-2026-87859 | morgan | escapeLogField | escapeLogField | 3 correct | 3/3 |
| CVE-2026-90711 | proxy-addr | none | none | 3 empty, correct | 0/3 |

`In the fix` counts the answers with at least one function that the fix changes.

## What the real model exposed

The earlier test used a fake model that always printed `["template"]`. Two problems appeared with real answers, and both are fixed in `vf-extract`:

- 6 of the 99 answers were inside a Markdown code block, which made the extraction fail.
- 24 had names such as `_.template` or `res.location()`. `ctpr check` looks for the declared name, so they could never match. The prefix and parentheses are now removed. This also turns `bytes.parse` into `parse`, which could match an unrelated function of the package.

## Why a right answer is often not enough

- **The description names no function.** This is the case for 13 of the 33 CVEs.
- **The public name is not the changed function.** The description of CVE-2025-13465 names `_.unset` and `_.omit`, but the fix changes `baseUnset`.
- **There is no file.** A name alone must be unique in the whole package. `template` exists several times in lodash, so the result is `inconclusive`.

`ctpr check` was run on the 45 findings of these CVEs, with the functions from the commit diff and then with the first answer of the model:

| Status with the commit diff | Findings | Status with the model |
| --- | --- | --- |
| `reachable` | 17 | 17 `inconclusive` |
| `unreachable` | 10 | 3 `unreachable`, 7 `inconclusive` |
| `inconclusive` | 18 | 1 `unreachable`, 17 `inconclusive` |

`inconclusive` is the safe outcome, because such a CVE is never deferred automatically. The four `unreachable` results are not safe: three of them are wrong. [The precision evaluation](precision.md) lists the ones for `send` and `serve-static`, which are also wrong with the commit diff. The third is CVE-2024-29041 in `express`, which is `inconclusive` with the commit diff, because the fix also changes code outside any function. The answer of the model cannot show that. The missing paths are an error in the call graph, not in the answer of the model.

## Limits

- One model and one prompt were tested. Other models can answer differently.
- All these CVEs have a patch link, so the fallback would not run for them in the pipeline. Descriptions of CVEs without a link may be less precise.
- The model may know these public CVEs from its training data, so the results can be too good.

## Run it again

```sh
uv run --locked --project vf-extract python eval/llm_fallback.py
```

This grades the saved answers without calling a model. To test another model, set `VF_EXTRACT_LLM_COMMAND` and add `--ask`. It sends 99 prompts, replaces the saved answers, and records the command and date.
