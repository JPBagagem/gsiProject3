# cTPR

cTPR is a research prototype for context-aware dependency remediation. The Python `check` command answers one question. Can a compiled Node.js app reach a dependency function identified in a Jelly vulnerability spec?

The current evaluation uses two local apps with lodash 4.17.20. The spec identifies `template` in `lodash.js`. One app calls `template` and the other calls only `chunk`. The command accepts other packages and functions through `--spec`. The lodash example is the only vulnerability currently covered by the repository's specs. The analysis uses no AI calls.

## How Jelly and cTPR work together

Both example apps import the same version of lodash. This is what each entry point calls:

| App | Call | Edge in Jelly's graph |
|---|---|---|
| `lodash-reachable` | `_.template("Hello!")` | `app top level → lodash.template` |
| `lodash-unreachable` | `_.chunk([1, 2, 3, 4], 2)` | `app top level → lodash.chunk` |

The spec identifies `lodash.template` as the vulnerable function. The first app has a direct path to it. The second app's graph also contains the `template` node, but there is no path to it from the app. A path can also go through other functions, for example `app top level → renderPage → lodash.template`.

1. **The spec identifies the target coordinates.** The native Jelly spec records the package version, source file, and function boundaries. Lines start at one and columns start at zero.
2. **Jelly builds the graph and checks reachability in one run.** It reads the compiled app in `dist/` and follows imports and requires into `node_modules`. Python reads the call stacks and summary counts from `--callstacks-json` and `--diagnostics-json`.
3. **cTPR reports Jelly's results.** The path lists the calls in the shortest stack as `file:line`. Python writes the JSON report and removes Jelly's temporary files.

The report's `levels` object counts entry packages, modules, functions, and call sites with findings. The `level` field gives the most specific level reached (`package`, `module`, or `function`) and is `null` when all counts are zero. Package or module findings alone do not establish function reachability.

| Result | Meaning |
|---|---|
| `reachable: true` | The graph contains a path from an app node to the target. |
| `reachable: false`, `vulnerableNodeFound: true` | The target is in the graph and the search found no path from the app. |
| `reachable: false`, `vulnerableNodeFound: false` | No graph node matched the target for an affected version. The CLI warns that the result is inconclusive. |

Dynamic property names, `eval`, and computed `require` arguments can hide calls from static analysis. A path describes possible calls in the graph.

## Planned automatic function identification

Today the vulnerable function coordinates come from the spec. The planned workflow starts with a package advisory, such as one returned by `npm audit`. If the advisory explicitly names a function, cTPR can use that evidence. If it links to a fix in the upstream Git repository, cTPR can inspect the patch for candidate functions and record the commit behind each candidate.

A patch can touch helpers, tests, and unrelated code, so a changed function alone is insufficient evidence. When the available evidence cannot identify a target, the result should say that function-level reachability could not be assessed. The current Python check uses the hand-written native Jelly spec.

## Run the current prototype

Use Node.js 22.12 or newer in the 22 series, Python 3.13 or newer, and uv. Run from the repository root.

```sh
npm ci
npm ci --prefix eval/apps/lodash-reachable
npm run build --prefix eval/apps/lodash-reachable

uv run --project vf-extract python -m vf_extract.check \
  eval/apps/lodash-reachable \
  --spec eval/specs/jelly/lodash-template-4.17.20.json
```

The app should report `dist/index.js:2` and one match at each of the four levels. The report is written to `eval/results/lodash-reachable/report.json`. Use `--out <dir>` to choose a different report directory.

To run the integration test, install and build `eval/apps/lodash-unreachable` with the same npm commands, then run:

```sh
uv run --project vf-extract python -m unittest discover -s vf-extract/tests
```

## Run the audit extractor

The experimental extractor runs `npm audit`, looks up the first patched version for each advisory, and compares the two package tarballs to identify candidate functions. It uses Git to compare files and Tree-sitter to locate JavaScript functions. Run from the repository root with Git and npm installed:

```sh
uv sync --locked --project vf-extract
uv run --locked --project vf-extract python -m vf_extract.audit \
  eval/apps/lodash-reachable \
  --out vf-extract/specs/auto
```

The extractor requires access to the npm registry and GitHub Advisory Database. The JSON files under `vf-extract/specs/auto/` list candidate functions inferred from package diffs, with low confidence.

## Repository structure

```text
.
├── vf-extract/
│   ├── src/vf_extract/check.py  Runs Jelly and writes the reachability report
│   ├── src/vf_extract/audit.py  Experimental extraction from package diffs
│   ├── specs/auto/             Saved advisory extraction results
│   └── tests/test_check.py     Covers reachable, unreachable, and inconclusive cases
├── eval/
│   ├── apps/
│   │   ├── lodash-reachable/   Does call the vulnerable function
│   │   └── lodash-unreachable/ Does not call the vulnerable function
│   ├── specs/jelly/           Native Jelly spec for lodash 4.17.20
│   └── results/               Generated reports, ignored by Git
├── package.json
├── package-lock.json
└── README.md
```
