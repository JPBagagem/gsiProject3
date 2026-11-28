# cTPR

cTPR is a research prototype for context-aware dependency remediation. The current `ctpr check` command answers one question. Can a compiled Node.js app reach a dependency function named in a hand-written vulnerability spec?

The current evaluation uses two local apps with lodash 4.17.20. The spec identifies `template` in `lodash.js`. One app calls `template` and the other calls only `chunk`. The command accepts other packages and functions through `--spec`. The lodash example is the only vulnerability currently covered by the repository's specs. The analysis uses no AI calls.

## How Jelly and cTPR work together

Both example apps import the same version of lodash. This is what each entry point calls:

| App | Call | Edge in Jelly's graph |
|---|---|---|
| `lodash-reachable` | `_.template("Hello!")` | `app top level → lodash.template` |
| `lodash-unreachable` | `_.chunk([1, 2, 3, 4], 2)` | `app top level → lodash.chunk` |

The spec identifies `lodash.template` as the vulnerable function. The first app has a direct path to it. The second app's graph also contains the `template` node, but there is no path to it from the app. A path can also go through other functions, for example `app top level → renderPage → lodash.template`.

1. **cTPR converts the hand-written spec to Jelly coordinates.** It checks the installed package version against `vulnerableRange` and uses TypeScript to find the named function in the installed source. It writes the package-relative filename and the function's start and end positions to a temporary `vulns.json`. Lines start at one and columns start at zero.
2. **Jelly builds the graph and checks reachability in one run.** It reads the compiled app in `dist/` and follows imports and requires into `node_modules`. A node represents a function or module top level. An edge represents a possible call or module load. The run writes the graph (`-j`), checks the converted vulnerability spec (`-v`), and exports call stacks and summary counts (`--callstacks-json` and `--diagnostics-json`).
3. **cTPR reports Jelly's results.** The path uses `file:line` entries for the calls in Jelly's stack and includes the target declaration when it can identify it uniquely in the graph. The tests cross-check both lodash results with a breadth-first search on the same graph. cTPR removes Jelly's temporary files after the run.

The report's `levels` object counts entry packages, modules, functions, and call sites with findings. The `level` field gives the most specific level reached (`package`, `module`, or `function`) and is `null` when all counts are zero. Package or module findings alone do not establish function reachability.

| Result | Meaning |
|---|---|
| `reachable: true` | The graph contains a path from an app node to the target. |
| `reachable: false`, `vulnerableNodeFound: true` | The target is in the graph and the search found no path from the app. |
| `reachable: false`, `vulnerableNodeFound: false` | No graph node matched the target for an affected version. The CLI warns that the result is inconclusive. |

Dynamic property names, `eval`, and computed `require` arguments can hide calls from static analysis. A path describes possible calls in the graph.

## Planned automatic function identification

Today the vulnerable function name comes from the spec. The planned workflow starts with a package advisory, such as one returned by `npm audit`. If the advisory explicitly names a function, cTPR can use that evidence. If it links to a fix in the upstream Git repository, cTPR can inspect the patch for candidate functions and record the commit behind each candidate.

A patch can touch helpers, tests, and unrelated code, so a changed function alone is insufficient evidence. When the available evidence cannot identify a target, the result should say that function-level reachability could not be assessed. The current `ctpr check` workflow still uses the hand-written spec.

## Run the current prototype

Use Node.js 22.12 or newer in the 22 series. Run from the repository root.

```sh
npm ci
npm run build

for app in lodash-reachable lodash-unreachable; do
  npm ci --prefix "eval/apps/$app" &&
  npm run build --prefix "eval/apps/$app" &&
  npx ctpr check "eval/apps/$app" --spec eval/specs/lodash-template.json &&
  cat "eval/results/$app/report.json" || break
done

npm test
```

The first app should report `dist/index.js:2 → node_modules/lodash/lodash.js:14796` and one match at each of the four levels. The second should report an empty path with `vulnerableNodeFound: true`, one package finding, one module finding, and zero function or call-site findings. Use `--out <dir>` to choose a different report directory.

## Repository structure

```text
.
├── src/
│   ├── cli.ts                 Reads CLI arguments and prints the result
│   ├── callgraph.ts           Runs Jelly once and reads its graph, stacks, and summary
│   ├── reachability.ts        Converts Jelly's stacks and counts into the result
│   ├── spec.ts                Validates specs and resolves function locations for Jelly
│   ├── report.ts              Writes report.json in the selected directory
│   └── types.ts               Defines shared types for specs, graphs, and results
├── test/
│   ├── bfs.ts                 Reference graph traversal used only by tests
│   └── reachability.test.ts   Covers reachable, unreachable, and inconclusive cases
├── eval/
│   ├── apps/
│   │   ├── lodash-reachable/   Does call the vulnerable function
│   │   └── lodash-unreachable/ Does not call the vulnerable function
│   ├── specs/
│   │   └── lodash-template.json  Hand-written package, version range, file, and function
│   └── results/               Generated reports, ignored by Git
├── package.json
├── package-lock.json
├── tsconfig.json
├── vitest.config.ts
├── .gitignore
└── README.md
```
