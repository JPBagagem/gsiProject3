# cTPR

cTPR is a research prototype for context-aware dependency remediation. The current `ctpr check` command answers one question. Can a compiled Node.js app reach a dependency function named in a hand-written vulnerability spec?

The current evaluation uses two local apps with lodash 4.17.20. The spec identifies `template` in `lodash.js`. One app calls `template` and the other calls only `chunk`. The command accepts other packages and functions through `--spec`. The lodash example is the only vulnerability currently covered by the repository's specs. The analysis uses no AI calls.

## How Jelly and cTPR work together

Both example apps import the same version of lodash. This is what each entry point calls:

| App | Call | Edge in Jelly's graph |
|---|---|---|
| `lodash-reachable` | `_.template("Hello!")` | `app top level → lodash.template` |
| `lodash-unreachable` | `_.chunk([1, 2, 3, 4], 2)` | `app top level → lodash.chunk` |

The spec points to a function `lodash.template` that has a know vulnerabilty. The first app has a direct path to it. The second app's graph also contains the `template` node, but there is no path to it from the app. A path can also go through other functions, for example `app top level → renderPage → lodash.template`.

1. **Jelly builds the call graph.** It reads the compiled app in `dist/` and follows imports and requires into `node_modules`, without running the app. A node represents a function or module top level. An edge represents a possible call or module load. Jelly writes these links and source locations to `cg.json`.
2. **cTPR identifies the target node.** It checks the installed package version against the spec's `vulnerableRange`. Jelly's graph stores source locations, so cTPR uses TypeScript to locate the named declaration in the dependency source and match it to a graph node.
3. **cTPR searches for a path.** A breadth-first search starts at all app nodes and follows Jelly's edges. cTPR reports the shortest path it finds as `file:line` entries. Each line is the start of the function or module for that hop.

| Result | Meaning |
|---|---|
| `reachable: true` | The graph contains a path from an app node to the target. |
| `reachable: false`, `vulnerableNodeFound: true` | The target is in the graph and the search found no path from the app. |
| `reachable: false`, `vulnerableNodeFound: false` | No graph node matched the target for an affected version. The CLI warns that the result is inconclusive. |

Dynamic property names, `eval`, and computed `require` arguments can hide calls from static analysis. A path describes possible calls in the graph.

## Planned automatic function identification

Today the vulnerable function name comes from the spec. The planned workflow starts with a package advisory, such as one returned by `npm audit`. If the advisory explicitly names a function, cTPR can use that evidence. If it links to a fix in the upstream Git repository, cTPR can inspect the patch for candidate functions and record the commit behind each candidate.

A patch can touch helpers, tests, and unrelated code, so a changed function alone is insufficient evidence. When the available evidence cannot identify a target, the result should say that function-level reachability could not be assessed. Advisory lookup and automatic function identification are planned work.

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

The first app should report a path ending at `node_modules/lodash/lodash.js:14796`. The second should report an empty path with `vulnerableNodeFound: true`. Use `--out <dir>` to choose a different report directory.

## Repository structure

```text
.
├── src/
│   ├── cli.ts                 Reads CLI arguments and prints the result
│   ├── callgraph.ts           Runs Jelly and parses its JSON into nodes and edges
│   ├── reachability.ts        Matches vulnerable nodes and searches for a path
│   ├── spec.ts                Loads and validates the vulnerability spec
│   ├── report.ts              Writes report.json in the selected directory
│   └── types.ts               Defines shared types for specs, graphs, and results
├── test/
│   └── reachability.test.ts   Covers reachable, unreachable, and inconclusive cases
├── eval/
│   ├── apps/
│   │   ├── lodash-reachable/   Does call the vulnerable function
│   │   └── lodash-unreachable/ Does not call the vulnerable function
│   ├── specs/
│   │   └── lodash-template.json  Manual error for now, what to search for 
│   └── results/               Generated reports, ignored by Git
├── package.json             
├── package-lock.json         
├── tsconfig.json             
├── vitest.config.ts        
├── .gitignore                 
└── README.md                
```
