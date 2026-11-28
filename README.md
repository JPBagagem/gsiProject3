# cTPR

cTPR checks whether Jelly's static call graph contains a path from an app function or module top level to a vulnerable dependency function. It uses local static analysis only and makes no AI calls.

## Reproduce

Run from the repository root with Node.js 22.12+ in the Node.js 22 series. The commands below were verified on Linux x64.

```sh
npm ci
npm run build

for app in lodash-reachable lodash-unreachable; do
  npm ci --prefix "eval/apps/$app" &&
  npm run build --prefix "eval/apps/$app" || break
done

npx ctpr check eval/apps/lodash-reachable --spec eval/specs/lodash-template.json
cat eval/results/lodash-reachable/report.json

npx ctpr check eval/apps/lodash-unreachable --spec eval/specs/lodash-template.json
cat eval/results/lodash-unreachable/report.json

npm test
```

The first check prints a path ending at `node_modules/lodash/lodash.js:14796` and sets `reachable` to `true`. The second sets `reachable` to `false` with an empty path. Both set `vulnerableNodeFound` to `true` because Jelly's graph contains the target function. If no graph node matches the spec for an affected version, `vulnerableNodeFound` is `false` and the CLI warns that the result is inconclusive.

Reports go to `eval/results/<appName>/report.json` relative to the working directory by default. Use `--out <dir>` to choose a different directory.

```sh
npx ctpr check eval/apps/lodash-reachable \
  --spec eval/specs/lodash-template.json \
  --out eval/results/custom-check
cat eval/results/custom-check/report.json
```

## How it works

1. Jelly starts from the compiled JavaScript under `<appDir>/dist` and follows imports and requires, including into `node_modules`.
2. cTPR checks each matching installed package version against `vulnerableRange`. Jelly's JSON stores source spans, so cTPR parses the specified dependency files with TypeScript to match named function declarations and named function expressions to those spans.
3. A breadth-first search starts at all graph nodes outside `node_modules` and follows Jelly's `fun2fun` edges. The first match produces a shortest path in the graph. Each hop shows the start line of its function or module, so a top-level call can be reported as `dist/index.js:1` even when the call expression is on a later line.

The search starts at every app node, including app functions that may never execute. The result describes possible calls in Jelly's graph. Unresolved dynamic property names, `eval`, and computed `require` arguments can hide calls or modules and lead to false negatives.
