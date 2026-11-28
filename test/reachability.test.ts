import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { expect, test } from "vitest";
import { runJelly } from "../src/callgraph.js";
import { checkReachability, summarizeReachability, targetNodes } from "../src/reachability.js";
import { readSpec, toJellyVulnerabilities } from "../src/spec.js";
import { findPath } from "./bfs.js";

const spec = "eval/specs/lodash-template.json";

function checkWithBfs(app: string) {
  const appDir = resolve("eval/apps", app);
  const entries = toJellyVulnerabilities(appDir, readSpec(spec));
  const analysis = runJelly(appDir, entries);
  const result = summarizeReachability(appDir, analysis);
  const targets = new Set(entries.flatMap(entry => targetNodes(analysis.graph, entry)));
  expect(result.vulnerableNodeFound).toBe(targets.size > 0);
  expect(result.reachable).toBe(findPath(analysis.graph, targets).length > 0);
  return result;
}

test("finds the app's path to lodash template", () => {
  expect(checkWithBfs("lodash-reachable")).toEqual({
    reachable: true,
    vulnerableNodeFound: true,
    path: ["dist/index.js:2", "node_modules/lodash/lodash.js:14796"],
    level: "function",
    levels: { package: 1, module: 1, function: 1, callSite: 1 }
  });
}, 30_000);

test("finds no app path to template when only chunk is called", () => {
  expect(checkWithBfs("lodash-unreachable")).toEqual({
    reachable: false,
    vulnerableNodeFound: true,
    path: [],
    level: "module",
    levels: { package: 1, module: 1, function: 0, callSite: 0 }
  });
}, 30_000);

test("reports an inconclusive result when the spec names a missing function", () => {
  const temp = mkdtempSync(join(tmpdir(), "ctpr-test-"));
  try {
    const unknownSpec = join(temp, "spec.json");
    const description = JSON.parse(readFileSync(spec, "utf8"));
    description.functions[0].name = "missingTemplate";
    writeFileSync(unknownSpec, JSON.stringify(description));

    expect(checkReachability("eval/apps/lodash-unreachable", unknownSpec)).toMatchObject({
      reachable: false,
      vulnerableNodeFound: false,
      path: [],
      levels: { function: 0, callSite: 0 }
    });
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}, 30_000);
