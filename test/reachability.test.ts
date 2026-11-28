import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "vitest";
import { checkReachability } from "../src/reachability.js";

const spec = "eval/specs/lodash-template.json";

test("finds the app's path to lodash template", () => {
  const result = checkReachability("eval/apps/lodash-reachable", spec);

  expect(result.reachable).toBe(true);
  expect(result.vulnerableNodeFound).toBe(true);
  expect(result.path).toEqual(["dist/index.js:1", "node_modules/lodash/lodash.js:14796"]);
}, 30_000);

test("finds no app path to template when only chunk is called", () => {
  expect(checkReachability("eval/apps/lodash-unreachable", spec)).toEqual({
    reachable: false,
    vulnerableNodeFound: true,
    path: []
  });
}, 30_000);

test("reports an inconclusive result when the spec names a missing function", () => {
  const temp = mkdtempSync(join(tmpdir(), "ctpr-test-"));
  try {
    const unknownSpec = join(temp, "spec.json");
    const description = JSON.parse(readFileSync(spec, "utf8"));
    description.functions[0].name = "missingTemplate";
    writeFileSync(unknownSpec, JSON.stringify(description));

    expect(checkReachability("eval/apps/lodash-unreachable", unknownSpec)).toEqual({
      reachable: false,
      vulnerableNodeFound: false,
      path: []
    });
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}, 30_000);
