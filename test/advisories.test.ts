import { expect, test } from "vitest";
import { assessAdvisories, normalizeAudit } from "../src/advisories.js";
import { readSpec } from "../src/spec.js";

const spec = readSpec("eval/specs/lodash-template.json");
const audit = JSON.stringify({
  vulnerabilities: {
    lodash: {
      isDirect: true,
      range: "<=4.17.23",
      via: [
        { source: 1106913, url: "https://github.com/advisories/GHSA-35jh-r3h4-6jhm", range: "<4.17.21" },
        { source: 1115806, url: "https://github.com/advisories/GHSA-r5fr-rjxr-66jc", range: ">=4.0.0 <=4.17.23" }
      ]
    },
    parent: { isDirect: false, range: "*", via: ["lodash"] }
  }
});

test("normalizes individual causes and keeps their own ranges", () => {
  expect(normalizeAudit(audit)).toEqual([
    { package: "lodash", vulnerableRange: "<4.17.21", patchedRange: ">=4.17.21",
      isDirect: true, via: ["GHSA-35jh-r3h4-6jhm"] },
    { package: "lodash", vulnerableRange: ">=4.0.0 <=4.17.23", patchedRange: ">4.17.23",
      isDirect: true, via: ["GHSA-r5fr-rjxr-66jc"] },
    { package: "parent", vulnerableRange: "*", patchedRange: null, isDirect: false, via: ["lodash"] }
  ]);
});

test("joins on package and advisory ID and reports unmatched causes", () => {
  const advisories = normalizeAudit(audit);
  const noSpec = "no function-level spec – cannot assess reachability";
  expect(assessAdvisories(advisories, [{ ...spec, package: "other" }, spec])).toEqual([
    { advisory: advisories[0], spec },
    { advisory: advisories[1], message: noSpec },
    { advisory: advisories[2], message: noSpec }
  ]);
});

test("distinguishes an empty audit from a failed audit", () => {
  expect(normalizeAudit('{"vulnerabilities":{}}')).toEqual([]);
  expect(() => normalizeAudit('{"message":"registry unavailable","error":{}}'))
    .toThrow("registry unavailable");
});
