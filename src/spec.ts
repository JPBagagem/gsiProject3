import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import type { Spec } from "./types.js";

const require = createRequire(import.meta.url);
const semver: { validRange(range: string): string | null } = require("semver");

export function readSpec(specPath: string): Spec {
  const spec = JSON.parse(readFileSync(specPath, "utf8")) as Partial<Spec> | null;
  if (
    !spec ||
    typeof spec.id !== "string" ||
    typeof spec.package !== "string" ||
    !/^(?:@[^/]+\/)?[^/]+$/.test(spec.package) ||
    typeof spec.vulnerableRange !== "string" ||
    !semver.validRange(spec.vulnerableRange) ||
    !Array.isArray(spec.functions) ||
    !spec.functions.length ||
    spec.functions.some(fn => !fn || typeof fn.file !== "string" || typeof fn.name !== "string")
  ) {
    throw new Error(`Invalid vulnerability spec: ${specPath}`);
  }
  return spec as Spec;
}
