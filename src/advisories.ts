import { spawnSync } from "node:child_process";
import { closeSync, mkdtempSync, openSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readSpecs } from "./spec.js";
import type { Advisory, AdvisoryAssessment, Spec } from "./types.js";

const require = createRequire(import.meta.url);
const semver: {
  Range: new (range: string) => { set: { operator: string; value: string; semver: { version: string } }[][] };
  compare(a: string, b: string): number;
} = require("semver");

type AuditCause = { source: number; url?: string; range: string };

type AuditPackage = {
  isDirect: boolean;
  range: string;
  via: (AuditCause | string)[];
};

type AuditReport = {
  vulnerabilities?: Record<string, AuditPackage>;
  message?: string;
  error?: { summary?: string };
};

function readAudit(appDir: string): string {
  const temp = mkdtempSync(join(tmpdir(), "ctpr-audit-"));
  const output = join(temp, "audit.json");
  try {
    const fd = openSync(output, "w");
    try {
      const result = spawnSync("npm", ["audit", "--json", "--fetch-retries=0"], {
        cwd: appDir,
        stdio: ["ignore", fd, "inherit"]
      });
      if (result.error) throw result.error;
      // npm exits with 1 for both findings and audit errors. Check the JSON too.
      if (result.status !== 0 && result.status !== 1) {
        throw new Error(`npm audit failed (${result.signal ?? result.status})`);
      }
    } finally {
      closeSync(fd);
    }
    return readFileSync(output, "utf8");
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}

function advisoryId(cause: AuditCause): string {
  return cause.url?.match(/\/advisories\/(GHSA-[\w-]+)\/?$/i)?.[1] ??
    cause.url ?? String(cause.source);
}

function patchedRange(range: string): string | null {
  // Only infer versions above every affected interval. An unbounded interval
  // leaves no such range, and npm's fixAvailable describes the whole tree.
  const bounds = [];
  for (const interval of new semver.Range(range).set) {
    const upper = interval.filter(part => part.value && ["", "<", "<="].includes(part.operator));
    if (!upper.length) return null;
    upper.sort((a, b) => semver.compare(a.semver.version, b.semver.version) ||
      Number(b.operator === "<") - Number(a.operator === "<"));
    bounds.push(upper[0]);
  }

  bounds.sort((a, b) => semver.compare(b.semver.version, a.semver.version) ||
    Number(a.operator === "<") - Number(b.operator === "<"));
  const bound = bounds[0];
  return `${bound.operator === "<" ? ">=" : ">"}${bound.semver.version}`;
}

export function normalizeAudit(json: string): Advisory[] {
  let report: AuditReport | null;
  try {
    report = JSON.parse(json) as AuditReport | null;
  } catch {
    throw new Error("npm audit failed to return valid JSON");
  }
  if (report?.error || !report?.vulnerabilities ||
      typeof report.vulnerabilities !== "object" || Array.isArray(report.vulnerabilities)) {
    throw new Error(report?.message || report?.error?.summary || "npm audit did not return a vulnerability report");
  }

  const advisories: Advisory[] = [];
  for (const pkg of Object.keys(report.vulnerabilities).sort()) {
    const entry = report.vulnerabilities[pkg];
    for (const cause of entry.via) {
      const vulnerableRange = typeof cause === "string" ? entry.range : cause.range;
      advisories.push({
        package: pkg,
        vulnerableRange,
        patchedRange: patchedRange(vulnerableRange),
        isDirect: entry.isDirect,
        via: [typeof cause === "string" ? cause : advisoryId(cause)]
      });
    }
  }
  return advisories.sort((a, b) => a.package.localeCompare(b.package, "en") || a.via[0].localeCompare(b.via[0], "en"));
}

export function assessAdvisories(advisories: Advisory[], specs: Spec[]): AdvisoryAssessment[] {
  return advisories.map(advisory => {
    const spec = specs.find(spec => spec.package === advisory.package &&
      (advisory.via.includes(spec.id) || (spec.advisoryId && advisory.via.includes(spec.advisoryId))));
    return spec
      ? { advisory, spec }
      : { advisory, message: "no function-level spec – cannot assess reachability" };
  });
}

export function auditApp(appDir: string, specDir?: string): AdvisoryAssessment[] {
  return assessAdvisories(normalizeAudit(readAudit(appDir)), readSpecs(specDir));
}
