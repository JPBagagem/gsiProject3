import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { CallGraph, JellyStack, JellyVulnerability, VulnerabilityLevels } from "./types.js";

const require = createRequire(import.meta.url);

type JellyGraph = {
  files: string[];
  functions: Record<string, string>;
  fun2fun: [number, number][];
};

function parseCallGraph(json: string): CallGraph {
  const { files, functions, fun2fun } = JSON.parse(json) as JellyGraph;
  const nodes: CallGraph["nodes"] = new Map();
  for (const [id, span] of Object.entries(functions)) {
    const [fileIndex, line] = span.split(":");
    const file = files[Number(fileIndex)];
    nodes.set(Number(id), { span, file, line, isApp: !file.split("/").includes("node_modules") });
  }
  return { files, nodes, edges: fun2fun };
}

type JellyDiagnostics = {
  vulnerabilities: {
    functionsWithVulnerabilityLocationMatches: number;
    entryPackagesThatMayDependOnVulnerablePackages: number;
    entryPackageModulesThatMayDependOnVulnerableModules: number;
    entryPackageFunctionsThatMayReachVulnerableFunctions: number;
    entryPackageCallsThatMayReachVulnerableFunctions: number;
  };
};

export type JellyAnalysis = {
  graph: CallGraph;
  stacks: JellyStack[];
  vulnerableNodeFound: boolean;
  levels: VulnerabilityLevels;
};

export function runJelly(appDir: string, vulnerabilities: JellyVulnerability[]): JellyAnalysis {
  const temp = mkdtempSync(join(tmpdir(), "ctpr-"));
  const output = join(temp, "cg.json");
  const specs = join(temp, "vulns.json");
  const stacks = join(temp, "stacks.json");
  const diagnostics = join(temp, "summary.json");
  try {
    writeFileSync(specs, JSON.stringify(vulnerabilities));
    const jelly = require.resolve("@cs-au-dk/jelly/lib/main.js");
    execFileSync(
      process.execPath,
      [jelly, "--basedir", appDir, "--no-tty", "--loglevel", "warn", "-j", output,
        "-v", specs, "--callstacks-json", stacks, "--diagnostics-json", diagnostics, "dist"],
      { cwd: appDir, stdio: ["ignore", "ignore", "inherit"] }
    );
    const { vulnerabilities: summary } = JSON.parse(readFileSync(diagnostics, "utf8")) as JellyDiagnostics;
    const levels = {
      package: summary.entryPackagesThatMayDependOnVulnerablePackages,
      module: summary.entryPackageModulesThatMayDependOnVulnerableModules,
      function: summary.entryPackageFunctionsThatMayReachVulnerableFunctions,
      callSite: summary.entryPackageCallsThatMayReachVulnerableFunctions
    };
    if (![...Object.values(levels), summary.functionsWithVulnerabilityLocationMatches].every(Number.isInteger)) {
      throw new Error("Jelly did not return a complete vulnerability summary");
    }
    return {
      graph: parseCallGraph(readFileSync(output, "utf8")),
      stacks: JSON.parse(readFileSync(stacks, "utf8")) as JellyStack[],
      vulnerableNodeFound: summary.functionsWithVulnerabilityLocationMatches > 0,
      levels
    };
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}
