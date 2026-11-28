#!/usr/bin/env node
import { basename, join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { checkReachability } from "./reachability.js";
import { writeReachabilityReport } from "./report.js";

function main(): void {
  const { positionals, values } = parseArgs({
    allowPositionals: true,
    options: { spec: { type: "string" }, out: { type: "string" } }
  });
  const [command, appDir] = positionals;
  if (command !== "check" || positionals.length !== 2 || !appDir || !values.spec || values.out === "") {
    throw new Error("Usage: ctpr check <appDir> --spec <spec.json> [--out <dir>]");
  }

  const outDir = values.out ?? join("eval", "results", basename(resolve(appDir)));
  const report = checkReachability(appDir, values.spec);
  const reportPath = writeReachabilityReport(outDir, report);
  if (report.reachable) {
    console.log("Vulnerable function is reachable:");
  } else if (report.vulnerableNodeFound) {
    console.log("Vulnerable function found in the graph. No path from the app was found.");
  } else {
    console.warn("Warning: No vulnerable function matched a graph node. Reachability is inconclusive.");
  }
  for (const hop of report.path) console.log(`  ${hop}`);
  console.log(`Wrote ${reportPath}`);
}

try {
  main();
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
