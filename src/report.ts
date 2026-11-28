import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { ReachabilityResult } from "./types.js";

export function writeReachabilityReport(outDir: string, report: ReachabilityResult): string {
  mkdirSync(outDir, { recursive: true });
  const reportPath = join(outDir, "report.json");
  writeFileSync(reportPath, JSON.stringify(report, null, 2) + "\n");
  return reportPath;
}
