import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { CallGraph } from "./types.js";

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

export function runJelly(appDir: string): CallGraph {
  const temp = mkdtempSync(join(tmpdir(), "ctpr-"));
  const output = join(temp, "cg.json");
  try {
    const jelly = require.resolve("@cs-au-dk/jelly/lib/main.js");
    execFileSync(
      process.execPath,
      [jelly, "--basedir", appDir, "--no-tty", "--loglevel", "warn", "-j", output, "dist"],
      { cwd: appDir, stdio: ["ignore", "ignore", "inherit"] }
    );
    return parseCallGraph(readFileSync(output, "utf8"));
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}
