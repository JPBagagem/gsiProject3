import { relative, resolve } from "node:path";
import { runJelly } from "./callgraph.js";
import type { JellyAnalysis } from "./callgraph.js";
import { readSpec, toJellyVulnerabilities } from "./spec.js";
import type { CallGraph, JellyVulnerability, ReachabilityResult } from "./types.js";

export function targetNodes(graph: CallGraph, { npm, loc }: JellyVulnerability): number[] {
  if (!loc) return [];
  const suffix = `/node_modules/${npm.name}/${loc.filename}`;
  const span = `:${loc.start.line}:${loc.start.column + 1}:${loc.end.line}:${loc.end.column + 1}`;
  return [...graph.nodes].filter(([, node]) =>
    `/${node.file}`.endsWith(suffix) && node.span.endsWith(span)
  ).map(([id]) => id);
}

function callPath(appDir: string, { graph, stacks }: JellyAnalysis): string[] {
  const candidates = stacks.flatMap(({ vulnerability, paths }) => {
    const [target, ...otherTargets] = targetNodes(graph, vulnerability);
    const node = otherTargets.length === 0 ? graph.nodes.get(target) : undefined;
    return paths.stacks.filter(stack => stack.length > 0).map(stack => ({
      length: stack.length,
      path: [
        ...stack.map(({ sourceLocation }) =>
          `${relative(appDir, sourceLocation.filename)}:${sourceLocation.start.line}`),
        ...(node ? [`${node.file}:${node.line}`] : [])
      ]
    }));
  });
  candidates.sort((a, b) => a.length - b.length || a.path.join("\n").localeCompare(b.path.join("\n"), "en"));
  return candidates[0]?.path ?? [];
}

export function summarizeReachability(appDir: string, analysis: JellyAnalysis): ReachabilityResult {
  const { levels, vulnerableNodeFound } = analysis;
  const path = callPath(appDir, analysis);
  // Dynamic property access, eval and computed require strings can hide
  // calls or modules from Jelly. Missing edges can yield false negatives.
  const reachable = levels.function > 0 || levels.callSite > 0 || path.length > 0;
  const level = reachable ? "function" : levels.module > 0 ? "module" : levels.package > 0 ? "package" : null;
  return { reachable, vulnerableNodeFound, path, level, levels };
}

export function checkReachability(appPath: string, specPath: string): ReachabilityResult {
  const appDir = resolve(appPath);
  const spec = readSpec(specPath);
  return summarizeReachability(appDir, runJelly(appDir, toJellyVulnerabilities(appDir, spec)));
}
