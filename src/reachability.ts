import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import ts from "typescript";
import { runJelly } from "./callgraph.js";
import { readSpec } from "./spec.js";
import type { CallGraph, ReachabilityResult, Spec } from "./types.js";

const require = createRequire(import.meta.url);
const semver: { satisfies(version: string, range: string): boolean } = require("semver");

function functionSpans(file: string, names: Set<string>, fileIndex: number): Set<string> {
  const source = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true);
  const spans = new Set<string>();

  function visit(node: ts.Node): void {
    // shortcut: match named function declarations and expressions, extend when specs need other forms
    if ((ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node)) &&
        node.name && names.has(node.name.text)) {
      const start = source.getLineAndCharacterOfPosition(node.getStart(source));
      const end = source.getLineAndCharacterOfPosition(node.getEnd());
      spans.add(`${fileIndex}:${start.line + 1}:${start.character + 1}:${end.line + 1}:${end.character + 1}`);
    }
    ts.forEachChild(node, visit);
  }

  visit(source);
  return spans;
}

function vulnerableSpans(appDir: string, files: string[], spec: Spec): Set<string> {
  const spans = new Set<string>();
  for (const [fileIndex, file] of files.entries()) {
    const parts = file.split("/");
    const dependencyIndex = parts.lastIndexOf("node_modules");
    if (dependencyIndex === -1) continue;

    const packageEnd = dependencyIndex + 1 + spec.package.split("/").length;
    if (parts.slice(dependencyIndex + 1, packageEnd).join("/") !== spec.package) continue;
    const relativeFile = parts.slice(packageEnd).join("/");
    const names = new Set(spec.functions.filter(fn => fn.file === relativeFile).map(fn => fn.name));
    if (!names.size) continue;

    const manifest = join(appDir, parts.slice(0, packageEnd).join("/"), "package.json");
    const { version } = JSON.parse(readFileSync(manifest, "utf8")) as { version: string };
    if (!semver.satisfies(version, spec.vulnerableRange)) continue;

    for (const span of functionSpans(join(appDir, file), names, fileIndex)) spans.add(span);
  }
  return spans;
}

function findPath(graph: CallGraph, targets: Set<number>): string[] {
  const outgoing = new Map<number, number[]>();
  for (const [from, to] of graph.edges) {
    const neighbors = outgoing.get(from);
    if (neighbors) neighbors.push(to);
    else outgoing.set(from, [to]);
  }
  for (const neighbors of outgoing.values()) neighbors.sort((a, b) => a - b);

  const queue: number[] = [];
  const previous = new Map<number, number | undefined>();
  for (const [id, node] of graph.nodes) {
    if (!node.isApp) continue;
    queue.push(id);
    previous.set(id, undefined);
  }

  for (let index = 0; index < queue.length; index++) {
    const current = queue[index];
    if (targets.has(current)) {
      const path: string[] = [];
      for (let hop: number | undefined = current; hop !== undefined; hop = previous.get(hop)) {
        const node = graph.nodes.get(hop);
        if (!node) throw new Error(`Missing call graph node: ${hop}`);
        path.push(`${node.file}:${node.line}`);
      }
      return path.reverse();
    }
    for (const next of outgoing.get(current) ?? []) {
      if (previous.has(next)) continue;
      previous.set(next, current);
      queue.push(next);
    }
  }
  return [];
}

export function checkReachability(appPath: string, specPath: string): ReachabilityResult {
  const appDir = resolve(appPath);
  const spec = readSpec(specPath);
  const graph = runJelly(appDir);

  // Dynamic property access can hide the method name, eval can introduce unseen code,
  // and computed require strings can hide modules. Missing edges can yield false negatives.
  const spans = vulnerableSpans(appDir, graph.files, spec);
  const targets = new Set<number>();
  for (const [id, node] of graph.nodes) {
    if (spans.has(node.span)) targets.add(id);
  }
  const vulnerableNodeFound = targets.size > 0;
  const path = vulnerableNodeFound ? findPath(graph, targets) : [];
  return { reachable: path.length > 0, vulnerableNodeFound, path };
}
