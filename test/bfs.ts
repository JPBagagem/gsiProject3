import type { CallGraph } from "../src/types.js";

export function findPath(graph: CallGraph, targets: Set<number>): string[] {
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
