export type Spec = {
  id: string;
  package: string;
  vulnerableRange: string;
  functions: { file: string; name: string }[];
};

export type CallGraph = {
  files: string[];
  nodes: Map<number, { span: string; file: string; line: string; isApp: boolean }>;
  edges: [number, number][];
};

export type ReachabilityResult = { reachable: boolean; vulnerableNodeFound: boolean; path: string[] };
