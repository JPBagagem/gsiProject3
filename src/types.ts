export type Spec = {
  id: string;
  advisoryId?: string;
  package: string;
  vulnerableRange: string;
  functions: { file: string; name: string }[];
};

export type CallGraph = {
  files: string[];
  nodes: Map<number, { span: string; file: string; line: string; isApp: boolean }>;
  edges: [number, number][];
};

export type ReachabilityResult = {
  reachable: boolean;
  vulnerableNodeFound: boolean;
  path: string[];
  level: "package" | "module" | "function" | null;
  levels: VulnerabilityLevels;
};

export type Advisory = {
  package: string;
  vulnerableRange: string;
  patchedRange: string | null;
  isDirect: boolean;
  via: string[];
};

export type AdvisoryAssessment =
  | { advisory: Advisory; spec: Spec }
  | { advisory: Advisory; message: "no function-level spec – cannot assess reachability" };

export type JellyLocation = {
  filename: string;
  start: { line: number; column: number };
  end: { line: number; column: number };
};

export type JellyVulnerability = {
  npm: { name: string; url: string; range: string };
  loc?: JellyLocation;
};

export type JellyStack = {
  vulnerability: JellyVulnerability;
  paths: {
    analysisLevel: "function-level";
    stacks: { sourceLocation: JellyLocation }[][];
  };
};

export type VulnerabilityLevels = {
  package: number;
  module: number;
  function: number;
  callSite: number;
};
