import { existsSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import ts from "typescript";
import type { JellyLocation, JellyVulnerability, Spec } from "./types.js";

const require = createRequire(import.meta.url);
const semver: {
  validRange(range: string): string | null;
  satisfies(version: string, range: string): boolean;
} = require("semver");

export function readSpec(specPath: string): Spec {
  const spec = JSON.parse(readFileSync(specPath, "utf8")) as Partial<Spec> | null;
  if (
    !spec ||
    typeof spec.id !== "string" ||
    (spec.advisoryId !== undefined && typeof spec.advisoryId !== "string") ||
    typeof spec.package !== "string" ||
    !/^(?:@[\w-][\w.-]*\/)?[\w-][\w.-]*$/.test(spec.package) ||
    typeof spec.vulnerableRange !== "string" ||
    !semver.validRange(spec.vulnerableRange) ||
    !Array.isArray(spec.functions) ||
    !spec.functions.length ||
    spec.functions.some(fn => !fn || typeof fn.file !== "string" ||
      fn.file.split("/").some(part => !part || part === "." || part === "..") ||
      fn.file.includes("\\") || typeof fn.name !== "string")
  ) {
    throw new Error(`Invalid vulnerability spec: ${specPath}`);
  }
  return spec as Spec;
}

export function readSpecs(specDir = "eval/specs"): Spec[] {
  return readdirSync(specDir).filter(file => file.endsWith(".json")).sort()
    .map(file => readSpec(join(specDir, file)));
}

function* installedPackages(appDir: string, packageName: string): Generator<string> {
  const visited = new Set<string>();

  function* visit(directory: string): Generator<string> {
    const modules = join(directory, "node_modules");
    if (!existsSync(modules)) return;
    const real = realpathSync(modules);
    if (visited.has(real)) return;
    visited.add(real);

    const target = join(modules, packageName);
    if (existsSync(join(target, "package.json"))) yield target;

    for (const name of readdirSync(modules).sort()) {
      if (name.startsWith(".")) continue;
      const entry = join(modules, name);
      if (!statSync(entry, { throwIfNoEntry: false })?.isDirectory()) continue;
      if (name.startsWith("@")) {
        for (const pkg of readdirSync(entry).sort()) yield* visit(join(entry, pkg));
      } else {
        yield* visit(entry);
      }
    }
  }

  yield* visit(appDir);
}

function functionLocations(root: string, filename: string, names: Set<string>): JellyLocation[] {
  const file = join(root, filename);
  if (!existsSync(file)) return [];
  const source = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true);
  const locations: JellyLocation[] = [];

  function visit(node: ts.Node): void {
    // shortcut: match named function declarations and expressions, extend when specs need other forms
    if ((ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node)) &&
        node.name && names.has(node.name.text)) {
      const start = source.getLineAndCharacterOfPosition(node.getStart(source));
      const end = source.getLineAndCharacterOfPosition(node.getEnd());
      locations.push({
        filename,
        start: { line: start.line + 1, column: start.character },
        end: { line: end.line + 1, column: end.character }
      });
    }
    ts.forEachChild(node, visit);
  }

  visit(source);
  return locations;
}

export function toJellyVulnerabilities(appDir: string, spec: Spec): JellyVulnerability[] {
  const npm = { name: spec.package, url: spec.id, range: spec.vulnerableRange };
  const entries = new Map<string, JellyVulnerability>();
  const files = [...new Set(spec.functions.map(fn => fn.file))];
  for (const root of installedPackages(appDir, spec.package)) {
    const { version } = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
    if (!semver.satisfies(version, spec.vulnerableRange)) continue;

    for (const filename of files) {
      const names = new Set(spec.functions.filter(fn => fn.file === filename).map(fn => fn.name));
      for (const loc of functionLocations(root, filename, names)) {
        // Locations can change between installed versions of the same package.
        const entry = { npm: { ...npm, range: version }, loc };
        entries.set(JSON.stringify(entry), entry);
      }
    }
  }
  return entries.size ? [...entries.values()] : [{ npm }];
}
