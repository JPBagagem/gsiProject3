import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { createFolders } from "../dist/index.js";

test("creates nested folders", () => {
  const root = mkdtempSync(join(tmpdir(), "folders-"));
  try {
    const folder = join(root, "a", "b");
    assert.deepEqual(createFolders([folder]), [folder]);
    assert.ok(existsSync(folder));
  } finally {
    rmSync(root, { recursive: true });
  }
});
