import assert from "node:assert/strict";
import { test } from "node:test";
import { authenticate, issue } from "../dist/index.js";

test("accepts a token it issued", () => {
  assert.equal(authenticate(issue("ana")), "ana");
});

test("rejects a changed token", () => {
  const [header, , signature] = issue("ana").split(".");
  const payload = Buffer.from('{"user":"eva"}').toString("base64url");
  assert.throws(() => authenticate([header, payload, signature].join(".")), /invalid signature/);
});
