import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { test } from "node:test";
import { fetchPage } from "../dist/index.js";

test("follows a redirect", async () => {
  const server = createServer((req, res) => {
    if (req.url === "/old") res.writeHead(302, { location: "/new" }).end();
    else res.end("moved");
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    assert.equal(await fetchPage(`http://127.0.0.1:${server.address().port}/old`), "moved");
  } finally {
    server.close();
  }
});
