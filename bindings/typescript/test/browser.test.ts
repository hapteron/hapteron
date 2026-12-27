// The same file inside of a browser. CHROME names the program.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const chrome = process.env["CHROME"];
const FILES: Record<string, string> = {
  "/src/hapteron.ts": "text/javascript", "/src/hapteron.wasm": "application/wasm", "/test/page.ts": "text/javascript",
};

test("in a browser", { skip: !chrome && "CHROME does not name the program", timeout: 60_000 }, async (t) => {
  const said = Promise.withResolvers<string>();
  const server = createServer(async (request, response) => {
    const url = request.url ?? "", type = FILES[url];
    if (request.method === "POST") {
      said.resolve(Buffer.concat(await request.toArray()).toString());
      response.end();
    } else if (type) {
      const content = await readFile(new URL(`..${url}`, import.meta.url));
      response.setHeader("content-type", type);
      response.end(url.endsWith(".ts") ? stripTypeScriptTypes(content.toString()) : content);
    } else {
      response.statusCode = url === "/" ? 200 : 404;
      response.setHeader("content-type", "text/html");
      response.end(url === "/" ? '<!doctype html><script type="module" src="/test/page.ts"></script>' : "");
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const folder = await mkdtemp(join(tmpdir(), "hapteron-browser"));
  const address = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
  const flags = ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", `--user-data-dir=${folder}`];
  const browser = spawn(chrome!, [...flags, address], { stdio: "ignore" });
  try {
    const answer = await said.promise;
    t.diagnostic(answer);
    assert.match(answer, /^fine/);
  } finally {
    browser.kill();
    await once(browser, "exit");
    server.close();
    server.closeAllConnections();
    await rm(folder, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});
