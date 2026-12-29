import assert from "node:assert/strict";
import http from "node:http";
import path from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const PLUGIN_FILE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../modelwarden-pi.ts");
const mod = await import(pathToFileURL(PLUGIN_FILE).href);
const contract = mod._contract;

function startServer(handler) {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const body = raw ? JSON.parse(raw) : undefined;
      requests.push({ method: req.method, url: req.url, body });
      handler(req, res, body);
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({
        url: `http://127.0.0.1:${server.address().port}`,
        requests,
        close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(() => r()); }),
      });
    });
  });
}

function withEnv(overrides, fn) {
  const prev = {};
  for (const [k, v] of Object.entries(overrides)) {
    prev[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  return Promise.resolve().then(fn).finally(() => {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });
}

describe("pi tool_result output redaction (#29869)", () => {
  test("stays inert when off and preserves image + structuredContent on redact", async () => {
    const srv = await startServer((_req, res, body) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        recorded: true,
        extension_action: "redact",
        redacted_content: {
          texts: body.tool_result.texts.map(() => "SCRUBBED"),
          structuredContent: { token: "[redacted]" },
        },
      }));
    });
    try {
      await withEnv({
        MODELWARDEN_BASE_URL: srv.url,
        MODELWARDEN_CLIENT_API_KEY: "test-key",
      }, async () => {
        const img = { type: "image", data: "png" };
        contract.rememberOutputRedaction(srv.url, undefined);
        const offRes = await contract.handleToolResult({
          toolCallId: "c1",
          toolName: "read",
          content: [img, { type: "text", text: "SECRET" }],
          structuredContent: { token: "raw" },
        });
        assert.equal(offRes, undefined);
        assert.equal(srv.requests.length, 0);

        contract.rememberOutputRedaction(srv.url, { mode: "redact", fail_policy: "fail_open", codex_block_on_secret_leak: false });
        const redRes = await contract.handleToolResult({
          toolCallId: "c2",
          toolName: "read",
          content: [img, { type: "text", text: "SECRET" }],
          structuredContent: { token: "raw" },
        });
        assert.deepEqual(redRes.content[0], img);
        assert.equal(redRes.content[1].text, "SCRUBBED");
        assert.deepEqual(redRes.structuredContent, { token: "[redacted]" });
      });
    } finally {
      contract.rememberOutputRedaction(srv.url, undefined);
      await srv.close();
    }
  });

  test("fail_closed blocks unreachable proxy", async () => {
    const downUrl = "http://127.0.0.1:1";
    await withEnv({
      MODELWARDEN_BASE_URL: downUrl,
      MODELWARDEN_CLIENT_API_KEY: "test-key",
    }, async () => {
      contract.rememberOutputRedaction(downUrl, { mode: "redact", fail_policy: "fail_closed", codex_block_on_secret_leak: false });
      const res = await contract.handleToolResult({
        toolCallId: "c3",
        toolName: "bash",
        content: [{ type: "text", text: "SECRET" }],
      });
      assert.equal(res.isError, true);
      assert.match(res.content[0].text, /failed closed/);
      contract.rememberOutputRedaction(downUrl, undefined);
    });
  });

  test("W5-1/W5-5/W5-6/W5-7/W5-8: >64 KiB response, isError scan, invalid fail_closed, session isolation, parentSessionId guard", async () => {
    const bigText = "P".repeat(120 * 1024);
    let reply = () => ({ recorded: true, extension_action: "redact", redacted_content: { texts: [bigText] } });
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(reply()));
    });
    const makeCtx = (sid) => ({ sessionManager: { getSessionId: () => sid } });
    try {
      await withEnv({
        MODELWARDEN_BASE_URL: srv.url,
        MODELWARDEN_CLIENT_API_KEY: "test-key",
      }, async () => {
        // W5-8: reject whitespace-padded, empty, and self-referential parent IDs.
        process.env.MODELWARDEN_PARENT_SESSION = "  ses-parent  ";
        assert.equal(contract.parentSessionId("ses-child"), null);
        process.env.MODELWARDEN_PARENT_SESSION = "ses-self";
        assert.equal(contract.parentSessionId("ses-self"), null);
        process.env.MODELWARDEN_PARENT_SESSION = "ses-parent";
        assert.equal(contract.parentSessionId("ses-child"), "ses-parent");
        delete process.env.MODELWARDEN_PARENT_SESSION;

        // W5-7: per-session isolation on the same origin.
        contract.rememberOutputRedaction(srv.url, { mode: "redact", fail_policy: "fail_closed", codex_block_on_secret_leak: false }, "sA");
        contract.rememberOutputRedaction(srv.url, undefined, "sB");
        assert.equal(contract.lookupOutputRedaction(srv.url, "sA")?.fail_policy, "fail_closed");
        assert.equal(contract.lookupOutputRedaction(srv.url, "sB"), undefined);

        // W5-1 + W5-5: >64 KiB response & isError=true scanned with outcome=failed.
        const errRes = await contract.handleToolResult({
          toolCallId: "e1",
          toolName: "bash",
          isError: true,
          content: [{ type: "text", text: "SECRET=err" }],
        }, makeCtx("sA"));
        assert.equal(errRes.content[0].text.length, bigText.length);
        assert.equal(srv.requests.at(-1).body.outcome, "failed");

        // W5-6: non-object JSON and invalid redact fail closed.
        reply = () => [];
        const arrRes = await contract.handleToolResult({ toolCallId: "e2", toolName: "bash", content: [{ type: "text", text: "ok" }] }, makeCtx("sA"));
        assert.equal(arrRes.isError, true);
        reply = () => ({ recorded: true, extension_action: "redact", redacted_content: "bad" });
        const badRes = await contract.handleToolResult({ toolCallId: "e3", toolName: "bash", content: [{ type: "text", text: "ok" }] }, makeCtx("sA"));
        assert.equal(badRes.isError, true);
      });
    } finally {
      delete process.env.MODELWARDEN_PARENT_SESSION;
      contract.rememberOutputRedaction(srv.url, undefined, "sA");
      contract.rememberOutputRedaction(srv.url, undefined, "sB");
      await srv.close();
    }
  });
});
