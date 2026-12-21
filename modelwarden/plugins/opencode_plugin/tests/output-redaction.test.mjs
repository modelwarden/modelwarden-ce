import assert from "node:assert/strict";
import http from "node:http";
import { describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import path from "node:path";

const PLUGIN_FILE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../modelwarden-opencode.js");
const mod = await import(pathToFileURL(PLUGIN_FILE).href);
const contract = mod.ModelWardenPlugin._contract;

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

describe("OpenCode post-tool output redaction", () => {
  test("v1 and v2 mutate output in place on redact and stay inert when off", async () => {
    const srv = await startServer((_req, res, body) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      const redacted = { ...body.tool_result };
      if (typeof redacted.output === "string") redacted.output = "MASKED";
      if (Array.isArray(redacted.texts)) redacted.texts = redacted.texts.map(() => "MASKED_TEXT");
      if (redacted.metadata) redacted.metadata = { note: "CLEAN" };
      res.end(JSON.stringify({ recorded: true, extension_action: "redact", redacted_content: redacted }));
    });
    try {
      await withEnv({
        MODELWARDEN_BASE_URL: srv.url,
        MODELWARDEN_CLIENT_API_KEY: "test-key",
      }, async () => {
        // Off: no request, untouched
        contract.rememberOutputRedaction(srv.url, undefined);
        const offOut = { output: "SECRET", metadata: { note: "RAW" } };
        await contract.handleToolExecuteAfterV1({}, { sessionID: "s1", callID: "c1", tool: "bash" }, offOut);
        assert.equal(offOut.output, "SECRET");
        assert.equal(srv.requests.length, 0);

        // On (redact): V1 mutates output + metadata
        contract.rememberOutputRedaction(srv.url, { mode: "redact", fail_policy: "fail_open", codex_block_on_secret_leak: false });
        const v1Out = { output: "SECRET", metadata: { note: "RAW" } };
        await contract.handleToolExecuteAfterV1({}, { sessionID: "s1", callID: "c1", tool: "bash" }, v1Out);
        assert.equal(v1Out.output, "MASKED");
        assert.equal(v1Out.metadata.note, "CLEAN");

        // On (redact): V2 mutates output, text content items, metadata, and keeps image item
        const img = { type: "image", data: "abc" };
        const v2Event = {
          status: "completed",
          sessionID: "s1",
          id: "c2",
          tool: "read",
          result: { output: "SECRET", content: [img, { type: "text", text: "RAW_T" }], metadata: { note: "RAW" } },
        };
        await contract.handleToolExecuteAfterV2({}, v2Event);
        assert.equal(v2Event.result.output, "MASKED");
        assert.deepEqual(v2Event.result.content[0], img);
        assert.equal(v2Event.result.content[1].text, "MASKED_TEXT");
        assert.equal(v2Event.result.metadata.note, "CLEAN");
      });
    } finally {
      contract.rememberOutputRedaction(srv.url, undefined);
      await srv.close();
    }
  });

  test("v2 fail_closed blocks when proxy unreachable", async () => {
    const downUrl = "http://127.0.0.1:1";
    await withEnv({
      MODELWARDEN_BASE_URL: downUrl,
      MODELWARDEN_CLIENT_API_KEY: "test-key",
    }, async () => {
      contract.rememberOutputRedaction(downUrl, { mode: "redact", fail_policy: "fail_closed", codex_block_on_secret_leak: false });
      const event = {
        status: "completed",
        sessionID: "s2",
        id: "c3",
        tool: "bash",
        result: { output: "SECRET", content: [{ type: "text", text: "SECRET" }], metadata: { k: "v" } },
      };
      await contract.handleToolExecuteAfterV2({}, event);
      assert.match(event.result.output, /failed closed/);
      assert.match(event.result.content[0].text, /failed closed/);
      assert.deepEqual(event.result.metadata, {});
      contract.rememberOutputRedaction(downUrl, undefined);
    });
  });
});
