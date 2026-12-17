import assert from "node:assert/strict";
import http from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const PLUGIN_FILE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../modelwarden-pi.ts");
const mod = await import(pathToFileURL(PLUGIN_FILE).href);
const contract = mod._contract;

const TMP = mkdtempSync(path.join(os.tmpdir(), "mw-pi-stop-test-"));
after(() => rmSync(TMP, { recursive: true, force: true }));

function startServer(handler) {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      let body;
      try { body = raw ? JSON.parse(raw) : undefined; } catch { body = raw; }
      requests.push({ method: req.method, url: req.url, headers: req.headers, body });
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
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      for (const [k, v] of Object.entries(prev)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    });
}

describe("Pi Stop / agent_end hook", () => {
  test("bounce triggers follow-up message once and anti-loop guard blocks re-entry", async () => {
    contract.resetStopHookGuard();
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ action: "bounce", challenge: "Run pytest after editing handler.py." }));
    });
    const sentMessages = [];
    const pi = { sendMessage: (msg, opts) => sentMessages.push({ msg, opts }) };
    const ctx = { sessionManager: { getSessionId: () => "pi-sess-1" }, ui: { notify: () => {} } };
    const event = {
      messages: [
        { role: "user", content: "Fix handler.py" },
        { role: "assistant", content: [{ type: "text", text: "Fixed handler.py and all tests pass!" }] },
      ],
    };
    try {
      await withEnv(
        {
          MODELWARDEN_BASE_URL: srv.url,
          MODELWARDEN_DISCOVERY_FILE: path.join(TMP, "none.json"),
          MODELWARDEN_PARENT_SESSION: undefined,
        },
        async () => {
          const first = await contract.handleAgentEnd(event, ctx, pi);
          assert.equal(first.action, "bounce");
          assert.equal(first.challenge, "Run pytest after editing handler.py.");
          assert.equal(srv.requests.length, 1);
          assert.equal(srv.requests[0].url, "/v1/hooks/stop");
          assert.equal(srv.requests[0].body.client, "pi");
          assert.equal(srv.requests[0].body.session_id, "pi-sess-1");
          assert.equal(srv.requests[0].body.final_response, "Fixed handler.py and all tests pass!");
          assert.equal(srv.requests[0].body.user_prompt, "Fix handler.py");
          assert.equal(sentMessages.length, 1);
          assert.equal(sentMessages[0].opts.triggerTurn, true);

          // Re-entry hits anti-loop guard with zero HTTP calls.
          const second = await contract.handleAgentEnd(event, ctx, pi);
          assert.equal(second.action, "allow");
          assert.equal(second.skipped, "stop_hook_active");
          assert.equal(srv.requests.length, 1);
        },
      );
    } finally {
      await srv.close();
    }
  });

  test("subagent isolation forwards agent_id and truncates multibyte UTF-8 to <= 16 KiB", async () => {
    contract.resetStopHookGuard();
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ action: "allow" }));
    });
    const ctx = { sessionManager: { getSessionId: () => "pi-child-9" } };
    const huge = "🚀日本語é".repeat(4000);
    try {
      await withEnv(
        {
          MODELWARDEN_BASE_URL: srv.url,
          MODELWARDEN_DISCOVERY_FILE: path.join(TMP, "none.json"),
          MODELWARDEN_PARENT_SESSION: "pi-parent-1",
        },
        async () => {
          const res = await contract.handleAgentEnd({ final_response: huge }, ctx);
          assert.equal(res.action, "allow");
          const sent = srv.requests[0].body;
          assert.equal(sent.session_id, "pi-parent-1");
          assert.equal(sent.agent_id, "pi-child-9");
          const bytes = Buffer.byteLength(sent.final_response, "utf8");
          assert.ok(bytes > 0 && bytes <= 16 * 1024);
          assert.ok(!sent.final_response.includes("\ufffd"));
        },
      );
    } finally {
      await srv.close();
    }
  });

  test("strictly fail-open on unreachable proxy and explicit stop_hook_active=true", async () => {
    contract.resetStopHookGuard();
    const probe = http.createServer();
    await new Promise((r) => probe.listen(0, "127.0.0.1", r));
    const deadUrl = `http://127.0.0.1:${probe.address().port}`;
    await new Promise((r) => probe.close(r));
    const ctx = { sessionManager: { getSessionId: () => "pi-dead" } };

    await withEnv(
      { MODELWARDEN_BASE_URL: deadUrl, MODELWARDEN_DISCOVERY_FILE: path.join(TMP, "none.json") },
      async () => {
        const res = await contract.handleAgentEnd({ final_response: "done" }, ctx);
        assert.equal(res.action, "allow");
        const skipped = await contract.handleAgentEnd({ stop_hook_active: true, final_response: "done" }, ctx);
        assert.equal(skipped.skipped, "stop_hook_active");
      },
    );
  });
});
