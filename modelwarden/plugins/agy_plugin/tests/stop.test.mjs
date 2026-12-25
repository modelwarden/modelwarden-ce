import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const PLUGIN_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../modelwarden-agy");
const HOOKS_DIR = path.join(PLUGIN_DIR, "hooks");
const stopMod = await import(pathToFileURL(path.join(HOOKS_DIR, "stop.mjs")).href);

const TMP = mkdtempSync(path.join(os.tmpdir(), "mw-agy-stop-test-"));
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

function runStop(stdin, env = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [path.join(HOOKS_DIR, "stop.mjs")], {
      env: {
        PATH: process.env.PATH ?? "",
        HOME: TMP,
        PLUGIN_DATA: path.join(TMP, "data"),
        MODELWARDEN_DISCOVERY_FILE: path.join(TMP, "no-discovery.json"),
        ...env,
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (c) => (stdout += c));
    child.stderr.on("data", (c) => (stderr += c));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
    child.stdin.end(typeof stdin === "string" ? stdin : JSON.stringify(stdin));
  });
}

describe("Antigravity Stop hook", () => {
  test("hooks.json registers flat fail-open Stop hook", () => {
    const cfg = JSON.parse(readFileSync(path.join(PLUGIN_DIR, "hooks.json"), "utf8"));
    const stopArr = cfg["modelwarden-agy"].Stop;
    assert.ok(Array.isArray(stopArr) && stopArr.length === 1);
    assert.equal(stopArr[0].command, "sh ./hooks/run-hook.sh stop");
    assert.equal(stopArr[0].onFailure, undefined);
  });

  test("bounce emits Antigravity decision=continue with challenge; USER_CANCELED releases leases without bouncing", async () => {
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ action: "bounce", challenge: "Verify edits with tests." }));
    });
    try {
      const env = { MODELWARDEN_BASE_URL: srv.url };
      const bounced = await runStop(
        {
          conversationId: "agy-conv-1",
          terminationReason: "NO_TOOL_CALL",
          continuationActive: false,
          lastUserInput: "Update parser",
          lastAssistantMessage: "Updated parser.",
        },
        env,
      );
      assert.equal(bounced.code, 0);
      assert.deepEqual(JSON.parse(bounced.stdout), {
        decision: "continue",
        reason: "Verify edits with tests.",
      });
      assert.equal(srv.requests.length, 1);
      assert.equal(srv.requests[0].url, "/v1/hooks/stop");
      assert.equal(srv.requests[0].body.client, "antigravity");
      assert.equal(srv.requests[0].body.session_id, "agy-conv-1");

      // USER_CANCELED still POSTs so leases are released, but never bounces.
      const canceled = await runStop(
        {
          conversationId: "agy-conv-1",
          terminationReason: "USER_CANCELED",
          continuationActive: false,
        },
        env,
      );
      assert.equal(canceled.code, 0);
      assert.deepEqual(JSON.parse(canceled.stdout), {});
      assert.equal(srv.requests.length, 2);
    } finally {
      await srv.close();
    }
  });

  test("hard anti-loop guard skips proxy on continuationActive=true or stop_hook_active=true", async () => {
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ action: "bounce", challenge: "never" }));
    });
    try {
      for (const flag of [{ continuationActive: true }, { stop_hook_active: true }]) {
        const res = await runStop({ conversationId: "agy-loop", ...flag }, { MODELWARDEN_BASE_URL: srv.url });
        assert.equal(res.code, 0);
        assert.deepEqual(JSON.parse(res.stdout), {});
      }
      assert.equal(srv.requests.length, 0);
    } finally {
      await srv.close();
    }
  });

  test("subagent isolation forwards agent_id and truncates multibyte UTF-8 to <= 16 KiB", async () => {
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ action: "allow" }));
    });
    try {
      const huge = "🎯漢字ü".repeat(4000);
      const res = await runStop(
        { conversationId: "agy-child-1", lastAssistantMessage: huge },
        { MODELWARDEN_BASE_URL: srv.url, MODELWARDEN_PARENT_SESSION: "agy-parent-1" },
      );
      assert.equal(res.code, 0);
      assert.deepEqual(JSON.parse(res.stdout), {});
      const sent = srv.requests[0].body;
      assert.equal(sent.session_id, "agy-parent-1");
      assert.equal(sent.agent_id, "agy-child-1");
      const bytes = Buffer.byteLength(sent.final_response, "utf8");
      assert.ok(bytes > 0 && bytes <= stopMod.STOP_FINAL_RESPONSE_MAX_BYTES);
      assert.ok(!sent.final_response.includes("\ufffd"));
    } finally {
      await srv.close();
    }
  });

  test("strictly fail-open on unreachable proxy, HTTP 500, invalid JSON, and malformed stdin", async () => {
    const probe = http.createServer();
    await new Promise((r) => probe.listen(0, "127.0.0.1", r));
    const deadUrl = `http://127.0.0.1:${probe.address().port}`;
    await new Promise((r) => probe.close(r));

    for (const stdin of [{ conversationId: "agy-dead" }, "not-json"]) {
      const res = await runStop(stdin, { MODELWARDEN_BASE_URL: deadUrl });
      assert.equal(res.code, 0);
      assert.deepEqual(JSON.parse(res.stdout), {});
    }

    const srv = await startServer((_req, res) => {
      res.writeHead(500, { "content-type": "text/plain" });
      res.end("boom");
    });
    try {
      const res = await runStop({ conversationId: "agy-500" }, { MODELWARDEN_BASE_URL: srv.url });
      assert.equal(res.code, 0);
      assert.deepEqual(JSON.parse(res.stdout), {});
    } finally {
      await srv.close();
    }
  });

  test("H7-02: non-loopback plaintext HTTP endpoint cannot trigger Antigravity Stop continue/bounce", async () => {
    const res = await runStop(
      { conversationId: "agy-remote-http", lastAssistantMessage: "done" },
      { MODELWARDEN_BASE_URL: "http://proxy.example.test:3758" },
    );
    assert.equal(res.code, 0);
    assert.deepEqual(JSON.parse(res.stdout), {});
  });
});
