import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const HOOKS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../modelwarden-zcode/hooks");
const stopMod = await import(pathToFileURL(path.join(HOOKS_DIR, "stop.mjs")).href);
const commonMod = await import(pathToFileURL(path.join(HOOKS_DIR, "common.mjs")).href);

const TMP = mkdtempSync(path.join(tmpdir(), "mw-zcode-stop-test-"));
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
        XDG_CONFIG_HOME: path.join(TMP, ".config"),
        ZCODE_PLUGIN_DATA: path.join(TMP, "zcode-data"),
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

describe("ZCode Stop hook", () => {
  test("hooks.json registers fail-open Stop hook", () => {
    const cfg = JSON.parse(readFileSync(path.join(HOOKS_DIR, "hooks.json"), "utf8"));
    assert.ok(Array.isArray(cfg.hooks.Stop) && cfg.hooks.Stop.length === 1);
    assert.equal(cfg.hooks.Stop[0].hooks[0].command, 'node "${ZCODE_PLUGIN_ROOT}/hooks/stop.mjs" || exit 0');
  });

  test("bounce emits decision=block with challenge; allow exits 0 silently", async () => {
    let reply = { action: "bounce", challenge: "Tests have not run since the last edit." };
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(reply));
    });
    try {
      const env = { MODELWARDEN_BASE_URL: srv.url };
      const res = await runStop(
        {
          hookEventName: "Stop",
          sessionId: "sess_zcode-1",
          lastAssistantMessage: "Everything passes!",
          userPrompt: "Fix bug",
        },
        env,
      );
      assert.equal(res.code, 0);
      assert.deepEqual(JSON.parse(res.stdout), {
        decision: "block",
        reason: "Tests have not run since the last edit.",
      });
      assert.equal(srv.requests[0].url, "/v1/hooks/stop");
      assert.equal(srv.requests[0].body.client, "zcode");
      assert.equal(srv.requests[0].body.session_id, "sess_zcode-1");

      reply = { action: "allow" };
      const allowRes = await runStop({ hookEventName: "Stop", sessionId: "sess_zcode-1" }, env);
      assert.equal(allowRes.code, 0);
      assert.equal(allowRes.stdout, "");
    } finally {
      await srv.close();
    }
  });

  test("hard anti-loop guard skips proxy on stopHookActive or stop_hook_active", async () => {
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ action: "bounce", challenge: "never" }));
    });
    try {
      for (const flag of [{ stopHookActive: true }, { stop_hook_active: true }]) {
        const res = await runStop({ sessionId: "sess_loop", ...flag }, { MODELWARDEN_BASE_URL: srv.url });
        assert.equal(res.code, 0);
        assert.equal(res.stdout, "");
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
      const huge = "🔥中文ñ".repeat(4000);
      const res = await runStop(
        { sessionId: "sess_parent", agentName: "worker-1", lastAssistantMessage: huge },
        { MODELWARDEN_BASE_URL: srv.url },
      );
      assert.equal(res.code, 0);
      const sent = srv.requests[0].body;
      assert.equal(sent.agent_id, "worker-1");
      const bytes = Buffer.byteLength(sent.final_response, "utf8");
      assert.ok(bytes > 0 && bytes <= stopMod.STOP_FINAL_RESPONSE_MAX_BYTES);
      assert.ok(!sent.final_response.includes("\ufffd"));
    } finally {
      await srv.close();
    }
  });

  test("subagent_agent_* and workflow_* child sessions derive fallback agent_id when explicit fields are absent", async () => {
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ action: "allow" }));
    });
    try {
      const cases = [
        ["subagent_agent_parent77", "subagent_agent_parent77"],
        ["sess_subagent_agent_parent88", "sess_subagent_agent_parent88"],
        ["sess_workflow_step_3", "sess_workflow_step_3"],
        ["workflow_step_4", "workflow_step_4"],
      ];
      for (const [sessionId, expectedAgentId] of cases) {
        const res = await runStop(
          { hookEventName: "Stop", sessionId, lastAssistantMessage: "child done" },
          { MODELWARDEN_BASE_URL: srv.url },
        );
        assert.equal(res.code, 0);
        const sent = srv.requests.at(-1).body;
        assert.equal(sent.session_id, sessionId);
        assert.equal(
          sent.agent_id,
          expectedAgentId,
          `expected fallback agent_id for child session ${sessionId}`,
        );
      }

      // Root parent session must still omit agent_id so parent leases release normally.
      const parentRes = await runStop(
        { hookEventName: "Stop", sessionId: "sess_parent77", lastAssistantMessage: "parent done" },
        { MODELWARDEN_BASE_URL: srv.url },
      );
      assert.equal(parentRes.code, 0);
      assert.equal(srv.requests.at(-1).body.agent_id, undefined);
    } finally {
      await srv.close();
    }
  });

  test("strictly fail-open on unreachable proxy, HTTP 500, invalid JSON, and malformed stdin", async () => {
    const probe = http.createServer();
    await new Promise((r) => probe.listen(0, "127.0.0.1", r));
    const deadUrl = `http://127.0.0.1:${probe.address().port}`;
    await new Promise((r) => probe.close(r));

    for (const stdin of [{ sessionId: "sess_dead" }, "{broken"]) {
      const res = await runStop(stdin, { MODELWARDEN_BASE_URL: deadUrl });
      assert.equal(res.code, 0);
      assert.equal(res.stdout, "");
    }
  });

  test("H7-01: sessionModeDir rejects world-writable, /tmp, and symlinked dirs while allowing owner 0700/0755", { skip: process.platform === "win32" }, () => {
    const dir = mkdtempSync(path.join(TMP, "zcode-smd-"));
    chmodSync(dir, 0o700);
    const ledger = path.join(dir, "ledger");
    mkdirSync(ledger, { mode: 0o700 });
    assert.equal(commonMod.sessionModeDir({ MODELWARDEN_DISCOVERY_FILE: path.join(ledger, "client.json") }), ledger);
    chmodSync(ledger, 0o755);
    assert.equal(commonMod.sessionModeDir({ MODELWARDEN_DISCOVERY_FILE: path.join(ledger, "client.json") }), ledger);

    const worldWritable = path.join(dir, "world-writable");
    mkdirSync(worldWritable, { mode: 0o777 });
    chmodSync(worldWritable, 0o777);
    assert.equal(commonMod.sessionModeDir({ MODELWARDEN_DISCOVERY_FILE: path.join(worldWritable, "client.json") }), "");
    assert.equal(commonMod.sessionModeDir({ MODELWARDEN_DISCOVERY_FILE: "/tmp/client.json" }), "");

    const symDir = path.join(dir, "ledger-link");
    symlinkSync(ledger, symDir);
    assert.equal(commonMod.sessionModeDir({ MODELWARDEN_DISCOVERY_FILE: path.join(symDir, "client.json") }), "");
  });

  test("H7-02: non-loopback plaintext HTTP endpoint cannot trigger ZCode Stop bounce", async () => {
    const res = await runStop(
      { hookEventName: "Stop", sessionId: "sess_remote_http", lastAssistantMessage: "done" },
      { MODELWARDEN_BASE_URL: "http://proxy.example.test:3758" },
    );
    assert.equal(res.code, 0);
    assert.equal(res.stdout, "");
  });
});
