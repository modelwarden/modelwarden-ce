import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const PACKAGE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HOOKS = path.join(PACKAGE, "modelwarden-cc", "hooks");
const stopMod = await import(pathToFileURL(path.join(HOOKS, "stop.mjs")).href);

const TMP = mkdtempSync(path.join(tmpdir(), "mw-cc-stop-test-"));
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
    const child = spawn(process.execPath, [path.join(HOOKS, "stop.mjs")], {
      env: {
        PATH: process.env.PATH ?? "",
        HOME: TMP,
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

describe("Claude Code Stop hook", () => {
  test("hooks.json registers fail-open Stop hook", () => {
    const cfg = JSON.parse(readFileSync(path.join(HOOKS, "hooks.json"), "utf8"));
    assert.ok(Array.isArray(cfg.hooks.Stop) && cfg.hooks.Stop.length === 1);
    const entry = cfg.hooks.Stop[0].hooks[0];
    assert.equal(entry.command, 'sh "${CLAUDE_PLUGIN_ROOT}/hooks/run-hook.sh" stop');
    assert.equal(entry.onFailure, undefined);
  });

  test("bounce emits decision=block with challenge; allow/record_receipt exit 0 silently", async () => {
    let reply = { action: "bounce", challenge: "Run cargo test after editing src/lib.rs." };
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(reply));
    });
    try {
      const env = { CLAUDE_PLUGIN_OPTION_PROXY_URL: srv.url };
      const bounced = await runStop(
        {
          hook_event_name: "Stop",
          session_id: "cc-stop-1",
          last_assistant_message: "All done!",
          user_prompt: "Fix lib.rs",
        },
        env,
      );
      assert.equal(bounced.code, 0);
      assert.deepEqual(JSON.parse(bounced.stdout), {
        decision: "block",
        reason: "Run cargo test after editing src/lib.rs.",
      });
      assert.equal(srv.requests.length, 1);
      assert.equal(srv.requests[0].url, "/v1/hooks/stop");
      assert.equal(srv.requests[0].body.client, "claude-code");
      assert.equal(srv.requests[0].body.session_id, "cc-stop-1");
      assert.equal(srv.requests[0].body.final_response, "All done!");
      assert.equal(srv.requests[0].body.user_prompt, "Fix lib.rs");

      for (const action of ["allow", "record_receipt"]) {
        reply = { action, challenge: null };
        const res = await runStop({ hook_event_name: "Stop", session_id: "cc-stop-1", last_assistant_message: "ok" }, env);
        assert.equal(res.code, 0);
        assert.equal(res.stdout, "");
      }
    } finally {
      await srv.close();
    }
  });

  test("hard anti-loop guard skips proxy when stop_hook_active is true", async () => {
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ action: "bounce", challenge: "should never be called" }));
    });
    try {
      const res = await runStop(
        { hook_event_name: "Stop", session_id: "cc-loop-1", stop_hook_active: true, last_assistant_message: "retry" },
        { CLAUDE_PLUGIN_OPTION_PROXY_URL: srv.url },
      );
      assert.equal(res.code, 0);
      assert.equal(res.stdout, "");
      assert.equal(srv.requests.length, 0);
    } finally {
      await srv.close();
    }
  });

  test("subagent isolation forwards agent_id and truncates multibyte UTF-8 final_response to <= 16 KiB", async () => {
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ action: "allow" }));
    });
    try {
      const huge = "🚀日本語é".repeat(4000); // > 40 KiB multibyte UTF-8
      assert.ok(Buffer.byteLength(huge, "utf8") > stopMod.STOP_FINAL_RESPONSE_MAX_BYTES);
      const res = await runStop(
        {
          hook_event_name: "Stop",
          session_id: "cc-parent-1",
          agent_id: "subagent-42",
          last_assistant_message: huge,
        },
        { CLAUDE_PLUGIN_OPTION_PROXY_URL: srv.url },
      );
      assert.equal(res.code, 0);
      assert.equal(res.stdout, "");
      assert.equal(srv.requests.length, 1);
      const sent = srv.requests[0].body;
      assert.equal(sent.agent_id, "subagent-42");
      const sentBytes = Buffer.byteLength(sent.final_response, "utf8");
      assert.ok(sentBytes > 0 && sentBytes <= stopMod.STOP_FINAL_RESPONSE_MAX_BYTES);
      // Re-encoding round-trips cleanly without replacement characters.
      assert.equal(Buffer.from(sent.final_response, "utf8").toString("utf8"), sent.final_response);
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

    const unreach = await runStop(
      { hook_event_name: "Stop", session_id: "cc-dead", last_assistant_message: "hi" },
      { CLAUDE_PLUGIN_OPTION_PROXY_URL: deadUrl },
    );
    assert.equal(unreach.code, 0);
    assert.equal(unreach.stdout, "");

    const badStdin = await runStop("{not-json", { CLAUDE_PLUGIN_OPTION_PROXY_URL: deadUrl });
    assert.equal(badStdin.code, 0);
    assert.equal(badStdin.stdout, "");

    let status = 500;
    let body = "internal error";
    const srv = await startServer((_req, res) => {
      res.writeHead(status, { "content-type": "text/plain" });
      res.end(body);
    });
    try {
      const err500 = await runStop(
        { hook_event_name: "Stop", session_id: "cc-500", last_assistant_message: "hi" },
        { CLAUDE_PLUGIN_OPTION_PROXY_URL: srv.url },
      );
      assert.equal(err500.code, 0);
      assert.equal(err500.stdout, "");

      status = 200;
      body = "not valid json";
      const badJson = await runStop(
        { hook_event_name: "Stop", session_id: "cc-badjson", last_assistant_message: "hi" },
        { CLAUDE_PLUGIN_OPTION_PROXY_URL: srv.url },
      );
      assert.equal(badJson.code, 0);
      assert.equal(badJson.stdout, "");
    } finally {
      await srv.close();
    }
  });

  test("H7-02: non-loopback plaintext HTTP endpoint cannot trigger Stop bounce", async () => {
    const res = await runStop(
      { hook_event_name: "Stop", session_id: "cc-remote-http", last_assistant_message: "done" },
      { MODELWARDEN_BASE_URL: "http://proxy.example.test:3758" },
    );
    assert.equal(res.code, 0);
    assert.equal(res.stdout, "");
  });
});
