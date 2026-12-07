// Deterministic unit & wire tests for Vibe plugin correlation context forwarding,
// bounded soft-restart resilience, and structured deny/ask formatting.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  SOFT_RESTART_MAX_ELAPSED_MS,
  correlationHeaders,
  formatStructuredReason,
  isSoftRestartRetryableError,
  readEnvContextMap,
  resolveSoftRestartRetryConfig,
  sanitizeCorrelationValue,
  withSoftRestartRetry,
} from "../modelwarden-vibe/hooks/vibe-hook.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const VIBE_HOOK = path.resolve(HERE, "../modelwarden-vibe/hooks/vibe-hook.mjs");

function runVibe(mode, stdinObj, envOverrides = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [VIBE_HOOK, mode], {
      env: { PATH: process.env.PATH, HOME: envOverrides.HOME ?? tmpdir(), ...envOverrides },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (c) => { stdout += c; });
    child.stderr.on("data", (c) => { stderr += c; });
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
    child.stdin.end(typeof stdinObj === "string" ? stdinObj : JSON.stringify(stdinObj));
  });
}

async function reserveClosedPort() {
  const srv = net.createServer();
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  await new Promise((r) => srv.close(r));
  return port;
}

async function startMockProxy(handler, port = 0) {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : undefined;
      requests.push({ method: req.method, url: req.url, headers: req.headers, body });
      handler(req, res, body, requests.length);
    });
  });
  await new Promise((r) => server.listen(port, "127.0.0.1", r));
  return {
    port: server.address().port,
    url: `http://127.0.0.1:${server.address().port}`,
    requests,
    close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }),
  };
}

describe("Vibe correlation context, soft-restart resilience, and structured deny formatting", () => {
  test("resolves MODELWARDEN_* and client.json env_context_map, strips control chars, blocks secrets/leaks", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "mw-vibe-corr-"));
    try {
      const clientJson = path.join(dir, "client.json");
      writeFileSync(
        clientJson,
        JSON.stringify({
          version: 1,
          base_url: "http://127.0.0.1:3758",
          pid: process.pid,
          env_context_map: {
            terminal_id: "TMUX_PANE",
            terminal_generation: "TERM_GEN_ID",
            run_id: "GITHUB_RUN_ID",
            agent_label: "AGENT_ROLE",
            client_pid: "HOST_PID",
            tty_dev: "SSH_TTY",
          },
        }),
        { mode: 0o600 },
      );

      const env = {
        MODELWARDEN_DISCOVERY_FILE: clientJson,
        TMUX_PANE: " %31\r\nX-Injected: bad\x00 ",
        TERM_GEN_ID: "gen-9",
        GITHUB_RUN_ID: "run-" + "z".repeat(200),
        AGENT_ROLE: "vibe-worker",
        HOST_PID: "19901",
        SSH_TTY: "/dev/pts/14\x07",
        UNRELATED_ENV: "must-not-leak",
      };
      const headers = correlationHeaders(env);
      assert.equal(headers["X-ModelWarden-Terminal-Id"], "%31X-Injected: bad");
      assert.equal(headers["X-ModelWarden-Terminal-Generation"], "gen-9");
      assert.equal(headers["X-ModelWarden-Run-Id"].length, 128);
      assert.equal(headers["X-ModelWarden-Agent-Label"], "vibe-worker");
      assert.equal(headers["X-ModelWarden-Client-Pid"], "19901");
      assert.equal(headers["X-ModelWarden-Tty-Dev"], "/dev/pts/14");
      assert.ok(!JSON.stringify(headers).includes("must-not-leak"));

      const secretJson = path.join(dir, "secret.json");
      writeFileSync(
        secretJson,
        JSON.stringify({ version: 1, env_context_map: { terminal_id: "MISTRAL_API_KEY", run_id: "ACCESS_TOKEN" } }),
        { mode: 0o600 },
      );
      assert.deepEqual(readEnvContextMap({ MODELWARDEN_DISCOVERY_FILE: secretJson }), {});
      assert.equal(sanitizeCorrelationValue("\x00\x1b\r\n "), "");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("forwards correlation headers on pre_tool and post_tool", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "mw-vibe-wire-"));
    const proxy = await startMockProxy((req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(req.url === "/v1/hooks/tool-call" ? { decision: "none" } : { ok: true }));
    });
    try {
      const clientJson = path.join(dir, "client.json");
      writeFileSync(
        clientJson,
        JSON.stringify({
          version: 1,
          base_url: proxy.url,
          pid: process.pid,
          env_context_map: { terminal_id: "TMUX_PANE", run_id: "CI_JOB_ID" },
        }),
        { mode: 0o600 },
      );
      const env = {
        HOME: dir,
        MODELWARDEN_DISCOVERY_FILE: clientJson,
        MODELWARDEN_BASE_URL: proxy.url,
        TMUX_PANE: "%5",
        CI_JOB_ID: "vibe-run-88",
        MODELWARDEN_TERMINAL_GENERATION: "6",
        MODELWARDEN_AGENT_LABEL: "vibe-a",
        MODELWARDEN_CLIENT_PID: "8844",
        MODELWARDEN_TTY_DEV: "/dev/pts/6",
        LEAK_CHECK_SECRET: "do-not-leak",
      };

      const pre = await runVibe(
        "pre_tool",
        {
          hook_event_name: "pre_tool",
          session_id: "vibe-corr-1",
          tool_call_id: "tc-1",
          tool_name: "file_system.bash",
          tool_input: { command: "echo hi" },
        },
        env,
      );
      assert.equal(pre.code, 0);
      assert.equal(pre.stdout, "");

      const post = await runVibe(
        "post_tool",
        {
          hook_event_name: "post_tool",
          session_id: "vibe-corr-1",
          tool_call_id: "tc-1",
          tool_name: "file_system.bash",
          tool_status: "success",
        },
        env,
      );
      assert.equal(post.code, 0);

      assert.equal(proxy.requests.length, 2);
      for (const req of proxy.requests) {
        assert.equal(req.headers["x-modelwarden-terminal-id"], "%5", req.url);
        assert.equal(req.headers["x-modelwarden-terminal-generation"], "6", req.url);
        assert.equal(req.headers["x-modelwarden-run-id"], "vibe-run-88", req.url);
        assert.equal(req.headers["x-modelwarden-agent-label"], "vibe-a", req.url);
        assert.equal(req.headers["x-modelwarden-client-pid"], "8844", req.url);
        assert.equal(req.headers["x-modelwarden-tty-dev"], "/dev/pts/6", req.url);
        assert.ok(!JSON.stringify(req.headers).includes("do-not-leak"));
      }
    } finally {
      await proxy.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("soft-restart retry recovers on transient ECONNREFUSED, fails closed when down, never retries HTTP 500 or post-response", async () => {
    let attempts = 0;
    const out = await withSoftRestartRetry(
      async () => {
        attempts += 1;
        if (attempts <= 2) {
          throw Object.assign(new Error("refused"), {
            code: attempts === 1 ? "ECONNREFUSED" : "ECONNRESET",
            mwResponseReceived: false,
          });
        }
        return { status: 200, body: '{"decision":"none"}' };
      },
      { retryMs: 40, sleep: async () => {} },
    );
    assert.equal(out.status, 200);
    assert.equal(attempts, 3);

    let postResp = 0;
    await assert.rejects(
      withSoftRestartRetry(
        async () => {
          postResp += 1;
          throw Object.assign(new Error("reset"), { code: "ECONNRESET", mwResponseReceived: true });
        },
        { retryMs: 40, sleep: async () => {} },
      ),
    );
    assert.equal(postResp, 1);
    assert.equal(isSoftRestartRetryableError(Object.assign(new Error("dns"), { code: "ENOTFOUND" })), false);
    assert.equal(resolveSoftRestartRetryConfig(50_000).maxElapsedMs, SOFT_RESTART_MAX_ELAPSED_MS);

    const dir = mkdtempSync(path.join(tmpdir(), "mw-vibe-retry-"));
    try {
      const port = await reserveClosedPort();
      let lateProxy;
      const timer = setTimeout(async () => {
        lateProxy = await startMockProxy((_req, res) => {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ decision: "none" }));
        }, port);
      }, 30);
      try {
        const res = await runVibe(
          "pre_tool",
          {
            hook_event_name: "pre_tool",
            session_id: "vibe-soft-1",
            tool_call_id: "tc-soft",
            tool_name: "file_system.bash",
            tool_input: { command: "echo ok" },
          },
          {
            HOME: dir,
            MODELWARDEN_DISCOVERY_FILE: path.join(dir, "absent.json"),
            MODELWARDEN_BASE_URL: `http://127.0.0.1:${port}`,
            MODELWARDEN_SOFT_RESTART_RETRY_MS: "20,40,80,120",
          },
        );
        assert.equal(res.code, 0);
        assert.equal(res.stdout, "");
        assert.equal(lateProxy.requests.length, 1);
      } finally {
        clearTimeout(timer);
        if (lateProxy) await lateProxy.close();
      }

      const closedPort = await reserveClosedPort();
      const t0 = Date.now();
      const down = await runVibe(
        "pre_tool",
        {
          hook_event_name: "pre_tool",
          session_id: "vibe-down-1",
          tool_call_id: "tc-down",
          tool_name: "file_system.bash",
          tool_input: { command: "echo fail" },
        },
        {
          HOME: dir,
          MODELWARDEN_DISCOVERY_FILE: path.join(dir, "absent.json"),
          MODELWARDEN_BASE_URL: `http://127.0.0.1:${closedPort}`,
          MODELWARDEN_SOFT_RESTART_RETRY_MS: "30",
        },
      );
      assert.equal(down.code, 0);
      const parsed = JSON.parse(down.stdout);
      assert.equal(parsed.decision, "deny");
      assert.match(parsed.reason, /unreachable.*fail-closed/i);
      assert.ok(Date.now() - t0 < 2_000);

      const errProxy = await startMockProxy((_req, res) => {
        res.writeHead(500, { "content-type": "text/html" });
        res.end("<html><body>500 Error</body></html>");
      });
      try {
        const r500 = await runVibe(
          "pre_tool",
          {
            hook_event_name: "pre_tool",
            session_id: "vibe-500",
            tool_call_id: "tc-500",
            tool_name: "file_system.bash",
            tool_input: { command: "echo 500" },
          },
          {
            HOME: dir,
            MODELWARDEN_DISCOVERY_FILE: path.join(dir, "absent.json"),
            MODELWARDEN_BASE_URL: errProxy.url,
            MODELWARDEN_SOFT_RESTART_RETRY_MS: "30",
          },
        );
        assert.equal(errProxy.requests.length, 1);
        const parsed500 = JSON.parse(r500.stdout);
        assert.equal(parsed500.decision, "deny");
        assert.match(parsed500.reason, /HTTP 500/);
        assert.ok(!parsed500.reason.includes("<html>"));
      } finally {
        await errProxy.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("formats structured { code, rule_id, reason } cleanly on deny and ask", async () => {
    assert.equal(
      formatStructuredReason({ code: "policy_denied", rule_id: "rm_rf_root", reason: "Recursive delete blocked" }),
      "[rm_rf_root] Recursive delete blocked (code: policy_denied)",
    );
    assert.equal(
      formatStructuredReason({ code: "license_required", reason: "Licence required" }),
      "Licence required",
    );

    const dir = mkdtempSync(path.join(tmpdir(), "mw-vibe-struct-"));
    const proxy = await startMockProxy((_req, res, body) => {
      res.writeHead(200, { "content-type": "application/json" });
      if (body.tool_input?.command === "ask-cmd") {
        res.end(
          JSON.stringify({
            decision: "ask",
            code: "confirm_required",
            rule_id: "git_force_push",
            reason: "Force push rewrites history",
          }),
        );
      } else {
        res.end(
          JSON.stringify({
            decision: "deny",
            code: "extension_denied",
            rule_id: "ext.no_prod_deploy",
            reason: "Production deploy blocked",
          }),
        );
      }
    });
    try {
      const env = {
        HOME: dir,
        MODELWARDEN_DISCOVERY_FILE: path.join(dir, "absent.json"),
        MODELWARDEN_BASE_URL: proxy.url,
      };
      const denyRes = await runVibe(
        "pre_tool",
        {
          hook_event_name: "pre_tool",
          session_id: "vibe-s1",
          tool_call_id: "tc-s1",
          tool_name: "file_system.bash",
          tool_input: { command: "deploy" },
        },
        env,
      );
      const denyOut = JSON.parse(denyRes.stdout);
      assert.equal(denyOut.decision, "deny");
      assert.equal(
        denyOut.reason,
        "Blocked by ModelWarden: [ext.no_prod_deploy] Production deploy blocked (code: extension_denied)",
      );

      const askRes = await runVibe(
        "pre_tool",
        {
          hook_event_name: "pre_tool",
          session_id: "vibe-s2",
          tool_call_id: "tc-s2",
          tool_name: "file_system.bash",
          tool_input: { command: "ask-cmd" },
        },
        env,
      );
      const askOut = JSON.parse(askRes.stdout);
      assert.equal(askOut.decision, "deny");
      assert.match(askOut.reason, /\[git_force_push\] Force push rewrites history \(code: confirm_required\)/);
    } finally {
      await proxy.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
