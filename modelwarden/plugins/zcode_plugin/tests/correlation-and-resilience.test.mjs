// Deterministic unit & wire tests for ZCode plugin correlation context forwarding,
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
} from "../modelwarden-zcode/hooks/common.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const HOOKS_DIR = path.resolve(HERE, "../modelwarden-zcode/hooks");

function runHook(script, stdinObj, envOverrides = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [path.join(HOOKS_DIR, script)], {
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

describe("ZCode correlation context, soft-restart resilience, and structured deny formatting", () => {
  test("resolves MODELWARDEN_* and client.json env_context_map, strips control chars, refuses secrets/unmapped env", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "mw-zcode-corr-"));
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
        TMUX_PANE: " %55\r\nX-Injected: bad\x00 ",
        TERM_GEN_ID: "gen-3",
        GITHUB_RUN_ID: "run-" + "q".repeat(200),
        AGENT_ROLE: "zcode-worker",
        HOST_PID: "22334",
        SSH_TTY: "/dev/pts/10\x07",
        UNRELATED_ENV: "must-not-leak",
      };
      const headers = correlationHeaders(env);
      assert.equal(headers["X-ModelWarden-Terminal-Id"], "%55X-Injected: bad");
      assert.equal(headers["X-ModelWarden-Terminal-Generation"], "gen-3");
      assert.equal(headers["X-ModelWarden-Run-Id"].length, 128);
      assert.equal(headers["X-ModelWarden-Agent-Label"], "zcode-worker");
      assert.equal(headers["X-ModelWarden-Client-Pid"], "22334");
      assert.equal(headers["X-ModelWarden-Tty-Dev"], "/dev/pts/10");
      assert.ok(!JSON.stringify(headers).includes("must-not-leak"));

      const secretJson = path.join(dir, "secret.json");
      writeFileSync(
        secretJson,
        JSON.stringify({ version: 1, env_context_map: { terminal_id: "OPENAI_API_KEY", run_id: "BEARER_TOKEN" } }),
        { mode: 0o600 },
      );
      assert.deepEqual(readEnvContextMap({ MODELWARDEN_DISCOVERY_FILE: secretJson }), {});
      assert.equal(sanitizeCorrelationValue("\x00\x1b\r\n "), "");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("forwards correlation headers on tool-call and session-mode", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "mw-zcode-wire-"));
    const proxy = await startMockProxy((req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      if (req.url === "/v1/hooks/session-mode") {
        res.end(JSON.stringify({ ok: true, message: "Audit mode enabled." }));
      } else {
        res.end(JSON.stringify({ decision: "none" }));
      }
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
        ZCODE_PLUGIN_DATA: path.join(dir, "data"),
        MODELWARDEN_DISCOVERY_FILE: clientJson,
        MODELWARDEN_BASE_URL: proxy.url,
        TMUX_PANE: "%8",
        CI_JOB_ID: "zc-run-12",
        MODELWARDEN_TERMINAL_GENERATION: "7",
        MODELWARDEN_AGENT_LABEL: "zcode-a",
        MODELWARDEN_CLIENT_PID: "6655",
        MODELWARDEN_TTY_DEV: "/dev/pts/11",
        UNRELATED_SECRET: "never-leak",
      };

      const pre = await runHook(
        "pre-tool-use.mjs",
        { session_id: "zc-corr-1", tool_use_id: "tu-1", tool_name: "Bash", tool_input: { command: "echo hi" } },
        env,
      );
      assert.equal(pre.code, 0);
      assert.equal(pre.stdout, "");

      const mode = await runHook(
        "user-prompt-submit.mjs",
        { session_id: "zc-corr-1", prompt: "modelwarden: audit 30m" },
        env,
      );
      assert.equal(mode.code, 0);

      assert.equal(proxy.requests.length, 2);
      for (const req of proxy.requests) {
        assert.equal(req.headers["x-modelwarden-terminal-id"], "%8", req.url);
        assert.equal(req.headers["x-modelwarden-terminal-generation"], "7", req.url);
        assert.equal(req.headers["x-modelwarden-run-id"], "zc-run-12", req.url);
        assert.equal(req.headers["x-modelwarden-agent-label"], "zcode-a", req.url);
        assert.equal(req.headers["x-modelwarden-client-pid"], "6655", req.url);
        assert.equal(req.headers["x-modelwarden-tty-dev"], "/dev/pts/11", req.url);
        assert.ok(!JSON.stringify(req.headers).includes("never-leak"));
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

    const dir = mkdtempSync(path.join(tmpdir(), "mw-zcode-retry-"));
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
        const res = await runHook(
          "pre-tool-use.mjs",
          { session_id: "zc-soft-1", tool_use_id: "tu-soft", tool_name: "Bash", tool_input: { command: "echo ok" } },
          {
            HOME: dir,
            ZCODE_PLUGIN_DATA: path.join(dir, "data"),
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
      const down = await runHook(
        "pre-tool-use.mjs",
        { session_id: "zc-down-1", tool_use_id: "tu-down", tool_name: "Bash", tool_input: { command: "echo fail" } },
        {
          HOME: dir,
          ZCODE_PLUGIN_DATA: path.join(dir, "data"),
          MODELWARDEN_DISCOVERY_FILE: path.join(dir, "absent.json"),
          MODELWARDEN_BASE_URL: `http://127.0.0.1:${closedPort}`,
          MODELWARDEN_SOFT_RESTART_RETRY_MS: "30",
        },
      );
      assert.equal(down.code, 0);
      const parsed = JSON.parse(down.stdout).hookSpecificOutput;
      assert.equal(parsed.permissionDecision, "deny");
      assert.match(parsed.permissionDecisionReason, /unreachable.*fail-closed/i);
      assert.ok(Date.now() - t0 < 2_000);

      const errProxy = await startMockProxy((_req, res) => {
        res.writeHead(500, { "content-type": "text/html" });
        res.end("<html><body>500 Error</body></html>");
      });
      try {
        const r500 = await runHook(
          "pre-tool-use.mjs",
          { session_id: "zc-500", tool_use_id: "tu-500", tool_name: "Bash", tool_input: { command: "echo 500" } },
          {
            HOME: dir,
            ZCODE_PLUGIN_DATA: path.join(dir, "data"),
            MODELWARDEN_DISCOVERY_FILE: path.join(dir, "absent.json"),
            MODELWARDEN_BASE_URL: errProxy.url,
            MODELWARDEN_SOFT_RESTART_RETRY_MS: "30",
          },
        );
        assert.equal(errProxy.requests.length, 1);
        const parsed500 = JSON.parse(r500.stdout).hookSpecificOutput;
        assert.equal(parsed500.permissionDecision, "deny");
        assert.match(parsed500.permissionDecisionReason, /HTTP 500/);
        assert.ok(!parsed500.permissionDecisionReason.includes("<html>"));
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

    const dir = mkdtempSync(path.join(tmpdir(), "mw-zcode-struct-"));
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
        ZCODE_PLUGIN_DATA: path.join(dir, "data"),
        MODELWARDEN_DISCOVERY_FILE: path.join(dir, "absent.json"),
        MODELWARDEN_BASE_URL: proxy.url,
      };
      const denyRes = await runHook(
        "pre-tool-use.mjs",
        { session_id: "zc-s1", tool_use_id: "tu-s1", tool_name: "Bash", tool_input: { command: "deploy" } },
        env,
      );
      const denyOut = JSON.parse(denyRes.stdout).hookSpecificOutput;
      assert.equal(denyOut.permissionDecision, "deny");
      assert.equal(
        denyOut.permissionDecisionReason,
        "Blocked by ModelWarden: [ext.no_prod_deploy] Production deploy blocked (code: extension_denied)",
      );

      const askRes = await runHook(
        "pre-tool-use.mjs",
        { session_id: "zc-s2", tool_use_id: "tu-s2", tool_name: "Bash", tool_input: { command: "ask-cmd" } },
        env,
      );
      const askOut = JSON.parse(askRes.stdout).hookSpecificOutput;
      assert.equal(askOut.permissionDecision, "ask");
      assert.match(
        askOut.permissionDecisionReason,
        /\[git_force_push\] Force push rewrites history \(code: confirm_required\)/,
      );
    } finally {
      await proxy.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
