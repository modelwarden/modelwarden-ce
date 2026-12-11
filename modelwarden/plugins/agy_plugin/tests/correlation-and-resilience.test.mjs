// Deterministic unit & wire tests for correlation context forwarding,
// bounded soft-restart resilience, and structured deny/ask formatting.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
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
} from "../modelwarden-agy/hooks/common.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const HOOKS_DIR = path.resolve(HERE, "../modelwarden-agy/hooks");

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

test("correlationHeaders: resolves MODELWARDEN_* and client.json env_context_map, strips control chars, blocks secrets/leaks", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "mw-agy-corr-"));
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
          terminal_generation: "TERM_GEN_CUSTOM",
          run_id: "GITHUB_RUN_ID",
          agent_label: "AGENT_ROLE",
          client_pid: "HOST_PID",
          tty_dev: "SSH_TTY",
          // Secret-named or unknown keys must be refused/ignored.
          unrelated_extra: "SOME_EXTRA_VAR",
        },
      }),
      { mode: 0o600 },
    );

    const env = {
      MODELWARDEN_DISCOVERY_FILE: clientJson,
      TMUX_PANE: "  %42\r\nX-Injected: bad\x00  ",
      TERM_GEN_CUSTOM: "gen-7",
      GITHUB_RUN_ID: "run-" + "x".repeat(200),
      AGENT_ROLE: "worker-alpha",
      HOST_PID: "42424",
      SSH_TTY: "/dev/pts/9\x07",
      SOME_EXTRA_VAR: "must-not-leak",
      UNMAPPED_SECRET_ENV: "top-secret-value",
    };

    const headers = correlationHeaders(env);
    assert.equal(headers["X-ModelWarden-Terminal-Id"], "%42X-Injected: bad");
    assert.equal(headers["X-ModelWarden-Terminal-Generation"], "gen-7");
    assert.equal(headers["X-ModelWarden-Run-Id"].length, 128);
    assert.ok(headers["X-ModelWarden-Run-Id"].startsWith("run-xxx"));
    assert.equal(headers["X-ModelWarden-Agent-Label"], "worker-alpha");
    assert.equal(headers["X-ModelWarden-Client-Pid"], "42424");
    assert.equal(headers["X-ModelWarden-Tty-Dev"], "/dev/pts/9");
    assert.equal(Object.keys(headers).length, 6);
    assert.ok(!JSON.stringify(headers).includes("must-not-leak"));
    assert.ok(!JSON.stringify(headers).includes("top-secret-value"));

    // Direct MODELWARDEN_* takes precedence over env_context_map; empty values omit headers.
    const direct = correlationHeaders(
      {
        ...env,
        MODELWARDEN_TERMINAL_ID: "direct-term",
        MODELWARDEN_CLIENT_PID: "not-numeric",
        HOST_PID: "also-bad",
        SSH_TTY: " \x00\n\t ",
      },
      { fallbackPid: 9876 },
    );
    assert.equal(direct["X-ModelWarden-Terminal-Id"], "direct-term");
    assert.equal(direct["X-ModelWarden-Client-Pid"], "9876");
    assert.equal("X-ModelWarden-Tty-Dev" in direct, false);

    // Secret-looking env names in env_context_map are refused.
    const secretMap = path.join(dir, "secret-client.json");
    writeFileSync(
      secretMap,
      JSON.stringify({
        version: 1,
        env_context_map: {
          terminal_id: "OPENAI_API_KEY",
          run_id: "GITHUB_TOKEN",
          agent_label: "DB_PASSWORD",
          tty_dev: "MY_SECRET_VALUE",
        },
      }),
      { mode: 0o600 },
    );
    assert.deepEqual(readEnvContextMap({ MODELWARDEN_DISCOVERY_FILE: secretMap }), {});
    assert.equal(sanitizeCorrelationValue("\x00\x1b\r\n  "), "");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("correlation headers forward end-to-end on tool-call, tool-outcome, and session-mode", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "mw-agy-corr-wire-"));
  const proxy = await startMockProxy((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    if (req.url === "/v1/hooks/session-mode") {
      res.end(JSON.stringify({ ok: true, message: "Audit mode set." }));
    } else if (req.url === "/v1/hooks/tool-call") {
      res.end(JSON.stringify({ decision: "none" }));
    } else {
      res.end(JSON.stringify({ ok: true }));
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
        env_context_map: {
          terminal_id: "TMUX_PANE",
          run_id: "CI_RUN_ID",
        },
      }),
      { mode: 0o600 },
    );
    const baseEnv = {
      HOME: dir,
      XDG_CONFIG_HOME: dir,
      XDG_STATE_HOME: dir,
      MODELWARDEN_DISCOVERY_FILE: clientJson,
      MODELWARDEN_BASE_URL: proxy.url,
      TMUX_PANE: "%9",
      CI_RUN_ID: "build-55",
      MODELWARDEN_AGENT_LABEL: "builder\r\n-1",
      MODELWARDEN_TERMINAL_GENERATION: "3",
      MODELWARDEN_CLIENT_PID: "7777",
      MODELWARDEN_TTY_DEV: "/dev/pts/4",
      UNRELATED_API_KEY: "should-never-appear",
    };

    const pre = await runHook(
      "pre-tool-use.mjs",
      { conversationId: "conv-corr-1", toolCall: { id: "c1", name: "run_command", args: { CommandLine: "echo ok" } } },
      baseEnv,
    );
    assert.equal(pre.code, 0);
    assert.equal(pre.stdout, "");

    const post = await runHook(
      "tool-outcome.mjs",
      { conversationId: "conv-corr-1", toolCall: { id: "c1", name: "run_command" } },
      baseEnv,
    );
    assert.equal(post.code, 0);

    const mode = await runHook(
      "pre-invocation.mjs",
      { conversationId: "conv-corr-1", executionId: "owner-corr-event", invocationNum: 0, lastUserInput: "/modelwarden-audit 30m" },
      baseEnv,
    );
    assert.equal(mode.code, 0);

    assert.equal(proxy.requests.length, 3);
    for (const req of proxy.requests) {
      assert.equal(req.headers["x-modelwarden-terminal-id"], "%9", req.url);
      assert.equal(req.headers["x-modelwarden-terminal-generation"], "3", req.url);
      assert.equal(req.headers["x-modelwarden-run-id"], "build-55", req.url);
      assert.equal(req.headers["x-modelwarden-agent-label"], "builder-1", req.url);
      assert.equal(req.headers["x-modelwarden-client-pid"], "7777", req.url);
      assert.equal(req.headers["x-modelwarden-tty-dev"], "/dev/pts/4", req.url);
      assert.ok(!JSON.stringify(req.headers).includes("should-never-appear"));
    }
  } finally {
    await proxy.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("withSoftRestartRetry: recovers from transient ECONNREFUSED/ECONNRESET, never retries HTTP/post-response/exceeded budget", async () => {
  const slept = [];
  let attempts = 0;
  const recovered = await withSoftRestartRetry(
    async () => {
      attempts += 1;
      if (attempts <= 2) {
        const err = new Error(attempts === 1 ? "connect ECONNREFUSED" : "socket hang up");
        err.code = attempts === 1 ? "ECONNREFUSED" : "ECONNRESET";
        err.mwResponseReceived = false;
        throw err;
      }
      return { status: 200, body: '{"decision":"none"}' };
    },
    { retryMs: 40, sleep: async (ms) => { slept.push(ms); } },
  );
  assert.equal(recovered.status, 200);
  assert.equal(attempts, 3);
  assert.equal(slept.length, 2);

  // Never retry after response has been received.
  let postRespAttempts = 0;
  await assert.rejects(
    withSoftRestartRetry(
      async () => {
        postRespAttempts += 1;
        const err = new Error("reset mid-body");
        err.code = "ECONNRESET";
        err.mwResponseReceived = true;
        throw err;
      },
      { retryMs: 40, sleep: async () => {} },
    ),
  );
  assert.equal(postRespAttempts, 1);

  // Never retry non-connection errors (e.g., DNS / destination refusal).
  assert.equal(isSoftRestartRetryableError(Object.assign(new Error("dns"), { code: "ENOTFOUND" })), false);
  assert.equal(isSoftRestartRetryableError(Object.assign(new Error("dest"), { code: "MW_DESTINATION_REFUSED" })), false);

  // Retry budget is strictly clamped <= 2500 ms.
  assert.equal(resolveSoftRestartRetryConfig(99_999).maxElapsedMs, SOFT_RESTART_MAX_ELAPSED_MS);
});

test("PreToolUse: soft-restart transient ECONNREFUSED recovers, permanent-down fails closed cleanly, HTTP 500 never retries", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "mw-agy-retry-"));
  try {
    // 1. Transient ECONNREFUSED recovery: port starts closed, server binds after ~30ms while hook retries.
    const port = await reserveClosedPort();
    let lateProxy;
    const bindTimer = setTimeout(async () => {
      lateProxy = await startMockProxy((_req, res) => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ decision: "none" }));
      }, port);
    }, 30);

    try {
      const recovered = await runHook(
        "pre-tool-use.mjs",
        { conversationId: "conv-soft-1", toolCall: { id: "c1", name: "run_command", args: { CommandLine: "echo ok" } } },
        {
          HOME: dir,
          XDG_STATE_HOME: dir,
          MODELWARDEN_DISCOVERY_FILE: path.join(dir, "absent.json"),
          MODELWARDEN_BASE_URL: `http://127.0.0.1:${port}`,
          MODELWARDEN_SOFT_RESTART_RETRY_MS: "20,40,80,120",
        },
      );
      assert.equal(recovered.code, 0);
      assert.equal(recovered.stdout, "", `expected recovery none verdict, got: ${recovered.stdout}`);
      assert.equal(lateProxy.requests.length, 1);
    } finally {
      clearTimeout(bindTimer);
      if (lateProxy) await lateProxy.close();
    }

    // 2. Permanent-down fails closed within bounded retry window (< 50ms retry budget).
    const closedPort = await reserveClosedPort();
    const startMs = Date.now();
    const denied = await runHook(
      "pre-tool-use.mjs",
      { conversationId: "conv-down-1", toolCall: { id: "c2", name: "run_command", args: { CommandLine: "echo fail" } } },
      {
        HOME: dir,
        XDG_STATE_HOME: dir,
        MODELWARDEN_DISCOVERY_FILE: path.join(dir, "absent.json"),
        MODELWARDEN_BASE_URL: `http://127.0.0.1:${closedPort}`,
        MODELWARDEN_SOFT_RESTART_RETRY_MS: "30",
      },
    );
    const elapsed = Date.now() - startMs;
    assert.equal(denied.code, 0);
    const parsed = JSON.parse(denied.stdout);
    assert.equal(parsed.decision, "deny");
    assert.match(parsed.reason, /unreachable.*fail-closed/i);
    assert.ok(!parsed.reason.includes("<html"), "no raw HTML in error");
    assert.ok(elapsed < 2_000, `bounded retry must stay fast in tests, took ${elapsed}ms`);

    // 3. HTTP 500 with raw HTML body NEVER retries and NEVER echoes HTML.
    const errProxy = await startMockProxy((_req, res) => {
      res.writeHead(500, { "content-type": "text/html" });
      res.end("<html><body><h1>500 Internal Error</h1></body></html>");
    });
    try {
      const http500 = await runHook(
        "pre-tool-use.mjs",
        { conversationId: "conv-500-1", toolCall: { id: "c3", name: "run_command", args: { CommandLine: "echo 500" } } },
        {
          HOME: dir,
          XDG_STATE_HOME: dir,
          MODELWARDEN_DISCOVERY_FILE: path.join(dir, "absent.json"),
          MODELWARDEN_BASE_URL: errProxy.url,
          MODELWARDEN_SOFT_RESTART_RETRY_MS: "30",
        },
      );
      assert.equal(errProxy.requests.length, 1, "HTTP 500 must NEVER be retried");
      const out = JSON.parse(http500.stdout);
      assert.equal(out.decision, "deny");
      assert.match(out.reason, /HTTP 500/);
      assert.ok(!out.reason.includes("<html>"));
    } finally {
      await errProxy.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("formatStructuredReason & PreToolUse: formats structured { code, rule_id, reason } cleanly on deny and ask", async () => {
  assert.equal(
    formatStructuredReason({ code: "policy_denied", rule_id: "rm_rf_root", reason: "Refusing recursive delete" }),
    "[rm_rf_root] Refusing recursive delete (code: policy_denied)",
  );
  assert.equal(
    formatStructuredReason({ rule_id: "ext.no_prod", reason: "[ext.no_prod] Already tagged" }),
    "[ext.no_prod] Already tagged",
  );
  assert.equal(
    formatStructuredReason({ code: "extension_denied", reason: "Extension blocked call" }),
    "[extension_denied] Extension blocked call",
  );
  assert.equal(
    formatStructuredReason({ code: "license_required", reason: "Licence required" }),
    "Licence required",
  );

  const dir = mkdtempSync(path.join(tmpdir(), "mw-agy-struct-"));
  const proxy = await startMockProxy((_req, res, body) => {
    res.writeHead(200, { "content-type": "application/json" });
    if (body.tool_input?.command === "ask-cmd") {
      res.end(
        JSON.stringify({
          decision: "ask",
          code: "confirm_required",
          rule_id: "git_force_push",
          reason: "Force push rewrites remote history",
        }),
      );
    } else {
      res.end(
        JSON.stringify({
          decision: "deny",
          code: "policy_denied",
          rule_id: "rm_rf_root",
          reason: "Recursive delete of / is blocked",
        }),
      );
    }
  });
  try {
    const env = {
      HOME: dir,
      XDG_STATE_HOME: dir,
      MODELWARDEN_DISCOVERY_FILE: path.join(dir, "absent.json"),
      MODELWARDEN_BASE_URL: proxy.url,
    };
    const denyRes = await runHook(
      "pre-tool-use.mjs",
      { conversationId: "conv-s1", toolCall: { id: "c1", name: "run_command", args: { CommandLine: "rm -rf /" } } },
      env,
    );
    const denyOut = JSON.parse(denyRes.stdout);
    assert.equal(denyOut.decision, "deny");
    assert.equal(
      denyOut.reason,
      "Blocked by ModelWarden: [rm_rf_root] Recursive delete of / is blocked (code: policy_denied)",
    );

    const askRes = await runHook(
      "pre-tool-use.mjs",
      { conversationId: "conv-s2", toolCall: { id: "c2", name: "run_command", args: { CommandLine: "ask-cmd" } } },
      env,
    );
    const askOut = JSON.parse(askRes.stdout);
    assert.equal(askOut.decision, "deny");
    assert.match(askOut.reason, /\[git_force_push\] Force push rewrites remote history \(code: confirm_required\)/);
  } finally {
    await proxy.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
