// Deterministic unit & wire tests for correlation context forwarding,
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
} from "../modelwarden-cc/hooks/common.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const HOOKS_DIR = path.resolve(HERE, "../modelwarden-cc/hooks");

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

describe("correlation context, soft-restart resilience, and structured deny formatting", () => {
  test("resolves MODELWARDEN_* and client.json env_context_map, strips control chars, refuses secrets/unmapped env", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "mw-cc-corr-"));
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
            ignored_field: "SHOULD_NOT_SEND",
          },
        }),
        { mode: 0o600 },
      );

      const env = {
        MODELWARDEN_DISCOVERY_FILE: clientJson,
        TMUX_PANE: "  %11\r\nX-Evil: injected\x00 ",
        TERM_GEN_ID: "gen-2",
        GITHUB_RUN_ID: "run-" + "a".repeat(200),
        AGENT_ROLE: "reviewer",
        HOST_PID: "33210",
        SSH_TTY: "/dev/pts/3\x1b",
        SHOULD_NOT_SEND: "secret-unmapped-1",
        RANDOM_SECRET_ENV: "secret-unmapped-2",
      };

      const headers = correlationHeaders(env);
      assert.equal(headers["X-ModelWarden-Terminal-Id"], "%11X-Evil: injected");
      assert.equal(headers["X-ModelWarden-Terminal-Generation"], "gen-2");
      assert.equal(headers["X-ModelWarden-Run-Id"].length, 128);
      assert.equal(headers["X-ModelWarden-Agent-Label"], "reviewer");
      assert.equal(headers["X-ModelWarden-Client-Pid"], "33210");
      assert.equal(headers["X-ModelWarden-Tty-Dev"], "/dev/pts/3");
      assert.equal(Object.keys(headers).length, 6);
      assert.ok(!JSON.stringify(headers).includes("secret-unmapped-"));

      const direct = correlationHeaders(
        {
          ...env,
          MODELWARDEN_TERMINAL_ID: "direct-pane",
          MODELWARDEN_CLIENT_PID: "bad-pid",
          HOST_PID: "also-bad",
          SSH_TTY: "\r\n\t ",
        },
        { fallbackPid: 12345 },
      );
      assert.equal(direct["X-ModelWarden-Terminal-Id"], "direct-pane");
      assert.equal(direct["X-ModelWarden-Client-Pid"], "12345");
      assert.equal("X-ModelWarden-Tty-Dev" in direct, false);

      const secretMap = path.join(dir, "secret-client.json");
      writeFileSync(
        secretMap,
        JSON.stringify({
          version: 1,
          env_context_map: {
            terminal_id: "ANTHROPIC_API_KEY",
            run_id: "AWS_SECRET_ACCESS_KEY",
            agent_label: "AUTH_TOKEN",
          },
        }),
        { mode: 0o600 },
      );
      assert.deepEqual(readEnvContextMap({ MODELWARDEN_DISCOVERY_FILE: secretMap }), {});
      assert.equal(sanitizeCorrelationValue("\x00\x07\r\n "), "");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("forwards correlation headers on tool-call, tool-outcome, and session-mode", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "mw-cc-corr-wire-"));
    const proxy = await startMockProxy((req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      if (req.url === "/v1/hooks/session-mode") {
        res.end(JSON.stringify({ ok: true, message: "Audit mode enabled." }));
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
            terminal_id: "WEZTERM_PANE",
            tty_dev: "SSH_TTY",
          },
        }),
        { mode: 0o600 },
      );
      const env = {
        HOME: dir,
        CLAUDE_PLUGIN_DATA: path.join(dir, "data"),
        MODELWARDEN_DISCOVERY_FILE: clientJson,
        MODELWARDEN_BASE_URL: proxy.url,
        WEZTERM_PANE: "pane-8",
        SSH_TTY: "/dev/pts/12",
        MODELWARDEN_TERMINAL_GENERATION: "4",
        MODELWARDEN_RUN_ID: "job-77",
        MODELWARDEN_AGENT_LABEL: "cc-worker\r\n\x1b",
        MODELWARDEN_CLIENT_PID: "5511",
        UNRELATED_SECRET: "never-leak-this",
      };

      const pre = await runHook(
        "pre-tool-use.mjs",
        { session_id: "cc-corr-1", tool_use_id: "tu-1", tool_name: "Bash", tool_input: { command: "echo hi" } },
        env,
      );
      assert.equal(pre.code, 0);
      assert.equal(pre.stdout, "");

      const post = await runHook(
        "tool-outcome.mjs",
        { hook_event_name: "PostToolUse", session_id: "cc-corr-1", tool_use_id: "tu-1", tool_name: "Bash" },
        env,
      );
      assert.equal(post.code, 0);

      const mode = await runHook(
        "prompt-expansion.mjs",
        {
          session_id: "cc-corr-1",
          expansion_type: "slash_command",
          command_name: "modelwarden-cc:audit",
          arguments: "30m",
        },
        env,
      );
      assert.equal(mode.code, 0);

      assert.equal(proxy.requests.length, 3);
      for (const req of proxy.requests) {
        assert.equal(req.headers["x-modelwarden-terminal-id"], "pane-8", req.url);
        assert.equal(req.headers["x-modelwarden-terminal-generation"], "4", req.url);
        assert.equal(req.headers["x-modelwarden-run-id"], "job-77", req.url);
        assert.equal(req.headers["x-modelwarden-agent-label"], "cc-worker", req.url);
        assert.equal(req.headers["x-modelwarden-client-pid"], "5511", req.url);
        assert.equal(req.headers["x-modelwarden-tty-dev"], "/dev/pts/12", req.url);
        assert.ok(!JSON.stringify(req.headers).includes("never-leak-this"));
      }
    } finally {
      await proxy.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("soft-restart retry recovers on transient ECONNREFUSED, fails closed when down, never retries HTTP 500 or post-response", async () => {
    let attempts = 0;
    const res = await withSoftRestartRetry(
      async () => {
        attempts += 1;
        if (attempts < 3) {
          throw Object.assign(new Error("connect ECONNREFUSED"), {
            code: attempts === 1 ? "ECONNREFUSED" : "ECONNRESET",
            mwResponseReceived: false,
          });
        }
        return { status: 200, body: '{"decision":"none"}' };
      },
      { retryMs: 40, sleep: async () => {} },
    );
    assert.equal(res.status, 200);
    assert.equal(attempts, 3);

    let postRespCount = 0;
    await assert.rejects(
      withSoftRestartRetry(
        async () => {
          postRespCount += 1;
          throw Object.assign(new Error("reset after headers"), { code: "ECONNRESET", mwResponseReceived: true });
        },
        { retryMs: 40, sleep: async () => {} },
      ),
    );
    assert.equal(postRespCount, 1);
    assert.equal(isSoftRestartRetryableError(Object.assign(new Error("dns"), { code: "ENOTFOUND" })), false);
    assert.equal(resolveSoftRestartRetryConfig(60_000).maxElapsedMs, SOFT_RESTART_MAX_ELAPSED_MS);

    const dir = mkdtempSync(path.join(tmpdir(), "mw-cc-retry-"));
    try {
      // Transient ECONNREFUSED recovery over real loopback TCP.
      const port = await reserveClosedPort();
      let lateProxy;
      const timer = setTimeout(async () => {
        lateProxy = await startMockProxy((_req, r) => {
          r.writeHead(200, { "content-type": "application/json" });
          r.end(JSON.stringify({ decision: "none" }));
        }, port);
      }, 30);
      try {
        const recovered = await runHook(
          "pre-tool-use.mjs",
          { session_id: "cc-soft-1", tool_use_id: "tu-soft", tool_name: "Bash", tool_input: { command: "echo ok" } },
          {
            HOME: dir,
            CLAUDE_PLUGIN_DATA: path.join(dir, "data"),
            MODELWARDEN_DISCOVERY_FILE: path.join(dir, "absent.json"),
            MODELWARDEN_BASE_URL: `http://127.0.0.1:${port}`,
            MODELWARDEN_SOFT_RESTART_RETRY_MS: "20,40,80,120",
          },
        );
        assert.equal(recovered.code, 0);
        assert.equal(recovered.stdout, "");
        assert.equal(lateProxy.requests.length, 1);
      } finally {
        clearTimeout(timer);
        if (lateProxy) await lateProxy.close();
      }

      // Permanent-down fails closed cleanly within bounded retry window.
      const closedPort = await reserveClosedPort();
      const t0 = Date.now();
      const down = await runHook(
        "pre-tool-use.mjs",
        { session_id: "cc-down-1", tool_use_id: "tu-down", tool_name: "Bash", tool_input: { command: "echo fail" } },
        {
          HOME: dir,
          CLAUDE_PLUGIN_DATA: path.join(dir, "data"),
          MODELWARDEN_DISCOVERY_FILE: path.join(dir, "absent.json"),
          MODELWARDEN_BASE_URL: `http://127.0.0.1:${closedPort}`,
          MODELWARDEN_SOFT_RESTART_RETRY_MS: "30",
        },
      );
      const elapsed = Date.now() - t0;
      const parsed = JSON.parse(down.stdout);
      assert.equal(parsed.hookSpecificOutput.permissionDecision, "deny");
      assert.match(parsed.hookSpecificOutput.permissionDecisionReason, /unreachable.*fail-closed/i);
      assert.ok(elapsed < 2_000, `bounded retry took ${elapsed}ms`);

      // HTTP 500 with HTML never retries and never leaks HTML.
      const htmlProxy = await startMockProxy((_req, r) => {
        r.writeHead(500, { "content-type": "text/html" });
        r.end("<html><body>500 Bad Gateway</body></html>");
      });
      try {
        const res500 = await runHook(
          "pre-tool-use.mjs",
          { session_id: "cc-500", tool_use_id: "tu-500", tool_name: "Bash", tool_input: { command: "echo 500" } },
          {
            HOME: dir,
            CLAUDE_PLUGIN_DATA: path.join(dir, "data"),
            MODELWARDEN_DISCOVERY_FILE: path.join(dir, "absent.json"),
            MODELWARDEN_BASE_URL: htmlProxy.url,
            MODELWARDEN_SOFT_RESTART_RETRY_MS: "30",
          },
        );
        assert.equal(htmlProxy.requests.length, 1);
        const out = JSON.parse(res500.stdout);
        assert.equal(out.hookSpecificOutput.permissionDecision, "deny");
        assert.match(out.hookSpecificOutput.permissionDecisionReason, /HTTP 500/);
        assert.ok(!out.hookSpecificOutput.permissionDecisionReason.includes("<html>"));
      } finally {
        await htmlProxy.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("formats structured { code, rule_id, reason } cleanly on deny and ask", async () => {
    assert.equal(
      formatStructuredReason({ code: "policy_denied", rule_id: "rm_rf_root", reason: "Refusing recursive delete" }),
      "[rm_rf_root] Refusing recursive delete (code: policy_denied)",
    );
    assert.equal(
      formatStructuredReason({ code: "license_required", reason: "Licence required" }),
      "Licence required",
    );

    const dir = mkdtempSync(path.join(tmpdir(), "mw-cc-struct-"));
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
            code: "extension_denied",
            rule_id: "ext.no_prod_deploy",
            reason: "Production deploy blocked by extension",
          }),
        );
      }
    });
    try {
      const env = {
        HOME: dir,
        CLAUDE_PLUGIN_DATA: path.join(dir, "data"),
        MODELWARDEN_DISCOVERY_FILE: path.join(dir, "absent.json"),
        MODELWARDEN_BASE_URL: proxy.url,
      };
      const denyRes = await runHook(
        "pre-tool-use.mjs",
        { session_id: "cc-s1", tool_use_id: "tu-s1", tool_name: "Bash", tool_input: { command: "deploy prod" } },
        env,
      );
      const denyOut = JSON.parse(denyRes.stdout).hookSpecificOutput;
      assert.equal(denyOut.permissionDecision, "deny");
      assert.equal(
        denyOut.permissionDecisionReason,
        "Blocked by ModelWarden: [ext.no_prod_deploy] Production deploy blocked by extension (code: extension_denied)",
      );

      const askRes = await runHook(
        "pre-tool-use.mjs",
        { session_id: "cc-s2", tool_use_id: "tu-s2", tool_name: "Bash", tool_input: { command: "ask-cmd" } },
        env,
      );
      const askOut = JSON.parse(askRes.stdout).hookSpecificOutput;
      assert.equal(askOut.permissionDecision, "ask");
      assert.match(
        askOut.permissionDecisionReason,
        /\[git_force_push\] Force push rewrites remote history \(code: confirm_required\)/,
      );
    } finally {
      await proxy.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
