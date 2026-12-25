// Node tests for the confirmation details and the tool-outcome report.
// Run: node --test plugins/claude_code_plugin/tests/*.test.mjs
//
// Real hook scripts run as child processes against an in-process fake
// ModelWarden endpoint (loopback only).

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";

import { EMPTY_PATH, NO_POSIX_SH, POSIX_SH, SYSTEM_ENV } from "./platform.mjs";
import { fileURLToPath, pathToFileURL } from "node:url";

const PACKAGE = process.env.MODELWARDEN_TEST_PACKAGE_ROOT
  ? path.resolve(process.env.MODELWARDEN_TEST_PACKAGE_ROOT)
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HOOKS = path.join(PACKAGE, "modelwarden-cc", "hooks");
const { OUTCOME_HTTP_TIMEOUT_MS, explainDetails } = await import(pathToFileURL(path.join(HOOKS, "common.mjs")).href);

const SECRET = "mw-test-client-key-never-printed";
const ISOLATED_HOME = mkdtempSync(path.join(tmpdir(), "mw-outcome-home-"));
const EVENT_ID = "0b1f6a52-7c1e-4a39-9d3b-5a3e2f4c8d10";
// The ask text ends with the hold notice (judge-ask plan A2; 240 s default).
const HOLD_NOTICE =
  ". While this confirmation dialog is open, the same call is also listed in the ModelWarden approvals CLI (mw-proxy approvals); an unanswered dialog is denied after 4 minutes." +
  " Without a dialog (claude -p) the call is refused and nothing waits for approval.";
const AUDIT_URL = `/admin/audit?event_id=${EVENT_ID}`;
const outputs = [];

const BASE_INPUT = {
  session_id: "5d0c6c5e-1b2f-4c55-9a55-3f1d4d7c2a10",
  transcript_path: path.join(ISOLATED_HOME, "no-transcript.jsonl"),
  cwd: "/work/project",
  permission_mode: "default",
  tool_name: "Bash",
  tool_input: { command: "echo hi" },
  tool_use_id: "toolu_01ABC",
};

function startServer(handler) {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      requests.push({ method: req.method, url: req.url, headers: req.headers, body });
      handler(req, res, body);
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        requests,
        close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(() => r()); }),
      });
    });
  });
}

const json = (res, status, value) => {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(typeof value === "string" ? value : JSON.stringify(value));
};

function run(script, input, { env = {}, rawStdin } = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [path.join(HOOKS, script)], {
      env: {
        ...SYSTEM_ENV,
        PATH: process.env.PATH,
        HOME: ISOLATED_HOME,
        MODELWARDEN_DISCOVERY_FILE: path.join(ISOLATED_HOME, "no-discovery.json"),
        ...env,
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("close", (code) => {
      outputs.push({ stdout, stderr });
      resolve({ code, stdout, stderr });
    });
    child.stdin.end(rawStdin ?? JSON.stringify(input));
  });
}

const preToolUse = (env) => run("pre-tool-use.mjs", { ...BASE_INPUT, hook_event_name: "PreToolUse" }, { env });
const outcome = (event, env, input = {}) => run("tool-outcome.mjs", { ...BASE_INPUT, hook_event_name: event, ...input }, { env });

function reasonOf(stdout) {
  const out = JSON.parse(stdout.trim());
  assert.equal(out.hookSpecificOutput.hookEventName, "PreToolUse");
  return out.hookSpecificOutput;
}

after(() => {
  for (const { stdout, stderr } of outputs) {
    assert.doesNotMatch(stdout, /"permissionDecision":"allow"/);
    assert.ok(!stdout.includes(SECRET) && !stderr.includes(SECRET), "client key leaked");
  }
  rmSync(ISOLATED_HOME, { recursive: true, force: true });
});

describe("ask and deny show why, from details when present", () => {
  const details = {
    heuristic: "policy:all_tools_review",
    judge_action: "ask",
    judge_risk: "medium",
    reasoning: "Writes outside the project directory.",
    audit_event_id: EVENT_ID,
    audit_url: AUDIT_URL,
  };

  test("ask uses details: rule, Judge call, reasoning and the audit link", async () => {
    const srv = await startServer((_q, res) => json(res, 200, { decision: "ask", reason: "SUMMARY-FROM-REASON", details }));
    const r = await preToolUse({ MODELWARDEN_BASE_URL: srv.url });
    await srv.close();
    const out = reasonOf(r.stdout);
    assert.equal(out.permissionDecision, "ask");
    assert.equal(
      out.permissionDecisionReason,
      `ModelWarden asks for confirmation: policy:all_tools_review; Judge ask (medium): Writes outside the project directory. (details: ${srv.url}${AUDIT_URL})${HOLD_NOTICE}`,
    );
    assert.ok(!out.permissionDecisionReason.includes("SUMMARY-FROM-REASON"));
  });

  test("ask without details falls back to the reason exactly as before", async () => {
    const srv = await startServer((_q, res) => json(res, 200, { decision: "ask", reason: "policy wants a person" }));
    const r = await preToolUse({ MODELWARDEN_BASE_URL: srv.url });
    await srv.close();
    assert.equal(reasonOf(r.stdout).permissionDecisionReason, `ModelWarden asks for confirmation: policy wants a person${HOLD_NOTICE}`);
  });

  test("ask with only an audit link keeps the reason and adds the link", async () => {
    const srv = await startServer((_q, res) =>
      json(res, 200, { decision: "ask", reason: "policy wants a person", details: { audit_event_id: EVENT_ID, audit_url: AUDIT_URL } }));
    const r = await preToolUse({ MODELWARDEN_BASE_URL: srv.url });
    await srv.close();
    assert.equal(
      reasonOf(r.stdout).permissionDecisionReason,
      `ModelWarden asks for confirmation: policy wants a person (details: ${srv.url}${AUDIT_URL})${HOLD_NOTICE}`,
    );
  });

  test("deny keeps its reason and gains the audit link", async () => {
    const srv = await startServer((_q, res) => json(res, 200, { decision: "deny", reason: "blocked by rule", details }));
    const r = await preToolUse({ MODELWARDEN_BASE_URL: srv.url });
    await srv.close();
    const out = reasonOf(r.stdout);
    assert.equal(out.permissionDecision, "deny");
    assert.equal(out.permissionDecisionReason, `Blocked by ModelWarden: blocked by rule (details: ${srv.url}${AUDIT_URL})`);
  });

  test("deny without details is unchanged", async () => {
    const srv = await startServer((_q, res) => json(res, 200, { decision: "deny", reason: "blocked by rule" }));
    const r = await preToolUse({ MODELWARDEN_BASE_URL: srv.url });
    await srv.close();
    assert.equal(reasonOf(r.stdout).permissionDecisionReason, "Blocked by ModelWarden: blocked by rule");
  });

  test("malformed details are ignored: no summary, no link, the reason is shown", async () => {
    const bad = {
      heuristic: "has spaces and\nnewline",
      judge_action: 7,
      judge_risk: { x: 1 },
      reasoning: ["no"],
      audit_url: "https://evil.example/admin/audit?event_id=" + EVENT_ID,
    };
    const srv = await startServer((_q, res) => json(res, 200, { decision: "ask", reason: "policy wants a person", details: bad }));
    const r = await preToolUse({ MODELWARDEN_BASE_URL: srv.url });
    await srv.close();
    assert.equal(reasonOf(r.stdout).permissionDecisionReason, `ModelWarden asks for confirmation: policy wants a person${HOLD_NOTICE}`);
  });

  test("details never change the decision", async () => {
    for (const decision of ["ask", "deny"]) {
      const srv = await startServer((_q, res) => json(res, 200, { decision, reason: "r", details: { judge_action: "allow", judge_risk: "low" } }));
      const r = await preToolUse({ MODELWARDEN_BASE_URL: srv.url });
      await srv.close();
      assert.equal(reasonOf(r.stdout).permissionDecision, decision);
    }
  });

  test("none with details stays silent", async () => {
    const srv = await startServer((_q, res) => json(res, 200, { decision: "none", details }));
    const r = await preToolUse({ MODELWARDEN_BASE_URL: srv.url });
    await srv.close();
    assert.equal(r.stdout, "");
  });

  test("explainDetails bounds the reasoning, strips control characters and rejects foreign links", () => {
    const long = explainDetails({ judge_action: "deny", judge_risk: "high", reasoning: `a\nb\u0007${"x".repeat(900)}` }, "http://h");
    assert.ok(!/[\u0000-\u001f]/.test(long.summary));
    assert.ok(long.summary.length <= "Judge deny (high): ".length + 300);
    assert.equal(explainDetails({ audit_url: "/admin/audit?event_id=zz" }, "http://h").link, undefined);
    assert.equal(explainDetails({ audit_url: "/other?event_id=" + EVENT_ID }, "http://h").link, undefined);
    assert.equal(explainDetails({ audit_url: AUDIT_URL }, "http://h").link, `http://h${AUDIT_URL}`);
    assert.equal(explainDetails({ audit_url: AUDIT_URL }, `https://fixture:${SECRET}@proxy.example.test/gateway/?secret=fixture#private`).link,
      `https://proxy.example.test/gateway${AUDIT_URL}`);
    assert.equal(explainDetails({ audit_url: AUDIT_URL }, "javascript:fixture").link, undefined);
    assert.deepEqual(explainDetails(null, "http://h"), { summary: undefined, link: undefined });
  });
});

describe("tool-outcome report", () => {
  const events = [
    ["PostToolUse", "ran"],
    ["PostToolUseFailure", "failed"],
    ["PermissionDenied", "denied"],
  ];

  for (const [event, expected] of events) {
    test(`${event} posts outcome "${expected}" with identifiers only`, async () => {
      const srv = await startServer((_q, res) => json(res, 200, { recorded: true }));
      const r = await outcome(event, { MODELWARDEN_BASE_URL: srv.url }, { tool_response: { stdout: "SECRET-OUTPUT" } });
      await srv.close();
      assert.equal(r.code, 0);
      assert.equal(r.stdout, "");
      assert.equal(r.stderr, "");
      assert.equal(srv.requests.length, 1);
      const sent = srv.requests[0];
      assert.equal(sent.method, "POST");
      assert.equal(sent.url, "/v1/hooks/tool-outcome");
      assert.deepEqual(JSON.parse(sent.body), {
        client: "claude-code",
        session_id: BASE_INPUT.session_id,
        tool_use_id: "toolu_01ABC",
        tool_name: "Bash",
        outcome: expected,
      });
      assert.ok(!sent.body.includes("SECRET-OUTPUT") && !sent.body.includes("echo hi"));
    });
  }

  test("without a tool_use_id the report carries the tool name only", async () => {
    const srv = await startServer((_q, res) => json(res, 200, { recorded: false }));
    const input = { ...BASE_INPUT, hook_event_name: "PermissionDenied" };
    delete input.tool_use_id;
    const r = await run("tool-outcome.mjs", input, { env: { MODELWARDEN_BASE_URL: srv.url } });
    await srv.close();
    assert.equal(r.code, 0);
    assert.deepEqual(JSON.parse(srv.requests[0].body), {
      client: "claude-code",
      session_id: BASE_INPUT.session_id,
      tool_name: "Bash",
      outcome: "denied",
    });
  });

  test("the client key is sent as a Bearer header and never printed", async () => {
    const srv = await startServer((_q, res) => json(res, 200, { recorded: true }));
    const r = await outcome("PostToolUse", { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_OPTION_CLIENT_API_KEY: SECRET });
    await srv.close();
    assert.equal(srv.requests[0].headers.authorization, `Bearer ${SECRET}`);
    assert.ok(!r.stdout.includes(SECRET) && !r.stderr.includes(SECRET));
  });

  test("an older proxy answering 404 is silent", async () => {
    const srv = await startServer((_q, res) => json(res, 404, { error: { message: "not found" } }));
    const r = await outcome("PostToolUse", { MODELWARDEN_BASE_URL: srv.url });
    await srv.close();
    assert.deepEqual([r.code, r.stdout, r.stderr], [0, "", ""]);
    assert.equal(srv.requests.length, 1);
  });

  for (const status of [401, 500]) {
    test(`HTTP ${status} is silent`, async () => {
      const srv = await startServer((_q, res) => json(res, status, "{}"));
      const r = await outcome("PostToolUseFailure", { MODELWARDEN_BASE_URL: srv.url });
      await srv.close();
      assert.deepEqual([r.code, r.stdout, r.stderr], [0, "", ""]);
    });
  }

  test("an unreachable proxy is silent and does not block", async () => {
    const started = Date.now();
    const r = await outcome("PostToolUse", { MODELWARDEN_BASE_URL: "http://127.0.0.1:9" });
    assert.deepEqual([r.code, r.stdout, r.stderr], [0, "", ""]);
    assert.ok(Date.now() - started < OUTCOME_HTTP_TIMEOUT_MS + 3000);
  });

  test("a proxy that never answers is cut off by the short deadline", async () => {
    const srv = await startServer(() => {});
    const started = Date.now();
    const r = await outcome("PermissionDenied", { MODELWARDEN_BASE_URL: srv.url });
    const elapsed = Date.now() - started;
    await srv.close();
    assert.deepEqual([r.code, r.stdout, r.stderr], [0, "", ""]);
    assert.ok(elapsed < OUTCOME_HTTP_TIMEOUT_MS + 3000, `took ${elapsed} ms`);
  });

  test("a key helper failure is silent", async () => {
    const srv = await startServer((_q, res) => json(res, 200, {}));
    const r = await outcome("PostToolUse", { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER: "exit 3" });
    await srv.close();
    assert.deepEqual([r.code, r.stdout, r.stderr], [0, "", ""]);
  });

  test("bad input, unknown events and missing sessions send nothing", async () => {
    const srv = await startServer((_q, res) => json(res, 200, {}));
    const env = { MODELWARDEN_BASE_URL: srv.url };
    const results = [
      await run("tool-outcome.mjs", null, { env, rawStdin: "not json" }),
      await run("tool-outcome.mjs", null, { env, rawStdin: "" }),
      await outcome("PreToolUse", env),
      await outcome("Notification", env),
      await run("tool-outcome.mjs", { ...BASE_INPUT, session_id: "", hook_event_name: "PostToolUse" }, { env }),
      await run("tool-outcome.mjs", { hook_event_name: "PostToolUse" }, { env }),
    ];
    await srv.close();
    for (const r of results) assert.deepEqual([r.code, r.stdout, r.stderr], [0, "", ""]);
    assert.equal(srv.requests.length, 0);
  });

  test("a Codex-owned hook invocation sends nothing", async () => {
    const srv = await startServer((_q, res) => json(res, 200, {}));
    const data = path.join(ISOLATED_HOME, "plugin-data");
    const r = await outcome("PostToolUse", {
      MODELWARDEN_BASE_URL: srv.url,
      PLUGIN_ROOT: path.resolve(HOOKS, ".."),
      PLUGIN_DATA: data,
      CLAUDE_PLUGIN_DATA: data,
      CODEX_THREAD_ID: "codex-outcome-thread",
    });
    await srv.close();
    assert.deepEqual([r.code, r.stdout, r.stderr], [0, "", ""]);
    assert.equal(srv.requests.length, 0);
  });

  test("the launcher never fails the tool when Node.js is missing", { skip: NO_POSIX_SH }, async () => {
    const launcher = path.join(HOOKS, "run-hook.sh");
    const r = await new Promise((resolve, reject) => {
      const child = spawn(POSIX_SH, [launcher, "tool-outcome"], { env: { ...SYSTEM_ENV, PATH: EMPTY_PATH, HOME: ISOLATED_HOME }, stdio: ["pipe", "pipe", "pipe"] });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => (stdout += d));
      child.stderr.on("data", (d) => (stderr += d));
      child.on("error", reject);
      child.on("close", (code) => resolve({ code, stdout, stderr }));
      // With no Node available, the launcher can exit before reading stdin.
      // Its required exit code and output are still checked below.
      child.stdin.on("error", (error) => { if (error.code !== "EPIPE") reject(error); });
      child.stdin.end(JSON.stringify({ ...BASE_INPUT, hook_event_name: "PostToolUse" }));
    });
    assert.deepEqual([r.code, r.stdout], [0, ""]);
  });
});

describe("hook registration", () => {
  const hooks = JSON.parse(readFileSync(path.join(HOOKS, "hooks.json"), "utf8")).hooks;

  for (const event of ["PostToolUse", "PostToolUseFailure", "PermissionDenied"]) {
    test(`${event} is registered for every tool and runs the outcome hook`, () => {
      assert.equal(hooks[event].length, 1);
      assert.equal(hooks[event][0].matcher, "*");
      assert.equal(hooks[event][0].hooks.length, 1);
      const [hook] = hooks[event][0].hooks;
      assert.equal(hook.type, "command");
      assert.match(hook.command, /run-hook\.sh" tool-outcome$/);
      assert.ok(hook.timeout > 0 && hook.timeout <= 30, "outcome hooks must have a short timeout");
    });
  }

  test("PreToolUse and SessionStart are unchanged and the Codex hook document stays empty", () => {
    // 3600 s since 0.3.30 (was 300): the wait follows the proxy's T inside it
    // (plan hook-deadline-follows-timeout-020; Claude Code 2.1.331 honours it).
    assert.equal(hooks.PreToolUse[0].hooks[0].timeout, 3600);
    assert.match(hooks.PreToolUse[0].hooks[0].command, /run-hook\.sh" pre-tool-use$/);
    assert.match(hooks.SessionStart[0].hooks[0].command, /run-hook\.sh" session-start$/);
    assert.deepEqual(JSON.parse(readFileSync(path.join(HOOKS, "codex-hooks.json"), "utf8")), { hooks: {} });
  });

  test("the outcome deadline is far below the hook timeout", () => {
    assert.ok(OUTCOME_HTTP_TIMEOUT_MS < hooks.PostToolUse[0].hooks[0].timeout * 1000);
  });
});
