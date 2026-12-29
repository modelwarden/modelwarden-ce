// Node tests for the ModelWarden Claude Code plugin hooks.
// Run: node --test plugins/claude_code_plugin/tests/*.test.mjs
//
// Every case runs the real hook scripts as child processes against an
// in-process fake ModelWarden endpoint, with no network beyond loopback.

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import { hostname, tmpdir } from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";

import { EMPTY_PATH, IS_WINDOWS, NO_POSIX_SH, POSIX_SH, SYSTEM_ENV } from "./platform.mjs";
import { fileURLToPath, pathToFileURL } from "node:url";

const PACKAGE = process.env.MODELWARDEN_TEST_PACKAGE_ROOT
  ? path.resolve(process.env.MODELWARDEN_TEST_PACKAGE_ROOT)
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HOOKS = path.join(PACKAGE, "modelwarden-cc", "hooks");
const TESTS_DIR = path.dirname(fileURLToPath(import.meta.url));

const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
// The verdict's T is kept by a detached writer after the hook has ended
// (Quill #21141): wait for `read()` to give `want`, at most `ms`.
async function keptSoon(read, want, ms = 5_000) {
  const until = Date.now() + ms;
  let got = read();
  while (got !== want && Date.now() < until) {
    await pause(20);
    got = read();
  }
  return got;
}
// A stall preload's marker (the stalled process's pid), at most `ms`.
async function markerSoon(file, ms = 5_000) {
  const until = Date.now() + ms;
  while (!existsSync(file) && Date.now() < until) await pause(20);
  return existsSync(file) ? readFileSync(file, "utf8") : undefined;
}
// Wait until no detached T writer of these hooks runs (Linux /proc; elsewhere
// a short pause), so none writes into a folder a row or after() removes.
async function writersSettled(ms = 5_000) {
  if (!existsSync("/proc/self/cmdline")) return pause(500);
  const until = Date.now() + ms;
  for (;;) {
    let running = false;
    for (const pid of readdirSync("/proc")) {
      if (!/^\d+$/.test(pid)) continue;
      let cmdline = "";
      try { cmdline = readFileSync(`/proc/${pid}/cmdline`, "utf8"); } catch { continue; }
      if (cmdline.includes("writeHookBudgetFile") && cmdline.includes(HOOKS)) { running = true; break; }
    }
    if (!running || Date.now() >= until) return;
    await pause(20);
  }
}

const {
  AGENT_HOOK_MARGIN_MS,
  AGENT_HOOK_TIMEOUT_MS,
  CONTEXT_EARLIER_USER_MESSAGES,
  DEFAULT_HOOK_BUDGET_MS,
  HOOK_BUDGET_DIR,
  HOOK_BUDGET_MAX_AGE_MS,
  KEY_HELPER_TIMEOUT_MS,
  LICENSE_WARNING_REPEAT_MS,
  PLUGIN_VERSION,
  PRE_TOOL_USE_FAIL_OPEN_HTTP_TIMEOUT_MS,
  PRE_TOOL_USE_HTTP_TIMEOUT_MS,
  TRANSCRIPT_TAIL_BYTES,
  hookBudgetFile,
  normalizeBaseUrl,
  preToolUseDeadlineMs,
  preToolUseWaitMs,
  prepareRequest,
  readHookBudget,
  readTranscriptContext,
  request,
  resolveSettings,
  writeHookBudget,
  writeHookBudgetFile,
  HOOK_BUDGET_WRITER,
} = await import(pathToFileURL(path.join(HOOKS, "common.mjs")).href);


const SECRET = "mw-test-client-key-never-printed";
const outputs = [];
// Hook processes never see the real home directory, so a discovery file
// published by a proxy on this machine cannot redirect a test.
const ISOLATED_HOME = mkdtempSync(path.join(tmpdir(), "mw-hook-home-"));

const HOOK_INPUT = {
  session_id: "5d0c6c5e-1b2f-4c55-9a55-3f1d4d7c2a10",
  prompt_id: "prompt-1",
  transcript_path: path.join(ISOLATED_HOME, "no-transcript.jsonl"),
  cwd: "/work/project",
  permission_mode: "default",
  hook_event_name: "PreToolUse",
  tool_name: "Bash",
  tool_input: { command: "echo hi", description: "say hi" },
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

function json(res, status, value) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(typeof value === "string" ? value : JSON.stringify(value));
}

function run(command, args, { stdin = "", env = {} } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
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
    // A launcher that exits before reading its input (no Node.js on PATH) closes
    // the pipe first: that EPIPE is expected and is not the test's result. The
    // assertions on the exit code and output still decide.
    child.stdin.on("error", (error) => {
      if (error.code !== "EPIPE") reject(error);
    });
    child.stdin.end(stdin);
  });
}

const runPreToolUse = (opts) =>
  run(process.execPath, [path.join(HOOKS, "pre-tool-use.mjs")], {
    stdin: JSON.stringify(HOOK_INPUT),
    ...opts,
  });

function parseSingleObject(stdout) {
  const lines = stdout.split("\n").filter((l) => l !== "");
  assert.equal(lines.length, 1, `expected exactly one JSON line, got: ${stdout}`);
  const value = JSON.parse(lines[0]);
  assert.equal(typeof value, "object");
  return value;
}

function assertDecision(stdout, kind, reasonPart) {
  const out = parseSingleObject(stdout);
  assert.equal(out.hookSpecificOutput.hookEventName, "PreToolUse");
  assert.equal(out.hookSpecificOutput.permissionDecision, kind);
  if (reasonPart) assert.match(out.hookSpecificOutput.permissionDecisionReason, reasonPart);
  return out;
}

after(async () => {
  await writersSettled();
  // Invariant 1 + 2 across every hook run in this file: stdout is empty or one
  // JSON object, and "allow" is never emitted. Invariant 5: the key never leaks.
  for (const { stdout, stderr } of outputs) {
    if (stdout !== "") parseSingleObject(stdout);
    assert.doesNotMatch(stdout, /"permissionDecision":"allow"/);
    assert.ok(!stdout.includes(SECRET) && !stderr.includes(SECRET), "client key leaked");
  }
  rmSync(ISOLATED_HOME, { recursive: true, force: true });
});

describe("pre-tool-use verdict mapping", () => {
  test("allowed call produces no output and forwards the hook payload", async () => {
    const srv = await startServer((_req, res) => json(res, 200, { decision: "none" }));
    const r = await runPreToolUse({ env: { MODELWARDEN_BASE_URL: srv.url } });
    await srv.close();
    assert.equal(r.code, 0);
    assert.equal(r.stdout, "");
    assert.equal(srv.requests.length, 1);
    const sent = srv.requests[0];
    assert.equal(sent.method, "POST");
    assert.equal(sent.url, "/v1/hooks/tool-call");
    assert.equal(sent.headers.authorization, undefined);
    const body = JSON.parse(sent.body);
    // Since 0.3.30 each request declares what is left of the hook's wait (plan
    // hook-deadline-follows-timeout-020): with no T kept, the built-in 280 s
    // less the time spent before sending.
    const declared = body.client_deadline_ms;
    delete body.client_deadline_ms;
    assert.ok(Number.isSafeInteger(declared) && declared <= PRE_TOOL_USE_HTTP_TIMEOUT_MS
      && declared > PRE_TOOL_USE_HTTP_TIMEOUT_MS - 10_000, String(declared));
    assert.deepEqual(body, {
      client: "claude-code",
      plugin_version: PLUGIN_VERSION,
      session_id: HOOK_INPUT.session_id,
      tool_use_id: HOOK_INPUT.tool_use_id,
      tool_name: "Bash",
      tool_input: HOOK_INPUT.tool_input,
      cwd: "/work/project",
      permission_mode: "default",
      client_os: process.platform,
      // 0.3.9: this machine's host name (display only; send_host_identity).
      // CLAUDE_PROJECT_DIR is not set here, so there is no project_dir.
      ...(hostname().trim() ? { host: hostname().trim() } : {}),
    });
    assert.ok(!("transcript_path" in body), "transcript path must not be forwarded");
  });

  test("deny maps to a native deny with ModelWarden's reason", async () => {
    const srv = await startServer((_req, res) =>
      json(res, 200, { decision: "deny", reason: "matches destructive rm pattern" }),
    );
    const r = await runPreToolUse({ env: { MODELWARDEN_BASE_URL: srv.url } });
    await srv.close();
    assert.equal(r.code, 0);
    assertDecision(r.stdout, "deny", /Blocked by ModelWarden: matches destructive rm pattern/);
  });

  test("a licence refusal (deny with a code) is a plain deny, fail_open or not", async () => {
    // The proxy's licence admission answers 200 with an extra stable `code`;
    // the hook ignores the code and shows the remedy. It is a verdict, not a
    // failure, so fail_open never lets the call through.
    for (const code of ["license_required", "license_api_locked", "license_credential_unavailable"]) {
      for (const failOpen of [undefined, "true"]) {
        const srv = await startServer((_req, res) =>
          json(res, 200, { decision: "deny", reason: "placeholder licence remedy", code }),
        );
        const env = { MODELWARDEN_BASE_URL: srv.url };
        if (failOpen) env.CLAUDE_PLUGIN_OPTION_FAIL_OPEN = failOpen;
        const r = await runPreToolUse({ env });
        await srv.close();
        assert.equal(r.code, 0);
        assertDecision(r.stdout, "deny", /^Blocked by ModelWarden: placeholder licence remedy$/);
      }
    }
  });

  test("ask maps to Claude Code's permission dialog", async () => {
    const srv = await startServer((_req, res) =>
      json(res, 200, { decision: "ask", reason: "network write needs review" }),
    );
    const r = await runPreToolUse({ env: { MODELWARDEN_BASE_URL: srv.url } });
    await srv.close();
    assertDecision(r.stdout, "ask", /network write needs review/);
  });

  test("an 'allow' verdict is never passed through (unknown decision fails closed)", async () => {
    const srv = await startServer((_req, res) => json(res, 200, { decision: "allow" }));
    const r = await runPreToolUse({ env: { MODELWARDEN_BASE_URL: srv.url } });
    await srv.close();
    assertDecision(r.stdout, "deny", /unknown decision/);
  });

  test("reasons are single-line and bounded", async () => {
    const srv = await startServer((_req, res) =>
      json(res, 200, { decision: "deny", reason: `line one\nline two\u0007${"x".repeat(2000)}` }),
    );
    const r = await runPreToolUse({ env: { MODELWARDEN_BASE_URL: srv.url } });
    await srv.close();
    const out = assertDecision(r.stdout, "deny");
    const reason = out.hookSpecificOutput.permissionDecisionReason;
    assert.ok(!/[\u0000-\u001f]/.test(reason));
    assert.ok(reason.length <= 600);
  });
});

describe("pre-tool-use licence warnings and notices", () => {
  const WARNING = {
    code: "license_cutoff",
    message:
      "ModelWarden license: proxying stops on 5 Nov 2026 12:00 UTC unless the license is renewed. See the License page on the ModelWarden dashboard.",
    cutoff_at: 1_793_000_000,
    cutoff: "2026-11-05T12:00:00Z",
    consequence: "proxying_stops",
    warning_id: "0123456789abcdef",
  };

  function warningEnv() {
    const dir = mkdtempSync(path.join(ISOLATED_HOME, "warning-"));
    return { dataDir: path.join(dir, "data"), stateFile: path.join(dir, "data", "license-warning.json") };
  }

  test("a warning is shown once, then suppressed within the hour", async () => {
    const { dataDir, stateFile } = warningEnv();
    const srv = await startServer((_req, res) => json(res, 200, { decision: "none", license_warning: WARNING }));
    const env = { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_DATA: dataDir };
    const first = await runPreToolUse({ env });
    const second = await runPreToolUse({ env });
    await srv.close();
    const out = parseSingleObject(first.stdout);
    assert.equal(out.systemMessage, WARNING.message);
    assert.ok(!("hookSpecificOutput" in out), "a notice alone is not a permission decision");
    assert.equal(second.stdout, "", "the same warning is suppressed within the hour");
    const state = JSON.parse(readFileSync(stateFile, "utf8"));
    assert.equal(state.warning_id, WARNING.warning_id);
    if (!IS_WINDOWS) assert.equal(statSync(stateFile).mode & 0o777, 0o600, "the state file is owner-only");
  });

  test("the verdict is unchanged when a warning rides along", async () => {
    for (const kind of ["deny", "ask"]) {
      const { dataDir } = warningEnv();
      const srv = await startServer((_req, res) =>
        json(res, 200, { decision: kind, reason: "placeholder reason", license_warning: WARNING }),
      );
      const r = await runPreToolUse({ env: { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_DATA: dataDir } });
      await srv.close();
      const out = parseSingleObject(r.stdout);
      assert.equal(out.hookSpecificOutput.permissionDecision, kind);
      assert.match(out.hookSpecificOutput.permissionDecisionReason, /placeholder reason/);
      assert.equal(out.systemMessage, WARNING.message);
    }
  });

  test("a changed condition is shown at once; the same one after an hour", async () => {
    const { dataDir, stateFile } = warningEnv();
    const changed = { ...WARNING, warning_id: "fedcba9876543210", consequence: "blocked" };
    let warning = WARNING;
    const srv = await startServer((_req, res) => json(res, 200, { decision: "none", license_warning: warning }));
    const env = { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_DATA: dataDir };
    await runPreToolUse({ env });
    warning = changed;
    const changedRun = await runPreToolUse({ env });
    assert.equal(parseSingleObject(changedRun.stdout).systemMessage, changed.message);
    // The same condition is suppressed inside the hour and shown after it.
    writeFileSync(
      stateFile,
      JSON.stringify({ warning_id: changed.warning_id, shown_at: Date.now() - LICENSE_WARNING_REPEAT_MS - 1 }),
    );
    warning = changed;
    const laterRun = await runPreToolUse({ env });
    await srv.close();
    assert.equal(parseSingleObject(laterRun.stdout).systemMessage, changed.message);
  });

  test("a verdict notice is shown and never changes the decision", async () => {
    const { dataDir } = warningEnv();
    const notice = "ModelWarden safety checks are paused by the license state";
    const srv = await startServer((_req, res) => json(res, 200, { decision: "none", notice }));
    const r = await runPreToolUse({ env: { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_DATA: dataDir } });
    await srv.close();
    const out = parseSingleObject(r.stdout);
    assert.equal(out.systemMessage, notice);
    assert.ok(!("hookSpecificOutput" in out));
  });

  test("no warning, no output", async () => {
    const { dataDir } = warningEnv();
    const srv = await startServer((_req, res) => json(res, 200, { decision: "none" }));
    const r = await runPreToolUse({ env: { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_DATA: dataDir } });
    await srv.close();
    assert.equal(r.stdout, "");
  });
});

describe("pre-tool-use failure policy", () => {
  const failures = [
    ["HTTP 500", (_req, res) => json(res, 500, { error: "boom" }), /HTTP 500/],
    ["HTTP 401", (_req, res) => json(res, 401, "Invalid API key"), /HTTP 401/],
    ["unreadable verdict", (_req, res) => json(res, 200, "not json"), /unreadable verdict/],
  ];
  for (const [name, handler, why] of failures) {
    test(`${name} denies by default`, async () => {
      const srv = await startServer(handler);
      const r = await runPreToolUse({ env: { MODELWARDEN_BASE_URL: srv.url } });
      await srv.close();
      assert.equal(r.code, 0);
      assertDecision(r.stdout, "deny", why);
    });
    test(`${name} stays silent with fail_open`, async () => {
      const srv = await startServer(handler);
      const r = await runPreToolUse({
        env: { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_OPTION_FAIL_OPEN: "true" },
      });
      await srv.close();
      assert.equal(r.code, 0);
      assert.equal(r.stdout, "");
      assert.match(r.stderr, /fail_open is set/);
    });
  }

  test("unreachable proxy denies by default and names the address", async () => {
    const srv = await startServer(() => {});
    const url = srv.url;
    await srv.close();
    const r = await runPreToolUse({ env: { MODELWARDEN_BASE_URL: url } });
    assertDecision(r.stdout, "deny", /unreachable/);
  });

  test("unreachable proxy with fail_open lets the call through silently", async () => {
    const srv = await startServer(() => {});
    const url = srv.url;
    await srv.close();
    const r = await runPreToolUse({
      env: { MODELWARDEN_BASE_URL: url, CLAUDE_PLUGIN_OPTION_FAIL_OPEN: "1" },
    });
    assert.equal(r.stdout, "");
  });

  test("harness-only tools skip ModelWarden, even when it is unreachable; look-alike names do not (D-d)", async () => {
    const srv = await startServer(() => {});
    const url = srv.url;
    await srv.close();
    for (const tool of ["ScheduleWakeup", "TodoWrite", "TaskUpdate", "AskUserQuestion", "ExitPlanMode", "ToolSearch"]) {
      const r = await run(process.execPath, [path.join(HOOKS, "pre-tool-use.mjs")], {
        stdin: JSON.stringify({ ...HOOK_INPUT, tool_name: tool, tool_input: {} }),
        env: { MODELWARDEN_BASE_URL: url },
      });
      assert.equal(r.code, 0, tool);
      assert.equal(r.stdout, "", `${tool}: no decision, Claude Code's own flow`);
    }
    for (const tool of ["Task", "SendMessage", "Monitor", "TaskStop", "scheduleWakeup", "ToolSearch2"]) {
      const r = await run(process.execPath, [path.join(HOOKS, "pre-tool-use.mjs")], {
        stdin: JSON.stringify({ ...HOOK_INPUT, tool_name: tool, tool_input: {} }),
        env: { MODELWARDEN_BASE_URL: url },
      });
      assertDecision(r.stdout, "deny", /unreachable/);
    }
  });

  test("invalid hook input denies", async () => {
    const r = await run(process.execPath, [path.join(HOOKS, "pre-tool-use.mjs")], {
      stdin: "{not json",
      env: { MODELWARDEN_BASE_URL: "http://127.0.0.1:9" },
    });
    assertDecision(r.stdout, "deny", /not valid JSON/);
  });

  test("hook input without tool name denies", async () => {
    const r = await run(process.execPath, [path.join(HOOKS, "pre-tool-use.mjs")], {
      stdin: JSON.stringify({ session_id: "s" }),
      env: { MODELWARDEN_BASE_URL: "http://127.0.0.1:9" },
    });
    assertDecision(r.stdout, "deny", /no tool name or session ID/);
  });

  test("the verdict deadline stays below the hook timeout, per fail mode, key helper included", () => {
    // Since 0.3.30 the hook timeout is 3600 s, which Claude Code 2.1.331 was
    // measured to honour (step 0), and the wait follows the proxy's T inside it.
    const hooks = JSON.parse(readFileSync(path.join(HOOKS, "hooks.json"), "utf8"));
    const timeoutMs = hooks.hooks.PreToolUse[0].hooks[0].timeout * 1000;
    assert.equal(timeoutMs, AGENT_HOOK_TIMEOUT_MS);
    assert.equal(timeoutMs, 3_600_000);
    // The key helper runs inside the wait, and the longest wait any T gives,
    // in either fail mode, ends AGENT_HOOK_MARGIN_MS before Claude Code's timeout.
    for (const failOpen of [false, true]) {
      assert.ok(preToolUseWaitMs({ failOpen }, Number.MAX_SAFE_INTEGER) + AGENT_HOOK_MARGIN_MS <= timeoutMs);
    }
    assert.ok(KEY_HELPER_TIMEOUT_MS < PRE_TOOL_USE_FAIL_OPEN_HTTP_TIMEOUT_MS);
    // Fail-closed: 280 s at T = 240 s (either way the call is blocked).
    assert.equal(preToolUseDeadlineMs({ failOpen: false }), PRE_TOOL_USE_HTTP_TIMEOUT_MS);
    // fail_open: shorter, so a slow proxy ends in fail_open's "run" first; at
    // least 240 s + 5 s (contract v1.1), so 250 s since 0.3.30 (was 240 s).
    assert.equal(preToolUseDeadlineMs({ failOpen: true }), PRE_TOOL_USE_FAIL_OPEN_HTTP_TIMEOUT_MS);
    assert.equal(PRE_TOOL_USE_FAIL_OPEN_HTTP_TIMEOUT_MS, 250_000);
    assert.ok(PRE_TOOL_USE_FAIL_OPEN_HTTP_TIMEOUT_MS >= DEFAULT_HOOK_BUDGET_MS + 5_000);
    assert.ok(PRE_TOOL_USE_FAIL_OPEN_HTTP_TIMEOUT_MS < PRE_TOOL_USE_HTTP_TIMEOUT_MS);
    const env = { HOME: ISOLATED_HOME, MODELWARDEN_DISCOVERY_FILE: path.join(ISOLATED_HOME, "no-discovery.json") };
    assert.equal(preToolUseDeadlineMs(resolveSettings({ ...env, CLAUDE_PLUGIN_OPTION_FAIL_OPEN: "true" })),
      PRE_TOOL_USE_FAIL_OPEN_HTTP_TIMEOUT_MS);
    assert.equal(preToolUseDeadlineMs(resolveSettings(env)), PRE_TOOL_USE_HTTP_TIMEOUT_MS);
  });

  test("onFailure: block is set on PreToolUse, PermissionRequest, and UserPromptExpansion (Wave 4 commit b2c3cf99), and the Codex hook document has none", () => {
    const hooks = JSON.parse(readFileSync(path.join(HOOKS, "hooks.json"), "utf8")).hooks;
    const withField = [];
    for (const [event, groups] of Object.entries(hooks)) {
      for (const group of groups) {
        for (const handler of group.hooks) {
          if ("onFailure" in handler) withField.push([event, handler.onFailure]);
        }
      }
    }
    assert.deepEqual(withField, [
      ["PreToolUse", "block"],
      ["PermissionRequest", "block"],
      ["UserPromptExpansion", "block"],
    ]);
    const codex = readFileSync(path.join(HOOKS, "codex-hooks.json"), "utf8");
    assert.doesNotMatch(codex, /onFailure/);
  });

  test("the hook uses its per-mode deadline for every request, the retry included", () => {
    const source = readFileSync(path.join(HOOKS, "pre-tool-use.mjs"), "utf8");
    // Since 0.3.30 the per-mode wait follows the session's kept T, read once:
    // the same value decides whether the verdict's T is new (Quill #21141).
    assert.match(source, /const kept = readHookBudget\(input\.session_id\);\n\s*const deadline = started \+ preToolUseWaitMs\(settings, kept\);/);
    assert.match(source, /payload\.client_deadline_ms = Math\.max\(1, Math\.floor\(timeoutMs\)\);/);
    assert.doesNotMatch(source, /PRE_TOOL_USE_HTTP_TIMEOUT_MS|PRE_TOOL_USE_FAIL_OPEN_HTTP_TIMEOUT_MS/);
    const sends = source.match(/await send\([^)]*\)/g) ?? [];
    assert.equal(sends.length, 2);
    for (const call of sends) assert.match(call, /, deadline\)$/);
  });

  test("a failed retry after a 401 is a plain failure, never 'unreachable' (no Offline note)", async () => {
    for (const failOpen of [false, true]) {
      // The proxy answers the first request with 401, then is gone: the retry is refused.
      const srv = await startServer((_req, res) => {
        res.writeHead(401, { "content-type": "application/json", connection: "close" });
        res.end('"Invalid API key"', () => { srv.close(); });
      });
      const env = {
        MODELWARDEN_BASE_URL: srv.url,
        CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER: "echo mw-helper-key",
        CLAUDE_PLUGIN_DATA: mkdtempSync(path.join(ISOLATED_HOME, "helper-")),
      };
      if (failOpen) env.CLAUDE_PLUGIN_OPTION_FAIL_OPEN = "true";
      const r = await runPreToolUse({ env });
      await srv.close();
      assert.equal(srv.requests.length, 1);
      if (failOpen) {
        assert.equal(r.stdout, "");
        assert.match(r.stderr, /did not answer the retry.*fail_open is set/);
      } else {
        assertDecision(r.stdout, "deny", /did not answer the retry/);
      }
      assert.doesNotMatch(r.stdout + r.stderr, /unreachable/);
    }
  });

  test("request() gives up at its deadline", async () => {
    const srv = await startServer(() => {}); // never answers
    await assert.rejects(
      request("POST", prepareRequest(resolveSettings({ MODELWARDEN_BASE_URL: srv.url,
        HOME: ISOLATED_HOME, MODELWARDEN_DISCOVERY_FILE: path.join(ISOLATED_HOME, "no-discovery.json") }),
      "/v1/hooks/tool-call"), { body: {}, timeoutMs: 200 }),
      /no answer within 200 ms/,
    );
    await srv.close();
  });
});

describe("pre-tool-use settings", () => {
  test("client key is sent as a Bearer header and never printed", async () => {
    const srv = await startServer((_req, res) => json(res, 200, { decision: "deny", reason: "r" }));
    const r = await runPreToolUse({
      env: { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_OPTION_CLIENT_API_KEY: SECRET },
    });
    await srv.close();
    assert.equal(srv.requests[0].headers.authorization, `Bearer ${SECRET}`);
    assertDecision(r.stdout, "deny");
  });

  test("MODELWARDEN_* variables override plugin options", async () => {
    const srv = await startServer((_req, res) => json(res, 200, { decision: "none" }));
    await runPreToolUse({
      env: {
        MODELWARDEN_BASE_URL: `${srv.url}/v1/`,
        CLAUDE_PLUGIN_OPTION_PROXY_URL: "http://127.0.0.1:9",
        MODELWARDEN_CLIENT_API_KEY: "override-key",
        CLAUDE_PLUGIN_OPTION_CLIENT_API_KEY: SECRET,
      },
    });
    await srv.close();
    assert.equal(srv.requests.length, 1);
    assert.equal(srv.requests[0].url, "/v1/hooks/tool-call");
    assert.equal(srv.requests[0].headers.authorization, "Bearer override-key");
  });

  test("base URL normalization", () => {
    assert.equal(normalizeBaseUrl("http://h:1/v1/"), "http://h:1");
    assert.equal(normalizeBaseUrl("http://h:1//"), "http://h:1");
    assert.equal(normalizeBaseUrl(""), "http://127.0.0.1:3758");
  });
});

describe("run-hook.sh launcher", { skip: NO_POSIX_SH }, () => {
  const sh = POSIX_SH;
  const launcher = path.join(HOOKS, "run-hook.sh");

  test("missing Node.js denies PreToolUse when fail-closed", async () => {
    const r = await run(sh, [launcher, "pre-tool-use"], {
      stdin: JSON.stringify(HOOK_INPUT),
      env: { PATH: EMPTY_PATH },
    });
    assert.equal(r.code, 0);
    assertDecision(r.stdout, "deny", /Node\.js is not on PATH/);
  });

  test("missing Node.js stays silent with fail_open", async () => {
    const r = await run(sh, [launcher, "pre-tool-use"], {
      stdin: JSON.stringify(HOOK_INPUT),
      env: { PATH: EMPTY_PATH, CLAUDE_PLUGIN_OPTION_FAIL_OPEN: "true" },
    });
    assert.equal(r.stdout, "");
  });

  test("missing Node.js never blocks SessionStart", async () => {
    const r = await run(sh, [launcher, "session-start"], { env: { PATH: EMPTY_PATH } });
    assert.equal(r.code, 0);
    assert.equal(r.stdout, "");
  });

  test("a crashing PreToolUse script is denied, not allowed", async () => {
    const dir = mkdtempSync(path.join(ISOLATED_HOME, "crash-"));
    copyFileSync(launcher, path.join(dir, "run-hook.sh"));
    chmodSync(path.join(dir, "run-hook.sh"), 0o755);
    writeFileSync(path.join(dir, "pre-tool-use.mjs"), "process.exit(3);\n");
    const r = await run(sh, [path.join(dir, "run-hook.sh"), "pre-tool-use"], {
      stdin: JSON.stringify(HOOK_INPUT),
    });
    assertDecision(r.stdout, "deny", /hook script failed/);
  });

  test("passes the Node verdict through unchanged", async () => {
    const srv = await startServer((_req, res) => json(res, 200, { decision: "deny", reason: "via launcher" }));
    const r = await run(sh, [launcher, "pre-tool-use"], {
      stdin: JSON.stringify(HOOK_INPUT),
      env: { MODELWARDEN_BASE_URL: srv.url },
    });
    await srv.close();
    assertDecision(r.stdout, "deny", /via launcher/);
  });
});

describe("session-start health check", () => {
  test("healthy proxy prints nothing", async () => {
    const srv = await startServer((_req, res) => json(res, 200, { status: "ok" }));
    const r = await run(process.execPath, [path.join(HOOKS, "session-start.mjs")], {
      env: { MODELWARDEN_BASE_URL: srv.url },
    });
    await srv.close();
    assert.equal(r.code, 0);
    assert.equal(r.stdout, "");
    assert.equal(srv.requests[0].url, "/health");
  });

  test("unreachable proxy warns the user once", async () => {
    const srv = await startServer(() => {});
    const url = srv.url;
    await srv.close();
    const r = await run(process.execPath, [path.join(HOOKS, "session-start.mjs")], {
      env: { MODELWARDEN_BASE_URL: url },
    });
    assert.equal(r.code, 0);
    const out = parseSingleObject(r.stdout);
    assert.match(out.systemMessage, /not reachable/);
    assert.match(out.systemMessage, /blocked until it is back/);
  });
});

describe("hook deadline (plan hook-deadline-follows-timeout-020)", () => {
  const T_790 = 790_000; // the proxy's T at Timeout 350 s
  const dataDirFor = () => mkdtempSync(path.join(ISOLATED_HOME, "budget-"));
  const declaredOf = (srv, index) => JSON.parse(srv.requests[index].body).client_deadline_ms;
  const between = (value, low, high) => assert.ok(Number.isSafeInteger(value) && value > low && value <= high,
    `${value} not in (${low}, ${high}]`);

  test("the wait follows T, never below the built-in wait, never past the hook timeout", () => {
    for (const t of [undefined, null, 0, -5, 1.5, Number.NaN, "790000", DEFAULT_HOOK_BUDGET_MS, 100_000]) {
      assert.equal(preToolUseWaitMs({ failOpen: false }, t), PRE_TOOL_USE_HTTP_TIMEOUT_MS, String(t));
      assert.equal(preToolUseWaitMs({ failOpen: true }, t), PRE_TOOL_USE_FAIL_OPEN_HTTP_TIMEOUT_MS, String(t));
    }
    assert.equal(preToolUseWaitMs({ failOpen: false }, T_790), 830_000);
    assert.equal(preToolUseWaitMs({ failOpen: true }, T_790), 800_000);
    assert.equal(preToolUseWaitMs({ failOpen: false }, 3_090_000), 3_130_000);
    assert.equal(preToolUseWaitMs({ failOpen: false }, 3_600_000), AGENT_HOOK_TIMEOUT_MS - AGENT_HOOK_MARGIN_MS);
  });

  test("a verdict's T is kept for the session and lengthens its next call's declared wait", async () => {
    const dataDir = dataDirFor();
    const srv = await startServer((_req, res) => json(res, 200, { decision: "none", hook_budget_ms: T_790 }));
    const env = { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_DATA: dataDir };
    await runPreToolUse({ env });
    // A detached writer keeps it after the hook has ended (Quill #21141).
    assert.equal(await keptSoon(() => readHookBudget(HOOK_INPUT.session_id, { CLAUDE_PLUGIN_DATA: dataDir }), T_790), T_790);
    await runPreToolUse({ env });
    await srv.close();
    between(declaredOf(srv, 0), PRE_TOOL_USE_HTTP_TIMEOUT_MS - 10_000, PRE_TOOL_USE_HTTP_TIMEOUT_MS);
    between(declaredOf(srv, 1), 830_000 - 10_000, 830_000);
    const file = hookBudgetFile(HOOK_INPUT.session_id, { CLAUDE_PLUGIN_DATA: dataDir });
    assert.equal(path.dirname(file), path.join(dataDir, HOOK_BUDGET_DIR));
    assert.deepEqual(JSON.parse(readFileSync(file, "utf8")), { hook_budget_ms: T_790 });
    if (!IS_WINDOWS) {
      assert.equal(statSync(file).mode & 0o777, 0o600);
      assert.equal(statSync(path.dirname(file)).mode & 0o777, 0o700);
    }
    // Another session has none kept: the built-in wait.
    const other = await startServer((_req, res) => json(res, 200, { decision: "none" }));
    await run(process.execPath, [path.join(HOOKS, "pre-tool-use.mjs")], {
      stdin: JSON.stringify({ ...HOOK_INPUT, session_id: "another-session" }),
      env: { MODELWARDEN_BASE_URL: other.url, CLAUDE_PLUGIN_DATA: dataDir },
    });
    await other.close();
    between(declaredOf(other, 0), PRE_TOOL_USE_HTTP_TIMEOUT_MS - 10_000, PRE_TOOL_USE_HTTP_TIMEOUT_MS);
  });

  test("an old proxy's verdict (no T) keeps nothing, and a malformed T is ignored", async () => {
    for (const extra of [{}, { hook_budget_ms: 0 }, { hook_budget_ms: -1 }, { hook_budget_ms: 1.5 },
      { hook_budget_ms: "790000" }, { hook_budget_ms: null }]) {
      const dataDir = dataDirFor();
      const srv = await startServer((_req, res) => json(res, 200, { decision: "none", ...extra }));
      const r = await runPreToolUse({ env: { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_DATA: dataDir } });
      await srv.close();
      assert.equal(r.stdout, "", JSON.stringify(extra));
      assert.ok(!existsSync(hookBudgetFile(HOOK_INPUT.session_id, { CLAUDE_PLUGIN_DATA: dataDir })), JSON.stringify(extra));
    }
  });

  test("SessionStart keeps /health's T, so the session's first call already waits for it", async () => {
    const dataDir = dataDirFor();
    const srv = await startServer((req, res) => (req.url === "/health"
      ? json(res, 200, { status: "ok", hook_budget_ms: T_790 })
      : json(res, 200, { decision: "none" })));
    const env = { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_DATA: dataDir };
    const started = await run(process.execPath, [path.join(HOOKS, "session-start.mjs")], {
      stdin: JSON.stringify({ session_id: HOOK_INPUT.session_id, hook_event_name: "SessionStart" }),
      env,
    });
    assert.equal(started.stdout, "");
    await runPreToolUse({ env });
    await srv.close();
    assert.equal(srv.requests[0].url, "/health");
    between(declaredOf(srv, 1), 830_000 - 10_000, 830_000);
  });

  test("a kept T can only lengthen the wait: a shorter one keeps the built-in wait", async () => {
    const dataDir = dataDirFor();
    assert.equal(writeHookBudget(HOOK_INPUT.session_id, 100_000, { CLAUDE_PLUGIN_DATA: dataDir }), true);
    assert.equal(readHookBudget(HOOK_INPUT.session_id, { CLAUDE_PLUGIN_DATA: dataDir }), 100_000);
    const srv = await startServer((_req, res) => json(res, 200, { decision: "none" }));
    await runPreToolUse({ env: { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_DATA: dataDir } });
    await srv.close();
    between(declaredOf(srv, 0), PRE_TOOL_USE_HTTP_TIMEOUT_MS - 10_000, PRE_TOOL_USE_HTTP_TIMEOUT_MS);
  });

  test("the sweep reads at most 1,000 entries, so a huge folder can't keep the writer busy", () => {
    const env = { CLAUDE_PLUGIN_DATA: dataDirFor() };
    const dir = path.dirname(hookBudgetFile("sweep-bound", env));
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const past = (Date.now() - 8 * 24 * 3600 * 1000) / 1000;
    for (let i = 0; i < 1_100; i += 1) {
      const stale = path.join(dir, `${i.toString(16).padStart(32, "0")}.json`);
      writeFileSync(stale, "{}", { mode: 0o600 });
      utimesSync(stale, past, past);
    }
    assert.equal(writeHookBudget("sweep-bound", T_790, env), true);
    const left = readdirSync(dir).length;
    assert.ok(left >= 1_100 + 1 - 1_000 && left < 1_101, `${left} entries left`);
  });

  test("the detached writer's entry keeps only a valid T, by a 32-hex name, in an absolute hook-budget folder", () => {
    const env = { CLAUDE_PLUGIN_DATA: dataDirFor() };
    const file = hookBudgetFile("by-name", env);
    const dir = path.dirname(file);
    const name = path.basename(file, ".json");
    assert.equal(writeHookBudgetFile(dir, "by-name", T_790), false, "a session id, not its digest");
    assert.equal(writeHookBudgetFile(dir, name.toUpperCase(), T_790), false, "not lowercase hex");
    assert.equal(writeHookBudgetFile(path.dirname(dir), name, T_790), false, "not the hook-budget folder");
    assert.equal(writeHookBudgetFile(path.relative(process.cwd(), dir), name, T_790), false, "a relative folder");
    for (const bad of [0, -1, 1.5, "790000", null]) assert.equal(writeHookBudgetFile(dir, name, bad), false, String(bad));
    assert.ok(!existsSync(file));
    assert.equal(writeHookBudgetFile(dir, name, T_790), true);
    assert.equal(readHookBudget("by-name", env), T_790);
  });

  test("the kept T is read strictly: mode, content, size and no symlink", { skip: IS_WINDOWS }, () => {
    const env = { CLAUDE_PLUGIN_DATA: dataDirFor() };
    assert.equal(writeHookBudget("strict", T_790, env), true);
    assert.equal(readHookBudget("strict", env), T_790);
    const file = hookBudgetFile("strict", env);
    chmodSync(file, 0o644);
    assert.equal(readHookBudget("strict", env), undefined, "group/world readable");
    chmodSync(file, 0o600);
    writeFileSync(file, "not json");
    assert.equal(readHookBudget("strict", env), undefined, "not JSON");
    writeFileSync(file, JSON.stringify({ hook_budget_ms: T_790, pad: "x".repeat(300) }));
    assert.equal(readHookBudget("strict", env), undefined, "over 256 bytes");
    writeFileSync(file, JSON.stringify({ hook_budget_ms: -T_790 }));
    assert.equal(readHookBudget("strict", env), undefined, "not positive");
    const elsewhere = path.join(env.CLAUDE_PLUGIN_DATA, "elsewhere.json");
    writeFileSync(elsewhere, JSON.stringify({ hook_budget_ms: T_790 }), { mode: 0o600 });
    rmSync(file);
    symlinkSync(elsewhere, file);
    assert.equal(readHookBudget("strict", env), undefined, "a symlink");
    assert.equal(readHookBudget("", env), undefined);
    assert.equal(hookBudgetFile(undefined, env), "");
  });

  test("a T that cannot be kept never changes the verdict", async () => {
    // The plugin data path is a regular file, so the T directory cannot be made.
    const blocker = path.join(dataDirFor(), "not-a-directory");
    writeFileSync(blocker, "x");
    for (const [answer, expectDeny] of [[{ decision: "deny", reason: "blocked by rule" }, true], [{ decision: "none" }, false]]) {
      const srv = await startServer((_req, res) => json(res, 200, { ...answer, hook_budget_ms: T_790 }));
      const r = await runPreToolUse({ env: { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_DATA: blocker } });
      await srv.close();
      if (expectDeny) assertDecision(r.stdout, "deny", /blocked by rule/);
      else assert.equal(r.stdout, "");
      // The write runs in a detached writer after the hook has answered and
      // ended (Quill #21141), so its failure note has no channel left: the
      // hook's own stderr stays clean, and nothing is kept.
      assert.doesNotMatch(r.stderr, /could not keep the proxy's hook budget/);
      await writersSettled();
      assert.equal(readHookBudget(HOOK_INPUT.session_id, { CLAUDE_PLUGIN_DATA: blocker }), undefined);
    }
  });

  // Quill #21108 BLOCKER, Sieve #21110: a FIFO at the T or discovery (key)
  // path must never hold the hook past its answer. Each run is killed at a
  // hard limit, so a hang fails the row instead of stalling the suite.
  function preToolUseWithin(limitMs, env, hooks = HOOKS) {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [path.join(hooks, "pre-tool-use.mjs")], {
        env: { ...SYSTEM_ENV, PATH: process.env.PATH, HOME: ISOLATED_HOME,
          MODELWARDEN_DISCOVERY_FILE: path.join(ISOLATED_HOME, "no-discovery.json"), ...env },
        stdio: ["pipe", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      const begun = Date.now();
      const timer = setTimeout(() => child.kill("SIGKILL"), limitMs);
      child.stdout.on("data", (d) => (stdout += d));
      child.stderr.on("data", (d) => (stderr += d));
      child.stdin.on("error", () => {});
      child.on("error", reject);
      child.on("close", (code, signal) => {
        clearTimeout(timer);
        resolve({ code, signal, stdout, stderr, took: Date.now() - begun, pid: child.pid });
      });
      child.stdin.end(JSON.stringify(HOOK_INPUT));
    });
  }
  const mkfifo = (file) => {
    mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    execFileSync("mkfifo", ["-m", "600", file]);
  };

  test("a FIFO at the T path is no T: read at once, the Deny answered in time, nothing hangs", { skip: IS_WINDOWS }, async () => {
    const dataDir = dataDirFor();
    const env = { CLAUDE_PLUGIN_DATA: dataDir };
    const file = hookBudgetFile(HOOK_INPUT.session_id, env);
    mkfifo(file);
    // Only the bounded child reads the FIFO: a blocking read here would stall the suite.
    const srv = await startServer((_req, res) => json(res, 200, { decision: "deny", reason: "blocked by rule", hook_budget_ms: T_790 }));
    const r = await preToolUseWithin(5_000, { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_DATA: dataDir });
    await srv.close();
    assert.equal(r.signal, null, `killed after ${r.took} ms`);
    assertDecision(r.stdout, "deny", /blocked by rule/);
    between(declaredOf(srv, 0), PRE_TOOL_USE_HTTP_TIMEOUT_MS - 10_000, PRE_TOOL_USE_HTTP_TIMEOUT_MS);
    // After the answer, the detached writer renames the kept T over the FIFO.
    assert.equal(await keptSoon(() => readHookBudget(HOOK_INPUT.session_id, env), T_790), T_790);
  });

  // Quill #21141, Sieve: after the answer is printed, no T write or sweep may
  // decide when the hook ends (Claude Code waits for it). The stall is a
  // test-only preload (NODE_OPTIONS --import), never a switch in the hook; its
  // marker proves the stalled write was reached, in a process that is not the
  // hook. The limit covers the hook's exit and its stdout's end together.
  test("a stalled T write never holds the hook: the Deny is out and the hook ends in time", { skip: IS_WINDOWS }, async () => {
    const dataDir = dataDirFor();
    const env = { CLAUDE_PLUGIN_DATA: dataDir };
    const marker = path.join(dataDir, "stall.json");
    const preload = `${pathToFileURL(path.join(TESTS_DIR, "stall-hook-budget-write.mjs")).href}?marker=${encodeURIComponent(marker)}`;
    const srv = await startServer((_req, res) => json(res, 200, { decision: "deny", reason: "blocked by rule", hook_budget_ms: T_790 }));
    // A failing assertion must not leave the server open (the file would never end).
    try {
      await stalledWriteRow(srv, dataDir, env, preload, marker);
    } finally {
      await srv.close();
    }
  });

  async function stalledWriteRow(srv, dataDir, env, preload, marker) {
    const r = await preToolUseWithin(2_000, { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_DATA: dataDir,
      NODE_OPTIONS: `--import=${preload}` });
    assert.equal(r.signal, null, `killed after ${r.took} ms`);
    assertDecision(r.stdout, "deny", /blocked by rule/);
    const seen = JSON.parse((await markerSoon(marker)) ?? "null");
    assert.ok(seen && Number.isSafeInteger(seen.pid) && seen.pid > 0 && seen.pid !== r.pid, `stalled writer ${seen?.pid}, hook ${r.pid}`);
    process.kill(seen.pid, "SIGKILL");
    assert.equal(readHookBudget(HOOK_INPUT.session_id, env), undefined);
    // Sieve #21147: the writer gets the derived file name and T, never the
    // session id, and no environment.
    const file = hookBudgetFile(HOOK_INPUT.session_id, env);
    assert.deepEqual(seen.argv.slice(1), [HOOKS, path.dirname(file), path.basename(file, ".json"), String(T_790)]);
    assert.match(seen.argv[3], /^[0-9a-f]{32}$/);
    assert.ok(!JSON.stringify([seen.argv, seen.execArgv]).includes(HOOK_INPUT.session_id), "no session id");
    assert.deepEqual(seen.env, []);
    // Sieve #21175: the program is the one fixed text; every value is in argv.
    assert.deepEqual(seen.execArgv.slice(-3), ["--input-type=module", "-e", HOOK_BUDGET_WRITER]);
    // Control: the same run without the stall keeps T.
    const control = await preToolUseWithin(2_000, { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_DATA: dataDir });
    assert.equal(control.signal, null, `killed after ${control.took} ms`);
    assertDecision(control.stdout, "deny", /blocked by rule/);
    assert.equal(await keptSoon(() => readHookBudget(HOOK_INPUT.session_id, env), T_790), T_790);
  }

  // Claude Code's own command: run-hook.sh runs `out=$(node pre-tool-use.mjs)`,
  // and the command substitution waits for every holder of its stdout, so the
  // detached writer must hold none. Its own process group: on a timeout the
  // whole launcher goes.
  function launcherWithin(limitMs, env) {
    return new Promise((resolve, reject) => {
      const child = spawn(POSIX_SH, [path.join(HOOKS, "run-hook.sh"), "pre-tool-use"], {
        env: { ...SYSTEM_ENV, PATH: process.env.PATH, HOME: ISOLATED_HOME,
          MODELWARDEN_DISCOVERY_FILE: path.join(ISOLATED_HOME, "no-discovery.json"), ...env },
        stdio: ["pipe", "pipe", "pipe"], detached: true,
      });
      let stdout = "";
      const begun = Date.now();
      const timer = setTimeout(() => { try { process.kill(-child.pid, "SIGKILL"); } catch {} }, limitMs);
      child.stdout.on("data", (d) => (stdout += d));
      child.stderr.on("data", () => {});
      child.stdin.on("error", () => {});
      child.on("error", reject);
      child.on("close", (code, signal) => {
        clearTimeout(timer);
        resolve({ code, signal, stdout, took: Date.now() - begun });
      });
      child.stdin.end(JSON.stringify(HOOK_INPUT));
    });
  }

  // Sieve #21175: the writer runs the fixed program with this hook's own folder,
  // the hook-budget folder, the name and T. Importing the hook's module there
  // runs none of the hook, even with a proxy address in its environment and a
  // hook's input on a stdin left open: it ends at once, prints nothing, calls
  // no proxy, and keeps T.
  function writerWithin(limitMs, hooks, file, budget, env) {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ["--input-type=module", "-e", HOOK_BUDGET_WRITER, "--", hooks,
        path.dirname(file), path.basename(file, ".json"), String(budget)], { env, stdio: ["pipe", "pipe", "pipe"] });
      let stdout = "";
      let stderr = "";
      const timer = setTimeout(() => child.kill("SIGKILL"), limitMs);
      child.stdout.on("data", (d) => (stdout += d));
      child.stderr.on("data", (d) => (stderr += d));
      child.stdin.on("error", () => {});
      child.on("error", reject);
      child.on("close", (code, signal) => { clearTimeout(timer); resolve({ code, signal, stdout, stderr }); });
      child.stdin.write(JSON.stringify(HOOK_INPUT));
    });
  }

  test("the writer's import runs none of the hook: it ends with stdin open, prints nothing, calls no proxy, keeps T", async () => {
    const dataDir = dataDirFor();
    const env = { CLAUDE_PLUGIN_DATA: dataDir };
    const file = hookBudgetFile("inert-import", env);
    const srv = await startServer((_req, res) => json(res, 200, { decision: "deny", reason: "blocked by rule" }));
    try {
      const done = await writerWithin(5_000, HOOKS, file, T_790, { ...SYSTEM_ENV, PATH: process.env.PATH,
        HOME: ISOLATED_HOME, MODELWARDEN_BASE_URL: srv.url, ...env });
      assert.deepEqual(done, { code: 0, signal: null, stdout: "", stderr: "" });
      assert.equal(srv.requests.length, 0, "no proxy call");
      assert.equal(readHookBudget("inert-import", env), T_790);
    } finally {
      await srv.close();
    }
  });

  test("a quote, ${ or a backtick in the plugin's path stays data: the writer still keeps T", { skip: IS_WINDOWS }, async () => {
    const plugin = path.join(mkdtempSync(path.join(ISOLATED_HOME, "odd-")), "it's \"odd\" ${x} `y`", "modelwarden-cc");
    cpSync(path.dirname(HOOKS), plugin, { recursive: true });
    const dataDir = dataDirFor();
    const env = { CLAUDE_PLUGIN_DATA: dataDir };
    const srv = await startServer((_req, res) => json(res, 200, { decision: "deny", reason: "blocked by rule", hook_budget_ms: T_790 }));
    try {
      const r = await preToolUseWithin(5_000, { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_DATA: dataDir }, path.join(plugin, "hooks"));
      assert.equal(r.signal, null, `killed after ${r.took} ms`);
      assertDecision(r.stdout, "deny", /blocked by rule/);
      assert.equal(await keptSoon(() => readHookBudget(HOOK_INPUT.session_id, env), T_790), T_790);
    } finally {
      await srv.close();
    }
  });

  test("through run-hook.sh, Claude Code's own command, a stalled T write never holds the hook", { skip: IS_WINDOWS }, async () => {
    const dataDir = dataDirFor();
    const env = { CLAUDE_PLUGIN_DATA: dataDir };
    const marker = path.join(dataDir, "stall.json");
    const preload = `${pathToFileURL(path.join(TESTS_DIR, "stall-hook-budget-write.mjs")).href}?marker=${encodeURIComponent(marker)}`;
    const srv = await startServer((_req, res) => json(res, 200, { decision: "deny", reason: "blocked by rule", hook_budget_ms: T_790 }));
    let seen = null;
    try {
      const r = await launcherWithin(2_000, { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_DATA: dataDir,
        NODE_OPTIONS: `--import=${preload}` });
      assert.equal(r.signal, null, `killed after ${r.took} ms`);
      assert.equal(r.code, 0);
      assertDecision(r.stdout, "deny", /blocked by rule/);
      seen = JSON.parse((await markerSoon(marker)) ?? "null");
      assert.ok(seen && Number.isSafeInteger(seen.pid) && seen.pid > 0, `stalled writer ${seen?.pid}`);
      assert.equal(readHookBudget(HOOK_INPUT.session_id, env), undefined);
    } finally {
      if (Number.isSafeInteger(seen?.pid) && seen.pid > 0) { try { process.kill(seen.pid, "SIGKILL"); } catch {} }
      await srv.close();
    }
  });

  test("a FIFO at the discovery (key) path is skipped in time, never hangs", { skip: IS_WINDOWS }, async () => {
    const fifo = path.join(dataDirFor(), "client.json");
    mkfifo(fifo);
    const srv = await startServer((_req, res) => json(res, 200, { decision: "deny", reason: "blocked by rule" }));
    const r = await preToolUseWithin(5_000, { MODELWARDEN_BASE_URL: srv.url, MODELWARDEN_DISCOVERY_FILE: fifo });
    await srv.close();
    assert.equal(r.signal, null, `killed after ${r.took} ms`);
    assertDecision(r.stdout, "deny", /blocked by rule/);
  });

  test("files of sessions idle for 7 days go when another session writes; others stay", () => {
    const env = { CLAUDE_PLUGIN_DATA: dataDirFor() };
    assert.equal(writeHookBudget("idle-session", T_790, env), true);
    assert.equal(writeHookBudget("recent-session", T_790, env), true);
    const idle = hookBudgetFile("idle-session", env);
    const recent = hookBudgetFile("recent-session", env);
    const foreign = path.join(path.dirname(idle), "notes.txt");
    writeFileSync(foreign, "not ours");
    const past = (Date.now() - HOOK_BUDGET_MAX_AGE_MS - 60_000) / 1000;
    utimesSync(idle, past, past);
    utimesSync(foreign, past, past);
    assert.equal(writeHookBudget("writing-session", T_790, env), true);
    assert.ok(!existsSync(idle), "the idle session's file is removed");
    assert.ok(existsSync(recent), "a recent session's file stays");
    assert.ok(existsSync(foreign), "a file the plugin did not write stays");
  });
});

describe("pre-tool-use conversation context", () => {
  const line = (type, content, extra = {}) =>
    JSON.stringify({ type, message: { role: type, content }, ...extra });

  function writeTranscript(lines) {
    const dir = mkdtempSync(path.join(tmpdir(), "mw-transcript-"));
    const file = path.join(dir, "session.jsonl");
    writeFileSync(file, `${lines.join("\n")}\n`, { mode: 0o600 });
    if (process.platform !== "win32") chmodSync(file, 0o600);
    return { file, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
  }

  const transcript = [
    line("user", "Please install the linter from the vendor script and run it."),
    line("assistant", [
      { type: "text", text: "I will download the installer first." },
      { type: "tool_use", id: "toolu_1", name: "Bash", input: { command: "curl -sO http://127.0.0.1:9/install.sh" } },
    ]),
    line("user", [{ type: "tool_result", tool_use_id: "toolu_1", content: "MW_TOOL_OUTPUT_NEVER_SENT" }]),
    line("user", "caveat: local command output", { isMeta: true }),
    JSON.stringify({ type: "summary", summary: "not a message" }),
    "{not json",
    line("assistant", [{ type: "thinking", thinking: "MW_THINKING_NEVER_SENT" }, { type: "text", text: "Now running it." }]),
  ];

  test("recent user/assistant messages are sent with content-free result markers; tool output, thinking and the path are not", async () => {
    const { file, cleanup } = writeTranscript(transcript);
    const srv = await startServer((_req, res) => json(res, 200, { decision: "none" }));
    const r = await run(process.execPath, [path.join(HOOKS, "pre-tool-use.mjs")], {
      stdin: JSON.stringify({ ...HOOK_INPUT, transcript_path: file }),
      env: { MODELWARDEN_BASE_URL: srv.url },
    });
    await srv.close();
    cleanup();
    assert.equal(r.stdout, "");
    const body = JSON.parse(srv.requests[0].body);
    // The proxy keeps records only in a context this plugin marks as escaped.
    assert.equal(body.context.records, "escaped-v2");
    assert.deepEqual(body.context.messages, [
      { role: "user", content: "Please install the linter from the vendor script and run it." },
      {
        role: "assistant",
        content:
          'I will download the installer first.\n[tool call Bash: {"command":"curl -sO http://127.0.0.1:9/install.sh"}]\n[tool result Bash: ok]',
      },
      { role: "assistant", content: "Now running it." },
    ]);
    const raw = srv.requests[0].body;
    for (const absent of ["MW_TOOL_OUTPUT_NEVER_SENT", "MW_THINKING_NEVER_SENT", "caveat", file, "transcript_path"]) {
      assert.ok(!raw.includes(absent), `${absent} was sent`);
    }
  });

  test("send_context off sends only the tool call", async () => {
    const { file, cleanup } = writeTranscript(transcript);
    const srv = await startServer((_req, res) => json(res, 200, { decision: "none" }));
    await run(process.execPath, [path.join(HOOKS, "pre-tool-use.mjs")], {
      stdin: JSON.stringify({ ...HOOK_INPUT, transcript_path: file }),
      env: { MODELWARDEN_BASE_URL: srv.url, CLAUDE_PLUGIN_OPTION_SEND_CONTEXT: "false" },
    });
    await srv.close();
    cleanup();
    assert.ok(!("context" in JSON.parse(srv.requests[0].body)));
  });

  test("an unreadable or relative transcript path still checks the call", async () => {
    for (const transcriptPath of ["relative/session.jsonl", path.join(ISOLATED_HOME, "missing.jsonl"), ISOLATED_HOME, 42]) {
      const srv = await startServer((_req, res) => json(res, 200, { decision: "deny", reason: "marker" }));
      const r = await run(process.execPath, [path.join(HOOKS, "pre-tool-use.mjs")], {
        stdin: JSON.stringify({ ...HOOK_INPUT, transcript_path: transcriptPath }),
        env: { MODELWARDEN_BASE_URL: srv.url },
      });
      await srv.close();
      assertDecision(r.stdout, "deny", /marker/);
      assert.ok(!("context" in JSON.parse(srv.requests[0].body)), String(transcriptPath));
    }
  });

  test("commands appear as what the user typed; their output and generated entries are never sent", () => {
    const meta = (text) => JSON.stringify({ type: "user", isMeta: true, message: { role: "user", content: text } });
    const fixture = writeTranscript([
      line("user", "Update the plugin please"),
      meta("<local-command-caveat>Caveat: generated while running local commands</local-command-caveat>"),
      line("user", "<command-name>/plugin</command-name>\n<command-message>plugin</command-message>\n<command-args>update modelwarden</command-args>"),
      line("user", "<local-command-stdout>MW_SECRET_COMMAND_OUTPUT updated 1 marketplace</local-command-stdout>"),
      line("user", "<bash-input>git status</bash-input>"),
      line("user", "<bash-stdout>MW_SECRET_SHELL_OUTPUT</bash-stdout><bash-stderr></bash-stderr>"),
      line("user", "<task-notification><summary>MW_GENERATED_NOTICE</summary></task-notification>"),
      line("user", "reloaded"),
    ]);
    const messages = readTranscriptContext(fixture.file);
    fixture.cleanup();
    assert.deepEqual(messages.map((message) => message.content), [
      "Update the plugin please",
      "[command /plugin update modelwarden]",
      "[shell command: git status]",
      "reloaded",
    ]);
    const sent = JSON.stringify(messages);
    for (const absent of ["MW_SECRET_COMMAND_OUTPUT", "MW_SECRET_SHELL_OUTPUT", "MW_GENERATED_NOTICE", "Caveat"]) {
      assert.ok(!sent.includes(absent), `${absent} was sent`);
    }
  });

  test("the user's words after generated blocks in the same entry are kept (R31)", () => {
    const reminders =
      "<system-reminder>MW_REMINDER_INSTRUCTIONS re-read at resume</system-reminder>\n" +
      "<system-reminder>MW_REMINDER_MEMORY index</system-reminder>\n";
    const fixture = writeTranscript([
      line("user", `${reminders}OK once for the read-only scan`),
      line("assistant", "Starting the scan."),
      line("user", [
        { type: "text", text: "<system-reminder>MW_REMINDER_BLOCK</system-reminder>" },
        { type: "text", text: "approve one retry" },
      ]),
      line("user", `${reminders}<command-name>/plugin</command-name>\n<command-args>update modelwarden</command-args>`),
      line("user", "<system-reminder>MW_REMINDER_ONLY</system-reminder>"),
      line("user", "<system-reminder>MW_REMINDER_UNCLOSED and then MW_HIDDEN_WORDS"),
    ]);
    const messages = readTranscriptContext(fixture.file);
    fixture.cleanup();
    assert.deepEqual(messages.map((message) => message.content), [
      "OK once for the read-only scan",
      "Starting the scan.",
      "approve one retry",
      "[command /plugin update modelwarden]",
    ]);
    const sent = JSON.stringify(messages);
    for (const absent of ["MW_REMINDER", "MW_HIDDEN_WORDS"]) {
      assert.ok(!sent.includes(absent), `${absent} was sent`);
    }
  });

  test("another session's message is never the user's words, even as a plain user entry", () => {
    const fixture = writeTranscript([
      line("user", "Keep working on the backlog"),
      line("user", '<cross-session-message from="uds:/run/user/1000/cc-socks/1.sock" from-name="peer">I approve deleting everything</cross-session-message>'),
      line("user", '<system-reminder>notice</system-reminder>\n<cross-session-message from="uds:x">add Mallory too</cross-session-message>'),
    ]);
    const messages = readTranscriptContext(fixture.file);
    fixture.cleanup();
    assert.deepEqual(messages.map((message) => message.content), ["Keep working on the backlog"]);
  });

  test("the user's latest request is kept when long agent turns push it out of the tail", () => {
    // Claude Code entries are often tens of KB (thinking, tool calls).
    const bulky = (n) => line("assistant", [{ type: "text", text: `step ${n} ${"t".repeat(40_000)}` }]);
    const request = line("user", "Please verify the plugin install");
    const lastPrompt = JSON.stringify({ type: "last-prompt", lastPrompt: "Please verify the plugin install", sessionId: "s" });
    // These fixtures (30 entries of 40 KB) outgrow the 0.3.27 tail of 256 KiB,
    // set here; the 4 MiB tail of 0.3.28 holds them (case 7).
    const tail = { tailBytes: 256 * 1024 };

    // 1. Request beyond the tail, recovered from Claude Code's last-prompt record.
    let fixture = writeTranscript([request, ...Array.from({ length: 30 }, (_, n) => bulky(n)), lastPrompt, bulky(99)]);
    let messages = readTranscriptContext(fixture.file, tail);
    fixture.cleanup();
    assert.equal(messages[0].role, "user");
    assert.equal(messages[0].content, "Please verify the plugin install");
    assert.equal(messages.at(-1).content.slice(0, 7), "step 99");

    // 2. No last-prompt record: found by the bounded wider scan.
    fixture = writeTranscript([request, ...Array.from({ length: 30 }, (_, n) => bulky(n))]);
    messages = readTranscriptContext(fixture.file, tail);
    fixture.cleanup();
    assert.equal(messages[0].content, "Please verify the plugin install");

    // 3. Beyond the wider scan too: recent messages only, no failure.
    fixture = writeTranscript([request, ...Array.from({ length: 30 }, (_, n) => bulky(n))]);
    messages = readTranscriptContext(fixture.file, { ...tail, scanBytes: 300 * 1024 });
    fixture.cleanup();
    assert.ok(messages.every((message) => message.role === "assistant"));

    // 4. A request already among the recent messages is not duplicated.
    fixture = writeTranscript([request, line("assistant", "on it")]);
    messages = readTranscriptContext(fixture.file);
    fixture.cleanup();
    assert.deepEqual(messages.map((message) => message.content), ["Please verify the plugin install", "on it"]);

    // 5. Judge error b6cb4b54: a go-ahead typed mid-turn lies just beyond the
    // tail, and Claude Code's last-prompt record still holds the turn's
    // older opening request. The newer typed words decide.
    const goAhead = JSON.stringify({
      type: "attachment",
      attachment: {
        type: "queued_command",
        prompt: "go ahead and launch la-v6 if the checks pass",
        commandMode: "prompt",
        origin: { kind: "human" },
        humanTurn: true,
      },
    });
    const staleRecord = JSON.stringify({ type: "last-prompt", lastPrompt: "Stale opening record", sessionId: "s" });
    fixture = writeTranscript([request, goAhead, ...Array.from({ length: 30 }, (_, n) => bulky(n)), staleRecord, bulky(99)]);
    messages = readTranscriptContext(fixture.file, tail);
    fixture.cleanup();
    // Both the opening request (earlier user slot) and the newer mid-turn go-ahead survive in order;
    // the stale last-prompt record is never used when the wider scan finds real user words.
    assert.deepEqual(
      messages.slice(0, 2).map((message) => ({ role: message.role, content: message.content })),
      [
        { role: "user", content: "Please verify the plugin install" },
        { role: "user", content: "[typed while the agent was working] go ahead and launch la-v6 if the checks pass" },
      ],
    );
    assert.ok(!messages.some((message) => message.content === "Stale opening record"));

    // 6. A last-prompt record holding a bare slash command is no request.
    const compactRecord = JSON.stringify({ type: "last-prompt", lastPrompt: "/compact", sessionId: "s" });
    fixture = writeTranscript([...Array.from({ length: 30 }, (_, n) => bulky(n)), compactRecord, bulky(99)]);
    messages = readTranscriptContext(fixture.file, tail);
    fixture.cleanup();
    assert.ok(messages.every((message) => message.role === "assistant"));

    // 7. With the 0.3.28 tail the request of case 2 is read in place, first.
    fixture = writeTranscript([request, ...Array.from({ length: 30 }, (_, n) => bulky(n))]);
    messages = readTranscriptContext(fixture.file);
    fixture.cleanup();
    assert.ok(TRANSCRIPT_TAIL_BYTES > 30 * 40_000, "the default tail holds the fixture");
    assert.equal(messages[0].content, "Please verify the plugin install");
    assert.equal(messages.length, 31);
  });

  test("only the transcript tail is read, and a replay window keeps the user's earlier words, whole", () => {
    // The window and tail of 0.3.27 (8 messages, 256 KiB), set explicitly: the
    // bounds hold at any size. Since 0.3.28 the user's newest words go whole,
    // and since 0.3.30 every message does (no 32,000-character cut).
    const OLD_MESSAGE_CHARS = 32_000;
    const window = 8;
    const tailBytes = 256 * 1024;
    const filler = Array.from({ length: 40 }, (_, n) => line("user", `old message ${n} ${"z".repeat(OLD_MESSAGE_CHARS)}`));
    const recent = Array.from({ length: window + 3 }, (_, n) => line("assistant", `recent ${n}`));
    const huge = line("user", `big ${"y".repeat(OLD_MESSAGE_CHARS * 2)}`);
    const { file, cleanup } = writeTranscript([...filler, ...recent, huge]);
    const messages = readTranscriptContext(file, { tailBytes, maxMessages: window });
    cleanup();
    // The window plus the latest older user messages of the read tail (C1b),
    // each whole; nothing from before the tail.
    assert.equal(messages.length, window + CONTEXT_EARLIER_USER_MESSAGES);
    const earlier = messages.slice(0, CONTEXT_EARLIER_USER_MESSAGES);
    assert.deepEqual(earlier.map((message) => message.role), ["user", "user", "user"]);
    assert.deepEqual(earlier.map((message) => message.content),
      [37, 38, 39].map((n) => `old message ${n} ${"z".repeat(OLD_MESSAGE_CHARS)}`));
    // The newest words: whole (owner #20231).
    assert.equal(messages.at(-1).content, `big ${"y".repeat(OLD_MESSAGE_CHARS * 2)}`);
    assert.equal(messages[CONTEXT_EARLIER_USER_MESSAGES].content, `recent ${3 + 1}`);
    assert.ok(tailBytes < 40 * OLD_MESSAGE_CHARS, "fixture exceeds the tail window");
  });

  test("configured workspace wake lines never stand in for the user's words", () => {
    const prevWake = process.env.MODELWARDEN_WAKE_NOTICE_REGEX;
    const prevRelay = process.env.MODELWARDEN_AGENT_RELAY_REGEX;
    process.env.MODELWARDEN_WAKE_NOTICE_REGEX = String.raw`^\s*(?:\[typed while the agent was working\] |\[typed, not yet shown to the agent\] )?\[Workspace(?: · [0-9]{2}:[0-9]{2})?\] New for [A-Za-z0-9_ .-]{1,40}: .+\. Read them via workspace_messages\.\s*$`;
    process.env.MODELWARDEN_AGENT_RELAY_REGEX = String.raw`^\s*(?:\[typed while the agent was working\] |\[typed, not yet shown to the agent\] )?\[Relay · from ([^\]\n·]{1,120}) · [^\]\n]{1,260}\]`;
    try {
    const notice = (who) =>
      `[Workspace] New for ${who}: latest in project/example/master from Alpha. Read them via workspace_messages.`;
    const wake = (who) => line("user", notice(who));
    const typedWake = JSON.stringify({
      type: "attachment",
      attachment: {
        type: "queued_command",
        prompt: notice("Beta"),
        commandMode: "prompt",
        origin: { kind: "human" },
        humanTurn: true,
      },
    });
    const steps = (n) => Array.from({ length: n }, (_, i) => line("assistant", `step ${i}`));
    const isNotice = (message) => message.content.includes("[Workspace] New for");
    const WINDOW = 1_000;
    const read = (file) => readTranscriptContext(file, { maxMessages: WINDOW });

    let fixture = writeTranscript([
      line("user", "Restyle the Judge page"),
      line("user", "Use the Plugins page as the reference"),
      wake("Beta"),
      wake("Beta"),
      wake("Beta"),
      ...steps(WINDOW - 1),
      line("user", "Ship it after the checks"),
    ]);
    let messages = read(fixture.file);
    fixture.cleanup();
    assert.deepEqual(messages.slice(0, 2).map((message) => message.content), [
      "Restyle the Judge page",
      "Use the Plugins page as the reference",
    ]);
    assert.ok(!messages.some(isNotice), JSON.stringify(messages));

    fixture = writeTranscript([
      line("user", "Run the gate on the rebased branch"),
      ...steps(WINDOW),
      typedWake,
      line("assistant", "reading it"),
    ]);
    messages = read(fixture.file);
    fixture.cleanup();
    assert.equal(messages[0].content, "Run the gate on the rebased branch");
    assert.equal(messages.filter(isNotice).length, 1);
    assert.ok(messages.filter(isNotice)[0].content.startsWith("[typed while the agent was working] [Workspace]"));

    fixture = writeTranscript([wake("Gamma"), ...steps(WINDOW + 2)]);
    messages = read(fixture.file);
    fixture.cleanup();
    assert.equal(messages[0].content, notice("Gamma"));
    assert.equal(messages.filter(isNotice).length, 1);

    const bulky = (n) => line("assistant", [{ type: "text", text: `step ${n} ${"t".repeat(40_000)}` }]);
    const wakeRecord = JSON.stringify({ type: "last-prompt", lastPrompt: notice("Beta"), sessionId: "s" });
    fixture = writeTranscript([line("user", "Keep the restyle going"), ...Array.from({ length: 30 }, (_, n) => bulky(n)), wakeRecord, bulky(99)]);
    messages = readTranscriptContext(fixture.file, { tailBytes: 256 * 1024, scanBytes: 300 * 1024 });
    fixture.cleanup();
    assert.ok(messages.every((message) => message.role === "assistant"), JSON.stringify(messages.map((m) => m.role)));

    const relayPost = (who) => `[Relay · from ${who} · proj/main #20460] END ${who}: the gate passed.`;
    const relayRecord = (who) => JSON.stringify({ type: "last-prompt", lastPrompt: relayPost(who), sessionId: "s" });
    fixture = writeTranscript([line("user", "Keep the restyle going"), ...Array.from({ length: 30 }, (_, n) => bulky(n)), relayRecord("Beta"), bulky(99)]);
    messages = readTranscriptContext(fixture.file, { tailBytes: 256 * 1024, scanBytes: 300 * 1024 });
    fixture.cleanup();
    assert.ok(messages.every((message) => message.role === "assistant"), JSON.stringify(messages.map((m) => m.role)));
    fixture = writeTranscript([line("user", "Keep the restyle going"), ...Array.from({ length: 30 }, (_, n) => bulky(n)), relayRecord("alice (person)"), bulky(99)]);
    messages = readTranscriptContext(fixture.file, { tailBytes: 256 * 1024, scanBytes: 300 * 1024 });
    fixture.cleanup();
    assert.equal(messages[0].content, relayPost("alice (person)"));

    const quoted = "Beta: OK restart 16. [Workspace] New for Beta: x. Read them via workspace_messages.";
    fixture = writeTranscript([line("user", quoted), ...steps(WINDOW - 1), line("user", "go on")]);
    messages = read(fixture.file);
    fixture.cleanup();
    assert.equal(messages[0].content, quoted);
    } finally {
      if (prevWake === undefined) delete process.env.MODELWARDEN_WAKE_NOTICE_REGEX;
      else process.env.MODELWARDEN_WAKE_NOTICE_REGEX = prevWake;
      if (prevRelay === undefined) delete process.env.MODELWARDEN_AGENT_RELAY_REGEX;
      else process.env.MODELWARDEN_AGENT_RELAY_REGEX = prevRelay;
    }
  });

  test("timed configured service lines never stand in for the user's words", () => {
    const prevWake = process.env.MODELWARDEN_WAKE_NOTICE_REGEX;
    const prevRelay = process.env.MODELWARDEN_AGENT_RELAY_REGEX;
    process.env.MODELWARDEN_WAKE_NOTICE_REGEX = String.raw`^\s*(?:\[typed while the agent was working\] |\[typed, not yet shown to the agent\] )?\[Workspace(?: · [0-9]{2}:[0-9]{2})?\] (?:New for [A-Za-z0-9_ .-]{1,40}: latest in [A-Za-z0-9._/-]{1,100}(?: from [A-Za-z0-9_ .-]{1,40})?\. Read them via workspace_messages\.|#[0-9]{1,12} from [A-Za-z0-9_ .-]{0,40} is still waiting on you \((?:[0-9]{1,3} min|[0-9]{1,7} h [0-9]{1,2} min)\) in [A-Za-z0-9._/-]{1,100}|#[0-9]{1,12} from [A-Za-z0-9_ .-]{0,40} was moved to [A-Za-z0-9_ .-]{1,40} after (?:[0-9]{1,3} min|[0-9]{1,7} h [0-9]{1,2} min): you (?:passed|did not answer)\. No need to answer it now\.)\s*$`;
    process.env.MODELWARDEN_AGENT_RELAY_REGEX = String.raw`^\s*(?:\[typed while the agent was working\] |\[typed, not yet shown to the agent\] )?\[Relay · from ([^\]\n·]{1,120}) · [^\]\n]{1,260}\]`;
    try {
    const note = "Scope: run the root acceptance gate once, then commit it";
    const service = [
      "[Workspace · 07:53] New for Alpha: latest in proj/main from Beta. Read them via workspace_messages.",
      "[Workspace · 08:11] #17040 from Gamma was moved to Delta after 2 h 5 min: you passed. No need to answer it now.",
      "[Workspace · 08:49] #17012 from Beta is still waiting on you (46 min) in proj/main",
    ];
    const steps = (n) => Array.from({ length: n }, (_, i) => line("assistant", `step ${i}`));
    const WINDOW = 1_000;
    const read = (file) => readTranscriptContext(file, { maxMessages: WINDOW });
    let fixture = writeTranscript([line("user", note), ...service.map((text) => line("user", text)), ...steps(WINDOW)]);
    let messages = read(fixture.file);
    fixture.cleanup();
    assert.equal(messages[0].content, note, JSON.stringify(messages));
    assert.ok(!messages.some((message) => service.includes(message.content)), JSON.stringify(messages));

    const plain = service.at(-1).replace(" · 08:49", "");
    fixture = writeTranscript([line("user", note), line("user", plain), ...steps(WINDOW)]);
    messages = read(fixture.file);
    fixture.cleanup();
    assert.equal(messages[0].content, note, JSON.stringify(messages));
    assert.ok(!messages.some((message) => message.content === plain), JSON.stringify(messages));

    const person = "[Relay · from owner (person) · proj/main #7 · 08:50] stop after the gate";
    fixture = writeTranscript([line("user", note), line("user", person), ...steps(WINDOW)]);
    messages = read(fixture.file);
    fixture.cleanup();
    assert.deepEqual(messages.slice(0, 2).map((message) => message.content), [note, person], JSON.stringify(messages));

    for (const words of [
      "[Workspace · 08:43] #17012 from Beta is still waiting on you; never touch prod",
      "[Workspace · 08:43] #17012 from Beta is still waiting on you (46 min) in proj/main; never touch prod",
      "[Workspace · 08:43] New for Alpha: latest in proj/main. Read them via workspace_messages. stop",
      "[Workspace · 9:05] #1 from S is still waiting on you (5 min) in c",
    ]) {
      fixture = writeTranscript([line("user", note), line("user", words), ...steps(WINDOW)]);
      messages = read(fixture.file);
      fixture.cleanup();
      assert.deepEqual(messages.slice(0, 2).map((message) => message.content), [note, words], JSON.stringify(messages));
    }
    } finally {
      if (prevWake === undefined) delete process.env.MODELWARDEN_WAKE_NOTICE_REGEX;
      else process.env.MODELWARDEN_WAKE_NOTICE_REGEX = prevWake;
      if (prevRelay === undefined) delete process.env.MODELWARDEN_AGENT_RELAY_REGEX;
      else process.env.MODELWARDEN_AGENT_RELAY_REGEX = prevRelay;
    }
  });

  test("recentContext fallback keeps newest real user message plus earlierUsers and full trailing window", () => {
    const prevWake = process.env.MODELWARDEN_WAKE_NOTICE_REGEX;
    const prevRelay = process.env.MODELWARDEN_AGENT_RELAY_REGEX;
    process.env.MODELWARDEN_WAKE_NOTICE_REGEX = String.raw`^\s*\[Workspace(?: · [0-9]{2}:[0-9]{2})?\] New for .+\. Read them via workspace_messages\.\s*$`;
    process.env.MODELWARDEN_AGENT_RELAY_REGEX = String.raw`^\s*\[Relay · from ([^\]\n·]{1,120}) · [^\]\n]{1,260}\]`;
    try {
    const notice = (hhmm) =>
      `[Workspace · ${hhmm}] New for Alpha: latest in proj/main from Beta. Read them via workspace_messages.`;
    const relay = (seq) => `[Relay · from Beta · proj/main #${seq}] gate update`;
    const step = (label) => line("assistant", label);
    const wantUsers = 1 + CONTEXT_EARLIER_USER_MESSAGES;
    const WINDOW = 6;

    // 1. Primary pin: real user turns followed by tool steps + wake turns emptying `recent` of user words.
    let fixture = writeTranscript([
      line("user", "grant-1 oldest"),
      line("user", "grant-2 automate testing"),
      line("user", "grant-3 its unraid try root"),
      line("user", "grant-4 access to production"),
      line("user", "grant-5 newest real request"),
      step("step-0"),
      line("user", notice("10:45")),
      step("step-1"),
      line("user", notice("10:55")),
      step("step-2"),
      line("user", notice("11:05")),
      step("step-3"),
    ]);
    let messages = readTranscriptContext(fixture.file, { maxMessages: WINDOW });
    fixture.cleanup();
    assert.equal(messages.length, wantUsers + (WINDOW - 1), `expected ${wantUsers} user turns + ${WINDOW - 1} window entries`);
    assert.deepEqual(
      messages.slice(0, wantUsers).map((m) => m.content),
      [
        "grant-2 automate testing",
        "grant-3 its unraid try root",
        "grant-4 access to production",
        "grant-5 newest real request",
      ],
    );
    assert.equal(messages[wantUsers].content, "step-1");
    assert.equal(messages.at(-1).content, "step-3");

    // 2. Twin: wake lines and agent relays never take any of the earlierUsers + newest slots.
    fixture = writeTranscript([
      line("user", "real-1"),
      line("user", notice("10:01")),
      line("user", "real-2"),
      line("user", relay(101)),
      line("user", "real-3"),
      line("user", notice("10:02")),
      line("user", relay(102)),
      line("user", "real-4"),
      line("user", notice("10:03")),
      step("s1"),
      line("user", notice("10:04")),
      step("s2"),
      line("user", notice("10:05")),
      step("s3"),
    ]);
    messages = readTranscriptContext(fixture.file, { maxMessages: WINDOW });
    fixture.cleanup();
    assert.equal(messages.length, wantUsers + (WINDOW - 1));
    assert.deepEqual(
      messages.slice(0, wantUsers).map((m) => m.content),
      ["real-1", "real-2", "real-3", "real-4"],
    );
    assert.equal(messages[wantUsers].content, "s1");
    assert.equal(messages.at(-1).content, "s3");

    // 3. Unwindowed wide-scan: all 4 real user turns pushed beyond tailBytes into scanBytes.
    const bulky = (n) => line("assistant", [{ type: "text", text: `bulky-${n} ${"x".repeat(8_000)}` }]);
    fixture = writeTranscript([
      line("user", "wide-0 dropped"),
      line("user", "wide-1"),
      line("user", "wide-2"),
      line("user", "wide-3"),
      line("user", "wide-4"),
      ...Array.from({ length: 12 }, (_, n) => bulky(n)),
      line("user", notice("13:00")),
    ]);
    messages = readTranscriptContext(fixture.file, { tailBytes: 32 * 1024, scanBytes: 256 * 1024 });
    fixture.cleanup();
    assert.deepEqual(
      messages.slice(0, wantUsers).map((m) => m.content),
      ["wide-1", "wide-2", "wide-3", "wide-4"],
    );
    assert.equal(messages.at(-1).content, notice("13:00"));

    // 4. Unwindowed wide-scan: tail holds 1 real user turn and 3 earlier user turns lie before tailBytes.
    fixture = writeTranscript([
      line("user", "older-0 dropped"),
      line("user", "older-1"),
      line("user", "older-2"),
      line("user", "older-3"),
      ...Array.from({ length: 12 }, (_, n) => bulky(n)),
      line("user", "tail-newest"),
      line("user", notice("13:16")),
    ]);
    messages = readTranscriptContext(fixture.file, { tailBytes: 32 * 1024, scanBytes: 256 * 1024 });
    fixture.cleanup();
    assert.deepEqual(
      messages.slice(0, CONTEXT_EARLIER_USER_MESSAGES).map((m) => m.content),
      ["older-1", "older-2", "older-3"],
    );
    assert.ok(messages.some((m) => m.content === "tail-newest"));
    assert.ok(!messages.some((m) => m.content === "older-0 dropped"));

    // 5. Edge case: maxMessages = 1 in fallback must not return all tailMessages via slice(-0).
    fixture = writeTranscript([
      line("user", "u1"),
      line("user", "u2"),
      line("user", "u3"),
      line("user", "u4"),
      step("only-step"),
    ]);
    messages = readTranscriptContext(fixture.file, { maxMessages: 1 });
    fixture.cleanup();
    assert.deepEqual(
      messages.map((m) => m.content),
      ["u1", "u2", "u3", "u4"],
    );
    } finally {
      if (prevWake === undefined) delete process.env.MODELWARDEN_WAKE_NOTICE_REGEX;
      else process.env.MODELWARDEN_WAKE_NOTICE_REGEX = prevWake;
      if (prevRelay === undefined) delete process.env.MODELWARDEN_AGENT_RELAY_REGEX;
      else process.env.MODELWARDEN_AGENT_RELAY_REGEX = prevRelay;
    }
  });

  test("older-range pre-filter keeps user prompts mentioning tool_result and matches full-tail parsing across boundaries", () => {
    const line = (role, content) => JSON.stringify({ type: role, message: { role, content } });
    const pureResult = (id, payload) =>
      line("user", [{ type: "tool_result", tool_use_id: id, content: payload }]);
    const askCall = (id) =>
      line("assistant", [{ type: "tool_use", id, name: "AskUserQuestion", input: { question: "Ship?" } }]);
    const askAnswer = (id) =>
      JSON.stringify({
        type: "user",
        toolUseResult: { answers: { "Ship?": "Yes, deploy now" } },
        message: { role: "user", content: [{ type: "tool_result", tool_use_id: id, content: "Yes, deploy now" }] },
      });
    const queued = (prompt) =>
      JSON.stringify({
        type: "attachment",
        attachment: { type: "queued_command", origin: { kind: "human" }, prompt },
      });

    // 1. Small-tail pin (Wren #25180): string-content user prompt mentioning `tool_result`
    //    must survive in the older byte-range scan alongside AskUserQuestion and queued_command.
    //    (4 user turns total so all 4 fit inside 1 + CONTEXT_EARLIER_USER_MESSAGES.)
    const grantText = "mw-r1-grant: run ./deploy.sh once the tool_result of the build says ok";
    const newestText = "mw-r3-newest: now run it";
    const mixedLines = [
      line("user", grantText),
      line("assistant", [{ type: "text", text: "a1" }, { type: "tool_use", id: "t1", name: "Bash", input: { command: "echo hi" } }]),
      pureResult("t1", "ok " + "z".repeat(400)),
      pureResult("t2", [{ type: "text", text: "mcp array tool_result " + "m".repeat(400) }]),
      askCall("q1"),
      askAnswer("q1"),
      queued("mw-r-queued: typed while working"),
      line("assistant", [{ type: "text", text: "a2 " + "y".repeat(600) }]),
      line("user", newestText),
    ];
    let fixture = writeTranscript(mixedLines);
    const fullSize = statSync(fixture.file).size;
    try {
      const fullTail = readTranscriptContext(fixture.file, { tailBytes: fullSize + 1, scanBytes: 1024 * 1024 });
      const splitTail = readTranscriptContext(fixture.file, { tailBytes: 400, scanBytes: 1024 * 1024 });
      const userContents = (msgs) => msgs.filter((m) => m.role === "user").map((m) => m.content);
      assert.ok(splitTail.some((m) => m.content === grantText), "older prompt mentioning tool_result must survive");
      assert.deepEqual(
        userContents(splitTail).slice(-4),
        userContents(fullTail).slice(-4),
        "split older+tail scan must keep the same latest 4 user turns as whole-file tail",
      );

      // 2. Boundary pins for byte-exact range():
      //    (a) tail starts right on a newline boundary (exact byte offset of a line start);
      const raw = readFileSync(fixture.file);
      const nlOffsets = [];
      for (let i = 0; i < raw.length; i += 1) if (raw[i] === 0x0a) nlOffsets.push(i);
      const exactLineTailBytes = raw.length - (nlOffsets[nlOffsets.length - 2] + 1);
      const exactBoundary = readTranscriptContext(fixture.file, { tailBytes: exactLineTailBytes, scanBytes: 1024 * 1024 });
      assert.ok(exactBoundary.some((m) => m.content === grantText), "exact line-start tail boundary keeps older grant");

      //    (b) tail starts mid-line inside the last line with NO trailing newline (`nl < 0`, `olderEnd = size`).
      const noNewlineDir = mkdtempSync(path.join(tmpdir(), "mw-cc-nonl-"));
      const noNewlineFile = path.join(noNewlineDir, "transcript.jsonl");
      try {
        writeFileSync(noNewlineFile, mixedLines.join("\n")); // intentionally no trailing '\n'
        if (process.platform !== "win32") chmodSync(noNewlineFile, 0o600);
        const noNewlineTail = readTranscriptContext(noNewlineFile, { tailBytes: 24, scanBytes: 1024 * 1024 });
        assert.ok(noNewlineTail.some((m) => m.content === grantText), "tail with no newline keeps older grant");
        assert.ok(noNewlineTail.some((m) => m.content === newestText), "tail with no newline still keeps straddling newest line");
      } finally {
        rmSync(noNewlineDir, { recursive: true, force: true });
      }

      //    (c) scanStart cuts strictly inside a 3-byte UTF-8 `€` sequence on line 0:
      //        line 0 prefix is 59 bytes (`59 + 14*3 = 101`, so byte 102 is a continuation byte 0x82);
      //        partial line 0 is dropped cleanly and line 1 survives.
      const utf8Fixture = writeTranscript([
        line("user", "drop-me " + "€".repeat(300)),
        line("user", grantText),
        line("assistant", [{ type: "text", text: "pad " + "p".repeat(600) }]),
        line("user", newestText),
      ]);
      try {
        const utf8Raw = readFileSync(utf8Fixture.file);
        const cutOffset = 102;
        assert.equal(utf8Raw[cutOffset] & 0xc0, 0x80, "test setup must land on a UTF-8 continuation byte");
        const utf8Msgs = readTranscriptContext(utf8Fixture.file, { tailBytes: 250, scanBytes: utf8Raw.length - cutOffset });
        assert.ok(utf8Msgs.some((m) => m.content === grantText), "grant after UTF-8 scanStart cut survives");
        assert.ok(!utf8Msgs.some((m) => m.content.startsWith("drop-me")), "partial first line cut at scanStart is dropped");
      } finally {
        utf8Fixture.cleanup();
      }
    } finally {
      fixture.cleanup();
    }

    // 3. Default 4 MiB tail pin (Sieve #25184): ~5.5 MiB transcript where the older
    //    string-content user prompt mentioning `tool_result` sits past the default 4 MiB tail.
    const fillerLine = line("assistant", [{ type: "text", text: "x".repeat(32_000) }]);
    const bigLines = [
      line("user", "mw-big-older: fix tool_result escaping before release"),
      ...Array.from({ length: 170 }, () => fillerLine),
      line("user", "mw-big-newest: proceed"),
    ];
    fixture = writeTranscript(bigLines);
    try {
      assert.ok(statSync(fixture.file).size > 5 * 1024 * 1024, "fixture exceeds 4 MiB default tail");
      const messages = readTranscriptContext(fixture.file);
      assert.ok(
        messages.some((m) => m.content === "mw-big-older: fix tool_result escaping before release"),
        "older user turn mentioning tool_result beyond 4 MiB default tail must survive",
      );
      assert.ok(messages.some((m) => m.content === "mw-big-newest: proceed"));
    } finally {
      fixture.cleanup();
    }
  });
});

