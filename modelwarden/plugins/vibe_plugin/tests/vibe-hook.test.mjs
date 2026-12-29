// Tests for modelwarden-vibe/hooks/vibe-hook.mjs. Run: node --test plugins/vibe_plugin/tests/vibe-hook.test.mjs
//
// Every spawned hook gets a scrubbed environment (PATH plus the values set
// here, never the caller's MODELWARDEN_* variables) whose proxy address is a
// fake server on 127.0.0.1:0 or a closed ephemeral port, and whose discovery
// file is absent or a test file naming the fake server. No test can reach the
// built-in default address (127.0.0.1:3758). Scratch files live in a temporary
// folder under tests/ that is removed at the end.

import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as signData } from "node:crypto";
import { spawn } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import http from "node:http";
import path from "node:path";
import { after, before, beforeEach, describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import * as hook from "../modelwarden-vibe/hooks/vibe-hook.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..", "modelwarden-vibe");
const HOOK = path.join(ROOT, "hooks", "vibe-hook.mjs");
const KEY = "mwtestkey-DO-NOT-PRINT-7f3c9a51";
const DISCOVERY_KEY = "mwtestkey-DISCOVERY-DO-NOT-PRINT-2be8";
const OUTPUT_MARKER = "TOOL-OUTPUT-MARKER-91b2";
const DEFAULT_PORT = "3758";

const transcripts = [];
let tmp;
let proxy;
let closedUrl;

function startProxy() {
  const requests = [];
  let respond = () => ({ status: 200, body: JSON.stringify({ decision: "none" }) });
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        body = raw;
      }
      const record = { method: req.method, url: req.url, headers: req.headers, body, raw };
      requests.push(record);
      const answer = respond(record);
      if (answer === "hang") return;
      res.writeHead(answer.status, { "content-type": "application/json" });
      res.end(answer.body);
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({
        server,
        requests,
        url: `http://127.0.0.1:${server.address().port}`,
        respondWith(fn) {
          respond = fn;
        },
        reset() {
          requests.length = 0;
          respond = () => ({ status: 200, body: JSON.stringify({ decision: "none" }) });
        },
      });
    });
  });
}

/** An address nothing listens on: an ephemeral port that was just closed. */
function closedPortUrl() {
  return new Promise((resolve) => {
    const server = http.createServer();
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(`http://127.0.0.1:${port}`));
    });
  });
}

function hookEnv(extra = {}) {
  const env = {
    PATH: process.env.PATH,
    HOME: path.join(tmp, "home"),
    XDG_CONFIG_HOME: path.join(tmp, "xdg"),
    APPDATA: path.join(tmp, "appdata"),
    MODELWARDEN_DISCOVERY_FILE: path.join(tmp, "absent", "client.json"),
    MODELWARDEN_BASE_URL: proxy.url,
    MODELWARDEN_CLIENT_API_KEY: KEY,
    ...extra,
  };
  for (const [name, value] of Object.entries(env)) if (value === undefined) delete env[name];
  // Guard: a test environment must never leave the hook on the default port.
  assert.ok(env.MODELWARDEN_BASE_URL || env.MODELWARDEN_DISCOVERY_FILE.startsWith(tmp));
  assert.ok(!String(env.MODELWARDEN_BASE_URL ?? "").includes(`:${DEFAULT_PORT}`));
  return env;
}

function runHook(mode, stdin, extraEnv = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [HOOK, mode], { env: hookEnv(extraEnv), stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => (stdout += chunk));
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.on("error", reject);
    child.on("close", (code) => {
      transcripts.push(stdout, stderr);
      resolve({ code, stdout, stderr });
    });
    child.stdin.on("error", () => {});
    child.stdin.end(typeof stdin === "string" ? stdin : JSON.stringify(stdin));
  });
}

const preEvent = (overrides = {}) => ({
  hook_event_name: "pre_tool",
  session_id: "sess-0001",
  parent_session_id: null,
  transcript_path: "/sessions/sess-0001",
  cwd: "/work/project",
  tool_name: "file_system.bash",
  tool_call_id: "call_42",
  tool_input: { command: "ls" },
  ...overrides,
});

const postEvent = (overrides = {}) => ({
  hook_event_name: "post_tool",
  session_id: "sess-0001",
  parent_session_id: null,
  transcript_path: "/sessions/sess-0001",
  cwd: "/work/project",
  tool_name: "file_system.bash",
  tool_call_id: "call_42",
  tool_input: { command: `echo ${OUTPUT_MARKER}` },
  tool_status: "success",
  tool_output: { command: `echo ${OUTPUT_MARKER}`, stdout: OUTPUT_MARKER, stderr: "", returncode: 0, was_truncated: false, timed_out: false },
  tool_output_text: OUTPUT_MARKER,
  tool_error: null,
  duration_ms: 0,
  ...overrides,
});

const verdict = (body, status = 200) => () => ({ status, body: typeof body === "string" ? body : JSON.stringify(body) });

function denyOf(result) {
  assert.equal(result.code, 0, `exit code (stderr: ${result.stderr})`);
  const lines = result.stdout.trim().split("\n");
  assert.equal(lines.length, 1, "exactly one JSON line on stdout");
  const parsed = JSON.parse(lines[0]);
  assert.equal(parsed.decision, "deny");
  assert.equal(typeof parsed.reason, "string");
  assert.ok(parsed.reason.length > 0);
  assert.deepEqual(Object.keys(parsed).sort(), ["decision", "reason"]);
  return parsed;
}

function assertNoOpinion(result) {
  assert.equal(result.code, 0, `exit code (stderr: ${result.stderr})`);
  assert.equal(result.stdout, "", "empty stdout = no opinion");
}

before(async () => {
  mkdirSync(HERE, { recursive: true });
  tmp = mkdtempSync(path.join(HERE, ".tmp-"));
  proxy = await startProxy();
  closedUrl = await closedPortUrl();
});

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
// A stall preload's marker, at most `ms`.
async function markerSoon(file, ms = 5_000) {
  const until = Date.now() + ms;
  while (!existsSync(file) && Date.now() < until) await pause(20);
  return existsSync(file) ? readFileSync(file, "utf8") : undefined;
}
// Wait until no detached T writer of this hook runs (Linux /proc; elsewhere a
// short pause), so none writes into a folder a row or after() removes.
async function writersSettled(ms = 5_000) {
  if (!existsSync("/proc/self/cmdline")) return pause(500);
  const hooks = path.dirname(HOOK);
  const until = Date.now() + ms;
  for (;;) {
    let running = false;
    for (const pid of readdirSync("/proc")) {
      if (!/^\d+$/.test(pid)) continue;
      let cmdline = "";
      try { cmdline = readFileSync(`/proc/${pid}/cmdline`, "utf8"); } catch { continue; }
      if (cmdline.includes("writeHookBudgetFile") && cmdline.includes(hooks)) { running = true; break; }
    }
    if (!running || Date.now() >= until) return;
    await pause(20);
  }
}

after(async () => {
  await writersSettled();
  proxy?.server.closeAllConnections?.();
  proxy?.server.close();
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

beforeEach(() => proxy.reset());

describe("pre_tool verdicts", () => {
  test("none -> empty stdout, exit 0; request carries client vibe and tool_use_id = tool_call_id", async () => {
    proxy.respondWith(verdict({ decision: "none" }));
    const result = await runHook("pre_tool", preEvent());
    assertNoOpinion(result);
    assert.equal(result.stderr, "");
    assert.equal(proxy.requests.length, 1);
    const [request] = proxy.requests;
    assert.equal(request.method, "POST");
    assert.equal(request.url, "/v1/hooks/tool-call");
    assert.equal(request.headers.authorization, `Bearer ${KEY}`);
    assert.equal(request.body.client, "vibe");
    assert.equal(request.body.tool_use_id, "call_42");
    assert.equal(request.body.session_id, "sess-0001");
    assert.equal(request.body.cwd, "/work/project");
    assert.equal(request.body.plugin_version, hook.PLUGIN_VERSION);
    assert.equal(request.body.tool_name, "bash");
    assert.deepEqual(request.body.tool_input, { command: "ls" });
    assert.ok(!("transcript_path" in request.body));
  });

  test("none with a notice still prints nothing (never an allow decision)", async () => {
    proxy.respondWith(verdict({ decision: "none", notice: "ModelWarden safety checks are paused by the license state" }));
    assertNoOpinion(await runHook("pre_tool", preEvent()));
  });

  test("deny -> deny JSON with ModelWarden's reason, exit 0", async () => {
    proxy.respondWith(verdict({ decision: "deny", reason: "destructive command" }));
    const parsed = denyOf(await runHook("pre_tool", preEvent()));
    assert.match(parsed.reason, /^Blocked by ModelWarden: destructive command/);
  });

  test("deny carries a valid audit link and drops a malformed one", async () => {
    const id = "123e4567-e89b-12d3-a456-426614174000";
    proxy.respondWith(verdict({ decision: "deny", reason: "r", details: { audit_url: `/admin/audit?event_id=${id}` } }));
    assert.match(denyOf(await runHook("pre_tool", preEvent())).reason, new RegExp(`details: ${proxy.url}/admin/audit\\?event_id=${id}`));
    proxy.respondWith(verdict({ decision: "deny", reason: "r", details: { audit_url: "https://example.test/x" } }));
    assert.doesNotMatch(denyOf(await runHook("pre_tool", preEvent())).reason, /details:/);
  });

  test("ask -> deny with a clear reason", async () => {
    proxy.respondWith(verdict({ decision: "ask", reason: "network exfiltration risk" }));
    const result = await runHook("pre_tool", preEvent());
    // Vibe has no ask: nothing it could read as approval (Sieve #4645 point 1).
    assert.doesNotMatch(result.stdout, /"allow"/);
    assert.notEqual(result.stdout, "");
    const parsed = denyOf(result);
    assert.match(parsed.reason, /asks for confirmation/);
    assert.match(parsed.reason, /network exfiltration risk/);
    assert.match(parsed.reason, /blocked/);
  });

  test("unknown decision -> deny", async () => {
    proxy.respondWith(verdict({ decision: "allow" }));
    assert.match(denyOf(await runHook("pre_tool", preEvent())).reason, /unknown decision/);
  });

  test("reason text is bounded to one line", async () => {
    proxy.respondWith(verdict({ decision: "deny", reason: `line1\nline2\t${"x".repeat(2000)}` }));
    const parsed = denyOf(await runHook("pre_tool", preEvent()));
    assert.ok(!/[\u0000-\u001f]/.test(parsed.reason));
    assert.ok(Array.from(parsed.reason).length <= 600);
  });
});

describe("pre_tool fails closed", () => {
  test("unreachable proxy -> deny", async () => {
    const parsed = denyOf(await runHook("pre_tool", preEvent(), { MODELWARDEN_BASE_URL: closedUrl }));
    assert.match(parsed.reason, /unreachable/);
    assert.match(parsed.reason, /fail-closed/);
  });

  test("non-2xx -> deny", async () => {
    proxy.respondWith(verdict({ error: { message: "boom" } }, 500));
    assert.match(denyOf(await runHook("pre_tool", preEvent())).reason, /HTTP 500/);
  });

  test("HTTP 401 -> deny naming the key setting, not the key", async () => {
    proxy.respondWith(verdict({ error: { message: "Invalid API key" } }, 401));
    const parsed = denyOf(await runHook("pre_tool", preEvent()));
    assert.match(parsed.reason, /HTTP 401/);
    assert.match(parsed.reason, /MODELWARDEN_CLIENT_API_KEY/);
  });

  test("malformed stdin -> deny without contacting the proxy", async () => {
    const parsed = denyOf(await runHook("pre_tool", "{not json"));
    assert.match(parsed.reason, /not valid JSON/);
    assert.equal(proxy.requests.length, 0);
  });

  test("stdin that is not a usable pre_tool event -> deny without contacting the proxy", async () => {
    for (const event of [
      [],
      preEvent({ hook_event_name: "post_tool" }),
      preEvent({ tool_name: "" }),
      preEvent({ session_id: undefined }),
      preEvent({ session_id: "has space" }),
      preEvent({ tool_input: "rm -rf" }),
    ]) {
      denyOf(await runHook("pre_tool", event));
    }
    assert.equal(proxy.requests.length, 0);
  });

  test("malformed proxy JSON -> deny", async () => {
    proxy.respondWith(verdict("<html>not json</html>"));
    assert.match(denyOf(await runHook("pre_tool", preEvent())).reason, /unreadable verdict/);
    proxy.respondWith(verdict("[]"));
    assert.match(denyOf(await runHook("pre_tool", preEvent())).reason, /unreadable verdict/);
  });

  test("FAIL_OPEN=1 + unreachable proxy -> empty stdout, one stderr warning", async () => {
    const result = await runHook("pre_tool", preEvent(), { MODELWARDEN_BASE_URL: closedUrl, MODELWARDEN_FAIL_OPEN: "1" });
    assertNoOpinion(result);
    const lines = result.stderr.trim().split("\n");
    assert.equal(lines.length, 1, `one warning line, got: ${result.stderr}`);
    assert.match(lines[0], /MODELWARDEN_FAIL_OPEN is set/);
    assert.match(lines[0], /unreachable/);
  });

  test("FAIL_OPEN=1 + HTTP 500 -> empty stdout, one stderr warning", async () => {
    proxy.respondWith(verdict({}, 500));
    const result = await runHook("pre_tool", preEvent(), { MODELWARDEN_FAIL_OPEN: "1" });
    assertNoOpinion(result);
    assert.equal(result.stderr.trim().split("\n").length, 1);
  });

  test("FAIL_OPEN=1 never weakens a deny or an ask verdict", async () => {
    proxy.respondWith(verdict({ decision: "deny", reason: "no" }));
    denyOf(await runHook("pre_tool", preEvent(), { MODELWARDEN_FAIL_OPEN: "1" }));
    proxy.respondWith(verdict({ decision: "ask", reason: "confirm" }));
    denyOf(await runHook("pre_tool", preEvent(), { MODELWARDEN_FAIL_OPEN: "1" }));
  });

  test("FAIL_OPEN unset or 0 stays closed", async () => {
    denyOf(await runHook("pre_tool", preEvent(), { MODELWARDEN_BASE_URL: closedUrl, MODELWARDEN_FAIL_OPEN: "0" }));
  });

  test("an unknown hook mode exits non-zero (Vibe's strict failure path)", async () => {
    const result = await runHook("pre_tooool", preEvent());
    assert.notEqual(result.code, 0);
    assert.equal(result.stdout, "");
    assert.equal(proxy.requests.length, 0);
  });

  test("a call id outside the gateway label rule is deterministically hashed to mw_<sha256>", async () => {
    assertNoOpinion(await runHook("pre_tool", preEvent({ tool_call_id: "call 42/bad" })));
    assert.equal(proxy.requests.length, 1);
    assert.equal(proxy.requests[0].body.tool_use_id, hook.sanitizeLabel("call 42/bad"));
    assert.match(proxy.requests[0].body.tool_use_id, /^mw_[0-9a-f]{64}$/);
  });
});

describe("pre_tool sends the model's tool name and arguments", () => {
  const rows = [
    ["bash", "file_system.bash", { command: "make test", timeout: 30 }, "bash", { timeout_seconds: 30, command: "make test" }],
    ["read_file", "file_system.read_file", { file_path: "src/a.rs", offset: 10, limit: 20 }, "read_file", { path: "src/a.rs", offset: 10, limit: 20 }],
    ["write_file", "file_system.write_file", { file_path: "out.txt", content: "hi" }, "write_file", { path: "out.txt", content: "hi" }],
    ["edit", "file_system.edit", { file_path: "a.py", old_string: "x", new_string: "y" }, "edit", { file_path: "a.py", old_string: "x", new_string: "y" }],
    ["process_start", "process.start", { command: "npm run dev", cwd: "web", env: { PORT: "3000" } }, "process_start", { command: "npm run dev", cwd: "web", env: { PORT: "3000" } }],
    ["mcp tool", "mcp_linear.create_issue", { title: "t" }, "mcp__linear__create_issue", { title: "t" }],
  ];
  for (const [label, qualified, input, expectedName, expectedInput] of rows) {
    test(`${label}: ${qualified} -> ${expectedName}`, async () => {
      assertNoOpinion(await runHook("pre_tool", preEvent({ tool_name: qualified, tool_input: input })));
      assert.equal(proxy.requests.length, 1);
      assert.equal(proxy.requests[0].body.tool_name, expectedName);
      assert.deepEqual(proxy.requests[0].body.tool_input, expectedInput);
    });
  }

  test("modelFacingCall: other builtins, provided tools and rename guards", () => {
    const name = (qualified) => hook.modelFacingCall(qualified, {}).name;
    assert.equal(name("process.output"), "process_output");
    assert.equal(name("skill.read"), "skill");
    assert.equal(name("self.wait"), "wait");
    assert.deepEqual(hook.modelFacingCall("vibe.todo", { action: "read" }), {
      name: "todo",
      input: { action: "read" },
      unmapped: false,
    });
    assert.deepEqual(
      hook.modelFacingCall("vibe.search_tool_functions", { mode: "best_match", query: "test" }),
      {
        name: "search_tool_functions",
        input: { mode: "best_match", query: "test" },
        unmapped: false,
      },
    );
    assert.equal(name("agents.spawn"), "agents_spawn");
    assert.equal(name("subagent.send_message"), "agent_message");
    // Not in the table: sent unchanged, never stripped to a bare leaf (Sieve #4645).
    assert.equal(name("ui.ask_user_question"), "ui.ask_user_question");
    assert.equal(name("connector_Google_Drive.search_files"), "connector_Google_Drive.search_files");
    assert.equal(name("myPlugin.lookup"), "myPlugin.lookup");
    assert.equal(name("file_system.shred_everything"), "file_system.shred_everything");
    assert.equal(name("process.kill_all"), "process.kill_all");
    assert.equal(name("mcp_my_server_1a2b3c4d.bash"), "mcp__my_server_1a2b3c4d__bash");
    // An MCP name the proxy could not split back uniquely goes verbatim (Sieve #4679):
    // without the guard both of the first two would become mcp__a__b__c.
    assert.equal(name("mcp_a__b.c"), "mcp_a__b.c");
    assert.equal(name("mcp_a.b__c"), "mcp_a.b__c");
    assert.equal(name("mcp_a_._b"), "mcp_a_._b");
    assert.equal(name("mcp_a_.b"), "mcp_a_.b");
    // Splits back uniquely (server a, tool _b), so it maps; mcp_a_.b above does not.
    assert.equal(name("mcp_a._b"), "mcp__a___b");
    assert.equal(name("mcp_a_b.c_d"), "mcp__a_b__c_d");
    assert.equal(name("undotted"), "undotted");
    // Runtime key already present: left as is (the _RUNTIME_ARGUMENTS guard).
    assert.deepEqual(
      hook.modelFacingCall("file_system.read_file", { file_path: "a", path: "b" }).input,
      { file_path: "a", path: "b" },
    );
    assert.deepEqual(hook.modelFacingCall("file_system.bash", { command: "ls" }).input, { command: "ls" });
    assert.equal(hook.modelFacingCall("file_system.bash", null).input, null);
    // The input object passed in is never mutated.
    const original = { file_path: "a" };
    hook.modelFacingCall("file_system.write_file", original);
    assert.deepEqual(original, { file_path: "a" });
  });
});

describe("post_tool", () => {
  test("success -> outcome ran; identifiers only; silent", async () => {
    proxy.respondWith(verdict({ recorded: false }));
    const result = await runHook("post_tool", postEvent());
    assert.equal(result.code, 0);
    assert.equal(result.stdout, "");
    assert.equal(result.stderr, "");
    assert.equal(proxy.requests.length, 1);
    const [request] = proxy.requests;
    assert.equal(request.url, "/v1/hooks/tool-outcome");
    assert.equal(request.headers.authorization, `Bearer ${KEY}`);
    assert.deepEqual(request.body, {
      client: "vibe",
      session_id: "sess-0001",
      tool_name: "bash",
      outcome: "ran",
      tool_use_id: "call_42",
    });
    assert.ok(!request.raw.includes(OUTPUT_MARKER), "no tool input or output is sent");
  });

  test("failure -> outcome failed", async () => {
    await runHook("post_tool", postEvent({ tool_status: "failure", tool_output: null, tool_error: OUTPUT_MARKER }));
    assert.equal(proxy.requests[0].body.outcome, "failed");
    assert.ok(!proxy.requests[0].raw.includes(OUTPUT_MARKER));
  });

  test("mcp tool name is mapped like pre_tool", async () => {
    await runHook("post_tool", postEvent({ tool_name: "mcp_linear.create_issue" }));
    assert.equal(proxy.requests[0].body.tool_name, "mcp__linear__create_issue");
  });

  test("every failure is silent with exit 0", async () => {
    const cases = [
      ["unreachable", postEvent(), { MODELWARDEN_BASE_URL: closedUrl }],
      ["malformed stdin", "{nope", {}],
      ["unknown status", postEvent({ tool_status: "cancelled" }), {}],
      ["no session", postEvent({ session_id: "" }), {}],
    ];
    for (const [label, stdin, env] of cases) {
      const result = await runHook("post_tool", stdin, env);
      assert.equal(result.code, 0, label);
      assert.equal(result.stdout, "", label);
      assert.equal(result.stderr, "", label);
    }
    proxy.respondWith(verdict({ error: {} }, 500));
    const result = await runHook("post_tool", postEvent());
    assert.deepEqual([result.code, result.stdout, result.stderr], [0, "", ""]);
  });

  test("a proxy that never answers ends within the outcome deadline, silently", async () => {
    proxy.respondWith(() => "hang");
    const started = Date.now();
    const result = await runHook("post_tool", postEvent());
    assert.deepEqual([result.code, result.stdout, result.stderr], [0, "", ""]);
    assert.ok(Date.now() - started < hook.OUTCOME_HTTP_TIMEOUT_MS + 3_000);
    proxy.server.closeAllConnections?.();
  });

  test("output redaction timeout stays within hooks.toml 15s budget and reports truthful post-tool fail-closed reasons", async () => {
    assert.equal(hook.OUTPUT_REDACTION_TIMEOUT_MS, 10_000);
    assert.ok(hook.OUTPUT_REDACTION_TIMEOUT_MS + 1_000 < 15_000);

    assert.equal(hook.postToolRedactionFailureReason(new Error("no answer within 10 s")), "local proxy timed out");
    assert.equal(hook.postToolRedactionFailureReason(Object.assign(new Error("connection timed out after 1000 ms"), { code: "ETIMEDOUT" })), "local proxy timed out");
    assert.equal(hook.postToolRedactionFailureReason(new Error("response too large")), "proxy response exceeded the size limit");
    assert.equal(hook.postToolRedactionFailureReason(new Error("connect ECONNREFUSED")), "local proxy could not be reached");

    const dataDir = path.join(tmp, "post-tool-redaction-data");
    const sessionId = "sess-redaction-err";
    const redactionDir = path.join(dataDir, hook.OUTPUT_REDACTION_DIR);
    const cacheName = path.basename(hook.outputRedactionFile(dataDir, sessionId), ".json");
    assert.equal(hook.writeOutputRedactionFile(redactionDir, cacheName, { mode: "redact", fail_policy: "fail_closed" }), true);

    const unreachable = await runHook("post_tool", postEvent({ session_id: sessionId }), {
      PLUGIN_DATA: dataDir,
      MODELWARDEN_BASE_URL: closedUrl,
    });
    assert.equal(unreachable.code, 0);
    assert.deepEqual(JSON.parse(unreachable.stdout), {
      decision: "deny",
      reason: "ModelWarden post-tool output redaction failed closed (tool already executed): local proxy could not be reached.",
    });

    proxy.respondWith(() => ({
      status: 200,
      body: JSON.stringify({ extension_action: "redact", redacted_content: "x".repeat(hook.MAX_OUTCOME_RESPONSE_BYTES + 1024) }),
    }));
    const oversized = await runHook("post_tool", postEvent({ session_id: sessionId }), {
      PLUGIN_DATA: dataDir,
    });
    assert.equal(oversized.code, 0);
    assert.deepEqual(JSON.parse(oversized.stdout), {
      decision: "deny",
      reason: "ModelWarden post-tool output redaction failed closed (tool already executed): proxy response exceeded the size limit.",
    });
  });
});

describe("proxy discovery", () => {
  test("client.json supplies the address and its inline key", async () => {
    const dir = path.join(tmp, "discovery");
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const file = path.join(dir, "client.json");
    writeFileSync(
      file,
      JSON.stringify({ version: 1, base_url: `${proxy.url}/v1`, pid: process.pid, client_key: { kind: "inline", value: DISCOVERY_KEY } }),
      { mode: 0o600 },
    );
    assert.equal(statSync(file).mode & 0o777, 0o600);
    const result = await runHook("pre_tool", preEvent(), {
      MODELWARDEN_BASE_URL: undefined,
      MODELWARDEN_CLIENT_API_KEY: undefined,
      MODELWARDEN_DISCOVERY_FILE: file,
    });
    assertNoOpinion(result);
    assert.equal(proxy.requests.length, 1);
    assert.equal(proxy.requests[0].headers.authorization, `Bearer ${DISCOVERY_KEY}`);
  });
});

describe("deadlines and static contract", () => {
  test("request() enforces a total deadline", async () => {
    proxy.respondWith(() => "hang");
    await assert.rejects(hook.request("POST", `${proxy.url}/v1/hooks/tool-call`, { body: {}, timeoutMs: 300 }), /no answer within/);
    proxy.server.closeAllConnections?.();
  });

  test("pre_tool deadline covers evaluation + hold and stays under the hooks.toml timeout", () => {
    const toml = readFileSync(path.join(ROOT, "ai.mistral.vibe", "hooks.toml"), "utf8");
    const hooks = parseHooksToml(toml);
    const pre = hooks.find((entry) => entry.type === "pre_tool");
    assert.ok(hook.PRE_TOOL_HTTP_TIMEOUT_MS >= (240 + 300) * 1000);
    // Contract v1.1: at least 240 s + the 305 s hold + 5 s before T is known.
    assert.ok(hook.PRE_TOOL_HTTP_TIMEOUT_MS >= (240 + 305 + 5) * 1000);
    assert.ok(hook.PRE_TOOL_HTTP_TIMEOUT_MS + 5_000 < pre.timeout * 1000);
    // 0.1.2: the longest wait any T gives, plus the last-resort timer's 5 s,
    // still ends before Vibe's timeout (3600 s since 0.1.2).
    assert.equal(pre.timeout * 1000, hook.AGENT_HOOK_TIMEOUT_MS);
    assert.ok(hook.preToolWaitMs(Number.MAX_SAFE_INTEGER) + hook.AGENT_HOOK_MARGIN_MS <= pre.timeout * 1000);
    assert.ok(hook.preToolWaitMs(Number.MAX_SAFE_INTEGER) + 5_000 < pre.timeout * 1000);
  });

  test("hooks.toml matches Vibe's strict plugin hook schema", () => {
    const toml = readFileSync(path.join(ROOT, "ai.mistral.vibe", "hooks.toml"), "utf8");
    assert.ok(Buffer.byteLength(toml) <= 64 * 1024);
    const hooks = parseHooksToml(toml);
    assert.ok(hooks.length <= 128);
    const allowed = new Set(["name", "type", "command", "match", "timeout", "strict", "description"]);
    for (const entry of hooks) for (const key of Object.keys(entry)) assert.ok(allowed.has(key), key);
    assert.equal(new Set(hooks.map((entry) => entry.name)).size, hooks.length);
    const pre = hooks.find((entry) => entry.type === "pre_tool");
    const post = hooks.find((entry) => entry.type === "post_tool");
    const postAgent = hooks.find((entry) => entry.type === "post_agent");
    assert.deepEqual([pre.match, pre.strict, pre.timeout], ["*", true, 3600]);
    assert.deepEqual([post.match, post.strict, post.timeout], ["*", false, 15]);
    assert.ok(postAgent, "hooks.toml must register post_agent");
    assert.deepEqual([postAgent.strict, postAgent.timeout], [false, 15]);
    assert.equal(pre.command, 'node "$PLUGIN_ROOT/hooks/vibe-hook.mjs" pre_tool');
    assert.equal(post.command, 'node "$PLUGIN_ROOT/hooks/vibe-hook.mjs" post_tool');
    assert.equal(postAgent.command, 'node "$PLUGIN_ROOT/hooks/vibe-hook.mjs" post_agent');
    for (const entry of hooks) assert.ok(!entry.command.includes("FAIL_OPEN"));
  });

  test("the shipped hooks.toml is byte-pinned (strict = true, timeout = 3600; Sieve #4645 point 4)", () => {
    // A change to the template must come with a reviewed change to this hash.
    // 0.1.2: pre_tool timeout 600.0 -> 3600.0 and its comment (plan
    // hook-deadline-follows-timeout-020; Vibe 3.0.4 honours 3600 s, step 0).
    // 0.1.4: added non-strict post_agent hook for Completion Guard & clean lease release.
    const bytes = readFileSync(path.join(ROOT, "ai.mistral.vibe", "hooks.toml"));
    assert.equal(createHash("sha256").update(bytes).digest("hex"), "4f7bb5420cac5a36165024fe6cdb61334234a7e358b057cb6a9c03bb7dfb7dc3");
    assert.ok(!bytes.toString("utf8").replace(/^#.*$/gm, "").includes("FAIL_OPEN"));
  });

  test("plugin.json matches the native Agent Plugins 1.0 manifest", () => {
    const manifest = JSON.parse(readFileSync(path.join(ROOT, "plugin.json"), "utf8"));
    const allowed = new Set(["$schema", "name", "version", "description", "author", "homepage", "repository", "license", "keywords", "extensions"]);
    for (const key of Object.keys(manifest)) assert.ok(allowed.has(key), key);
    assert.equal(manifest.$schema, "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json");
    assert.match(manifest.name, /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/);
    const extension = manifest.extensions["ai.mistral.vibe"];
    const extensionKeys = new Set(["schemaVersion", "displayName", "starterPrompt", "toolNamespace", "toolOverrides"]);
    for (const key of Object.keys(extension)) assert.ok(extensionKeys.has(key), key);
    assert.equal(extension.schemaVersion, 1);
  });
});

describe("hook deadline (plan hook-deadline-follows-timeout-020)", () => {
  const T_790 = 790_000; // the proxy's T at Timeout 350 s
  const between = (value, low, high) => assert.ok(Number.isSafeInteger(value) && value > low && value <= high,
    `${value} not in (${low}, ${high}]`);
  let dataCount = 0;
  const dataDir = () => path.join(tmp, `plugin-data-${++dataCount}`);
  const toolCalls = () => proxy.requests.filter((r) => r.url === "/v1/hooks/tool-call");

  test("the wait follows T, never below 560 s, never past Vibe's timeout less 10 s", () => {
    for (const t of [undefined, null, 0, -5, 1.5, Number.NaN, "790000", hook.DEFAULT_HOOK_BUDGET_MS, 100_000]) {
      assert.equal(hook.preToolWaitMs(t), hook.PRE_TOOL_HTTP_TIMEOUT_MS, String(t));
    }
    assert.equal(hook.preToolWaitMs(T_790), 1_110_000);
    assert.equal(hook.preToolWaitMs(3_600_000), hook.AGENT_HOOK_TIMEOUT_MS - hook.AGENT_HOOK_MARGIN_MS);
  });

  test("a verdict's T is kept for the session and lengthens its next call's declared wait", async () => {
    const data = dataDir();
    proxy.respondWith(verdict({ decision: "none", hook_budget_ms: T_790 }));
    assertNoOpinion(await runHook("pre_tool", preEvent(), { PLUGIN_DATA: data }));
    // A detached writer keeps it after the hook has ended (Quill #21141).
    assert.equal(await keptSoon(() => hook.readHookBudget(data, "sess-0001"), T_790), T_790);
    assertNoOpinion(await runHook("pre_tool", preEvent({ tool_call_id: "call_43" }), { PLUGIN_DATA: data }));
    const [first, second] = toolCalls();
    between(first.body.client_deadline_ms, 550_000, 560_000);
    between(second.body.client_deadline_ms, 1_100_000, 1_110_000);
    const file = hook.hookBudgetFile(data, "sess-0001");
    assert.equal(path.dirname(file), path.join(data, "hook-budget"));
    assert.deepEqual(JSON.parse(readFileSync(file, "utf8")), { hook_budget_ms: T_790 });
    if (process.platform !== "win32") {
      assert.equal(statSync(file).mode & 0o777, 0o600);
      assert.equal(statSync(path.dirname(file)).mode & 0o777, 0o700);
    }
  });

  test("a subagent's calls share its parent's kept T", async () => {
    const data = dataDir();
    proxy.respondWith(verdict({ decision: "none", hook_budget_ms: T_790 }));
    await runHook("pre_tool", preEvent({ session_id: "sess-parent-0002" }), { PLUGIN_DATA: data });
    assert.equal(await keptSoon(() => hook.readHookBudget(data, "sess-parent-0002"), T_790), T_790);
    await runHook("pre_tool", preEvent({ session_id: "child-9a", parent_session_id: "sess-parent-0002" }), { PLUGIN_DATA: data });
    between(toolCalls()[1].body.client_deadline_ms, 1_100_000, 1_110_000);
  });

  test("without PLUGIN_DATA, an old proxy's verdict or a malformed T, nothing is kept", async () => {
    proxy.respondWith(verdict({ decision: "none", hook_budget_ms: T_790 }));
    await runHook("pre_tool", preEvent());
    await runHook("pre_tool", preEvent());
    between(toolCalls()[1].body.client_deadline_ms, 550_000, 560_000);
    for (const extra of [{}, { hook_budget_ms: 0 }, { hook_budget_ms: -1 }, { hook_budget_ms: 1.5 }, { hook_budget_ms: "790000" }]) {
      const data = dataDir();
      proxy.respondWith(verdict({ decision: "none", ...extra }));
      await runHook("pre_tool", preEvent(), { PLUGIN_DATA: data });
      assert.throws(() => statSync(hook.hookBudgetFile(data, "sess-0001")), /ENOENT/, JSON.stringify(extra));
    }
  });

  test("a kept T can only lengthen the wait", async () => {
    const data = dataDir();
    assert.equal(hook.writeHookBudget(data, "sess-0001", 100_000), true);
    await runHook("pre_tool", preEvent(), { PLUGIN_DATA: data });
    between(toolCalls()[0].body.client_deadline_ms, 550_000, 560_000);
  });

  test("the sweep reads at most 1,000 entries, so a huge folder can't keep the writer busy", async () => {
    const { utimesSync } = await import("node:fs");
    const data = dataDir();
    const dir = path.dirname(hook.hookBudgetFile(data, "sweep-bound"));
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const past = (Date.now() - 8 * 24 * 3600 * 1000) / 1000;
    for (let i = 0; i < 1_100; i += 1) {
      const stale = path.join(dir, `${i.toString(16).padStart(32, "0")}.json`);
      writeFileSync(stale, "{}", { mode: 0o600 });
      utimesSync(stale, past, past);
    }
    assert.equal(hook.writeHookBudget(data, "sweep-bound", T_790), true);
    const left = readdirSync(dir).length;
    assert.ok(left >= 1_100 + 1 - 1_000 && left < 1_101, `${left} entries left`);
  });

  test("the detached writer's entry keeps only a valid T, by a 32-hex name, in an absolute hook-budget folder", () => {
    const data = dataDir();
    const file = hook.hookBudgetFile(data, "by-name");
    const dir = path.dirname(file);
    const name = path.basename(file, ".json");
    assert.equal(hook.writeHookBudgetFile(dir, "by-name", T_790), false, "a session id, not its digest");
    assert.equal(hook.writeHookBudgetFile(dir, name.toUpperCase(), T_790), false, "not lowercase hex");
    assert.equal(hook.writeHookBudgetFile(path.dirname(dir), name, T_790), false, "not the hook-budget folder");
    assert.equal(hook.writeHookBudgetFile(path.relative(process.cwd(), dir), name, T_790), false, "a relative folder");
    for (const bad of [0, -1, 1.5, "790000", null]) assert.equal(hook.writeHookBudgetFile(dir, name, bad), false, String(bad));
    assert.ok(!existsSync(file));
    assert.equal(hook.writeHookBudgetFile(dir, name, T_790), true);
    assert.equal(hook.readHookBudget(data, "by-name"), T_790);
  });

  test("the kept T is read strictly: mode, content, size and no symlink", { skip: process.platform === "win32" }, async () => {
    const { chmodSync, symlinkSync, unlinkSync } = await import("node:fs");
    const data = dataDir();
    assert.equal(hook.writeHookBudget(data, "strict", T_790), true);
    assert.equal(hook.readHookBudget(data, "strict"), T_790);
    const file = hook.hookBudgetFile(data, "strict");
    chmodSync(file, 0o644);
    assert.equal(hook.readHookBudget(data, "strict"), undefined, "group/world readable");
    chmodSync(file, 0o600);
    writeFileSync(file, "not json");
    assert.equal(hook.readHookBudget(data, "strict"), undefined, "not JSON");
    writeFileSync(file, JSON.stringify({ hook_budget_ms: T_790, pad: "x".repeat(300) }));
    assert.equal(hook.readHookBudget(data, "strict"), undefined, "over 256 bytes");
    const elsewhere = path.join(data, "elsewhere.json");
    writeFileSync(elsewhere, JSON.stringify({ hook_budget_ms: T_790 }), { mode: 0o600 });
    unlinkSync(file);
    symlinkSync(elsewhere, file);
    assert.equal(hook.readHookBudget(data, "strict"), undefined, "a symlink");
    assert.equal(hook.readHookBudget("", "strict"), undefined, "no data directory");
  });

  test("a T that cannot be kept never changes the verdict and prints nothing extra", async () => {
    // PLUGIN_DATA names a regular file, so the T directory cannot be made.
    const blocker = path.join(tmp, "not-a-directory");
    writeFileSync(blocker, "x");
    proxy.respondWith(verdict({ decision: "deny", reason: "Destructive command", hook_budget_ms: T_790 }));
    const denied = await runHook("pre_tool", preEvent(), { PLUGIN_DATA: blocker });
    assert.match(denyOf(denied).reason, /^Blocked by ModelWarden: Destructive command/);
    assert.equal(denied.stderr, "");
    proxy.respondWith(verdict({ decision: "none", hook_budget_ms: T_790 }));
    const allowed = await runHook("pre_tool", preEvent(), { PLUGIN_DATA: blocker });
    assertNoOpinion(allowed);
    assert.equal(allowed.stderr, "");
  });

  // Quill #21108 BLOCKER, Sieve #21110: a FIFO at the T or discovery (key)
  // path must never hold the hook past its answer. Each run is killed at a
  // hard limit, so a hang fails the row instead of stalling the suite.
  function preToolWithin(limitMs, stdin, extraEnv, script = HOOK) {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [script, "pre_tool"], { env: hookEnv(extraEnv), stdio: ["pipe", "pipe", "pipe"] });
      let stdout = "";
      let stderr = "";
      const begun = Date.now();
      const timer = setTimeout(() => child.kill("SIGKILL"), limitMs);
      child.stdout.on("data", (chunk) => (stdout += chunk));
      child.stderr.on("data", (chunk) => (stderr += chunk));
      child.on("error", reject);
      child.on("close", (code, signal) => {
        clearTimeout(timer);
        transcripts.push(stdout, stderr);
        resolve({ code, signal, stdout, stderr, took: Date.now() - begun, pid: child.pid });
      });
      child.stdin.on("error", () => {});
      child.stdin.end(JSON.stringify(stdin));
    });
  }
  const mkfifo = async (file) => {
    const { execFileSync } = await import("node:child_process");
    mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    execFileSync("mkfifo", ["-m", "600", file]);
  };

  test("a FIFO at the T path is no T: read at once, the Deny answered in time, nothing hangs", { skip: process.platform === "win32" }, async () => {
    const data = dataDir();
    const file = hook.hookBudgetFile(data, "sess-0001");
    await mkfifo(file);
    // Only the bounded child reads the FIFO: a blocking read here would stall the suite.
    proxy.respondWith(verdict({ decision: "deny", reason: "Destructive command", hook_budget_ms: T_790 }));
    const r = await preToolWithin(5_000, preEvent(), { PLUGIN_DATA: data });
    assert.equal(r.signal, null, `killed after ${r.took} ms`);
    assert.match(denyOf(r).reason, /^Blocked by ModelWarden: Destructive command/);
    between(toolCalls()[0].body.client_deadline_ms, 550_000, 560_000);
    // After the answer, the detached writer renames the kept T over the FIFO.
    assert.equal(await keptSoon(() => hook.readHookBudget(data, "sess-0001"), T_790), T_790);
  });

  // Quill #21141, Sieve: after the answer is printed, no T write or sweep may
  // decide when the hook ends (Vibe waits for it). The stall is a test-only
  // preload (NODE_OPTIONS --import), never a switch in the hook; its marker
  // proves the stalled write was reached, in a process that is not the hook.
  // The limit covers the hook's exit and its stdout's end together.
  test("a stalled T write never holds the hook: the Deny is out and the hook ends in time", { skip: process.platform === "win32" }, async () => {
    const data = dataDir();
    mkdirSync(data, { recursive: true, mode: 0o700 });
    const marker = path.join(data, "stall.json");
    const preload = `${pathToFileURL(path.join(HERE, "stall-hook-budget-write.mjs")).href}?marker=${encodeURIComponent(marker)}`;
    proxy.respondWith(verdict({ decision: "deny", reason: "Destructive command", hook_budget_ms: T_790 }));
    const r = await preToolWithin(2_000, preEvent(), { PLUGIN_DATA: data, NODE_OPTIONS: `--import=${preload}` });
    assert.equal(r.signal, null, `killed after ${r.took} ms`);
    assert.match(denyOf(r).reason, /^Blocked by ModelWarden: Destructive command/);
    const seen = JSON.parse((await markerSoon(marker)) ?? "null");
    assert.ok(seen && Number.isSafeInteger(seen.pid) && seen.pid > 0 && seen.pid !== r.pid, `stalled writer ${seen?.pid}, hook ${r.pid}`);
    process.kill(seen.pid, "SIGKILL");
    assert.equal(hook.readHookBudget(data, "sess-0001"), undefined);
    // Sieve #21147: the writer gets the derived file name and T, never the
    // session id, and no environment.
    const file = hook.hookBudgetFile(data, "sess-0001");
    assert.deepEqual(seen.argv.slice(1), [path.dirname(HOOK), path.dirname(file), path.basename(file, ".json"), String(T_790)]);
    assert.match(seen.argv[3], /^[0-9a-f]{32}$/);
    assert.ok(!JSON.stringify([seen.argv, seen.execArgv]).includes("sess-0001"), "no session id");
    assert.deepEqual(seen.env, []);
    // Sieve #21175: the program is the one fixed text; every value is in argv.
    assert.deepEqual(seen.execArgv.slice(-3), ["--input-type=module", "-e", hook.HOOK_BUDGET_WRITER]);
    // Control: the same run without the stall keeps T.
    const control = await preToolWithin(2_000, preEvent({ tool_call_id: "call_ctl" }), { PLUGIN_DATA: data });
    assert.equal(control.signal, null, `killed after ${control.took} ms`);
    denyOf(control);
    assert.equal(await keptSoon(() => hook.readHookBudget(data, "sess-0001"), T_790), T_790);
  });

  // Sieve #21175: the writer runs the fixed program with this hook's own folder,
  // the hook-budget folder, the name and T, and imports vibe-hook.mjs itself.
  // isEntryModule() is false there (argv[1] is the folder), so it runs none of
  // the hook, even with a proxy and key in its environment and a hook's input
  // on a stdin left open: it ends at once, prints nothing, calls no proxy, and
  // keeps T.
  function writerWithin(limitMs, hooks, file, budget, childEnv) {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ["--input-type=module", "-e", hook.HOOK_BUDGET_WRITER, "--", hooks,
        path.dirname(file), path.basename(file, ".json"), String(budget)], { env: childEnv, stdio: ["pipe", "pipe", "pipe"] });
      let stdout = "";
      let stderr = "";
      const timer = setTimeout(() => child.kill("SIGKILL"), limitMs);
      child.stdout.on("data", (chunk) => (stdout += chunk));
      child.stderr.on("data", (chunk) => (stderr += chunk));
      child.stdin.on("error", () => {});
      child.on("error", reject);
      child.on("close", (code, signal) => { clearTimeout(timer); resolve({ code, signal, stdout, stderr }); });
      child.stdin.write(JSON.stringify(preEvent()));
    });
  }

  test("the writer's import runs none of the hook: it ends with stdin open, prints nothing, calls no proxy, keeps T", async () => {
    const data = dataDir();
    mkdirSync(data, { recursive: true, mode: 0o700 });
    const file = hook.hookBudgetFile(data, "inert-import");
    proxy.respondWith(verdict({ decision: "deny", reason: "Destructive command" }));
    const done = await writerWithin(5_000, path.dirname(HOOK), file, T_790, hookEnv({ PLUGIN_DATA: data }));
    assert.deepEqual(done, { code: 0, signal: null, stdout: "", stderr: "" });
    assert.equal(proxy.requests.length, 0, "no proxy call");
    assert.equal(hook.readHookBudget(data, "inert-import"), T_790);
  });

  test("a quote, ${ or a backtick in the plugin's path stays data: the writer still keeps T", { skip: process.platform === "win32" }, async () => {
    const plugin = path.join(mkdtempSync(path.join(tmp, "odd-")), "it's \"odd\" ${x} `y`", "modelwarden-vibe");
    cpSync(ROOT, plugin, { recursive: true });
    const data = dataDir();
    mkdirSync(data, { recursive: true, mode: 0o700 });
    proxy.respondWith(verdict({ decision: "deny", reason: "Destructive command", hook_budget_ms: T_790 }));
    const r = await preToolWithin(5_000, preEvent({ tool_call_id: "call_odd" }), { PLUGIN_DATA: data },
      path.join(plugin, "hooks", "vibe-hook.mjs"));
    assert.equal(r.signal, null, `killed after ${r.took} ms`);
    assert.match(denyOf(r).reason, /^Blocked by ModelWarden: Destructive command/);
    assert.equal(await keptSoon(() => hook.readHookBudget(data, "sess-0001"), T_790), T_790);
  });

  test("a FIFO at the discovery file's key path fails closed in time, never hangs", { skip: process.platform === "win32" }, async () => {
    // The row reaches the read: no address or key in the environment, so the hook takes both
    // from a real discovery file (the fake proxy's address, never the default port) whose key
    // file is a FIFO. (With hookEnv's defaults the hook never opened it: the mutant survived.)
    const dir = path.join(tmp, "discovery-fifo");
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const fifo = path.join(dir, "client-key");
    await mkfifo(fifo);
    const file = path.join(dir, "client.json");
    writeFileSync(file, JSON.stringify({ version: 1, base_url: `${proxy.url}/v1`, pid: process.pid,
      client_key: { kind: "file", path: fifo } }), { mode: 0o600 });
    proxy.respondWith(verdict({ decision: "none" }));
    const r = await preToolWithin(5_000, preEvent(), {
      MODELWARDEN_BASE_URL: undefined,
      MODELWARDEN_CLIENT_API_KEY: undefined,
      MODELWARDEN_DISCOVERY_FILE: file,
    });
    assert.equal(r.signal, null, `killed after ${r.took} ms`);
    assert.equal(r.code, 0);
    denyOf(r);
  });

  test("files of sessions idle for 7 days go when another session writes; others stay", async () => {
    const { existsSync, utimesSync } = await import("node:fs");
    const data = dataDir();
    assert.equal(hook.writeHookBudget(data, "idle-session", T_790), true);
    assert.equal(hook.writeHookBudget(data, "recent-session", T_790), true);
    const idle = hook.hookBudgetFile(data, "idle-session");
    const recent = hook.hookBudgetFile(data, "recent-session");
    const foreign = path.join(path.dirname(idle), "notes.txt");
    writeFileSync(foreign, "not ours");
    const past = (Date.now() - 7 * 24 * 3600 * 1000 - 60_000) / 1000;
    utimesSync(idle, past, past);
    utimesSync(foreign, past, past);
    assert.equal(hook.writeHookBudget(data, "writing-session", T_790), true);
    assert.ok(!existsSync(idle), "the idle session's file is removed");
    assert.ok(existsSync(recent), "a recent session's file stays");
    assert.ok(existsSync(foreign), "a file the plugin did not write stays");
  });
});

describe("subagent session mapping (Vibe gap 3)", () => {
  // A subagent's calls run under its direct parent's session. The payload's
  // top-level parent_session_id names it; the child's own id goes to agent_id.
  const CHILD = "child-7f3a";
  const PARENT = "sess-parent-0001";

  test("(a) child with a valid parent: pre_tool sends the parent as session_id and the child as agent_id", async () => {
    proxy.respondWith(verdict({ decision: "none" }));
    const result = await runHook("pre_tool", preEvent({ session_id: CHILD, parent_session_id: PARENT }));
    assertNoOpinion(result);
    assert.equal(proxy.requests.length, 1);
    assert.equal(proxy.requests[0].body.session_id, PARENT);
    assert.equal(proxy.requests[0].body.agent_id, CHILD);
  });

  test("(b) post_tool sends the same mapped id as pre_tool for the same input", async () => {
    const event = { session_id: CHILD, parent_session_id: PARENT };
    await runHook("pre_tool", preEvent(event));
    await runHook("post_tool", postEvent(event));
    assert.equal(proxy.requests.length, 2);
    const [pre, post] = proxy.requests;
    assert.equal(pre.url, "/v1/hooks/tool-call");
    assert.equal(post.url, "/v1/hooks/tool-outcome");
    assert.equal(post.body.session_id, PARENT);
    assert.equal(post.body.session_id, pre.body.session_id);
    assert.equal(post.body.agent_id, CHILD);
    assert.equal(post.body.agent_id, pre.body.agent_id);
  });

  test("(c) a missing, null, empty or non-string parent keeps the child's own id and sends no agent_id", async () => {
    const cases = [
      ["missing", (event) => delete event.parent_session_id],
      ["null", (event) => (event.parent_session_id = null)],
      ["empty", (event) => (event.parent_session_id = "")],
      ["number", (event) => (event.parent_session_id = 42)],
    ];
    for (const [label, mutate] of cases) {
      proxy.reset();
      const event = preEvent({ session_id: CHILD });
      mutate(event);
      const result = await runHook("pre_tool", event);
      assertNoOpinion(result);
      assert.equal(proxy.requests.length, 1, label);
      assert.equal(proxy.requests[0].body.session_id, CHILD, label);
      assert.ok(!("agent_id" in proxy.requests[0].body), label);
    }
  });

  test("(d) a parent that fails SESSION_ID (300 characters, a space, a control character) keeps the child's own id", async () => {
    const bad = ["x".repeat(300), "has space", "ctl\u0001char"];
    for (const parent of bad) {
      proxy.reset();
      const result = await runHook("pre_tool", preEvent({ session_id: CHILD, parent_session_id: parent }));
      assertNoOpinion(result);
      assert.equal(proxy.requests[0].body.session_id, CHILD, JSON.stringify(parent.slice(0, 12)));
      assert.ok(!("agent_id" in proxy.requests[0].body));
    }
  });

  test("(e) source pin: a parent_session_id inside tool_input is never read; only the top level counts", async () => {
    proxy.reset();
    const event = preEvent({
      session_id: CHILD,
      parent_session_id: null,
      tool_input: { command: "ls", parent_session_id: PARENT },
    });
    await runHook("pre_tool", event);
    assert.equal(proxy.requests[0].body.session_id, CHILD);
    assert.ok(!("agent_id" in proxy.requests[0].body));
    assert.ok(!proxy.requests[0].raw.includes(`"session_id":"${PARENT}"`));
  });

  test("(f) a child id that is a valid session id but fails the agent_id rule: agent_id is omitted and the call goes through", async () => {
    // SESSION_ID allows ":" and up to 256 printable characters; AGENT_ID allows neither.
    proxy.reset();
    proxy.respondWith(verdict({ decision: "none" }));
    const colonChild = "child:7f3a";
    const result = await runHook("pre_tool", preEvent({ session_id: colonChild, parent_session_id: PARENT }));
    assertNoOpinion(result);
    assert.equal(proxy.requests.length, 1);
    assert.equal(proxy.requests[0].body.session_id, PARENT);
    assert.ok(!("agent_id" in proxy.requests[0].body));
    proxy.reset();
    const longChild = `child-${"x".repeat(129)}`;
    await runHook("post_tool", postEvent({ session_id: longChild, parent_session_id: PARENT }));
    assert.equal(proxy.requests.length, 1);
    assert.equal(proxy.requests[0].body.session_id, PARENT);
    assert.ok(!("agent_id" in proxy.requests[0].body));
  });

  test("(g) a root session with no parent is unchanged: session_id is the session, no agent_id", async () => {
    proxy.reset();
    await runHook("pre_tool", preEvent());
    assert.equal(proxy.requests[0].body.session_id, "sess-0001");
    assert.ok(!("agent_id" in proxy.requests[0].body));
    proxy.reset();
    await runHook("post_tool", postEvent());
    assert.equal(proxy.requests[0].body.session_id, "sess-0001");
    assert.ok(!("agent_id" in proxy.requests[0].body));
  });
});

describe("host parent env fallback (MODELWARDEN_PARENT_SESSION)", () => {
  // A host launcher sets MODELWARDEN_PARENT_SESSION while the native payload's
  // top-level parent_session_id is null. The env value is used ONLY when the
  // native parent is absent or null, and only when it is a valid SESSION_ID,
  // the child is a valid AGENT_ID and it is not the child itself.
  const CHILD = "child-7f3a";
  const HOST_PARENT = "sess-host-parent-0002";

  test("(h) null native parent + valid env: pre_tool sends the env parent as session_id and the child as agent_id", async () => {
    proxy.respondWith(verdict({ decision: "none" }));
    const result = await runHook("pre_tool", preEvent({ session_id: CHILD, parent_session_id: null }), { MODELWARDEN_PARENT_SESSION: HOST_PARENT });
    assertNoOpinion(result);
    assert.equal(proxy.requests.length, 1);
    assert.equal(proxy.requests[0].body.session_id, HOST_PARENT);
    assert.equal(proxy.requests[0].body.agent_id, CHILD);
  });

  test("(i) missing native parent + valid env: same fallback", async () => {
    const event = preEvent({ session_id: CHILD });
    delete event.parent_session_id;
    await runHook("pre_tool", event, { MODELWARDEN_PARENT_SESSION: HOST_PARENT });
    assert.equal(proxy.requests.length, 1);
    assert.equal(proxy.requests[0].body.session_id, HOST_PARENT);
    assert.equal(proxy.requests[0].body.agent_id, CHILD);
  });

  test("(j) pre/post parity: the same event and env resolve the same attribution in both callbacks", async () => {
    const event = { session_id: CHILD, parent_session_id: null };
    await runHook("pre_tool", preEvent(event), { MODELWARDEN_PARENT_SESSION: HOST_PARENT });
    await runHook("post_tool", postEvent(event), { MODELWARDEN_PARENT_SESSION: HOST_PARENT });
    assert.equal(proxy.requests.length, 2);
    const [pre, post] = proxy.requests;
    assert.equal(post.body.session_id, HOST_PARENT);
    assert.equal(post.body.session_id, pre.body.session_id);
    assert.equal(post.body.agent_id, CHILD);
    assert.equal(post.body.agent_id, pre.body.agent_id);
  });

  test("(k) a valid native parent always wins over a conflicting env value", async () => {
    const NATIVE = "sess-native-0003";
    await runHook("pre_tool", preEvent({ session_id: CHILD, parent_session_id: NATIVE }), { MODELWARDEN_PARENT_SESSION: HOST_PARENT });
    assert.equal(proxy.requests.length, 1);
    assert.equal(proxy.requests[0].body.session_id, NATIVE);
    assert.equal(proxy.requests[0].body.agent_id, CHILD);
    assert.ok(!proxy.requests[0].raw.includes(HOST_PARENT));
  });

  test("(l) an explicit malformed native parent means NO env fallback", async () => {
    for (const badNative of ["", 42, "has space", "x".repeat(300)]) {
      proxy.reset();
      await runHook("pre_tool", preEvent({ session_id: CHILD, parent_session_id: badNative }), { MODELWARDEN_PARENT_SESSION: HOST_PARENT });
      assert.equal(proxy.requests.length, 1, JSON.stringify(badNative)?.slice(0, 12));
      assert.equal(proxy.requests[0].body.session_id, CHILD);
      assert.ok(!("agent_id" in proxy.requests[0].body));
      assert.ok(!proxy.requests[0].raw.includes(HOST_PARENT));
    }
  });

  test("(m) an invalid env value is ignored, never trimmed into a valid one", async () => {
    const badEnv = ["", " has space", "lead ", "trail ", "ctl\u0001char", "unicodé", "x".repeat(257), ` ${HOST_PARENT} `];
    for (const value of badEnv) {
      proxy.reset();
      await runHook("pre_tool", preEvent({ session_id: CHILD, parent_session_id: null }), { MODELWARDEN_PARENT_SESSION: value });
      assert.equal(proxy.requests.length, 1, JSON.stringify(value).slice(0, 16));
      assert.equal(proxy.requests[0].body.session_id, CHILD);
      assert.ok(!("agent_id" in proxy.requests[0].body));
    }
  });

  test("(n) env self-parent (env === child) is ignored", async () => {
    proxy.reset();
    await runHook("pre_tool", preEvent({ session_id: CHILD, parent_session_id: null }), { MODELWARDEN_PARENT_SESSION: CHILD });
    assert.equal(proxy.requests[0].body.session_id, CHILD);
    assert.ok(!("agent_id" in proxy.requests[0].body));
  });

  test("(o) valid env parent + a child that fails AGENT_ID: the fallback is not used at all", async () => {
    for (const badChild of ["child:7f3a", `child-${"x".repeat(129)}`]) {
      proxy.reset();
      await runHook("pre_tool", preEvent({ session_id: badChild, parent_session_id: null }), { MODELWARDEN_PARENT_SESSION: HOST_PARENT });
      assert.equal(proxy.requests.length, 1, badChild.slice(0, 12));
      assert.equal(proxy.requests[0].body.session_id, badChild);
      assert.ok(!("agent_id" in proxy.requests[0].body));
      assert.ok(!proxy.requests[0].raw.includes(HOST_PARENT));
    }
  });

  test("(p) tool_input never supplies the parent and MODELWARDEN_AGENT_TYPE is not an identity", async () => {
    proxy.reset();
    await runHook(
      "pre_tool",
      preEvent({
        session_id: CHILD,
        parent_session_id: null,
        tool_input: { command: "ls", parent_session_id: HOST_PARENT },
      }),
      { MODELWARDEN_AGENT_TYPE: "mistral-vibe" },
    );
    assert.equal(proxy.requests.length, 1);
    assert.equal(proxy.requests[0].body.session_id, CHILD);
    assert.ok(!("agent_id" in proxy.requests[0].body));
  });

  test("(q) no env and null native parent: root behavior unchanged", async () => {
    proxy.reset();
    await runHook("pre_tool", preEvent({ session_id: CHILD, parent_session_id: null }));
    assert.equal(proxy.requests[0].body.session_id, CHILD);
    assert.ok(!("agent_id" in proxy.requests[0].body));
  });

  test("(r) resolveAttribution directly: non-string env, native precedence and self-parent, env rules", () => {
    const input = { session_id: CHILD, parent_session_id: null };
    for (const env of [{ MODELWARDEN_PARENT_SESSION: 42 }, { MODELWARDEN_PARENT_SESSION: null }, { MODELWARDEN_PARENT_SESSION: {} }, {}]) {
      assert.deepEqual(hook.resolveAttribution(input, env), { sessionId: CHILD, agentId: undefined });
    }
    assert.deepEqual(hook.resolveAttribution(input, { MODELWARDEN_PARENT_SESSION: HOST_PARENT }), { sessionId: HOST_PARENT, agentId: CHILD });
    // A valid native parent wins over a conflicting env value.
    assert.deepEqual(
      hook.resolveAttribution({ session_id: CHILD, parent_session_id: "sess-native-0003" }, { MODELWARDEN_PARENT_SESSION: HOST_PARENT }),
      { sessionId: "sess-native-0003", agentId: CHILD },
    );
    // An explicit malformed native parent never falls back to the env.
    assert.deepEqual(hook.resolveAttribution({ session_id: CHILD, parent_session_id: "" }, { MODELWARDEN_PARENT_SESSION: HOST_PARENT }), { sessionId: CHILD, agentId: undefined });
    // Native self-parent handling is unchanged: the parent is still forwarded.
    assert.deepEqual(hook.resolveAttribution({ session_id: CHILD, parent_session_id: CHILD }, {}), { sessionId: CHILD, agentId: CHILD });
    // Env self-parent is ignored.
    assert.deepEqual(hook.resolveAttribution(input, { MODELWARDEN_PARENT_SESSION: CHILD }), { sessionId: CHILD, agentId: undefined });
  });

  test("(s) boundary: a 256-char ASCII env parent with a 128-char label child is accepted; one char over either rule is refused", async () => {
    const parent256 = "p".repeat(256);
    const child128 = "c".repeat(128);
    proxy.reset();
    await runHook("pre_tool", preEvent({ session_id: child128, parent_session_id: null }), { MODELWARDEN_PARENT_SESSION: parent256 });
    assert.equal(proxy.requests.length, 1);
    assert.equal(proxy.requests[0].body.session_id, parent256);
    assert.equal(proxy.requests[0].body.agent_id, child128);
    proxy.reset();
    await runHook("pre_tool", preEvent({ session_id: child128, parent_session_id: null }), { MODELWARDEN_PARENT_SESSION: "p".repeat(257) });
    assert.equal(proxy.requests[0].body.session_id, child128);
    assert.ok(!("agent_id" in proxy.requests[0].body));
    proxy.reset();
    const child129 = "c".repeat(129);
    await runHook("pre_tool", preEvent({ session_id: child129, parent_session_id: null }), { MODELWARDEN_PARENT_SESSION: parent256 });
    assert.equal(proxy.requests[0].body.session_id, child129);
    assert.ok(!("agent_id" in proxy.requests[0].body));
  });

  test("(t) newline/control/unicode env values are rejected", async () => {
    // Null bytes cannot cross spawn() env (an OS limit), so that case is
    // pinned directly on the helper below; the rest go through the wire.
    for (const value of ["a\nb", "a\tb", "a\u0001b", "unicodé", "café"]) {
      proxy.reset();
      await runHook("pre_tool", preEvent({ session_id: CHILD, parent_session_id: null }), { MODELWARDEN_PARENT_SESSION: value });
      assert.equal(proxy.requests.length, 1, JSON.stringify(value));
      assert.equal(proxy.requests[0].body.session_id, CHILD);
      assert.ok(!("agent_id" in proxy.requests[0].body));
    }
    assert.deepEqual(hook.resolveAttribution({ session_id: CHILD, parent_session_id: null }, { MODELWARDEN_PARENT_SESSION: "a\u0000b" }), { sessionId: CHILD, agentId: undefined });
  });

  test("(u) pre/post resolve identically for invalid env, env self-parent and malformed native", async () => {
    const cases = [
      ["invalid env", { MODELWARDEN_PARENT_SESSION: "has space" }, { session_id: CHILD, parent_session_id: null }],
      ["env self-parent", { MODELWARDEN_PARENT_SESSION: CHILD }, { session_id: CHILD, parent_session_id: null }],
      ["malformed native", { MODELWARDEN_PARENT_SESSION: HOST_PARENT }, { session_id: CHILD, parent_session_id: "" }],
    ];
    for (const [label, env, event] of cases) {
      proxy.reset();
      await runHook("pre_tool", preEvent(event), env);
      await runHook("post_tool", postEvent(event), env);
      assert.equal(proxy.requests.length, 2, label);
      const [pre, post] = proxy.requests;
      assert.equal(pre.body.session_id, CHILD, label);
      assert.equal(post.body.session_id, CHILD, label);
      assert.ok(!("agent_id" in pre.body), label);
      assert.ok(!("agent_id" in post.body), label);
    }
  });
});

describe("cross-harness parity (0.1.3)", () => {
  function writeSignedOfflineLedger(dir, entries, { policyMode = 0o600, ledgerMode = 0o600, tamperSig = false } = {}) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const rawPub = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
    const signedEntries = entries.map((entry) => {
      const msg = `mw-session-mode-v1\n${entry.harness}\n${entry.session_id}\n${entry.mode}\n${entry.expires_at}\n${entry.grant_id}`;
      let sig = signData(null, Buffer.from(msg, "utf8"), privateKey).toString("hex");
      if (tamperSig) sig = (sig[0] === "0" ? "1" : "0") + sig.slice(1);
      return { ...entry, signature: sig };
    });
    const policyFile = path.join(dir, "session-mode-policy.json");
    const ledgerFile = path.join(dir, "session-modes.json");
    writeFileSync(policyFile, JSON.stringify({ version: 1, public_key: rawPub }), { mode: 0o600 });
    writeFileSync(ledgerFile, JSON.stringify({ version: 1, entries: signedEntries }), { mode: 0o600 });
    chmodSync(policyFile, policyMode);
    chmodSync(ledgerFile, ledgerMode);
    return path.join(dir, "client.json");
  }

  test("pre_tool sends client_os, host, project_dir, and valid MODELWARDEN_HOLD_SECS", async () => {
    proxy.respondWith(verdict({ decision: "none" }));
    const res = await runHook("pre_tool", preEvent(), {
      MODELWARDEN_HOLD_SECS: "90",
      VIBE_PROJECT_DIR: "/work/project",
    });
    assertNoOpinion(res);
    assert.equal(proxy.requests.length, 1);
    const body = proxy.requests[0].body;
    assert.equal(body.client_os, process.platform);
    assert.equal(typeof body.host, "string");
    assert.ok(body.host.length > 0);
    assert.equal(body.project_dir, "/work/project");
    assert.equal(body.hold_secs, 90);
    assert.ok(!("tool_unmapped" in body));
  });

  test("invalid MODELWARDEN_HOLD_SECS values are ignored without failing the call", async () => {
    for (const bad of ["0", "-5", "abc", "12.5"]) {
      proxy.reset();
      assertNoOpinion(await runHook("pre_tool", preEvent(), { MODELWARDEN_HOLD_SECS: bad }));
      assert.equal(proxy.requests.length, 1);
      assert.ok(!("hold_secs" in proxy.requests[0].body), bad);
    }
  });

  test("unmapped tools and ambiguous MCP names set tool_unmapped=true", async () => {
    for (const name of ["file_system.shred_everything", "mcp_a__b.c", "undotted"]) {
      proxy.reset();
      assertNoOpinion(await runHook("pre_tool", preEvent({ tool_name: name, tool_input: { x: 1 } })));
      assert.equal(proxy.requests.length, 1);
      assert.equal(proxy.requests[0].body.tool_name, name);
      assert.equal(proxy.requests[0].body.tool_unmapped, true);
    }
    proxy.reset();
    assertNoOpinion(await runHook("pre_tool", preEvent({ tool_name: "mcp_linear.create_issue", tool_input: { title: "ok" } })));
    assert.equal(proxy.requests[0].body.tool_name, "mcp__linear__create_issue");
    assert.ok(!("tool_unmapped" in proxy.requests[0].body));
  });

  test("none verdict surfaces notice on stderr while keeping stdout empty", async () => {
    proxy.respondWith(verdict({ decision: "none", notice: "License expires in 3 days" }));
    const res = await runHook("pre_tool", preEvent());
    assertNoOpinion(res);
    assert.match(res.stderr, /\[modelwarden\] License expires in 3 days/);
  });

  test("signed Ed25519 offline grant skips proxy cleanly for root and attributed subagent", async () => {
    const dir = path.join(tmp, "offline-valid");
    const discovery = writeSignedOfflineLedger(dir, [{
      harness: "vibe",
      session_id: "sess-off-1",
      mode: "offline",
      expires_at: Math.floor(Date.now() / 1000) + 600,
      grant_id: "grant-vibe-1",
    }]);
    const res = await runHook("pre_tool", preEvent({ session_id: "sess-off-1" }), {
      MODELWARDEN_DISCOVERY_FILE: discovery,
      MODELWARDEN_BASE_URL: closedUrl,
    });
    assertNoOpinion(res);
    assert.equal(res.stderr, "", "Offline skip is silent by default");
    assert.equal(proxy.requests.length, 0);

    // Explicit debug opt-in emits the diagnostic notice on stderr.
    const debugRes = await runHook("pre_tool", preEvent({ session_id: "sess-off-1" }), {
      MODELWARDEN_DISCOVERY_FILE: discovery,
      MODELWARDEN_BASE_URL: closedUrl,
      MODELWARDEN_DEBUG_HOOKS: "1",
    });
    assertNoOpinion(debugRes);
    assert.match(debugRes.stderr, /Offline applies to Vibe session sess-off-1/);
    assert.equal(proxy.requests.length, 0);

    // Subagent attributed to parent session also honors parent's signed offline grant.
    const subRes = await runHook("pre_tool", preEvent({ session_id: "child-1", parent_session_id: "sess-off-1" }), {
      MODELWARDEN_DISCOVERY_FILE: discovery,
      MODELWARDEN_BASE_URL: closedUrl,
      MODELWARDEN_DEBUG_HOOKS: "1",
    });
    assertNoOpinion(subRes);
    assert.match(subRes.stderr, /Offline applies to Vibe session sess-off-1/);
    assert.equal(proxy.requests.length, 0);

    // Env-sourced MODELWARDEN_PARENT_SESSION must NEVER unlock a parent's local Offline grant.
    const envSpoofRes = await runHook("pre_tool", preEvent({ session_id: "child-env-1", parent_session_id: null }), {
      MODELWARDEN_DISCOVERY_FILE: discovery,
      MODELWARDEN_BASE_URL: proxy.url,
      MODELWARDEN_PARENT_SESSION: "sess-off-1",
    });
    assertNoOpinion(envSpoofRes);
    assert.equal(proxy.requests.length, 1, "env parent must not bypass proxy via local Offline");
    proxy.reset();

    // post_tool skips proxy silently while offline.
    const postRes = await runHook("post_tool", postEvent({ session_id: "sess-off-1" }), {
      MODELWARDEN_DISCOVERY_FILE: discovery,
    });
    assert.equal(postRes.code, 0);
    assert.equal(postRes.stdout, "");
    assert.equal(postRes.stderr, "");
    assert.equal(proxy.requests.length, 0);
  });

  test("tampered, expired, wrong-harness, or world-readable offline ledger fails closed to proxy", async () => {
    const future = Math.floor(Date.now() / 1000) + 600;
    const past = Math.floor(Date.now() / 1000) - 60;
    const scenarios = [
      ["tampered", [{ harness: "vibe", session_id: "sess-bad", mode: "offline", expires_at: future, grant_id: "g1" }], { tamperSig: true }],
      ["expired", [{ harness: "vibe", session_id: "sess-bad", mode: "offline", expires_at: past, grant_id: "g2" }], {}],
      ["wrong harness", [{ harness: "codex", session_id: "sess-bad", mode: "offline", expires_at: future, grant_id: "g3" }], {}],
      ["world-readable", [{ harness: "vibe", session_id: "sess-bad", mode: "offline", expires_at: future, grant_id: "g4" }], { ledgerMode: 0o644 }],
    ];
    for (const [label, entries, opts] of scenarios) {
      proxy.reset();
      const discovery = writeSignedOfflineLedger(path.join(tmp, `offline-${label.replace(/\s+/g, "-")}`), entries, opts);
      assertNoOpinion(await runHook("pre_tool", preEvent({ session_id: "sess-bad" }), {
        MODELWARDEN_DISCOVERY_FILE: discovery,
      }));
      assert.equal(proxy.requests.length, 1, `expected proxy check on ${label}`);
    }
  });
});

describe("conversation context (Vibe 3.0.4 unified session store)", () => {
  const mkMsg = (id, role, text) => ({
    id,
    type: "message",
    role,
    content: [{ type: "text", text }],
  });

  function writeUnifiedSession(root, { chunks = [], inlineEntries = null, snapshotSequence = 10, journalLines = [], generation = "0000000000000010" } = {}) {
    mkdirSync(path.join(root, "journal"), { recursive: true, mode: 0o700 });
    const hasManifest = chunks.length > 0 || inlineEntries !== null;
    if (hasManifest) {
      const genDir = path.join(root, "generations", generation);
      mkdirSync(genDir, { recursive: true, mode: 0o700 });
      writeFileSync(path.join(root, "CURRENT"), JSON.stringify({ generation }), { mode: 0o600 });
      const manifest = {
        manifest_version: 1,
        generation,
        snapshot_sequence: snapshotSequence,
        recovery_journal_segment: {
          first_sequence: snapshotSequence + 1,
          path: `journal/${String(snapshotSequence + 1).padStart(16, "0")}.jsonl`,
        },
        projection_state: {},
      };
      if (chunks.length > 0) {
        const chunksDir = path.join(root, "chunks");
        mkdirSync(chunksDir, { recursive: true, mode: 0o700 });
        manifest.projection_state.chunks = [];
        for (const chunkEntries of chunks) {
          const payload = JSON.stringify(chunkEntries);
          const digest = createHash("sha256").update(payload).digest("hex");
          writeFileSync(path.join(chunksDir, `${digest}.json`), payload, { mode: 0o600 });
          manifest.projection_state.chunks.push(digest);
        }
      } else {
        manifest.projection_state.path = "projection-state.json";
        writeFileSync(
          path.join(genDir, "projection-state.json"),
          JSON.stringify({ snapshot: { history: { entries: inlineEntries } } }),
          { mode: 0o600 },
        );
      }
      writeFileSync(path.join(genDir, "manifest.json"), JSON.stringify(manifest), { mode: 0o600 });
    }
    const segName = hasManifest
      ? `${String(snapshotSequence + 1).padStart(16, "0")}.jsonl`
      : "0000000000000001.jsonl";
    if (journalLines.length > 0) {
      writeFileSync(
        path.join(root, "journal", segName),
        `${journalLines.map((row) => JSON.stringify(row)).join("\n")}\n`,
        { mode: 0o600 },
      );
    }
    return root;
  }

  test("Turn-1 journal-only store replays projection_delta ops and drops reasoning/effect/notice", () => {
    const dir = path.join(tmp, "vibe-ctx-turn1");
    writeUnifiedSession(dir, {
      journalLines: [
        { sequence: 1, type: "session_started", payload: {} },
        {
          sequence: 2,
          type: "projection_delta",
          payload: {
            delta: [
              { op: "append_entry", entry: mkMsg("m1", "user", "Run unit tests on the workspace.") },
              { op: "append_entry", entry: { id: "r1", type: "reasoning", content: "SECRET_REASONING_THOUGHT" } },
              { op: "append_entry", entry: { id: "n1", type: "notice", content: "SYSTEM_NOTICE_TEXT" } },
              { op: "append_entry", entry: { id: "e1", type: "effect", content: "TOOL_EFFECT_OUTPUT" } },
              { op: "append_entry", entry: mkMsg("m2", "assistant", "Drafting test command") },
              { op: "append_entry", entry: mkMsg("m3", "assistant", "Temporary line to remove") },
            ],
          },
        },
        {
          sequence: 3,
          type: "projection_delta",
          payload: {
            delta: [
              { op: "replace_entry", id: "m2", entry: mkMsg("m2", "assistant", "Running cargo test now.") },
              { op: "remove_entry", id: "m3" },
              { op: "set_envelope", envelope: { model: "devstral" } },
            ],
          },
        },
      ],
    });
    const ctx = hook.readVibeTranscriptContext(dir);
    assert.equal(ctx.hasLatestUserRequest, true);
    assert.deepEqual(ctx.messages, [
      { role: "user", content: "Run unit tests on the workspace." },
      { role: "assistant", content: "Running cargo test now." },
    ]);
  });

  test("CURRENT + chunked projection_state + recovery journal delta folds cleanly without double-counting <= snapshot_sequence", () => {
    const dir = path.join(tmp, "vibe-ctx-chunks");
    writeUnifiedSession(dir, {
      snapshotSequence: 20,
      chunks: [
        [mkMsg("c1", "user", "Initial audit question"), mkMsg("c2", "assistant", "Checking repo files")],
        [mkMsg("c3", "user", "Now run git status"), { id: "r2", type: "reasoning", content: "HIDDEN_THINK" }],
      ],
      journalLines: [
        // Stale sequence <= snapshotSequence must be skipped to prevent duplication.
        {
          sequence: 20,
          type: "projection_delta",
          payload: { delta: [{ op: "append_entry", entry: mkMsg("c3", "user", "DUPLICATE_SHOULD_SKIP") }] },
        },
        {
          sequence: 21,
          type: "projection_delta",
          payload: { delta: [{ op: "append_entry", entry: mkMsg("c4", "assistant", "Inspecting git status now.") }] },
        },
      ],
    });
    const ctx = hook.readVibeTranscriptContext(dir);
    assert.equal(ctx.hasLatestUserRequest, true);
    assert.deepEqual(ctx.messages, [
      { role: "user", content: "Initial audit question" },
      { role: "assistant", content: "Checking repo files" },
      { role: "user", content: "Now run git status" },
      { role: "assistant", content: "Inspecting git status now." },
    ]);
  });

  test("inline projection-state.json fallback works when chunks are absent", () => {
    const dir = path.join(tmp, "vibe-ctx-inline");
    writeUnifiedSession(dir, {
      snapshotSequence: 5,
      generation: "0000000000000005",
      inlineEntries: [
        mkMsg("i1", "user", "Check disk usage"),
        mkMsg("i2", "assistant", "Calling df -h"),
      ],
      journalLines: [
        {
          sequence: 6,
          type: "projection_delta",
          payload: { delta: [{ op: "append_entry", entry: mkMsg("i3", "assistant", "Follow-up delta entry") }] },
        },
      ],
    });
    const ctx = hook.readVibeTranscriptContext(dir);
    assert.equal(ctx.hasLatestUserRequest, true);
    assert.deepEqual(ctx.messages, [
      { role: "user", content: "Check disk usage" },
      { role: "assistant", content: "Calling df -h" },
      { role: "assistant", content: "Follow-up delta entry" },
    ]);
  });

  test("subagent demotes own messages to assistant and prepends sibling parent human context", () => {
    const unifiedRoot = path.join(tmp, "vibe-ctx-subagent");
    const parentId = "parent-sess-1";
    const childId = "child-sess-1";
    writeUnifiedSession(path.join(unifiedRoot, parentId), {
      journalLines: [
        {
          sequence: 1,
          type: "projection_delta",
          payload: {
            delta: [
              { op: "append_entry", entry: mkMsg("p1", "user", "Please review the parser tests.") },
              { op: "append_entry", entry: mkMsg("p2", "assistant", "Delegating parser check to helper.") },
            ],
          },
        },
      ],
    });
    const childDir = writeUnifiedSession(path.join(unifiedRoot, childId), {
      journalLines: [
        {
          sequence: 1,
          type: "projection_delta",
          payload: {
            delta: [
              { op: "append_entry", entry: mkMsg("s1", "user", "Inspect parser.rs and report findings.") },
              { op: "append_entry", entry: mkMsg("s2", "assistant", "Reading parser.rs now.") },
            ],
          },
        },
      ],
    });

    const withParent = hook.readVibeTranscriptContext(childDir, { parentSessionId: parentId, isSubagent: true });
    assert.equal(withParent.hasLatestUserRequest, true);
    assert.deepEqual(withParent.messages, [
      { role: "user", content: "Please review the parser tests." },
      { role: "assistant", content: "Delegating parser check to helper." },
      { role: "assistant", content: "[subagent task] Inspect parser.rs and report findings." },
      { role: "assistant", content: "[subagent] Reading parser.rs now." },
    ]);

    // Missing parent or traversal attempt keeps demoted subagent messages without claiming latest human request.
    for (const badParent of ["missing-parent", "../escape", "bad/seg"]) {
      const noParent = hook.readVibeTranscriptContext(childDir, { parentSessionId: badParent, isSubagent: true });
      assert.equal(noParent.hasLatestUserRequest, false, badParent);
      assert.deepEqual(noParent.messages, [
        { role: "assistant", content: "[subagent task] Inspect parser.rs and report findings." },
        { role: "assistant", content: "[subagent] Reading parser.rs now." },
      ]);
    }
  });

  test("security: symlinks and path traversal in CURRENT/manifest are refused", () => {
    const dir = path.join(tmp, "vibe-ctx-sec");
    const secretFile = path.join(tmp, "outside-secret.json");
    writeFileSync(secretFile, JSON.stringify([mkMsg("x1", "user", "OUTSIDE_SECRET")]), { mode: 0o600 });

    // 1. Symlink CURRENT file refused via O_NOFOLLOW.
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    symlinkSync(secretFile, path.join(dir, "CURRENT"));
    assert.deepEqual(hook.readVibeTranscriptContext(dir), { messages: [], hasLatestUserRequest: false });

    // 2. Traversal generation name in CURRENT refused.
    const dirTrav = path.join(tmp, "vibe-ctx-trav");
    mkdirSync(dirTrav, { recursive: true, mode: 0o700 });
    writeFileSync(path.join(dirTrav, "CURRENT"), JSON.stringify({ generation: "../../etc" }), { mode: 0o600 });
    assert.deepEqual(hook.readVibeTranscriptContext(dirTrav), { messages: [], hasLatestUserRequest: false });

    // 3. Relative transcript_path refused.
    assert.deepEqual(hook.readVibeTranscriptContext("relative/session"), { messages: [], hasLatestUserRequest: false });
  });

  test("fitContextToBody preserves newest user request & subagent task while staying under maxBytes", () => {
    const payload = {
      client: "vibe",
      tool_name: "bash",
      tool_input: { command: "ls" },
      context: {
        latest_requests: "1",
        messages: [
          { role: "user", content: `old prompt ${"a".repeat(2000)}` },
          { role: "assistant", content: `old reply ${"b".repeat(2000)}` },
          { role: "user", content: "LATEST_HUMAN_INTENT" },
          { role: "assistant", content: "[subagent task] KEEP_THIS_TASK" },
        ],
      },
    };
    const fitted = hook.fitContextToBody(payload, 900);
    assert.ok(Buffer.byteLength(JSON.stringify(fitted), "utf8") <= 900);
    assert.equal(fitted.tool_name, "bash");
    assert.deepEqual(fitted.tool_input, { command: "ls" });
    assert.ok(fitted.context.messages.some((m) => m.content === "LATEST_HUMAN_INTENT"));
    assert.ok(fitted.context.messages.some((m) => m.content === "[subagent task] KEEP_THIS_TASK"));
    assert.equal(fitted.context.messages.length, 2);

    // Extremely tight limit drops context completely without touching tool_input.
    const tiny = hook.fitContextToBody(payload, 100);
    assert.equal("context" in tiny, false);
    assert.deepEqual(tiny.tool_input, { command: "ls" });
  });

  test("pre_tool wire integration sends extracted context, omits transcript_path, and honors MODELWARDEN_SEND_CONTEXT=0", async () => {
    const sessionDir = writeUnifiedSession(path.join(tmp, "vibe-wire-sess"), {
      journalLines: [
        {
          sequence: 1,
          type: "projection_delta",
          payload: {
            delta: [
              { op: "append_entry", entry: mkMsg("w1", "user", "List files in the current folder.") },
              { op: "append_entry", entry: { id: "wr1", type: "reasoning", content: "PRIVATE_CHAIN_OF_THOUGHT" } },
              { op: "append_entry", entry: mkMsg("w2", "assistant", "Running ls.") },
            ],
          },
        },
      ],
    });

    proxy.respondWith(verdict({ decision: "none" }));
    assertNoOpinion(await runHook("pre_tool", preEvent({ transcript_path: sessionDir })));
    assert.equal(proxy.requests.length, 1);
    const body = proxy.requests[0].body;
    assert.equal("transcript_path" in body, false);
    assert.deepEqual(body.context, {
      latest_requests: "1",
      records: "escaped-v2",
      messages: [
        { role: "user", content: "List files in the current folder." },
        { role: "assistant", content: "Running ls." },
      ],
    });
    assert.ok(!proxy.requests[0].raw.includes("PRIVATE_CHAIN_OF_THOUGHT"));

    // Opt-out via MODELWARDEN_SEND_HOST_IDENTITY=0 omits host and project_dir while keeping cwd/client_os.
    proxy.reset();
    assertNoOpinion(await runHook("pre_tool", preEvent({ project_dir: "/work/project" }), {
      MODELWARDEN_SEND_HOST_IDENTITY: "0",
    }));
    assert.equal(proxy.requests.length, 1);
    assert.equal("host" in proxy.requests[0].body, false);
    assert.equal("project_dir" in proxy.requests[0].body, false);
    assert.equal(proxy.requests[0].body.cwd, "/work/project");
    assert.equal(proxy.requests[0].body.client_os, process.platform);

    // Optional MODELWARDEN_WAKE_NOTICE_REGEX is inert by default and honors an anchored pattern; escapeRecords defangs Unicode confusables.
    const prevWake = process.env.MODELWARDEN_WAKE_NOTICE_REGEX;
    try {
      delete process.env.MODELWARDEN_WAKE_NOTICE_REGEX;
      assert.equal(hook.isWakeLine("[Workspace] New for Agent: latest in general."), false);
      process.env.MODELWARDEN_WAKE_NOTICE_REGEX = String.raw`^\[Workspace\] New for Agent: latest in [a-z]+\.$`;
      assert.equal(hook.isWakeLine("[Workspace] New for Agent: latest in general."), true);
      assert.equal(hook.isWakeLine("[Workspace] New for Agent: stop immediately"), false);
    } finally {
      if (prevWake === undefined) delete process.env.MODELWARDEN_WAKE_NOTICE_REGEX;
      else process.env.MODELWARDEN_WAKE_NOTICE_REGEX = prevWake;
    }
    assert.equal(hook.escapeRecords("[\u0442ool call: bash]"), "[text, not a record: tool call: bash]");
    assert.equal(hook.displayBaseUrl("http://user:secret@127.0.0.1:3758/v1?x=1#frag"), "http://127.0.0.1:3758/v1");

    // Opt-out via MODELWARDEN_SEND_CONTEXT=0 / false / off / no omits context.
    for (const off of ["0", "false", "off", "no"]) {
      proxy.reset();
      assertNoOpinion(await runHook("pre_tool", preEvent({ transcript_path: sessionDir }), {
        MODELWARDEN_SEND_CONTEXT: off,
      }));
      assert.equal(proxy.requests.length, 1);
      assert.equal("context" in proxy.requests[0].body, false, off);
    }
  });
});

describe("post_agent / stop hook", () => {
  const stopEvent = (overrides = {}) => ({
    session_id: "sess-vibe-stop-1",
    hook_event_name: "post_agent",
    last_assistant_message: "All tests pass!",
    user_prompt: "Run cargo test and verify.",
    ...overrides,
  });

  test("bounce emits Vibe post_agent deny JSON to trigger one revision; allow/record_receipt stay silent", async () => {
    proxy.respondWith(verdict({ action: "bounce", challenge: "Run the test suite after your final edit.", bounced: true }));
    const bounced = await runHook("post_agent", stopEvent());
    assert.equal(bounced.code, 0);
    assert.equal(bounced.stderr, "");
    assert.deepEqual(JSON.parse(bounced.stdout), {
      decision: "deny",
      reason: "Run the test suite after your final edit.",
    });
    assert.equal(proxy.requests.length, 1);
    assert.equal(proxy.requests[0].url, "/v1/hooks/stop");
    assert.equal(proxy.requests[0].body.client, "vibe");
    assert.equal(proxy.requests[0].body.session_id, "sess-vibe-stop-1");
    assert.equal(proxy.requests[0].body.final_response, "All tests pass!");
    assert.equal(proxy.requests[0].body.user_prompt, "Run cargo test and verify.");

    // `stop` CLI alias behaves identically.
    proxy.reset();
    proxy.respondWith(verdict({ action: "bounce", challenge: "Verify tests." }));
    const aliasBounce = await runHook("stop", stopEvent({ hook_event_name: "Stop" }));
    assert.equal(aliasBounce.code, 0);
    assert.deepEqual(JSON.parse(aliasBounce.stdout), { decision: "deny", reason: "Verify tests." });

    for (const answer of [{ action: "allow" }, { action: "record_receipt" }, { action: "bounce", challenge: "   " }]) {
      proxy.reset();
      proxy.respondWith(verdict(answer));
      const res = await runHook("post_agent", stopEvent());
      assert.deepEqual([res.code, res.stdout, res.stderr], [0, "", ""], JSON.stringify(answer));
    }
  });

  test("hard anti-loop guard skips POST when stop_hook_active is true", async () => {
    proxy.respondWith(verdict({ action: "bounce", challenge: "must not trigger" }));
    for (const payload of [stopEvent({ stop_hook_active: true }), stopEvent({ stopHookActive: true })]) {
      proxy.reset();
      const res = await runHook("post_agent", payload);
      assert.deepEqual([res.code, res.stdout, res.stderr], [0, "", ""]);
      assert.equal(proxy.requests.length, 0);
    }
  });

  test("forwards subagent agent_id and parent attribution without releasing parent session leases", async () => {
    proxy.respondWith(verdict({ action: "allow" }));
    const res = await runHook(
      "post_agent",
      stopEvent({ session_id: "child-vibe-9", parent_session_id: "parent-vibe-1" }),
      { MODELWARDEN_TERMINAL_ID: "term-vibe-7" },
    );
    assert.deepEqual([res.code, res.stdout, res.stderr], [0, "", ""]);
    assert.equal(proxy.requests.length, 1);
    assert.equal(proxy.requests[0].body.session_id, "parent-vibe-1");
    assert.equal(proxy.requests[0].body.agent_id, "child-vibe-9");
    assert.equal(proxy.requests[0].body.terminal_key, "term-vibe-7");
  });

  test("extracts latest assistant & user messages from Vibe transcript_path when stdin omits them", async () => {
    const sessionDir = path.join(tmp, "vibe-stop-transcript");
    mkdirSync(path.join(sessionDir, "journal"), { recursive: true, mode: 0o700 });
    const row = {
      sequence: 1,
      type: "projection_delta",
      payload: {
        delta: [
          { op: "append_entry", entry: { id: "s1", type: "message", role: "user", content: "Fix the parser and run tests." } },
          { op: "append_entry", entry: { id: "s2", type: "message", role: "assistant", content: "Done, tests are green." } },
        ],
      },
    };
    writeFileSync(path.join(sessionDir, "journal", "0000000000000001.jsonl"), `${JSON.stringify(row)}\n`, { mode: 0o600 });
    proxy.respondWith(verdict({ action: "allow" }));
    const res = await runHook("post_agent", {
      session_id: "sess-vibe-transcript",
      hook_event_name: "post_agent",
      transcript_path: sessionDir,
    });
    assert.deepEqual([res.code, res.stdout, res.stderr], [0, "", ""]);
    assert.equal(proxy.requests.length, 1);
    assert.equal(proxy.requests[0].body.final_response, "Done, tests are green.");
    assert.equal(proxy.requests[0].body.user_prompt, "Fix the parser and run tests.");
  });

  test("truncates multibyte UTF-8 final_response safely to <= 16 KiB", async () => {
    const emoji = "🔥".repeat(5000); // 20,000 UTF-8 bytes
    const cjk = "漢".repeat(6000); // 18,000 UTF-8 bytes
    assert.ok(Buffer.byteLength(hook.truncateUtf8Bytes(emoji, 16 * 1024), "utf8") <= 16 * 1024);
    assert.ok(!hook.truncateUtf8Bytes(emoji, 16 * 1024).includes("\uFFFD"));
    assert.ok(Buffer.byteLength(hook.truncateUtf8Bytes(cjk, 16 * 1024), "utf8") <= 16 * 1024);
    assert.ok(!hook.truncateUtf8Bytes(cjk, 16 * 1024).includes("\uFFFD"));

    proxy.respondWith(verdict({ action: "allow" }));
    const res = await runHook("post_agent", stopEvent({ last_assistant_message: emoji }));
    assert.deepEqual([res.code, res.stdout, res.stderr], [0, "", ""]);
    assert.equal(proxy.requests.length, 1);
    const sent = proxy.requests[0].body.final_response;
    assert.ok(Buffer.byteLength(sent, "utf8") <= 16 * 1024);
    assert.ok(!sent.includes("\uFFFD"));
  });

  test("strictly fail-open on unreachable proxy, HTTP 500, invalid JSON, bad stdin, and timeout", async () => {
    const badCases = [
      ["unreachable", stopEvent(), { MODELWARDEN_BASE_URL: closedUrl }],
      ["not json stdin", "{bad", {}],
      ["missing session_id", { hook_event_name: "post_agent" }, {}],
    ];
    for (const [label, stdin, env] of badCases) {
      const res = await runHook("post_agent", stdin, env);
      assert.deepEqual([res.code, res.stdout, res.stderr], [0, "", ""], label);
    }
    for (const [label, responder] of [
      ["http 500", verdict({ error: "boom" }, 500)],
      ["invalid json", () => ({ status: 200, body: "not-json" })],
    ]) {
      proxy.reset();
      proxy.respondWith(responder);
      const res = await runHook("post_agent", stopEvent());
      assert.deepEqual([res.code, res.stdout, res.stderr], [0, "", ""], label);
    }
    proxy.reset();
    proxy.respondWith(() => "hang");
    const started = Date.now();
    const res = await runHook("post_agent", stopEvent(), { MODELWARDEN_STOP_TIMEOUT_MS: "1000" });
    assert.deepEqual([res.code, res.stdout, res.stderr], [0, "", ""]);
    assert.ok(Date.now() - started < 4_000);
    proxy.server.closeAllConnections?.();
  });
});

describe("multi-endpoint client.json failover", () => {
  test("parses multi-endpoint client.json even when local pid is dead and keeps single-endpoint strict", () => {
    const dir = path.join(tmp, "vibe-failover-disc");
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const disc = path.join(dir, "client.json");

    writeFileSync(
      disc,
      JSON.stringify({
        version: 1,
        base_url: closedUrl,
        pid: 999999,
        endpoints: [
          { base_url: closedUrl, priority: 1 },
          { base_url: proxy.url, priority: 2 },
        ],
      }),
      { mode: 0o600 },
    );
    const multi = hook.resolveSettings(
      hookEnv({ MODELWARDEN_BASE_URL: undefined, MODELWARDEN_CLIENT_API_KEY: undefined, MODELWARDEN_DISCOVERY_FILE: disc }),
      { isAlive: () => false },
    );
    assert.equal(multi.endpoints.length, 2);
    assert.equal(multi.endpoints[0].baseUrl, closedUrl);
    assert.equal(multi.endpoints[0].priority, 1);
    assert.equal(multi.endpoints[1].baseUrl, proxy.url);
    assert.equal(multi.endpoints[1].priority, 2);

    writeFileSync(
      disc,
      JSON.stringify({
        version: 1,
        base_url: closedUrl,
        pid: 999999,
        endpoints: [{ base_url: closedUrl, priority: 1 }],
      }),
      { mode: 0o600 },
    );
    const singleDead = hook.readDiscovery(
      hookEnv({ MODELWARDEN_BASE_URL: undefined, MODELWARDEN_DISCOVERY_FILE: disc }),
      { isAlive: () => false },
    );
    assert.equal(singleDead.endpoints, undefined);
    assert.match(singleDead.note ?? "", /not running/);
  });

  test("seeded property sweep: orderEndpoints always places ready endpoints before cooling ones sorted by priority", () => {
    let seed = 0x5f3759df >>> 0;
    const next = () => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed;
    };
    const nowMs = 1_000_000;
    for (let trial = 0; trial < 128; trial += 1) {
      const count = 2 + (next() % 5);
      const eps = [];
      const unhealthy = {};
      for (let i = 0; i < count; i += 1) {
        const baseUrl = `http://127.0.0.1:${20000 + trial * 10 + i}`;
        const priority = 1 + (next() % 3);
        eps.push({ baseUrl, priority });
        if ((next() & 1) === 1) {
          unhealthy[baseUrl] = { unhealthy_until_ms: nowMs + 1000 + (next() % 5000) };
        }
      }
      const ordered = hook.orderEndpoints(eps, {
        sessionId: `sess-${trial}`,
        healthState: { unhealthy },
        nowMs,
      });
      assert.equal(ordered.length, count, `seed trial ${trial}`);
      let seenCooling = false;
      let prevPriority = 0;
      for (const ep of ordered) {
        const isCooling = Boolean(unhealthy[ep.baseUrl]);
        if (!isCooling && seenCooling) {
          assert.fail(`ready endpoint appeared after cooling endpoint on trial ${trial}`);
        }
        if (isCooling && !seenCooling) {
          seenCooling = true;
          prevPriority = 0;
        }
        assert.ok(ep.priority >= prevPriority, `priority out of order on trial ${trial}`);
        prevPriority = ep.priority;
      }
    }
  });

  test("pre_tool fails over from dead primary to live secondary via client.json and fails closed when all fail", async () => {
    const dir = path.join(tmp, "vibe-failover-live");
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const disc = path.join(dir, "client.json");
    writeFileSync(
      disc,
      JSON.stringify({
        version: 1,
        base_url: closedUrl,
        pid: 999999,
        endpoints: [
          { base_url: closedUrl, priority: 1 },
          { base_url: proxy.url, priority: 2 },
        ],
      }),
      { mode: 0o600 },
    );
    proxy.reset();
    proxy.respondWith(() => ({ status: 200, body: JSON.stringify({ decision: "none" }) }));
    const res = await runHook("pre_tool", preEvent(), {
      MODELWARDEN_BASE_URL: undefined,
      MODELWARDEN_CLIENT_API_KEY: undefined,
      MODELWARDEN_DISCOVERY_FILE: disc,
    });
    assert.deepEqual([res.code, res.stdout, res.stderr], [0, "", ""]);
    assert.equal(proxy.requests.length, 1);

    // Health file should mark dead primary cooling down.
    const health = JSON.parse(readFileSync(path.join(dir, "endpoint-health.json"), "utf8"));
    assert.ok(health.unhealthy[closedUrl]?.unhealthy_until_ms > Date.now());

    // Fail-closed when every endpoint is unreachable.
    const dead2 = await closedPortUrl();
    writeFileSync(
      disc,
      JSON.stringify({
        version: 1,
        base_url: closedUrl,
        pid: 999999,
        endpoints: [
          { base_url: closedUrl, priority: 1 },
          { base_url: dead2, priority: 2 },
        ],
      }),
      { mode: 0o600 },
    );
    const closedRes = await runHook("pre_tool", preEvent(), {
      MODELWARDEN_BASE_URL: undefined,
      MODELWARDEN_CLIENT_API_KEY: undefined,
      MODELWARDEN_DISCOVERY_FILE: disc,
    });
    assert.equal(closedRes.code, 0);
    const out = JSON.parse(closedRes.stdout);
    assert.equal(out.decision, "deny");
    assert.match(out.reason, /unreachable/);
  });

  test("H7-01: sessionModeDir rejects world-writable, /tmp, and symlinked dirs while allowing owner 0700/0755", { skip: process.platform === "win32" }, () => {
    const dir = mkdtempSync(path.join(tmp, "smd-"));
    chmodSync(dir, 0o700);
    const ledger = path.join(dir, "ledger");
    mkdirSync(ledger, { mode: 0o700 });
    assert.equal(hook.sessionModeDir({ MODELWARDEN_DISCOVERY_FILE: path.join(ledger, "client.json") }), ledger);
    chmodSync(ledger, 0o755);
    assert.equal(hook.sessionModeDir({ MODELWARDEN_DISCOVERY_FILE: path.join(ledger, "client.json") }), ledger);

    const worldWritable = path.join(dir, "world-writable");
    mkdirSync(worldWritable, { mode: 0o777 });
    chmodSync(worldWritable, 0o777);
    assert.equal(hook.sessionModeDir({ MODELWARDEN_DISCOVERY_FILE: path.join(worldWritable, "client.json") }), "");
    assert.equal(hook.sessionModeDir({ MODELWARDEN_DISCOVERY_FILE: "/tmp/client.json" }), "");

    const symDir = path.join(dir, "ledger-link");
    symlinkSync(ledger, symDir);
    assert.equal(hook.sessionModeDir({ MODELWARDEN_DISCOVERY_FILE: path.join(symDir, "client.json") }), "");
  });

  test("H7-02: post_agent rejects remote plaintext HTTP endpoint (fail-open silent; strict denies)", async () => {
    const openRes = await runHook("post_agent", {
      hook_event_name: "post_agent",
      session_id: "sess-remote-stop-open",
      last_assistant_message: "done",
    }, { MODELWARDEN_BASE_URL: "http://proxy.example.test:3999" });
    assert.equal(openRes.code, 0);
    assert.equal(openRes.stdout, "");

    const strictRes = await runHook("post_agent", {
      hook_event_name: "post_agent",
      session_id: "sess-remote-stop-strict",
      last_assistant_message: "done",
    }, { MODELWARDEN_BASE_URL: "http://proxy.example.test:3999", MODELWARDEN_STOP_STRICT: "1" });
    assert.equal(strictRes.code, 0);
    const strictOut = JSON.parse(strictRes.stdout);
    assert.equal(strictOut.decision, "deny");
  });
});

describe("secrets", () => {
  test("no key or tool output text in any hook stdout/stderr", () => {
    assert.ok(transcripts.length > 20, "ran after the other tests");
    for (const text of transcripts) {
      assert.ok(!text.includes(KEY), "client key printed");
      assert.ok(!text.includes(DISCOVERY_KEY), "discovery key printed");
      assert.ok(!text.includes(OUTPUT_MARKER), "tool output printed");
    }
  });
});

/** Minimal parser for this file's [[hooks]] tables (strings, booleans, numbers). */
function parseHooksToml(text) {
  const entries = [];
  let current;
  for (const rawLine of text.split("\n")) {
    const line = rawLine.trim();
    if (line === "" || line.startsWith("#")) continue;
    if (line === "[[hooks]]") {
      current = {};
      entries.push(current);
      continue;
    }
    const match = /^([A-Za-z_]+)\s*=\s*(.+)$/.exec(line);
    assert.ok(match && current, `unexpected line: ${line}`);
    const [, key, value] = match;
    assert.ok(!(key in current), `duplicate key ${key}`);
    if (value.startsWith('"')) current[key] = JSON.parse(value);
    else if (value === "true" || value === "false") current[key] = value === "true";
    else current[key] = Number(value);
  }
  return entries;
}
