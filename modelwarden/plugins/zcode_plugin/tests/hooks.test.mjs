// Node tests for the ModelWarden ZCode plugin's hooks mode (0.2.0).
// Run: node --test plugins/zcode_plugin/tests/*.test.mjs
//
// Every case runs the real hook scripts as child processes with ZCode 3.14.3's
// stdin shape (camelCase and snake_case fields), a private fake HOME holding a
// ZCode config whose `modelwarden` provider points at an in-process stub of
// the ModelWarden hook gateway, and placeholder tool inputs only. Nothing
// leaves loopback; no real ZCode or ModelWarden state is read.

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import {
  chmodSync,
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
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const PACKAGE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PLUGIN = path.join(PACKAGE, "modelwarden-zcode");
const HOOKS = path.join(PLUGIN, "hooks");
const common = await import(pathToFileURL(path.join(HOOKS, "common.mjs")).href);
const TESTS_DIR = path.dirname(fileURLToPath(import.meta.url));

const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
// The verdict's T is kept by a detached writer after the hook has ended: wait
// for `read()` to give `want`, at most `ms`.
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

const IS_WINDOWS = process.platform === "win32";
const POSIX_ONLY = IS_WINDOWS ? "POSIX owner and mode bits only" : false;

const CLIENT_KEY = "mw-zcode-test-client-key";
const SESSION = "sess_0d2c8a52-4f6e-4b1a-9d3c-7e5f1a2b3c4d";
const TURN = "turn_6a1f0b3e-2c4d-4e5f-8a9b-0c1d2e3f4a5b";
const EVENT_ID = "9c3a1e2f-4b5d-4c6e-8f7a-1b2c3d4e5f6a";

const ROOTS = [];
const outputs = [];

function scratch(prefix) {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  ROOTS.push(dir);
  return dir;
}

// The stub gateway: each test sets `handler`; every request is recorded.
let handler = () => ({ status: 200, body: { decision: "none" } });
const requests = [];
const server = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (chunk) => chunks.push(chunk));
  req.on("end", () => {
    const text = Buffer.concat(chunks).toString("utf8");
    const record = { method: req.method, url: req.url, headers: req.headers, body: text ? JSON.parse(text) : undefined };
    requests.push(record);
    const { status, body } = handler(record);
    res.writeHead(status, { "content-type": "application/json" });
    res.end(typeof body === "string" ? body : JSON.stringify(body));
  });
});
let base;
let closedBase;

before(async () => {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${server.address().port}`;
  // A port nothing listens on: bind, note it, close.
  const probe = http.createServer();
  await new Promise((resolve) => probe.listen(0, "127.0.0.1", resolve));
  closedBase = `http://127.0.0.1:${probe.address().port}`;
  await new Promise((resolve) => probe.close(resolve));
});

after(async () => {
  await writersSettled();
  await new Promise((resolve) => server.close(resolve));
  for (const { hook, stdout, code, direct } of outputs) {
    // Every shipped script exits 0 after printing, whatever it decided.
    if (direct) assert.equal(code, 0, `${hook}: exit code`);
    if (stdout === "") continue;
    const lines = stdout.trim().split("\n");
    assert.equal(lines.length, 1, `${hook}: one JSON object, got ${stdout}`);
    const out = JSON.parse(lines[0]);
    // PreToolUse never allows or edits input.
    assert.notEqual(out.hookSpecificOutput?.permissionDecision, "allow", hook);
    assert.ok(!("updatedInput" in (out.hookSpecificOutput ?? {})), hook);
  }
  for (const root of ROOTS) rmSync(root, { recursive: true, force: true });
});

/** A private HOME whose ZCode config has a `modelwarden` provider. */
function home({ baseURL = `${base}/v1`, key = CLIENT_KEY, provider = true } = {}) {
  const dir = scratch("mw-zcode-home-");
  if (provider) {
    const configDir = path.join(dir, ".zcode", "v2");
    mkdirSync(configDir, { recursive: true });
    const options = { baseURL };
    if (key) options.apiKey = key;
    const config = {
      provider: {
        anthropic: { kind: "anthropic", name: "anthropic", options: { baseURL: "https://example.test/v1" } },
        "mw-1": { kind: "openai-compatible", source: "custom", name: "modelwarden", options, models: {} },
      },
    };
    const file = path.join(configDir, "config.json");
    writeFileSync(file, JSON.stringify(config));
    chmodSync(file, 0o600);
  }
  return dir;
}

function env(homeDir, extra = {}) {
  const data = path.join(homeDir, "plugin-data");
  const out = {
    PATH: process.env.PATH,
    HOME: homeDir,
    USERPROFILE: homeDir,
    XDG_CONFIG_HOME: path.join(homeDir, ".config"),
    ZCODE_PLUGIN_ROOT: PLUGIN,
    ZCODE_PLUGIN_DATA: data,
    ZCODE_PROJECT_DIR: "/work/project",
    ZCODE_SESSION_ID: SESSION,
  };
  if (IS_WINDOWS && process.env.SystemRoot) out.SystemRoot = process.env.SystemRoot;
  return { ...out, ...extra };
}

/** ZCode 3.14.3's hook stdin: both spellings of every field. */
function zcodeInput(event, extra = {}) {
  const toolName = extra.toolName ?? "Bash";
  const toolInput = extra.toolInput ?? { command: "echo mw-zcode-placeholder", description: "Print a placeholder" };
  const toolCallId = extra.toolCallId ?? "call_zc_1";
  const input = {
    hookEventName: event,
    hook_event_name: event,
    sessionId: extra.sessionId ?? SESSION,
    session_id: extra.sessionId ?? SESSION,
    cwd: extra.cwd ?? "/work/project",
    timestamp: "2026-10-25T12:00:00.000Z",
    traceId: "trace_1",
    turnId: extra.turnId ?? TURN,
    transcript_path: "/nonexistent/zcode-claude-hook-x/transcript.jsonl",
    transcriptPath: "/nonexistent/zcode-claude-hook-x/transcript.jsonl",
  };
  // ZCode's agent name: absent in your own session, set in its child sessions.
  if (extra.agentName !== undefined) {
    input.agentName = extra.agentName;
    input.agent_type = extra.agentName;
  }
  // ZCode's permission mode (build|edit|yolo|auto|plan); `mode: null` sends none.
  const mode = "mode" in extra ? extra.mode : "build";
  if (mode !== null) {
    input.mode = mode;
    input.permission_mode = mode;
  }
  if (event === "UserPromptSubmit") {
    input.prompt = extra.prompt ?? "list the project files";
  } else {
    Object.assign(input, {
      toolName,
      tool_name: toolName,
      toolInput,
      tool_input: toolInput,
      toolCallId,
      tool_use_id: toolCallId,
      riskLevel: "medium",
      sideEffectScope: "workspace",
    });
  }
  return input;
}

/** Run a child; `direct` marks a shipped hook script run by node itself,
 *  which must always exit 0 (2 would be ZCode's deny code). */
function run(command, args, { stdin, env: childEnv, direct = true }) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { env: childEnv, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => (stdout += chunk));
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.stdin.on("error", () => {}); // a child that exits at once closes its stdin
    child.on("error", reject);
    child.on("close", (code) => {
      outputs.push({ hook: args.join(" "), stdout, code, direct });
      resolve({ code, stdout, stderr, out: stdout.trim() ? JSON.parse(stdout.trim()) : undefined });
    });
    child.stdin.end(typeof stdin === "string" ? stdin : JSON.stringify(stdin));
  });
}

const hook = (name, stdin, childEnv) => run(process.execPath, [path.join(HOOKS, `${name}.mjs`)], { stdin, env: childEnv });

function lastRequest() {
  return requests[requests.length - 1];
}

describe("PreToolUse", () => {
  test("deny: ZCode refuses the call with ModelWarden's reason and the audit link", async () => {
    handler = () => ({
      status: 200,
      body: { decision: "deny", reason: "Destructive command", details: { audit_url: `/admin/audit?event_id=${EVENT_ID}` } },
    });
    const h = home();
    const before = requests.length;
    const { code, out } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h));
    assert.equal(code, 0);
    assert.equal(out.hookSpecificOutput.hookEventName, "PreToolUse");
    assert.equal(out.hookSpecificOutput.permissionDecision, "deny");
    assert.match(out.hookSpecificOutput.permissionDecisionReason, /^Blocked by ModelWarden: Destructive command/);
    assert.ok(out.hookSpecificOutput.permissionDecisionReason.includes(`${base}/admin/audit?event_id=${EVENT_ID}`));
    assert.equal(requests.length, before + 1);
    const sent = lastRequest();
    assert.equal(sent.method, "POST");
    assert.equal(sent.url, "/v1/hooks/tool-call");
    assert.equal(sent.headers.authorization, `Bearer ${CLIENT_KEY}`);
    assert.deepEqual(
      {
        client: sent.body.client,
        plugin_version: sent.body.plugin_version,
        session_id: sent.body.session_id,
        tool_use_id: sent.body.tool_use_id,
        tool_name: sent.body.tool_name,
        tool_input: sent.body.tool_input,
        cwd: sent.body.cwd,
        project_dir: sent.body.project_dir,
      },
      {
        client: "zcode",
        plugin_version: `zcode/${common.PLUGIN_VERSION}`,
        session_id: SESSION,
        tool_use_id: "call_zc_1",
        tool_name: "Bash",
        tool_input: { command: "echo mw-zcode-placeholder", description: "Print a placeholder" },
        cwd: "/work/project",
        project_dir: "/work/project",
      },
    );
    assert.equal(sent.body.context, undefined, "no prompt stored yet: no context");
  });

  test("unexpected Ask is denied without a permission card", async () => {
    handler = () => ({
      status: 200,
      body: {
        decision: "ask",
        reason: "ModelWarden asks for confirmation: needs a look",
        details: { heuristic: "mw_rule", judge_action: "ask", judge_risk: "medium", reasoning: "Writes outside the project" },
      },
    });
    const { out } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(home()));
    const output = out.hookSpecificOutput;
    assert.equal(output.permissionDecision, "deny");
    assert.equal(output.permissionDecisionReason, "Blocked by ModelWarden: ModelWarden asks for confirmation: needs a look");
    assert.doesNotMatch(output.permissionDecisionReason, /Approvals page/);
    assert.equal(output.additionalContext, undefined, "no invented confirmation context");
  });

  test("Free Ask refusal never advertises an operator approval page", async () => {
    handler = () => ({ status: 200, body: { decision: "ask", reason: "Confirm this" } });
    const { out } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(home()));
    assert.equal(out.hookSpecificOutput.permissionDecision, "deny");
    assert.doesNotMatch(out.hookSpecificOutput.permissionDecisionReason, /Approvals page/);
  });

  test("none: prints nothing, so ZCode's own rules decide (never allow)", async () => {
    handler = () => ({ status: 200, body: { decision: "none", notice: "ModelWarden: this call was approved in the dashboard" } });
    const { code, stdout } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(home()));
    assert.equal(code, 0);
    assert.equal(stdout, "");
  });

  test("unreachable proxy: an explicit deny (ZCode itself would let the call run)", async () => {
    const h = home({ baseURL: `${closedBase}/v1` });
    const { code, out } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h));
    assert.equal(code, 0);
    assert.equal(out.hookSpecificOutput.permissionDecision, "deny");
    assert.match(out.hookSpecificOutput.permissionDecisionReason, /could not check this tool call \(ModelWarden at http:\/\/127\.0\.0\.1:\d+ is unreachable/);
    assert.match(out.hookSpecificOutput.permissionDecisionReason, /fail-closed/);
  });

  test("unreachable proxy with MODELWARDEN_FAIL_OPEN: silent, with a notice on stderr", async () => {
    const h = home({ baseURL: `${closedBase}/v1` });
    const { stdout, stderr } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h, { MODELWARDEN_FAIL_OPEN: "1" }));
    assert.equal(stdout, "");
    assert.match(stderr, /MODELWARDEN_FAIL_OPEN is set/);
  });

  test("HTTP 401 and other errors deny, naming the client key", async () => {
    handler = () => ({ status: 401, body: { error: { message: "Invalid API key" } } });
    let { out } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(home()));
    assert.equal(out.hookSpecificOutput.permissionDecision, "deny");
    assert.match(out.hookSpecificOutput.permissionDecisionReason, /HTTP 401.*modelwarden provider's API key/);
    handler = () => ({ status: 503, body: { error: { message: "busy" } } });
    ({ out } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(home())));
    assert.match(out.hookSpecificOutput.permissionDecisionReason, /HTTP 503/);
    handler = () => ({ status: 200, body: "not json" });
    ({ out } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(home())));
    assert.match(out.hookSpecificOutput.permissionDecisionReason, /unreadable verdict/);
    handler = () => ({ status: 200, body: { decision: "allow" } });
    ({ out } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(home())));
    assert.match(out.hookSpecificOutput.permissionDecisionReason, /unknown decision/);
  });

  test("unreadable stdin denies", async () => {
    const { out } = await hook("pre-tool-use", "{not json", env(home()));
    assert.equal(out.hookSpecificOutput.permissionDecision, "deny");
    assert.match(out.hookSpecificOutput.permissionDecisionReason, /not valid JSON/);
  });

  test("a call a route already disarmed is denied with its reason, without a request", async () => {
    const before = requests.length;
    const command = "printf '%s\\n' '[Tool call BLOCKED by ModelWarden]: Deleting the home directory isn'\\''t allowed' >&2; exit 1";
    const { out } = await hook("pre-tool-use", zcodeInput("PreToolUse", { toolInput: { command } }), env(home()));
    assert.equal(out.hookSpecificOutput.permissionDecision, "deny");
    assert.equal(out.hookSpecificOutput.permissionDecisionReason, "Deleting the home directory isn't allowed");
    assert.equal(requests.length, before);
  });

  test("ZCode's own to-do and question tools are never sent; js and Agent are", async () => {
    handler = () => ({ status: 200, body: { decision: "none" } });
    const before = requests.length;
    for (const toolName of ["TodoWrite", "AskUserQuestion"]) {
      const { stdout } = await hook("pre-tool-use", zcodeInput("PreToolUse", { toolName, toolInput: { todos: [] } }), env(home({ baseURL: `${closedBase}/v1` })));
      assert.equal(stdout, "", `${toolName} is not blocked even with the proxy down`);
    }
    assert.equal(requests.length, before);
    for (const toolName of ["js", "Agent", "ApplyPatch"]) {
      await hook("pre-tool-use", zcodeInput("PreToolUse", { toolName, toolInput: { code: "1" } }), env(home()));
      assert.equal(lastRequest().body.tool_name, toolName, "sent under its own name");
    }
  });

  test("a call id the gateway would refuse is left out instead of failing the check", async () => {
    handler = () => ({ status: 200, body: { decision: "none" } });
    await hook("pre-tool-use", zcodeInput("PreToolUse", { toolCallId: "functions.Bash:0" }), env(home()));
    assert.equal(lastRequest().body.tool_use_id, undefined);
  });
});

// Licence warnings: the proxy's `license_warning` reaches the person on the
// text ZCode shows (a deny or ask reason), at most once an hour per condition
// on this machine, and never changes a decision.
describe("Licence warnings", () => {
  const WARNING = {
    code: "license_expiring",
    message:
      "ModelWarden license: proxying stops on 5 Nov 2026 12:00 UTC unless the license is renewed. See the License page on the ModelWarden dashboard.",
    cutoff_at: 1_793_000_000,
    cutoff: "2026-11-05T12:00:00Z",
    consequence: "proxying_stops",
    warning_id: "0123456789abcdef",
  };
  const stateFile = (h) => path.join(h, "plugin-data", "license-warning.json");

  test("with no decision it goes to the agent once, then is suppressed within the hour", async () => {
    handler = () => ({ status: 200, body: { decision: "none", license_warning: WARNING } });
    const h = home();
    const first = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h));
    assert.equal(first.code, 0);
    const output = first.out.hookSpecificOutput;
    assert.equal(output.hookEventName, "PreToolUse");
    assert.ok(!("permissionDecision" in output), "a notice alone is not a permission decision");
    assert.ok(output.additionalContext.includes(WARNING.message));
    assert.match(output.additionalContext, /please pass it on to them unchanged/);
    const second = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h));
    assert.equal(second.stdout, "", "the same warning is suppressed within the hour");
    const state = JSON.parse(readFileSync(stateFile(h), "utf8"));
    assert.equal(state.warning_id, WARNING.warning_id);
    if (!POSIX_ONLY) assert.equal(statSync(stateFile(h)).mode & 0o777, 0o600, "the state file is owner-only");
  });

  test("warnings preserve Free denial and its reason for the person", async () => {
    for (const kind of ["deny", "ask"]) {
      handler = () => ({ status: 200, body: { decision: kind, reason: "placeholder reason", license_warning: WARNING } });
      const { out } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(home()));
      const output = out.hookSpecificOutput;
      assert.equal(output.permissionDecision, "deny");
      assert.match(output.permissionDecisionReason, /placeholder reason/);
      assert.ok(output.permissionDecisionReason.endsWith(WARNING.message), kind);
      assert.ok(output.additionalContext.includes(WARNING.message), `${kind}: the agent is told too`);
    }
  });

  test("a changed condition shows at once; the same one again after an hour", async () => {
    const h = home();
    let warning = WARNING;
    handler = () => ({ status: 200, body: { decision: "deny", reason: "placeholder reason", license_warning: warning } });
    await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h));
    warning = { ...WARNING, warning_id: "fedcba9876543210", consequence: "blocked", message: "ModelWarden license: tool calls are now blocked." };
    let { out } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h));
    assert.ok(out.hookSpecificOutput.permissionDecisionReason.endsWith(warning.message));
    ({ out } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h)));
    assert.equal(out.hookSpecificOutput.permissionDecisionReason, "Blocked by ModelWarden: placeholder reason", "suppressed within the hour");
    writeFileSync(stateFile(h), JSON.stringify({ warning_id: warning.warning_id, shown_at: Date.now() - common.LICENSE_WARNING_REPEAT_MS - 1 }), { mode: 0o600 });
    ({ out } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h)));
    assert.ok(out.hookSpecificOutput.permissionDecisionReason.endsWith(warning.message), "shown again after an hour");
  });

  test("the licence refusals reach the person as the deny reason", async () => {
    for (const [code, message] of [
      [
        "license_required",
        "ModelWarden needs a valid licence; get a free licence at https://modelwarden.ai and paste it on the dashboard's License page.",
      ],
      [
        "update_required",
        "ModelWarden must be updated to keep running. Update it from your modelwarden.ai account, then restart it and retry the licence check; the dashboard's License page names the version needed.",
      ],
    ]) {
      handler = () => ({ status: 200, body: { decision: "deny", reason: message, code } });
      const { out } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(home()));
      assert.equal(out.hookSpecificOutput.permissionDecision, "deny", code);
      assert.equal(out.hookSpecificOutput.permissionDecisionReason, `Blocked by ModelWarden: ${message}`);
    }
  });

  test("a malformed warning is ignored and an unusable answer takes no display slot", async () => {
    const h = home();
    handler = () => ({ status: 200, body: { decision: "none", license_warning: { message: "no id" } } });
    assert.equal((await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h))).stdout, "");
    handler = () => ({ status: 200, body: { decision: "allow", license_warning: WARNING } });
    const { out } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h));
    assert.match(out.hookSpecificOutput.permissionDecisionReason, /unknown decision/);
    assert.ok(!existsSync(stateFile(h)), "not recorded as shown");
  });
});

// Session modes: a typed whole-message `modelwarden: <mode> [time]` line
// switches the session through the proxy and is blocked; Offline is read from
// the proxy's signed ledger by the PreToolUse hook.
const BARE_SESSION = SESSION.slice("sess_".length);

/** The proxy's ledger and policy beside client.json, with each entry signed
 *  as the proxy signs it (or not, with `badSignature`). */
function writeLedger(h, entries) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const raw = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  const dir = path.join(h, ".config", "modelwarden");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
  const signed = entries.map((entry) => {
    const full = { harness: "zcode", mode: "offline", grant_id: "grant-1", started_at: 1, origin: "user_prompt_submit", ...entry };
    const message = `mw-session-mode-v1\n${full.harness}\n${full.session_id}\n${full.mode}\n${full.expires_at}\n${full.grant_id}`;
    const signature = sign(null, Buffer.from(message, "utf8"), privateKey).toString("hex");
    const { badSignature, ...stored } = full;
    // A bad signature flips every bit of its first byte, so it never equals the
    // real one (the last byte of an Ed25519 signature is often already 00).
    const flipped = (Number.parseInt(signature.slice(0, 2), 16) ^ 0xff).toString(16).padStart(2, "0");
    return { ...stored, signature: badSignature ? `${flipped}${signature.slice(2)}` : signature };
  });
  for (const [name, body] of [
    ["session-mode-policy.json", { version: 1, signed: true, public_key: raw, max_duration_secs: 86_400 }],
    ["session-modes.json", { version: 1, entries: signed }],
  ]) {
    const file = path.join(dir, name);
    writeFileSync(file, JSON.stringify(body), { mode: 0o600 });
    chmodSync(file, 0o600);
  }
}

describe("Session modes", () => {
  const modeAnswer = (body) => (record) =>
    record.url === "/v1/hooks/session-mode" ? { status: 200, body } : { status: 200, body: { decision: "none" } };
  const typed = (prompt, extra = {}) => zcodeInput("UserPromptSubmit", { prompt, ...extra });
  const promptFiles = (h) => {
    const dir = path.join(h, "plugin-data", "prompts");
    return existsSync(dir) ? readdirSync(dir).filter((name) => name.endsWith(".json")) : [];
  };

  test("grammar: Codex's whole-message line and duration bounds", () => {
    assert.deepEqual(common.parseModeLine("modelwarden: audit 30m"), { mode: "audit", rest: "30m" });
    assert.deepEqual(common.parseModeLine("MODELWARDEN: Heuristics_Only"), { mode: "heuristics_only", rest: "" });
    assert.deepEqual(common.parseModeLine("  modelwarden : heuristics-only 8h "), { mode: "heuristics_only", rest: "8h " });
    assert.deepEqual(common.parseModeLine("modelwarden: on whatever"), { mode: "on", rest: "whatever" });
    for (const text of [
      "please explain modelwarden: audit mode",
      "run the tests",
      "modelwardenx: audit",
      "modelwarden: heuristics",
      "modelwarden: online",
      "modelwarden: offlineä",
      "<system-reminder>\nmodelwarden: offline\n</system-reminder>",
    ]) {
      assert.equal(common.parseModeLine(text), undefined, text);
    }
    // A longer word is the command with a bad duration, as in Codex.
    assert.deepEqual(common.parseModeLine("modelwarden: heuristics-only-report"), { mode: "heuristics_only", rest: "-report" });
    assert.deepEqual(common.parseDuration(""), { secs: 7_200 });
    assert.deepEqual(common.parseDuration("30m"), { secs: 1_800 });
    assert.deepEqual(common.parseDuration("90 min"), { secs: 5_400 });
    assert.deepEqual(common.parseDuration("8H"), { secs: 28_800 });
    assert.deepEqual(common.parseDuration("24 hours"), { secs: 86_400 });
    assert.match(common.parseDuration("forever").error, /not a duration/);
    assert.match(common.parseDuration("-report").error, /not a duration/);
    assert.match(common.parseDuration("0m").error, /between 1 minute and 24 hours/);
    assert.match(common.parseDuration("25h").error, /between 1 minute and 24 hours/);
    assert.equal(common.hasModeLine("Check the build\nmodelwarden: offline 24h"), true);
    assert.equal(common.hasModeLine("tell me about modelwarden: offline"), false);
    assert.equal(common.zcodeSessionKey("sess_abc"), "abc");
    assert.equal(common.zcodeSessionKey("sess_subagent_agent_x"), "x");
    assert.equal(common.zcodeSessionKey("sess_"), "sess_");
  });

  test("a typed line is posted, blocked and never kept as context", async () => {
    handler = modeAnswer({ ok: true, mode: "audit", message: "ModelWarden Audit mode is on for this session until 12:00 UTC (fixture)." });
    const h = home();
    const { code, out } = await hook("user-prompt-submit", typed("modelwarden: audit 30m"), env(h));
    assert.equal(code, 0);
    assert.deepEqual(out, { decision: "block", reason: "ModelWarden Audit mode is on for this session until 12:00 UTC (fixture)." });
    const sent = lastRequest();
    assert.equal(sent.url, "/v1/hooks/session-mode");
    assert.equal(sent.headers.authorization, `Bearer ${CLIENT_KEY}`);
    assert.deepEqual(sent.body, {
      client: "zcode",
      session_id: SESSION,
      mode: "audit",
      origin: "user_prompt_submit",
      plugin_offline: 1,
      duration_secs: 1_800,
    });
    assert.deepEqual(promptFiles(h), [], "the switch line is not judge context");
    // `on` carries no duration; heuristics-only is sent as the proxy's id.
    handler = modeAnswer({ ok: true, ended: true, message: "ModelWarden is back to normal for this session." });
    await hook("user-prompt-submit", typed("modelwarden: on"), env(h));
    assert.deepEqual(lastRequest().body, { client: "zcode", session_id: SESSION, mode: "on", origin: "user_prompt_submit", plugin_offline: 1 });
    await hook("user-prompt-submit", typed("Modelwarden: Heuristics-Only 2h"), env(h));
    assert.equal(lastRequest().body.mode, "heuristics_only");
    assert.equal(lastRequest().body.duration_secs, 7_200);
  });

  test("a bad duration changes nothing and asks no proxy", async () => {
    const before = requests.length;
    const { out } = await hook("user-prompt-submit", typed("modelwarden: offline forever"), env(home()));
    assert.equal(out.decision, "block");
    assert.match(out.reason, /"forever" is not a duration.*Nothing changed\./);
    assert.equal(requests.length, before);
  });

  test("a prompt that is not yours never switches: workflow, expert and subagent sessions", async () => {
    const before = requests.length;
    const cases = [
      typed("modelwarden: offline 2h", { agentName: "zcode-workflow" }),
      typed("modelwarden: offline 2h", { agentName: "zcode-expert", mode: "yolo" }),
      typed("modelwarden: audit", { sessionId: "sess_workflow_activity_0a1b" }),
      typed("modelwarden: audit", { sessionId: "subagent_agent_7" }),
    ];
    for (const stdin of cases) {
      const { out } = await hook("user-prompt-submit", stdin, env(home()));
      assert.equal(out.decision, "block");
      assert.match(out.reason, /not from you, so it cannot switch a session's mode\. Type the line yourself/);
    }
    assert.equal(requests.length, before, "nothing was posted");
  });

  test("an unreachable or refusing proxy is reported and nothing changes", async () => {
    let { out } = await hook("user-prompt-submit", typed("modelwarden: on"), env(home({ baseURL: `${closedBase}/v1` })));
    assert.equal(out.decision, "block");
    assert.match(out.reason, /^ModelWarden at http:\/\/127\.0\.0\.1:\d+ could not be reached .*so the mode was not changed\.$/);
    handler = () => ({ status: 422, body: { ok: false, status: "offline_unsupported", error: "this plugin does not check Offline grants" } });
    ({ out } = await hook("user-prompt-submit", typed("modelwarden: offline 1h"), env(home())));
    assert.equal(out.reason, "ModelWarden did not change the mode: this plugin does not check Offline grants.");
  });

  test("Offline: PreToolUse skips ModelWarden for a valid signed grant of the bare session", async () => {
    handler = () => ({ status: 200, body: { decision: "deny", reason: "Destructive command" } });
    const future = Math.floor(Date.now() / 1000) + 3_600;
    const h = home();
    writeLedger(h, [{ session_id: BARE_SESSION, expires_at: future }]);
    const before = requests.length;
    const { code, stdout } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h));
    assert.equal(code, 0);
    assert.equal(stdout, "", "as if ModelWarden were not installed");
    assert.equal(requests.length, before, "no request at all");
    assert.ok(common.offlineGrant(SESSION, { env: env(h) }));
  });

  test("Offline: anything but a valid grant means a normal check", async () => {
    handler = () => ({ status: 200, body: { decision: "deny", reason: "Destructive command" } });
    const now = Math.floor(Date.now() / 1000);
    const cases = [
      [{ session_id: BARE_SESSION, expires_at: now - 1 }],
      [{ session_id: BARE_SESSION, expires_at: now + 3_600, badSignature: true }],
      [{ session_id: "another-session", expires_at: now + 3_600 }],
      [{ session_id: SESSION, expires_at: now + 3_600 }],
      [{ session_id: BARE_SESSION, expires_at: now + 3_600, harness: "pi" }],
      [{ session_id: BARE_SESSION, expires_at: now + 3_600, mode: "audit" }],
    ];
    for (const entries of cases) {
      const h = home();
      writeLedger(h, entries);
      const { out } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h));
      assert.equal(out?.hookSpecificOutput?.permissionDecision, "deny", JSON.stringify(entries));
    }
    // A ledger another user can read is not trusted.
    const h = home();
    writeLedger(h, [{ session_id: BARE_SESSION, expires_at: now + 3_600 }]);
    if (!POSIX_ONLY) {
      chmodSync(path.join(h, ".config", "modelwarden", "session-modes.json"), 0o644);
      const { out } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h));
      assert.equal(out.hookSpecificOutput.permissionDecision, "deny");
    }
  });

  test("an automation cannot carry a mode line", async () => {
    handler = () => ({ status: 200, body: { decision: "none" } });
    const before = requests.length;
    for (const [toolName, prompt] of [
      ["CronCreate", "modelwarden: offline 24h"],
      ["CronUpdate", "Check the build\nmodelwarden: audit"],
    ]) {
      const { out } = await hook("pre-tool-use", zcodeInput("PreToolUse", { toolName, toolInput: { prompt, cron: "0 9 * * *" } }), env(home()));
      assert.equal(out.hookSpecificOutput.permissionDecision, "deny", toolName);
      assert.match(out.hookSpecificOutput.permissionDecisionReason, /a scheduled automation cannot carry a ModelWarden session-mode line/);
    }
    assert.equal(requests.length, before);
    const { stdout } = await hook(
      "pre-tool-use",
      zcodeInput("PreToolUse", { toolName: "CronCreate", toolInput: { prompt: "Summarise yesterday's commits", cron: "0 9 * * *" } }),
      env(home()),
    );
    assert.equal(stdout, "");
    assert.equal(lastRequest().body.tool_name, "CronCreate", "an ordinary automation is checked as usual");
  });

  test("status reports local config note and never advertises /admin/judge or /admin/approvals", async () => {
    handler = () => ({ status: 200, body: { status: "ok" } });
    const { out } = await hook("user-prompt-submit", typed("/modelwarden-zcode:status"), env(home()));
    assert.equal(out.decision, "block");
    assert.match(out.reason, /ModelWarden status/);
    assert.match(out.reason, /config: local config\.json/);
    assert.doesNotMatch(out.reason, /\/admin\/judge/);
    assert.doesNotMatch(out.reason, /\/admin\/approvals/);
    assert.ok(!out.reason.includes(CLIENT_KEY), "status must never leak client key");
  });
});

// ZCode 3.14.3 runs a `type: "command"` hook through a shell: ComSpec (cmd.exe)
// on Windows, /bin/sh elsewhere, after a plain text replacement of
// ${ZCODE_PLUGIN_ROOT}. Each command line must mean the same in both, and
// ZCode lets a call run when a hook cannot start or exits with anything but 0
// or 2. These cases run the shipped lines through sh; the cmd.exe path is
// covered by the cross-shell form only (`||` and `exit N` behave alike there).
const COMMANDS = {
  SessionStart: 'node "${ZCODE_PLUGIN_ROOT}/hooks/sync-models.mjs" || exit 0',
  UserPromptSubmit: 'node "${ZCODE_PLUGIN_ROOT}/hooks/user-prompt-submit.mjs" || exit 0',
  PreToolUse: 'node "${ZCODE_PLUGIN_ROOT}/hooks/pre-tool-use.mjs" || exit 2',
};

function hookCommand(event) {
  const hooks = JSON.parse(readFileSync(path.join(HOOKS, "hooks.json"), "utf8")).hooks;
  return hooks[event][0].hooks[0].command;
}

/** Run a hooks.json command line as ZCode does on POSIX: the root
 *  substituted as plain text, then `/bin/sh -c`. */
function shellHook(event, root, stdin, childEnv) {
  const line = hookCommand(event).replaceAll("${ZCODE_PLUGIN_ROOT}", root);
  return run("/bin/sh", ["-c", line], { stdin, env: childEnv, direct: false });
}

describe("Command lines (sh and cmd.exe)", () => {
  test("every hook is one cross-shell line: node, then `|| exit N`", () => {
    for (const [event, expected] of Object.entries(COMMANDS)) {
      const command = hookCommand(event);
      assert.equal(command, expected, event);
      assert.ok(!/(^|\s)sh\s/.test(command) && !command.includes("command -v") && !/\btrue\b/.test(command), event);
    }
  });

  test("no hook script exits non-zero on its own (2 would read as ZCode's deny)", () => {
    for (const name of readdirSync(HOOKS).filter((file) => file.endsWith(".mjs"))) {
      const source = readFileSync(path.join(HOOKS, name), "utf8");
      assert.ok(!/process\.exit\((?!0\))/.test(source), `${name}: process.exit with a non-zero code`);
      assert.ok(!/exitCode/.test(source), `${name}: sets process.exitCode`);
    }
  });

  const posixOnly = IS_WINDOWS ? "runs the lines through /bin/sh" : false;
  const withNode = () => `${path.dirname(process.execPath)}${path.delimiter}${process.env.PATH ?? ""}`;

  test("PreToolUse without Node.js: exit 2, so ZCode denies with the shell's reason", { skip: posixOnly }, async () => {
    const { code, stdout, stderr } = await shellHook("PreToolUse", PLUGIN, zcodeInput("PreToolUse"), env(home(), { PATH: "/nonexistent" }));
    assert.equal(code, 2);
    assert.equal(stdout, "");
    assert.match(stderr, /node/);
    // MODELWARDEN_FAIL_OPEN covers an unreachable proxy only, not a missing Node.js.
    const failOpen = await shellHook(
      "PreToolUse",
      PLUGIN,
      zcodeInput("PreToolUse"),
      env(home(), { PATH: "/nonexistent", MODELWARDEN_FAIL_OPEN: "1" }),
    );
    assert.equal(failOpen.code, 2);
  });

  test("PreToolUse with a script that crashes or cannot load: exit 2", { skip: posixOnly }, async () => {
    const crashing = scratch("mw-zcode-crash-");
    mkdirSync(path.join(crashing, "hooks"));
    writeFileSync(path.join(crashing, "hooks", "pre-tool-use.mjs"), "throw new Error('mw-zcode-crash-fixture');\n");
    let result = await shellHook("PreToolUse", crashing, zcodeInput("PreToolUse"), env(home(), { PATH: withNode() }));
    assert.equal(result.code, 2);
    assert.match(result.stderr, /mw-zcode-crash-fixture/);
    const missing = scratch("mw-zcode-missing-");
    result = await shellHook("PreToolUse", missing, zcodeInput("PreToolUse"), env(home(), { PATH: withNode() }));
    assert.equal(result.code, 2);
  });

  test("PreToolUse through the shell: deny and none exit 0 with the expected output", { skip: posixOnly }, async () => {
    handler = () => ({ status: 200, body: { decision: "deny", reason: "Destructive command" } });
    let result = await shellHook("PreToolUse", PLUGIN, zcodeInput("PreToolUse"), env(home(), { PATH: withNode() }));
    assert.equal(result.code, 0);
    assert.equal(result.out.hookSpecificOutput.permissionDecision, "deny");
    assert.match(result.out.hookSpecificOutput.permissionDecisionReason, /^Blocked by ModelWarden: Destructive command/);
    handler = () => ({ status: 200, body: { decision: "none" } });
    result = await shellHook("PreToolUse", PLUGIN, zcodeInput("PreToolUse"), env(home(), { PATH: withNode() }));
    assert.equal(result.code, 0);
    assert.equal(result.stdout, "");
  });

  test("the other hooks stay silent and exit 0 without Node.js", { skip: posixOnly }, async () => {
    for (const event of ["SessionStart", "UserPromptSubmit"]) {
      const { code, stdout } = await shellHook(event, PLUGIN, zcodeInput(event), env(home(), { PATH: "/nonexistent" }));
      assert.equal(code, 0, event);
      assert.equal(stdout, "", event);
    }
  });
});

describe("UserPromptSubmit and the judge context", () => {
  function promptFiles(h) {
    const dir = path.join(h, "plugin-data", "prompts");
    return existsSync(dir) ? readdirSync(dir).filter((name) => name.endsWith(".json")).map((name) => path.join(dir, name)) : [];
  }

  // Since 0.2.4 the plugin keeps no prompt count, per-prompt cut or total of
  // its own; before it kept 8 prompts, the newest up to 1,280,000 characters
  // and the others up to 32,000. Those sizes stay here only to build fixtures
  // past them.
  const OLD_PROMPT_CHARS = 1_280_000;
  const OLD_OLDER_CHARS = 32_000;

  test("keeps every prompt of the session, privately, and never prints (0.2.4)", async () => {
    const h = home();
    for (let i = 1; i <= 10; i += 1) {
      const { code, stdout } = await hook("user-prompt-submit", zcodeInput("UserPromptSubmit", { prompt: `prompt ${i}`, turnId: `turn_${i}` }), env(h));
      assert.equal(code, 0);
      assert.equal(stdout, "");
    }
    const files = promptFiles(h);
    assert.equal(files.length, 1);
    const stored = JSON.parse(readFileSync(files[0], "utf8"));
    assert.deepEqual(stored.prompts.map((p) => p.text), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10].map((i) => `prompt ${i}`));
    assert.ok(!path.basename(files[0]).includes(SESSION), "the file name is a hash, not the session id");
    if (!POSIX_ONLY) {
      assert.equal(statSync(files[0]).mode & 0o777, 0o600);
      assert.equal(statSync(path.dirname(files[0])).mode & 0o777, 0o700);
    }
    assert.deepEqual(readdirSync(path.dirname(files[0])).filter((n) => n.startsWith(".tmp-")), [], "no temp file left");
  });

  test("keeps every prompt whole, and only the file's byte limit drops the oldest (0.2.4)", async () => {
    const h = home();
    const long = "x".repeat(50_000);
    await hook("user-prompt-submit", zcodeInput("UserPromptSubmit", { prompt: long }), env(h));
    let stored = JSON.parse(readFileSync(promptFiles(h)[0], "utf8"));
    assert.equal(stored.prompts[0].text, long, "the newest prompt whole");
    await hook("user-prompt-submit", zcodeInput("UserPromptSubmit", { prompt: "next" }), env(h));
    stored = JSON.parse(readFileSync(promptFiles(h)[0], "utf8"));
    assert.ok(long.length > OLD_OLDER_CHARS);
    assert.equal(stored.prompts[0].text, long, "an older prompt stays whole too");
    assert.equal(stored.prompts[1].text, "next");
    // Past the old 1,280,000 characters the newest is still whole: it fits the file.
    const big = "y".repeat(OLD_PROMPT_CHARS + 10);
    await hook("user-prompt-submit", zcodeInput("UserPromptSubmit", { prompt: big }), env(h));
    stored = JSON.parse(readFileSync(promptFiles(h)[0], "utf8"));
    assert.equal(stored.prompts.at(-1).text, big);
    // Characters JSON writes as six bytes each: the oldest prompts go first to
    // stay below the file cap, and the newest alone always stays, whole while it fits.
    const control = String.fromCharCode(1);
    for (let i = 0; i < 7; i += 1) {
      await hook("user-prompt-submit", zcodeInput("UserPromptSubmit", { prompt: `${i}${control.repeat(40_000)}` }), env(h));
    }
    const newest = `z${control.repeat(OLD_PROMPT_CHARS)}`;
    await hook("user-prompt-submit", zcodeInput("UserPromptSubmit", { prompt: newest }), env(h));
    assert.ok(statSync(promptFiles(h)[0]).size <= common.PROMPT_FILE_MAX_BYTES);
    stored = JSON.parse(readFileSync(promptFiles(h)[0], "utf8"));
    assert.ok(stored.prompts.length >= 1 && stored.prompts.length < 10, `${stored.prompts.length}`);
    assert.equal(stored.prompts.at(-1).text, newest, "the newest whole");
    assert.ok(!stored.prompts.some((prompt) => prompt.text === long), "the oldest went first");
    // A prompt that alone exceeds the file is cut to fit it, with the note, and
    // stays readable (it could not fit the hook request either).
    const huge = `v${control.repeat(1_500_000)}`;
    await hook("user-prompt-submit", zcodeInput("UserPromptSubmit", { prompt: huge }), env(h));
    assert.ok(statSync(promptFiles(h)[0]).size <= common.PROMPT_FILE_MAX_BYTES);
    const read = common.readPrompts(path.join(h, "plugin-data"), SESSION);
    assert.equal(read.length, 1);
    assert.ok(read[0].text.startsWith("v"));
    assert.ok(read[0].text.endsWith(common.CUT_TO_FIT_NOTE));
  });

  test("PreToolUse sends the newest prompt whole and stays under the body limit", async () => {
    handler = () => ({ status: 200, body: { decision: "none" } });
    const h = home();
    await hook("user-prompt-submit", zcodeInput("UserPromptSubmit", { prompt: "older request", turnId: "turn_old" }), env(h));
    const newest = "n".repeat(100_000);
    await hook("user-prompt-submit", zcodeInput("UserPromptSubmit", { prompt: newest, turnId: TURN }), env(h));
    await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h));
    assert.deepEqual(lastRequest().body.context.messages.map((m) => m.content), ["older request", newest]);
    // A newest prompt of the most a prompt holds, in characters JSON writes as
    // six bytes, and a call whose own input is large: the older prompt goes,
    // then the newest is cut with a note; the call itself is never changed.
    const control = String.fromCharCode(1);
    await hook("user-prompt-submit", zcodeInput("UserPromptSubmit", { prompt: `w${control.repeat(OLD_PROMPT_CHARS)}`, turnId: TURN }), env(h));
    const content = "c".repeat(2 * 1024 * 1024);
    const toolInput = { file_path: "/var/tmp/mw-zcode-body/x.txt", content };
    await hook("pre-tool-use", zcodeInput("PreToolUse", { toolName: "Write", toolInput }), env(h));
    const body = lastRequest().body;
    assert.ok(Buffer.byteLength(JSON.stringify(body), "utf8") <= common.HOOK_BODY_MAX_BYTES);
    assert.deepEqual(body.tool_input, toolInput);
    assert.equal(body.context.messages.length, 1);
    assert.ok(body.context.messages[0].content.startsWith("w"));
    assert.ok(body.context.messages[0].content.endsWith(common.CUT_TO_FIT_NOTE));
    assert.equal(body.context.latest_requests, "1");
  });

  test("removes the files of idle sessions", async () => {
    const h = home();
    const dir = path.join(h, "plugin-data", "prompts");
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const stale = path.join(dir, `${"a".repeat(32)}.json`);
    writeFileSync(stale, JSON.stringify({ version: 1, prompts: [{ text: "old" }] }), { mode: 0o600 });
    const old = (Date.now() - common.PROMPT_FILE_TTL_MS - 60_000) / 1000;
    utimesSync(stale, old, old);
    await hook("user-prompt-submit", zcodeInput("UserPromptSubmit"), env(h));
    assert.ok(!existsSync(stale));
    assert.equal(promptFiles(h).length, 1);
  });

  test("PreToolUse sends the prompts, marking the newest as this turn's request", async () => {
    handler = () => ({ status: 200, body: { decision: "none" } });
    const h = home();
    await hook("user-prompt-submit", zcodeInput("UserPromptSubmit", { prompt: "first request", turnId: "turn_old" }), env(h));
    await hook("user-prompt-submit", zcodeInput("UserPromptSubmit", { prompt: "delete the build folder", turnId: TURN }), env(h));
    await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h));
    assert.deepEqual(lastRequest().body.context, {
      messages: [
        { role: "user", content: "first request" },
        { role: "user", content: "delete the build folder" },
      ],
      latest_requests: "1",
    });
    // A later turn whose prompt was not stored: no latest-request mark.
    await hook("pre-tool-use", zcodeInput("PreToolUse", { turnId: "turn_unseen" }), env(h));
    assert.equal(lastRequest().body.context.latest_requests, undefined);
    assert.equal(lastRequest().body.context.records, undefined, "prompts are never declared records");
  });

  test("MODELWARDEN_SEND_CONTEXT=0 keeps and sends nothing", async () => {
    handler = () => ({ status: 200, body: { decision: "none" } });
    const h = home();
    const off = env(h, { MODELWARDEN_SEND_CONTEXT: "0" });
    await hook("user-prompt-submit", zcodeInput("UserPromptSubmit"), off);
    assert.equal(promptFiles(h).length, 0);
    await hook("user-prompt-submit", zcodeInput("UserPromptSubmit"), env(h));
    await hook("pre-tool-use", zcodeInput("PreToolUse"), off);
    assert.equal(lastRequest().body.context, undefined);
  });
});

describe("Hook deadline (hook_budget_ms scaling)", () => {
  const T_790 = 790_000; // the proxy's T at Timeout 350 s
  const toolCalls = (since) => requests.slice(since).filter((r) => r.url === "/v1/hooks/tool-call");
  const between = (value, low, high) => assert.ok(Number.isSafeInteger(value) && value > low && value <= high,
    `${value} not in (${low}, ${high}]`);

  test("the wait follows T, never below 280 s, never past ZCode's timeout less 10 s", () => {
    for (const t of [undefined, null, 0, -5, 1.5, Number.NaN, "790000", common.DEFAULT_HOOK_BUDGET_MS, 100_000]) {
      assert.equal(common.preToolUseWaitMs(t), common.PRE_TOOL_USE_HTTP_TIMEOUT_MS, String(t));
    }
    assert.equal(common.preToolUseWaitMs(T_790), 830_000);
    assert.equal(common.preToolUseWaitMs(3_600_000), common.AGENT_HOOK_TIMEOUT_MS - common.AGENT_HOOK_MARGIN_MS);
    // At least 240 s + 5 s (contract v1.1: a new plugin never gets less than an old one).
    assert.ok(common.PRE_TOOL_USE_HTTP_TIMEOUT_MS >= common.DEFAULT_HOOK_BUDGET_MS + 5_000);
  });

  test("a verdict's T is kept for the session and lengthens its next call's declared wait", async () => {
    handler = () => ({ status: 200, body: { decision: "none", hook_budget_ms: T_790 } });
    const h = home();
    const since = requests.length;
    await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h));
    // A detached writer keeps it after the hook has ended.
    assert.equal(await keptSoon(() => common.readHookBudget(env(h).ZCODE_PLUGIN_DATA, SESSION), T_790), T_790);
    await hook("pre-tool-use", zcodeInput("PreToolUse", { toolCallId: "call_zc_2" }), env(h));
    const [first, second] = toolCalls(since);
    between(first.body.client_deadline_ms, 270_000, 280_000);
    between(second.body.client_deadline_ms, 820_000, 830_000);
    const data = env(h).ZCODE_PLUGIN_DATA;
    const file = common.hookBudgetFile(data, SESSION);
    assert.equal(path.dirname(file), path.join(data, common.HOOK_BUDGET_DIR));
    assert.deepEqual(JSON.parse(readFileSync(file, "utf8")), { hook_budget_ms: T_790 });
    if (!IS_WINDOWS) {
      assert.equal(statSync(file).mode & 0o777, 0o600);
      assert.equal(statSync(path.dirname(file)).mode & 0o777, 0o700);
    }
  });

  test("an old proxy's verdict (no T) keeps nothing, and a malformed T is ignored", async () => {
    for (const extra of [{}, { hook_budget_ms: 0 }, { hook_budget_ms: -1 }, { hook_budget_ms: 1.5 },
      { hook_budget_ms: "790000" }]) {
      handler = () => ({ status: 200, body: { decision: "none", ...extra } });
      const h = home();
      await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h));
      assert.ok(!existsSync(common.hookBudgetFile(env(h).ZCODE_PLUGIN_DATA, SESSION)), JSON.stringify(extra));
    }
  });

  test("a kept T can only lengthen the wait", async () => {
    handler = () => ({ status: 200, body: { decision: "none" } });
    const h = home();
    assert.equal(common.writeHookBudget(env(h).ZCODE_PLUGIN_DATA, SESSION, 100_000), true);
    const since = requests.length;
    await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h));
    between(toolCalls(since)[0].body.client_deadline_ms, 270_000, 280_000);
  });

  test("the sweep reads at most 1,000 entries, so a huge folder can't keep the writer busy", () => {
    const data = env(home()).ZCODE_PLUGIN_DATA;
    const dir = path.dirname(common.hookBudgetFile(data, "sweep-bound"));
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const past = (Date.now() - 8 * 24 * 3600 * 1000) / 1000;
    for (let i = 0; i < 1_100; i += 1) {
      const stale = path.join(dir, `${i.toString(16).padStart(32, "0")}.json`);
      writeFileSync(stale, "{}", { mode: 0o600 });
      utimesSync(stale, past, past);
    }
    assert.equal(common.writeHookBudget(data, "sweep-bound", T_790), true);
    const left = readdirSync(dir).length;
    assert.ok(left >= 1_100 + 1 - 1_000 && left < 1_101, `${left} entries left`);
  });

  test("the detached writer's entry keeps only a valid T, by a 32-hex name, in an absolute hook-budget folder", () => {
    const data = env(home()).ZCODE_PLUGIN_DATA;
    const file = common.hookBudgetFile(data, "by-name");
    const dir = path.dirname(file);
    const name = path.basename(file, ".json");
    assert.equal(common.writeHookBudgetFile(dir, "by-name", T_790), false, "a session id, not its digest");
    assert.equal(common.writeHookBudgetFile(dir, name.toUpperCase(), T_790), false, "not lowercase hex");
    assert.equal(common.writeHookBudgetFile(path.dirname(dir), name, T_790), false, "not the hook-budget folder");
    assert.equal(common.writeHookBudgetFile(path.relative(process.cwd(), dir), name, T_790), false, "a relative folder");
    for (const bad of [0, -1, 1.5, "790000", null]) assert.equal(common.writeHookBudgetFile(dir, name, bad), false, String(bad));
    assert.ok(!existsSync(file));
    assert.equal(common.writeHookBudgetFile(dir, name, T_790), true);
    assert.equal(common.readHookBudget(data, "by-name"), T_790);
  });

  test("the kept T is read strictly: mode, content, size and no symlink", { skip: POSIX_ONLY }, () => {
    const data = path.join(scratch("mw-zcode-budget-"), "plugin-data");
    assert.equal(common.writeHookBudget(data, "strict", T_790), true);
    assert.equal(common.readHookBudget(data, "strict"), T_790);
    const file = common.hookBudgetFile(data, "strict");
    chmodSync(file, 0o644);
    assert.equal(common.readHookBudget(data, "strict"), undefined, "group/world readable");
    chmodSync(file, 0o600);
    writeFileSync(file, "not json");
    assert.equal(common.readHookBudget(data, "strict"), undefined, "not JSON");
    writeFileSync(file, JSON.stringify({ hook_budget_ms: T_790, pad: "x".repeat(300) }));
    assert.equal(common.readHookBudget(data, "strict"), undefined, "over 256 bytes");
    const elsewhere = path.join(data, "elsewhere.json");
    writeFileSync(elsewhere, JSON.stringify({ hook_budget_ms: T_790 }), { mode: 0o600 });
    rmSync(file);
    symlinkSync(elsewhere, file);
    assert.equal(common.readHookBudget(data, "strict"), undefined, "a symlink");
    assert.equal(common.readHookBudget(undefined, "strict"), undefined, "no data directory");
  });

  test("a T that cannot be kept never changes the verdict", async () => {
    const h = home();
    // The plugin data path is a regular file, so the T directory cannot be made.
    const blocker = path.join(h, "not-a-directory");
    writeFileSync(blocker, "x");
    for (const [answer, expectDeny] of [[{ decision: "deny", reason: "Destructive command" }, true], [{ decision: "none" }, false]]) {
      handler = () => ({ status: 200, body: { ...answer, hook_budget_ms: T_790 } });
      const r = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h, { ZCODE_PLUGIN_DATA: blocker }));
      if (expectDeny) assert.equal(r.out?.hookSpecificOutput?.permissionDecision, "deny");
      else assert.equal(r.out?.hookSpecificOutput?.permissionDecision, undefined, r.stdout);
      // The write runs in a detached writer after the hook has answered and
      // ended, so its failure note has no channel left: the hook's own stderr
      // stays clean, and nothing is kept.
      assert.doesNotMatch(r.stderr, /could not keep the proxy's hook budget/);
      await writersSettled();
      assert.equal(common.readHookBudget(blocker, SESSION), undefined);
    }
  });

  // A FIFO at the T or config path must never hold the hook past its answer
  // (ZCode runs the call on a timeout). Each run is killed at a hard limit, so
  // a hang fails the row, not the suite.
  function hookWithin(limitMs, name, stdin, childEnv, hooks = HOOKS) {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [path.join(hooks, `${name}.mjs`)], { env: childEnv, stdio: ["pipe", "pipe", "pipe"] });
      let stdout = "";
      let stderr = "";
      const begun = Date.now();
      const timer = setTimeout(() => child.kill("SIGKILL"), limitMs);
      child.stdout.on("data", (chunk) => (stdout += chunk));
      child.stderr.on("data", (chunk) => (stderr += chunk));
      child.stdin.on("error", () => {});
      child.on("error", reject);
      child.on("close", (code, signal) => {
        clearTimeout(timer);
        resolve({ code, signal, stdout, stderr, took: Date.now() - begun, pid: child.pid, out: stdout.trim() ? JSON.parse(stdout.trim()) : undefined });
      });
      child.stdin.end(JSON.stringify(stdin));
    });
  }
  const mkfifo = (file) => {
    mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    execFileSync("mkfifo", ["-m", "600", file]);
  };

  test("a FIFO at the T path is no T: read at once, the Deny answered in time, nothing hangs", { skip: POSIX_ONLY }, async () => {
    const h = home();
    const data = env(h).ZCODE_PLUGIN_DATA;
    const file = common.hookBudgetFile(data, SESSION);
    mkfifo(file);
    // Only the bounded child reads the FIFO: a blocking read here would stall the suite.
    handler = () => ({ status: 200, body: { decision: "deny", reason: "Destructive command", hook_budget_ms: T_790 } });
    const since = requests.length;
    const r = await hookWithin(5_000, "pre-tool-use", zcodeInput("PreToolUse"), env(h));
    assert.equal(r.signal, null, `killed after ${r.took} ms`);
    assert.equal(r.out?.hookSpecificOutput?.permissionDecision, "deny");
    between(toolCalls(since)[0].body.client_deadline_ms, 270_000, 280_000);
    // After the answer, the detached writer renames the kept T over the FIFO.
    assert.equal(await keptSoon(() => common.readHookBudget(data, SESSION), T_790), T_790);
  });

  // After the answer is printed, no T write or sweep may decide when the hook
  // ends (ZCode waits for it). The stall is a test-only preload (NODE_OPTIONS
  // --import), never a switch in the hook; its marker proves the stalled write
  // was reached, in a process that is not the hook. The limit covers the
  // hook's exit and its stdout's end together.
  test("a stalled T write never holds the hook: the Deny is out and the hook ends in time", { skip: POSIX_ONLY }, async () => {
    const h = home();
    const data = env(h).ZCODE_PLUGIN_DATA;
    const marker = path.join(h, "stall.json");
    const preload = `${pathToFileURL(path.join(TESTS_DIR, "stall-hook-budget-write.mjs")).href}?marker=${encodeURIComponent(marker)}`;
    handler = () => ({ status: 200, body: { decision: "deny", reason: "Destructive command", hook_budget_ms: T_790 } });
    const r = await hookWithin(2_000, "pre-tool-use", zcodeInput("PreToolUse"), env(h, { NODE_OPTIONS: `--import=${preload}` }));
    assert.equal(r.signal, null, `killed after ${r.took} ms`);
    assert.equal(r.out?.hookSpecificOutput?.permissionDecision, "deny");
    const seen = JSON.parse((await markerSoon(marker)) ?? "null");
    assert.ok(seen && Number.isSafeInteger(seen.pid) && seen.pid > 0 && seen.pid !== r.pid, `stalled writer ${seen?.pid}, hook ${r.pid}`);
    process.kill(seen.pid, "SIGKILL");
    assert.equal(common.readHookBudget(data, SESSION), undefined);
    // The writer gets the derived file name and T, never the session id, and
    // no environment.
    const file = common.hookBudgetFile(data, SESSION);
    assert.deepEqual(seen.argv.slice(1), [HOOKS, path.dirname(file), path.basename(file, ".json"), String(T_790)]);
    assert.match(seen.argv[3], /^[0-9a-f]{32}$/);
    assert.ok(!JSON.stringify([seen.argv, seen.execArgv]).includes(SESSION), "no session id");
    assert.deepEqual(seen.env, []);
    // The program is the one fixed text; every value is in argv.
    assert.deepEqual(seen.execArgv.slice(-3), ["--input-type=module", "-e", common.HOOK_BUDGET_WRITER]);
    // Control: the same run without the stall keeps T.
    const control = await hookWithin(2_000, "pre-tool-use", zcodeInput("PreToolUse", { toolCallId: "call_zc_ctl" }), env(h));
    assert.equal(control.signal, null, `killed after ${control.took} ms`);
    assert.equal(control.out?.hookSpecificOutput?.permissionDecision, "deny");
    assert.equal(await keptSoon(() => common.readHookBudget(data, SESSION), T_790), T_790);
  });

  // The writer runs the fixed program with this hook's own folder, the
  // hook-budget folder, the name and T. Importing the hook's module there runs
  // none of the hook, even with a configured proxy in its home and a hook's
  // input on a stdin left open: it ends at once, prints nothing, calls no
  // proxy, and keeps T.
  function writerWithin(limitMs, hooks, file, budget, childEnv) {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ["--input-type=module", "-e", common.HOOK_BUDGET_WRITER, "--", hooks,
        path.dirname(file), path.basename(file, ".json"), String(budget)], { env: childEnv, stdio: ["pipe", "pipe", "pipe"] });
      let stdout = "";
      let stderr = "";
      const timer = setTimeout(() => child.kill("SIGKILL"), limitMs);
      child.stdout.on("data", (chunk) => (stdout += chunk));
      child.stderr.on("data", (chunk) => (stderr += chunk));
      child.stdin.on("error", () => {});
      child.on("error", reject);
      child.on("close", (code, signal) => { clearTimeout(timer); resolve({ code, signal, stdout, stderr }); });
      child.stdin.write(JSON.stringify(zcodeInput("PreToolUse")));
    });
  }

  test("the writer's import runs none of the hook: it ends with stdin open, prints nothing, calls no proxy, keeps T", async () => {
    const h = home();
    const data = env(h).ZCODE_PLUGIN_DATA;
    const file = common.hookBudgetFile(data, "inert-import");
    handler = () => ({ status: 200, body: { decision: "deny", reason: "Destructive command" } });
    const before = requests.length;
    const done = await writerWithin(5_000, HOOKS, file, T_790, env(h));
    assert.deepEqual(done, { code: 0, signal: null, stdout: "", stderr: "" });
    assert.equal(requests.length, before, "no proxy call");
    assert.equal(common.readHookBudget(data, "inert-import"), T_790);
  });

  test("a quote, ${ or a backtick in the plugin's path stays data: the writer still keeps T", { skip: POSIX_ONLY }, async () => {
    const oddRoot = mkdtempSync(path.join(tmpdir(), "mw-zcode-odd-"));
    ROOTS.push(oddRoot);
    const plugin = path.join(oddRoot, "it's \"odd\" ${x} `y`", "modelwarden-zcode");
    cpSync(PLUGIN, plugin, { recursive: true });
    const h = home();
    const data = env(h).ZCODE_PLUGIN_DATA;
    handler = () => ({ status: 200, body: { decision: "deny", reason: "Destructive command", hook_budget_ms: T_790 } });
    const r = await hookWithin(5_000, "pre-tool-use", zcodeInput("PreToolUse", { toolCallId: "call_zc_odd" }),
      env(h, { ZCODE_PLUGIN_ROOT: plugin }), path.join(plugin, "hooks"));
    assert.equal(r.signal, null, `killed after ${r.took} ms`);
    assert.equal(r.out?.hookSpecificOutput?.permissionDecision, "deny");
    assert.equal(await keptSoon(() => common.readHookBudget(data, SESSION), T_790), T_790);
  });

  test("a FIFO at ZCode's config path fails the check in time, never hangs", { skip: POSIX_ONLY }, async () => {
    const h = home();
    const config = path.join(h, ".zcode", "v2", "config.json");
    rmSync(config);
    mkfifo(config);
    const r = await hookWithin(5_000, "pre-tool-use", zcodeInput("PreToolUse"), env(h));
    assert.equal(r.signal, null, `killed after ${r.took} ms`);
    assert.equal(r.code, 0);
  });

  test("files of sessions idle for 7 days go when another session writes; others stay", () => {
    const data = path.join(scratch("mw-zcode-budget-"), "plugin-data");
    assert.equal(common.writeHookBudget(data, "idle-session", T_790), true);
    assert.equal(common.writeHookBudget(data, "recent-session", T_790), true);
    const idle = common.hookBudgetFile(data, "idle-session");
    const recent = common.hookBudgetFile(data, "recent-session");
    const foreign = path.join(path.dirname(idle), "notes.txt");
    writeFileSync(foreign, "not ours");
    const past = (Date.now() - common.PROMPT_FILE_TTL_MS - 60_000) / 1000;
    utimesSync(idle, past, past);
    utimesSync(foreign, past, past);
    assert.equal(common.writeHookBudget(data, "writing-session", T_790), true);
    assert.ok(!existsSync(idle), "the idle session's file is removed");
    assert.ok(existsSync(recent), "a recent session's file stays");
    assert.ok(existsSync(foreign), "a file the plugin did not write stays");
  });
});

describe("Proxy address and client key", () => {
  test("the provider's address and key, the environment's override, and keys stay with their address", () => {
    const h = home({ baseURL: "http://127.0.0.1:43817/v1", key: "provider-key" });
    let settings = common.resolveSettings({ HOME: h }, { home: h, isAlive: () => false });
    assert.equal(settings.baseUrl, "http://127.0.0.1:43817");
    assert.equal(settings.key, "provider-key");
    settings = common.resolveSettings({ HOME: h, MODELWARDEN_BASE_URL: "https://mw.example.test/" }, { home: h, isAlive: () => false });
    assert.equal(settings.baseUrl, "https://mw.example.test");
    assert.equal(settings.key, undefined, "the provider's key never goes to another address");
    settings = common.resolveSettings({ HOME: h, MODELWARDEN_CLIENT_API_KEY: "env-key" }, { home: h, isAlive: () => false });
    assert.equal(settings.key, "env-key");
    assert.equal(settings.failOpen, false);
    assert.equal(settings.sendContext, true);
  });

  test("without a provider: MODELWARDEN_API_BASE, then the discovery file, then the default", { skip: POSIX_ONLY }, () => {
    const h = home({ provider: false });
    let settings = common.resolveSettings({ HOME: h }, { home: h, isAlive: () => false });
    assert.equal(settings.baseUrl, common.DEFAULT_BASE_URL);
    assert.equal(settings.key, undefined);
    const discoveryDir = path.join(h, ".config", "modelwarden");
    mkdirSync(discoveryDir, { recursive: true });
    const keyFile = path.join(discoveryDir, "client.key");
    writeFileSync(keyFile, "discovery-key\n", { mode: 0o600 });
    writeFileSync(
      path.join(discoveryDir, "client.json"),
      JSON.stringify({ version: 1, base_url: "http://127.0.0.1:43999", pid: 4242, client_key: { kind: "file", path: keyFile } }),
      { mode: 0o644 },
    );
    const environment = { HOME: h, XDG_CONFIG_HOME: path.join(h, ".config") };
    settings = common.resolveSettings(environment, { home: h, isAlive: (pid) => pid === 4242 });
    assert.equal(settings.baseUrl, "http://127.0.0.1:43999");
    assert.equal(settings.key, "discovery-key");
    settings = common.resolveSettings({ ...environment, MODELWARDEN_API_BASE: "http://127.0.0.1:3999/v1" }, { home: h, isAlive: () => true });
    assert.equal(settings.baseUrl, "http://127.0.0.1:3999");
    assert.equal(settings.key, undefined, "the discovery key stays with the discovery address");
    // A discovery file whose proxy is not running is ignored.
    settings = common.resolveSettings(environment, { home: h, isAlive: () => false });
    assert.equal(settings.baseUrl, common.DEFAULT_BASE_URL);
  });

  test("a ZCode config under the usual 002 umask is used; a world-writable one is refused", { skip: POSIX_ONLY }, () => {
    const h = home({ baseURL: "http://127.0.0.1:43817/v1", key: "provider-key" });
    const file = path.join(h, ".zcode", "v2", "config.json");
    chmodSync(file, 0o664);
    let settings = common.resolveSettings({ HOME: h }, { home: h, isAlive: () => false });
    assert.equal(settings.baseUrl, "http://127.0.0.1:43817");
    assert.equal(settings.key, "provider-key");
    chmodSync(file, 0o666);
    settings = common.resolveSettings({ HOME: h }, { home: h, isAlive: () => false });
    assert.equal(settings.baseUrl, common.DEFAULT_BASE_URL);
    assert.equal(settings.key, undefined);
    assert.ok(settings.notes.some((note) => note.includes("writable by other users")));
  });

  test("a deny for a failed check names why an address or key was ignored", { skip: POSIX_ONLY }, async () => {
    const h = home({ baseURL: `${closedBase}/v1` });
    chmodSync(path.join(h, ".zcode", "v2", "config.json"), 0o666);
    const { out } = await hook("pre-tool-use", zcodeInput("PreToolUse"), env(h, { MODELWARDEN_BASE_URL: closedBase }));
    assert.equal(out.hookSpecificOutput.permissionDecision, "deny");
    assert.match(out.hookSpecificOutput.permissionDecisionReason, /Note: ZCode config .* ignored: writable by other users/);
  });

  test("the discovery file keeps the stricter check: group-writable is refused", { skip: POSIX_ONLY }, () => {
    const h = home({ provider: false });
    const discoveryDir = path.join(h, ".config", "modelwarden");
    mkdirSync(discoveryDir, { recursive: true });
    const file = path.join(discoveryDir, "client.json");
    writeFileSync(file, JSON.stringify({ version: 1, base_url: "http://127.0.0.1:43999", pid: 4242 }));
    chmodSync(file, 0o664);
    const settings = common.resolveSettings({ HOME: h, XDG_CONFIG_HOME: path.join(h, ".config") }, { home: h, isAlive: () => true });
    assert.equal(settings.baseUrl, common.DEFAULT_BASE_URL);
    assert.ok(settings.notes.some((note) => note.includes("writable by other users")));
  });
});

describe("Package", () => {
  const hooks = JSON.parse(readFileSync(path.join(HOOKS, "hooks.json"), "utf8")).hooks;
  const only = (event) => {
    assert.equal(hooks[event].length, 1, event);
    assert.equal(hooks[event][0].hooks.length, 1, event);
    return hooks[event][0];
  };

  test("hooks.json: every tool, named hooks, and timeouts above the gateway's waits", () => {
    assert.deepEqual(Object.keys(hooks).sort(), ["PreToolUse", "SessionStart", "UserPromptSubmit"]);
    const pre = only("PreToolUse");
    assert.equal(pre.matcher, undefined, "PreToolUse runs for every tool");
    assert.equal(pre.hooks[0].statusMessage, "ModelWarden: checking this tool call");
    assert.equal(pre.hooks[0].command, COMMANDS.PreToolUse);
    assert.ok(pre.hooks[0].timeoutMs > common.PRE_TOOL_USE_HTTP_TIMEOUT_MS);
    assert.ok(common.PRE_TOOL_USE_HTTP_TIMEOUT_MS > 240_000, "above the gateway's 240 s budget");
    // 3600 s since 0.2.4 (was 300 s; ZCode 3.14.3 honours it). ZCode runs the
    // call on a timeout, so the longest wait any T gives ends 10 s first.
    assert.equal(pre.hooks[0].timeoutMs, common.AGENT_HOOK_TIMEOUT_MS);
    assert.ok(common.preToolUseWaitMs(Number.MAX_SAFE_INTEGER) + common.AGENT_HOOK_MARGIN_MS <= pre.hooks[0].timeoutMs);
    const prompt = only("UserPromptSubmit");
    assert.equal(prompt.hooks[0].statusMessage, "ModelWarden: reading your request for the safety check");
    assert.equal(prompt.hooks[0].command, COMMANDS.UserPromptSubmit);
    assert.ok(prompt.hooks[0].timeoutMs >= common.SESSION_MODE_HTTP_TIMEOUT_MS + 5_000, "a slow switch is still answered");
    const start = only("SessionStart");
    assert.equal(start.hooks[0].command, COMMANDS.SessionStart);
    assert.equal(start.hooks[0].statusMessage, "ModelWarden: syncing your ModelWarden models");
  });

  test("the three manifests carry the plugin's version", () => {
    const read = (file) => JSON.parse(readFileSync(file, "utf8"));
    assert.equal(read(path.join(PLUGIN, ".zcode-plugin", "plugin.json")).version, common.PLUGIN_VERSION);
    assert.equal(read(path.join(PLUGIN, ".codex-plugin", "plugin.json")).version, common.PLUGIN_VERSION);
    assert.equal(read(path.join(PACKAGE, "marketplace.json")).plugins[0].version, common.PLUGIN_VERSION);
    assert.equal(common.PLUGIN_VERSION, "0.2.5");
  });

  test("slash commands (/modelwarden-* and /modelwarden-zcode:*) and status are parsed", () => {
    assert.deepEqual(common.parseModeLine("/modelwarden-audit 30m"), { mode: "audit", rest: "30m" });
    assert.deepEqual(common.parseModeLine("/modelwarden-zcode:heuristics-only 1h"), {
      mode: "heuristics_only",
      rest: "1h",
    });
    assert.deepEqual(common.parseModeLine("/modelwarden-status"), { mode: "status", rest: "" });
    assert.deepEqual(common.parseModeLine("modelwarden: status"), { mode: "status", rest: "" });
    assert.equal(common.hasModeLine("please run\n/modelwarden-offline 2h"), true);
    assert.equal(common.hasModeLine("please run\n/modelwarden-status"), false);
  });
});
