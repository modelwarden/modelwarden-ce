// Node tests for the ModelWarden Claude Code PermissionRequest hook and the
// ask markers that link it to a PreToolUse `ask` (judge-ask plan A0/A2).
// Run: node --test plugins/claude_code_plugin/tests/*.test.mjs
//
// Every case runs the real hook scripts as child processes against an
// in-process fake ModelWarden endpoint, with no network beyond loopback and
// placeholder tool inputs only.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";

import { NO_POSIX_SH, POSIX_SH, SYSTEM_ENV } from "./platform.mjs";
import { fileURLToPath, pathToFileURL } from "node:url";

const PACKAGE = process.env.MODELWARDEN_TEST_PACKAGE_ROOT
  ? path.resolve(process.env.MODELWARDEN_TEST_PACKAGE_ROOT)
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HOOKS = path.join(PACKAGE, "modelwarden-cc", "hooks");

const common = await import(pathToFileURL(path.join(HOOKS, "common.mjs")).href);
const {
  HOLD_HARD_TIMER_GRACE_MS,
  HOLD_HTTP_GRACE_MS,
  MARKER_TTL_MS,
  MAX_HOLD_SECS,
  UNMATCHED_MARKER_MS,
  claimAskMarker,
  finishAskMarker,
  holdSeconds,
  markerKey,
  markerRoot,
  writeAskMarker,
} = common;

const ROOTS = [];
const outputs = [];
after(() => {
  for (const { stdout } of outputs) {
    if (stdout === "") continue;
    const lines = stdout.trim().split("\n");
    assert.equal(lines.length, 1, `one JSON object, got ${stdout}`);
    const out = JSON.parse(lines[0]);
    // PreToolUse never allows; PermissionRequest never edits input or rules.
    assert.notEqual(out.hookSpecificOutput?.permissionDecision, "allow");
    assert.ok(!("updatedInput" in (out.hookSpecificOutput?.decision ?? {})));
    assert.ok(!("updatedPermissions" in (out.hookSpecificOutput?.decision ?? {})));
  }
  for (const root of ROOTS) rmSync(root, { recursive: true, force: true });
});

function home() {
  const dir = mkdtempSync(path.join(tmpdir(), "mw-perm-home-"));
  ROOTS.push(dir);
  return dir;
}

const SESSION = "6e1d7d6f-2c30-4d66-8b66-4f2e5e8d3b21";
const INPUT = { command: "echo mw-perm-placeholder", description: "placeholder" };

function preInput(toolUseId, extra = {}) {
  return {
    session_id: SESSION,
    transcript_path: "/nonexistent/session.jsonl",
    cwd: "/work/project",
    permission_mode: "default",
    hook_event_name: "PreToolUse",
    tool_name: "Bash",
    tool_input: INPUT,
    tool_use_id: toolUseId,
    ...extra,
  };
}

function permInput(extra = {}) {
  // PermissionRequest: no tool_use_id, input keys in another order.
  return {
    session_id: SESSION,
    transcript_path: "/nonexistent/session.jsonl",
    cwd: "/work/project",
    permission_mode: "default",
    hook_event_name: "PermissionRequest",
    tool_name: "Bash",
    tool_input: { description: INPUT.description, command: INPUT.command },
    ...extra,
  };
}

function startServer(handler) {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      requests.push({ url: req.url, body: body ? JSON.parse(body) : undefined });
      handler(req, res, requests.at(-1));
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        requests,
        close: () => new Promise((done) => { server.closeAllConnections?.(); server.close(done); }),
      });
    });
  });
}

function json(res, status, value) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(value));
}

function run(script, { stdin, env, hooksDir = HOOKS, launcher = false }) {
  return new Promise((resolve) => {
    const args = launcher ? [path.join(hooksDir, "run-hook.sh"), script] : [path.join(hooksDir, `${script}.mjs`)];
    const child = spawn(launcher ? POSIX_SH : process.execPath, args, {
      env: { ...SYSTEM_ENV, PATH: process.env.PATH, ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    const started = Date.now();
    child.on("close", (code) => {
      outputs.push({ stdout });
      resolve({ code, stdout, stderr, ms: Date.now() - started });
    });
    child.stdin.end(JSON.stringify(stdin));
  });
}

function envFor(dir, srv, extra = {}) {
  return {
    HOME: dir,
    CLAUDE_PLUGIN_DATA: path.join(dir, "data"),
    MODELWARDEN_DISCOVERY_FILE: path.join(dir, "no-discovery.json"),
    MODELWARDEN_BASE_URL: srv ? srv.url : "http://127.0.0.1:9",
    ...extra,
  };
}

function permDecision(stdout) {
  const out = JSON.parse(stdout.trim());
  assert.equal(out.hookSpecificOutput.hookEventName, "PermissionRequest");
  return out.hookSpecificOutput.decision;
}

async function askedCall(dir, toolUseId, extra = {}) {
  const srv = await startServer((_q, res) => json(res, 200, { decision: "ask", reason: "placeholder ask", hold_ttl_secs: 240 }));
  const r = await run("pre-tool-use", { stdin: preInput(toolUseId, extra), env: envFor(dir, srv) });
  await srv.close();
  const out = JSON.parse(r.stdout);
  assert.equal(out.hookSpecificOutput.permissionDecision, "ask");
  return out;
}

describe("ask markers", () => {
  test("an ask writes one marker per call before printing ask; other verdicts clear it", async () => {
    const dir = home();
    const out = await askedCall(dir, "toolu_marker_1");
    assert.match(
      out.hookSpecificOutput.permissionDecisionReason,
      /While this confirmation dialog is open, the same call is also listed on the ModelWarden Approvals page; an unanswered dialog is denied after 4 minutes\. Without a dialog \(claude -p\) the call is refused and nothing waits for approval\.$/,
    );
    const root = markerRoot(envFor(dir));
    // Wave 4 hardening (commit b2c3cf99): markerKey binds toolName ("Bash").
    const key = markerKey(SESSION, undefined, INPUT, "Bash");
    assert.deepEqual(readdirSync(path.join(root, key)), ["toolu_marker_1"]);
    // A later `none` for the same call clears its unclaimed marker.
    const srv = await startServer((_q, res) => json(res, 200, { decision: "none" }));
    await run("pre-tool-use", { stdin: preInput("toolu_marker_2"), env: envFor(dir, srv) });
    await srv.close();
    assert.deepEqual(readdirSync(root), []);
  });

  test("a marker that cannot be written denies, even with fail_open", async () => {
    const dir = home();
    const data = path.join(dir, "data");
    writeFileSync(data, "not a directory");
    const srv = await startServer((_q, res) => json(res, 200, { decision: "ask", reason: "placeholder ask" }));
    const r = await run("pre-tool-use", {
      stdin: preInput("toolu_unwritable"),
      env: envFor(dir, srv, { CLAUDE_PLUGIN_OPTION_FAIL_OPEN: "true" }),
    });
    await srv.close();
    const out = JSON.parse(r.stdout);
    assert.equal(out.hookSpecificOutput.permissionDecision, "deny");
    assert.match(out.hookSpecificOutput.permissionDecisionReason, /could not prepare a confirmation/);
  });

  test("claims are atomic, exact, oldest first, and expire", () => {
    const dir = home();
    const root = markerRoot(envFor(dir));
    const now = Date.now();
    const call = { sessionId: SESSION, agentId: undefined, toolName: "Bash", toolInput: INPUT };
    writeAskMarker(root, { ...call, toolUseId: "toolu_b", now: now - 1000 });
    writeAskMarker(root, { ...call, toolUseId: "toolu_a", now: now - 2000 });
    const reordered = { ...call, toolInput: { description: INPUT.description, command: INPUT.command } };
    assert.deepEqual(claimAskMarker(root, { ...reordered, now }), { kind: "exact", toolUseId: "toolu_a" });
    assert.deepEqual(claimAskMarker(root, { ...reordered, now }), { kind: "exact", toolUseId: "toolu_b" });
    // Both claimed: an identical third dialog is not ModelWarden's.
    assert.equal(claimAskMarker(root, { ...reordered, now: now + UNMATCHED_MARKER_MS + 1 }), undefined);
    // A subagent's marker is claimed only with its agent id (even immediately within UNMATCHED_MARKER_MS).
    writeAskMarker(root, { ...call, agentId: "agent1", toolUseId: "toolu_sub", now });
    assert.equal(claimAskMarker(root, { ...call, agentId: "agent2", now }), undefined);
    assert.equal(claimAskMarker(root, { ...call, agentId: undefined, now: now + 1000 }), undefined);
    assert.deepEqual(claimAskMarker(root, { ...call, agentId: "agent1", now }), { kind: "exact", toolUseId: "toolu_sub" });
    // An expired marker is not claimed.
    writeAskMarker(root, { ...call, toolUseId: "toolu_old", now: now - MARKER_TTL_MS - 1 });
    assert.equal(claimAskMarker(root, { ...call, now }), undefined);
  });

  test("an unclaimed marker of the same session and tool younger than 10 s marks the dialog as ours", () => {
    const dir = home();
    const root = markerRoot(envFor(dir));
    const now = Date.now();
    writeAskMarker(root, { sessionId: SESSION, toolName: "Bash", toolUseId: "toolu_x", toolInput: INPUT, now });
    const other = { sessionId: SESSION, toolName: "Bash", toolInput: { command: "echo changed" } };
    assert.deepEqual(claimAskMarker(root, { ...other, now: now + 1000 }), { kind: "unmatched" });
    assert.equal(claimAskMarker(root, { ...other, agentId: "agent1", now: now + 1000 }), undefined);
    assert.equal(claimAskMarker(root, { ...other, now: now + UNMATCHED_MARKER_MS + 1 }), undefined);
    assert.equal(claimAskMarker(root, { ...other, toolName: "Write", now: now + 1000 }), undefined);
    assert.equal(claimAskMarker(root, { ...other, sessionId: "other", now: now + 1000 }), undefined);
    // H836-1: a subagent's unclaimed marker never collides with the parent or another subagent within 10 s.
    const subRoot = markerRoot(envFor(home()));
    writeAskMarker(subRoot, { sessionId: SESSION, agentId: "sub-a", toolName: "Bash", toolUseId: "toolu_sub_a", toolInput: INPUT, now });
    assert.equal(claimAskMarker(subRoot, { ...other, agentId: undefined, now: now + 1000 }), undefined);
    assert.equal(claimAskMarker(subRoot, { ...other, agentId: "sub-b", now: now + 1000 }), undefined);
    assert.deepEqual(claimAskMarker(subRoot, { ...other, agentId: "sub-a", now: now + 1000 }), { kind: "unmatched" });
  });

  test("the outcome ends the marker and reports a never-claimed one", () => {
    const dir = home();
    const root = markerRoot(envFor(dir));
    const call = { sessionId: SESSION, toolName: "Bash", toolInput: INPUT };
    writeAskMarker(root, { ...call, toolUseId: "toolu_unclaimed" });
    assert.equal(finishAskMarker(root, { ...call, toolUseId: "toolu_unclaimed" }), true);
    writeAskMarker(root, { ...call, toolUseId: "toolu_claimed" });
    claimAskMarker(root, call);
    assert.equal(finishAskMarker(root, { ...call, toolUseId: "toolu_claimed" }), false);
    assert.deepEqual(readdirSync(root), []);
  });
});

describe("permission-request hook", () => {
  test("Claude Code's own dialog (no marker) gets no output at once, proxy up or down", async () => {
    const dir = home();
    let r = await run("permission-request", { stdin: permInput(), env: envFor(dir) });
    assert.equal(r.code, 0);
    assert.equal(r.stdout, "");
    assert.ok(r.ms < 5000, `${r.ms} ms`);
    const srv = await startServer((_q, res) => json(res, 404, {}));
    r = await run("permission-request", { stdin: permInput(), env: envFor(dir, srv) });
    await srv.close();
    assert.equal(r.stdout, "");
    assert.equal(srv.requests.length, 0, "an unmarked dialog never calls the proxy");
  });

  test("an operator approval answers allow with exactly the allow envelope", async () => {
    const dir = home();
    await askedCall(dir, "toolu_allow");
    const srv = await startServer((_q, res, req) => {
      assert.equal(req.url, "/v1/hooks/permission-hold");
      json(res, 200, { answer: "allow", status: "approved", ttl_secs: 235 });
    });
    const r = await run("permission-request", { stdin: permInput(), env: envFor(dir, srv) });
    await srv.close();
    assert.deepEqual(JSON.parse(r.stdout), {
      hookSpecificOutput: { hookEventName: "PermissionRequest", decision: { behavior: "allow" } },
    });
    const body = srv.requests[0].body;
    assert.equal(body.client, "claude-code");
    assert.equal(body.session_id, SESSION);
    assert.equal(body.tool_name, "Bash");
    assert.deepEqual(body.tool_input, permInput().tool_input);
    // The named hold time (240 s) plus the deadline margin: the proxy then
    // holds for exactly the named time.
    assert.ok(body.remaining_ms > 240_000 && body.remaining_ms <= 246_000, String(body.remaining_ms));
    assert.ok(!("transcript_path" in body));
  });

  test("a licence warning in the hold's answer is shown once an hour and never changes the answer", async () => {
    const dir = home();
    const WARNING = {
      code: "license_cutoff",
      message: "ModelWarden license: proxying stops on 5 Nov 2026 12:00 UTC unless the license is renewed.",
      cutoff_at: 1_793_000_000,
      cutoff: "2026-11-05T12:00:00Z",
      consequence: "proxying_stops",
      warning_id: "0123456789abcdef",
    };
    await askedCall(dir, "toolu_warn_allow");
    let srv = await startServer((_q, res) =>
      json(res, 200, { answer: "allow", status: "approved", ttl_secs: 235, license_warning: WARNING }),
    );
    let r = await run("permission-request", { stdin: permInput(), env: envFor(dir, srv) });
    await srv.close();
    let out = JSON.parse(r.stdout);
    assert.deepEqual(out.hookSpecificOutput, {
      hookEventName: "PermissionRequest",
      decision: { behavior: "allow" },
    });
    assert.equal(out.systemMessage, WARNING.message);

    await askedCall(dir, "toolu_warn_deny");
    srv = await startServer((_q, res) =>
      json(res, 200, { answer: "deny", status: "denied", reason: "placeholder deny", ttl_secs: 235, license_warning: WARNING }),
    );
    r = await run("permission-request", { stdin: permInput(), env: envFor(dir, srv) });
    await srv.close();
    out = JSON.parse(r.stdout);
    assert.equal(out.hookSpecificOutput.decision.behavior, "deny");
    assert.match(out.hookSpecificOutput.decision.message, /placeholder deny/);
    assert.ok(!("systemMessage" in out), "the same warning is suppressed within the hour");
  });

  test("an operator deny or an expiry denies with the right message", async () => {
    const dir = home();
    await askedCall(dir, "toolu_deny");
    let srv = await startServer((_q, res) => json(res, 200, { answer: "deny", status: "denied", reason: "The operator denied this call on the ModelWarden Approvals page.", ttl_secs: 235 }));
    let r = await run("permission-request", { stdin: permInput(), env: envFor(dir, srv) });
    await srv.close();
    let decision = permDecision(r.stdout);
    assert.equal(decision.behavior, "deny");
    assert.equal(decision.interrupt, false);
    assert.match(decision.message, /operator denied/);

    await askedCall(dir, "toolu_expire");
    srv = await startServer((_q, res) => json(res, 200, { answer: "deny", status: "expired", ttl_secs: 235 }));
    r = await run("permission-request", { stdin: permInput(), env: envFor(dir, srv) });
    await srv.close();
    decision = permDecision(r.stdout);
    assert.equal(
      decision.message,
      "Not answered within 4 minutes; denied. This call cannot be approved later; do not retry unless the user asks.",
    );
  });

  test("a licence refusal or an authority sweep denies at once with the proxy's reason", async () => {
    const dir = home();
    // No admission: `deny` with a stable code and ttl_secs 0 (no hold to shorten).
    await askedCall(dir, "toolu_licence");
    let srv = await startServer((_q, res) =>
      json(res, 200, { answer: "deny", reason: "placeholder licence remedy", code: "license_required", ttl_secs: 0 }),
    );
    let r = await run("permission-request", { stdin: permInput(), env: envFor(dir, srv) });
    await srv.close();
    let decision = permDecision(r.stdout);
    assert.equal(decision.behavior, "deny");
    assert.equal(decision.message, "Denied by ModelWarden: placeholder licence remedy");
    assert.ok(r.ms < 5000, `${r.ms} ms`);

    // The licence stopped granting approvals while the call waited.
    await askedCall(dir, "toolu_swept");
    srv = await startServer((_q, res) =>
      json(res, 200, { answer: "deny", status: "authority_swept", reason: "placeholder revoked", ttl_secs: 235 }),
    );
    r = await run("permission-request", { stdin: permInput(), env: envFor(dir, srv) });
    await srv.close();
    decision = permDecision(r.stdout);
    assert.equal(decision.behavior, "deny");
    assert.equal(decision.message, "Denied by ModelWarden: placeholder revoked");
    assert.ok(r.ms < 5000, `${r.ms} ms`);
  });

  test("a withdrawn hold (the terminal answered) ends silently", async () => {
    const dir = home();
    await askedCall(dir, "toolu_withdrawn");
    const srv = await startServer((_q, res) => json(res, 200, { answer: "wait", status: "withdrawn_by_client", ttl_secs: 235 }));
    const r = await run("permission-request", { stdin: permInput(), env: envFor(dir, srv) });
    await srv.close();
    assert.equal(r.stdout, "");
    assert.ok(r.ms < 5000);
  });

  test("no hold, an unreachable proxy or an unmatched marker deny at the local deadline, never allow", async () => {
    const env = (dir, srv) => envFor(dir, srv, { MODELWARDEN_HOLD_SECS: "10" });
    // `wait` (no hold): denied at the deadline.
    let dir = home();
    await askedCall(dir, "toolu_wait");
    let srv = await startServer((_q, res) => json(res, 200, { answer: "wait", ttl_secs: 5 }));
    let r = await run("permission-request", { stdin: permInput(), env: env(dir, srv) });
    await srv.close();
    assert.equal(permDecision(r.stdout).behavior, "deny");
    assert.ok(r.ms >= 9000 && r.ms < 14_000, `${r.ms} ms`);
    // Unreachable proxy.
    dir = home();
    await askedCall(dir, "toolu_down");
    r = await run("permission-request", { stdin: permInput(), env: env(dir) });
    assert.deepEqual(permDecision(r.stdout), {
      behavior: "deny",
      message: "ModelWarden could not hold this confirmation; denied.",
      interrupt: false,
    });
    // ModelWarden's ask, but the input changed: never sent for approval.
    dir = home();
    await askedCall(dir, "toolu_changed");
    srv = await startServer((_q, res) => json(res, 200, { answer: "allow", ttl_secs: 5 }));
    r = await run("permission-request", {
      stdin: permInput({ tool_input: { command: "echo mw-perm-other-placeholder" } }),
      env: env(dir, srv),
    });
    await srv.close();
    assert.equal(permDecision(r.stdout).behavior, "deny");
    assert.equal(srv.requests.length, 0, "an unmatched call is never sent for approval");
  });

  test("two identical parallel asks: each PermissionRequest claims its own marker", async () => {
    const dir = home();
    await askedCall(dir, "toolu_twin_1");
    await askedCall(dir, "toolu_twin_2");
    const srv = await startServer((_q, res) => setTimeout(() => json(res, 200, { answer: "deny", status: "denied", reason: "r", ttl_secs: 5 }), 200));
    const [a, b] = await Promise.all([
      run("permission-request", { stdin: permInput(), env: envFor(dir, srv) }),
      run("permission-request", { stdin: permInput(), env: envFor(dir, srv) }),
    ]);
    await srv.close();
    assert.equal(srv.requests.length, 2, "both dialogs were held");
    assert.equal(permDecision(a.stdout).behavior, "deny");
    assert.equal(permDecision(b.stdout).behavior, "deny");
  });

  test("a crash of a marked call exits 3 and the launcher turns it into a deny", { skip: NO_POSIX_SH }, async () => {
    const dir = home();
    const copy = path.join(dir, "hooks");
    cpSync(HOOKS, copy, { recursive: true });
    writeFileSync(path.join(copy, "permission-request.mjs"), "process.exit(3);\n");
    chmodSync(path.join(copy, "run-hook.sh"), 0o755);
    const r = await run("permission-request", { stdin: permInput(), env: envFor(dir), hooksDir: copy, launcher: true });
    assert.equal(r.code, 0);
    assert.deepEqual(permDecision(r.stdout), {
      behavior: "deny",
      message: "ModelWarden could not hold this confirmation (the hook script failed); denied.",
      interrupt: false,
    });
  });

  test("hold times read naturally: seconds below 90 s, singular forms", () => {
    assert.equal(common.holdDuration(1), "1 second");
    assert.equal(common.holdDuration(20), "20 seconds");
    assert.equal(common.holdDuration(89), "89 seconds");
    assert.equal(common.holdDuration(90), "2 minutes");
    assert.equal(common.holdDuration(60 * 1 + 40), "2 minutes");
    assert.equal(common.holdDuration(235), "4 minutes");
    assert.equal(common.holdDuration(540), "9 minutes");
    assert.match(common.askHoldNotice(20), /denied after 20 seconds\. Without a dialog/);
    // No Approvals entry will exist (login or flow off): the page is not named.
    assert.equal(
      common.askHoldNotice(20, false),
      "An unanswered dialog is denied after 20 seconds. Without a dialog (claude -p) the call is refused and nothing waits for approval.",
    );
  });

  test("an allow is trusted only from loopback or over HTTPS (T9 M4)", () => {
    for (const url of ["http://127.0.0.1:3758", "http://localhost:3758", "http://[::1]:3758", "https://mw.example:443"]) {
      assert.equal(common.trustedForAllow(url), true, url);
    }
    for (const url of ["http://mw.example:3758", "http://10.0.0.5:3758", "ftp://127.0.0.1", "not a url"]) {
      assert.equal(common.trustedForAllow(url), false, url);
    }
  });

  test("markers are written atomically and survive concurrent sweeps (T9 MAJOR-2)", () => {
    const dir = home();
    const root = markerRoot(envFor(dir));
    for (let n = 0; n < 100; n += 1) {
      const input = { command: `echo mw-race-${n}` };
      common.writeAskMarker(root, {
        sessionId: SESSION,
        toolName: "Bash",
        toolUseId: `toolu_race_${n}`,
        toolInput: input,
        holdTtlSecs: 20,
      });
      common.sweepAskMarkers(root);
      // Wave 4 hardening (commit b2c3cf99): markerKey binds toolName ("Bash").
      const key = markerKey(SESSION, undefined, input, "Bash");
      assert.deepEqual(readdirSync(path.join(root, key)), [`toolu_race_${n}`]);
    }
    // A marker being written (temporary name) is never claimed and is swept
    // only once older than the TTL; a half-written marker is not stale.
    const other = "5d0c6c5e-0000-4c55-9a55-3f1d4d7c2a10";
    const input = { command: "echo mw-race-temp" };
    const key = markerKey(other, undefined, input, "Bash");
    mkdirSync(path.join(root, key), { recursive: true, mode: 0o700 });
    writeFileSync(path.join(root, key, ".tmp-toolu_t-1-1"), "");
    writeFileSync(path.join(root, key, "toolu_half"), "");
    common.sweepAskMarkers(root);
    assert.deepEqual(readdirSync(path.join(root, key)).sort(), [".tmp-toolu_t-1-1", "toolu_half"]);
    assert.equal(
      common.claimAskMarker(root, { sessionId: other, toolName: "Bash", toolInput: input }),
      undefined,
    );
  });

  test("the marker carries the hold time the dialog named (T9 M1)", () => {
    const dir = home();
    const root = markerRoot(envFor(dir));
    const input = { command: "echo mw-ttl" };
    common.writeAskMarker(root, { sessionId: SESSION, toolName: "Bash", toolUseId: "toolu_ttl", toolInput: input, holdTtlSecs: 33 });
    assert.deepEqual(common.claimAskMarker(root, { sessionId: SESSION, toolName: "Bash", toolInput: input }), {
      kind: "exact",
      toolUseId: "toolu_ttl",
      holdTtlSecs: 33,
    });
  });

  test("timers nest below the hook timeout and the hold time is clamped", () => {
    assert.equal(holdSeconds({}), 240);
    assert.equal(holdSeconds({ MODELWARDEN_HOLD_SECS: "1" }), 10);
    assert.equal(holdSeconds({ MODELWARDEN_HOLD_SECS: "100000" }), MAX_HOLD_SECS);
    assert.equal(holdSeconds({ MODELWARDEN_HOLD_SECS: "x" }), 240);
    // proxy TTL = remaining - 5 s < HTTP wait = remaining + 10 s < hard timer = deadline + 15 s < 600 s.
    assert.ok(-5_000 < HOLD_HTTP_GRACE_MS && HOLD_HTTP_GRACE_MS < HOLD_HARD_TIMER_GRACE_MS);
    assert.ok(MAX_HOLD_SECS * 1000 + HOLD_HARD_TIMER_GRACE_MS < 600_000);
    // hooks.json registers the PermissionRequest hook with a 600 s timeout.
    const hooks = JSON.parse(readFileSync(path.join(HOOKS, "hooks.json"), "utf8"));
    const entry = hooks.hooks.PermissionRequest[0];
    assert.equal(entry.matcher, "*");
    assert.equal(entry.hooks[0].timeout, 600);
    assert.match(entry.hooks[0].command, /run-hook\.sh" permission-request$/);
  });

  test("non-label and >200-char tool_use_id + long/non-label agent_id complete ask -> permission-request -> tool-outcome cleanly", async () => {
    const dir = home();
    const srv = await startServer((req, res) => {
      if (req.url === "/v1/hooks/tool-call") {
        json(res, 200, { decision: "ask", reason: "confirm command", hold_ttl_secs: 30 });
      } else if (req.url === "/v1/hooks/permission-hold") {
        json(res, 200, { answer: "allow" });
      } else {
        json(res, 200, { ok: true });
      }
    });
    try {
      const env = envFor(dir, srv);
      for (const [rawCallId, rawAgentId] of [
        ["functions.bash:0", "agent:sub/0"],
        ["a".repeat(220), "b".repeat(140)],
        [".leading-dot.claimed", "agent with space"],
      ]) {
        srv.requests.length = 0;
        const preRes = await run("pre-tool-use", {
          stdin: { ...preInput(rawCallId), agent_id: rawAgentId },
          env,
        });
        assert.equal(preRes.code, 0, rawCallId);
        const preOut = JSON.parse(preRes.stdout);
        assert.equal(preOut.hookSpecificOutput.permissionDecision, "ask", `ask must not turn into deny for ${rawCallId}`);

        const permRes = await run("permission-request", {
          stdin: {
            hook_event_name: "PermissionRequest",
            session_id: SESSION,
            agent_id: rawAgentId,
            tool_name: "Bash",
            tool_input: INPUT,
          },
          env,
        });
        assert.equal(permRes.code, 0, rawCallId);
        const permOut = JSON.parse(permRes.stdout);
        assert.equal(permOut.hookSpecificOutput.decision.behavior, "allow", rawCallId);

        const outRes = await run("tool-outcome", {
          stdin: {
            hook_event_name: "PostToolUse",
            session_id: SESSION,
            agent_id: rawAgentId,
            tool_use_id: rawCallId,
            tool_name: "Bash",
            tool_input: INPUT,
          },
          env,
        });
        assert.equal(outRes.code, 0, rawCallId);
        assert.equal(outRes.stdout, "", rawCallId);

        const callReq = srv.requests.find((r) => r.url === "/v1/hooks/tool-call");
        const holdReq = srv.requests.find((r) => r.url === "/v1/hooks/permission-hold");
        const outReq = srv.requests.find((r) => r.url === "/v1/hooks/tool-outcome");
        assert.ok(callReq && holdReq && outReq, rawCallId);
        assert.equal(holdReq.body.agent_id, common.sanitizeLabel(rawAgentId, 128), rawAgentId);
        assert.equal(callReq.body.agent_id, holdReq.body.agent_id, rawAgentId);
        assert.equal(outReq.body.tool_use_id, callReq.body.tool_use_id, rawCallId);
        assert.equal(outReq.body.marker_unconsumed, undefined, `marker must be consumed & cleaned for ${rawCallId}`);
      }
      assert.deepEqual(readdirSync(markerRoot(envFor(dir))), []);
    } finally {
      await srv.close();
    }
  });

  test("mid-hold local Offline switch never leaks systemMessage JSON onto permission-request stdout", async () => {
    if (process.platform === "win32") return;
    const dir = home();
    const envBase = envFor(dir);
    const root = markerRoot(envBase);
    common.writeAskMarker(root, {
      sessionId: SESSION,
      toolName: "Bash",
      toolUseId: "toolu_midhold_offline",
      toolInput: INPUT,
      holdTtlSecs: 20,
    });
    const srv = await startServer((_req, res) => {
      // Simulate the owner flipping the session Offline while permission-hold is in flight.
      common.setOwnerMode("claude-code", SESSION, "offline", 120, envBase);
      json(res, 200, { answer: "allow" });
    });
    try {
      const res = await run("permission-request", {
        stdin: {
          hook_event_name: "PermissionRequest",
          session_id: SESSION,
          tool_name: "Bash",
          tool_input: INPUT,
        },
        env: envFor(dir, srv),
      });
      assert.equal(res.code, 0);
      assert.equal(res.stdout, "", `permission-request must emit no stdout when session goes Offline mid-hold: ${res.stdout}`);
    } finally {
      await srv.close();
    }
  });
});
