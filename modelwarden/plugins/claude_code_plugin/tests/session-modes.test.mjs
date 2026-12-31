// Node tests for the owner's session modes in the Claude Code plugin (plan
// session-modes.md rev 4): the UserPromptExpansion hook that switches a
// session, and the Offline check that makes every hook act as if ModelWarden
// were not installed. Every input is inert; no real proxy is contacted.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, test } from "node:test";

import { IS_WINDOWS, SYSTEM_ENV } from "./platform.mjs";
import { fileURLToPath, pathToFileURL } from "node:url";

const PACKAGE = process.env.MODELWARDEN_TEST_PACKAGE_ROOT
  ? path.resolve(process.env.MODELWARDEN_TEST_PACKAGE_ROOT)
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HOOKS = path.join(PACKAGE, "modelwarden-cc", "hooks");
const { offlineMode, PLUGIN_VERSION } = await import(pathToFileURL(path.join(HOOKS, "common.mjs")).href);
const { parseDuration, parseJudgeDirective, sessionModeCommand } = await import(
  pathToFileURL(path.join(HOOKS, "prompt-expansion.mjs")).href
);

const SECRET = "mw-modes-test-client-key";
const SESSION = "5d0c6c5e-1b2f-4c55-9a55-3f1d4d7c2a10";
const HOME = mkdtempSync(path.join(tmpdir(), "mw-modes-home-"));

function ledgerDir() {
  return mkdtempSync(path.join(tmpdir(), "mw-modes-ledger-"));
}

function writePrivate(file, value) {
  writeFileSync(file, typeof value === "string" ? value : JSON.stringify(value));
  chmodSync(file, 0o600);
}

/** A ledger signed the way the proxy signs it. */
function signedLedger(dir, entries, { publicKey: overrideKey } = {}) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const raw = publicKey.export({ format: "der", type: "spki" }).subarray(12).toString("hex");
  writePrivate(path.join(dir, "session-mode-policy.json"), {
    version: 1,
    signed: true,
    public_key: overrideKey ?? raw,
    max_duration_secs: 86400,
  });
  const signed = entries.map((entry) => {
    const message = `mw-session-mode-v1\n${entry.harness}\n${entry.session_id}\n${entry.mode}\n${entry.expires_at}\n${entry.grant_id}`;
    return { signature: sign(null, Buffer.from(message), privateKey).toString("hex"), ...entry };
  });
  writePrivate(path.join(dir, "session-modes.json"), { version: 1, entries: signed });
  return signed;
}

function entry(overrides = {}) {
  return {
    harness: "claude-code",
    session_id: SESSION,
    mode: "offline",
    started_at: Math.floor(Date.now() / 1000),
    expires_at: Math.floor(Date.now() / 1000) + 3600,
    grant_id: "grant-1",
    origin: "user_prompt_expansion",
    ...overrides,
  };
}

const envFor = (dir) => ({ MODELWARDEN_DISCOVERY_FILE: path.join(dir, "client.json"), HOME });

describe("offline mode check", () => {
  test("a signed, unexpired Offline entry for this session counts", () => {
    const dir = ledgerDir();
    signedLedger(dir, [entry()]);
    const mode = offlineMode("claude-code", SESSION, envFor(dir));
    assert.equal(mode?.grantId, "grant-1");
  });

  test("anything else means ModelWarden checks as usual", () => {
    const now = Math.floor(Date.now() / 1000);
    const cases = [
      ["another session", [entry({ session_id: "other" })], {}],
      ["another harness", [entry({ harness: "codex" })], {}],
      ["audit, not offline", [entry({ mode: "audit" })], {}],
      ["expired", [entry({ expires_at: now - 1 })], {}],
    ];
    for (const [name, entries] of cases) {
      const dir = ledgerDir();
      signedLedger(dir, entries);
      assert.equal(offlineMode("claude-code", SESSION, envFor(dir)), undefined, name);
    }
    // A changed expiry breaks the signature.
    let dir = ledgerDir();
    const [signed] = signedLedger(dir, [entry()]);
    writePrivate(path.join(dir, "session-modes.json"), {
      version: 1,
      entries: [{ ...signed, expires_at: signed.expires_at + 86400 }],
    });
    assert.equal(offlineMode("claude-code", SESSION, envFor(dir)), undefined, "tampered");
    // An unsigned entry is never trusted, even when the policy says unsigned.
    dir = ledgerDir();
    signedLedger(dir, [entry()]);
    writePrivate(path.join(dir, "session-mode-policy.json"), {
      version: 1,
      signed: false,
      public_key: "",
      max_duration_secs: 86400,
    });
    writePrivate(path.join(dir, "session-modes.json"), { version: 1, entries: [entry()] });
    assert.equal(offlineMode("claude-code", SESSION, envFor(dir)), undefined, "unsigned");
    // Another key's signature.
    dir = ledgerDir();
    const other = generateKeyPairSync("ed25519").publicKey.export({ format: "der", type: "spki" });
    signedLedger(dir, [entry()], { publicKey: other.subarray(12).toString("hex") });
    assert.equal(offlineMode("claude-code", SESSION, envFor(dir)), undefined, "wrong key");
    // A ledger other users can read is refused (POSIX: Windows has no mode bits).
    if (!IS_WINDOWS) {
      dir = ledgerDir();
      signedLedger(dir, [entry()]);
      chmodSync(path.join(dir, "session-modes.json"), 0o644);
      assert.equal(offlineMode("claude-code", SESSION, envFor(dir)), undefined, "world-readable");
    }
    // No ledger at all.
    assert.equal(offlineMode("claude-code", SESSION, envFor(ledgerDir())), undefined, "none");
  });
});

function startServer(handler) {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      requests.push({ url: req.url, headers: req.headers, body });
      handler(req, res, body);
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({
        url: `http://127.0.0.1:${server.address().port}`,
        requests,
        close: () => new Promise((done) => { server.closeAllConnections?.(); server.close(() => done()); }),
      });
    });
  });
}

function run(script, input, env) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [path.join(HOOKS, script)], {
      env: { ...SYSTEM_ENV, PATH: process.env.PATH, HOME, ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    child.stdout.on("data", (data) => (stdout += data));
    child.on("close", (code) => resolve({ code, stdout }));
    child.stdin.end(JSON.stringify(input));
  });
}

describe("hooks in an Offline session", () => {
  test("the tool-call hook makes no request, gives no verdict and shows signed provenance", async (t) => {
    const server = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ decision: "deny", reason: "mw-modes-test deny" }));
    });
    const dir = ledgerDir();
    t.after(() => server.close());
    signedLedger(dir, [entry()]);
    const input = {
      session_id: SESSION,
      hook_event_name: "PreToolUse",
      tool_name: "Bash",
      tool_input: { command: "echo mw-modes-marker" },
      tool_use_id: "toolu_modes",
      cwd: "/work/project",
    };
    const env = {
      ...envFor(dir),
      MODELWARDEN_BASE_URL: server.url,
      MODELWARDEN_CLIENT_API_KEY: SECRET,
    };
    const offline = await run("pre-tool-use.mjs", input, env);
    assert.equal(offline.code, 0);
    assert.equal(offline.stdout, "", "Offline skip is silent by default");
    assert.equal(server.requests.length, 0, "no request in Offline mode");
    const offlineDebug = await run("pre-tool-use.mjs", input, { ...env, MODELWARDEN_DEBUG_HOOKS: "1" });
    assert.equal(offlineDebug.code, 0);
    const notice = JSON.parse(offlineDebug.stdout);
    assert.match(notice.systemMessage, /not checked/);
    assert.match(notice.systemMessage, /signed proxy grant/);
    assert.equal(notice.hookSpecificOutput, undefined);
    assert.equal(server.requests.length, 0, "no request in Offline mode");
    // Another session is checked as usual.
    const checked = await run("pre-tool-use.mjs", { ...input, session_id: "other-session" }, env);
    assert.match(checked.stdout, /"permissionDecision":"deny"/);
    assert.equal(server.requests.length, 1);
    await server.close();
  });
});

describe("mode commands", () => {
  test("only this plugin's audit, heuristics-only, offline, on and status commands are handled", () => {
    assert.equal(sessionModeCommand({ command_name: "modelwarden-cc:audit" }), "audit");
    assert.equal(sessionModeCommand({ command_name: "offline", command_source: "plugin" }), "offline");
    assert.equal(sessionModeCommand({ command_name: "on", command_source: "user" }), undefined);
    assert.equal(sessionModeCommand({ command_name: "other-plugin:audit" }), undefined);
    assert.equal(sessionModeCommand({ command_name: "modelwarden-cc:status" }), "status");
    assert.equal(sessionModeCommand({ command_name: "modelwarden-cc:unknown" }), undefined);
    assert.equal(sessionModeCommand({ command_name: "modelwarden-cc:heuristics-only" }), "heuristics-only");
    assert.equal(sessionModeCommand({ command_name: "modelwarden-cc:heuristics" }), undefined);
    assert.equal(sessionModeCommand({ command_name: "modelwarden", command_args: "status", command_source: "plugin" }), "status");
    assert.equal(sessionModeCommand({ command_name: "modelwarden-cc:modelwarden", command_args: "audit 2h" }), "audit");
    assert.equal(sessionModeCommand({ prompt: "/modelwarden audit 2h" }), "audit");
    assert.equal(sessionModeCommand({ prompt: "/modelwarden status" }), "status");
  });

  // Claude Code 2.1.303 (read from its matcher code) treats a matcher made
  // only of letters, digits, `_`, `|`, `,`, space and `-` as a list of exact
  // names, and anything else as a regex. A plugin command arrives as
  // `modelwarden-cc:audit`, so the old list matcher `audit|offline|on` never
  // ran the hook: the expansion reached the model (owner's report via Loom,
  // 2026-10-19).
  test("the expansion hook's matcher fires for the namespaced commands", async () => {
    const { readFileSync } = await import("node:fs");
    const hooks = JSON.parse(readFileSync(path.join(HOOKS, "hooks.json"), "utf8"));
    const entries = (hooks.hooks ?? hooks).UserPromptExpansion;
    assert.equal(entries.length, 1);
    const matcher = entries[0].matcher;
    const fires = (name) => {
      if (/^[a-zA-Z0-9_|, -]+$/.test(matcher)) {
        return matcher.split(/[|,]/).map((part) => part.trim()).includes(name);
      }
      return new RegExp(matcher).test(name);
    };
    for (const name of [
      "modelwarden-cc:audit",
      "modelwarden-cc:heuristics-only",
      "modelwarden-cc:offline",
      "modelwarden-cc:on",
      "modelwarden-cc:status",
      "modelwarden-cc:append-extra-judge-instructions",
      "audit",
      "on",
      "status",
      "append-extra-judge-instructions",
    ]) {
      assert.ok(fires(name), `${name} must run the hook (matcher ${matcher})`);
    }
    for (const name of [
      "other-plugin:review",
      "compact",
      "modelwarden-cc:unknown",
      "modelwarden-cc:audit-log",
      "modelwarden-cc:heuristics-only-report",
      "modelwarden-cc:judge-log",
    ]) {
      assert.ok(!fires(name), `${name} must not run the hook (matcher ${matcher})`);
    }
  });

  test("durations", () => {
    assert.deepEqual(parseDuration(""), { secs: 7200 });
    assert.deepEqual(parseDuration("30m"), { secs: 1800 });
    assert.deepEqual(parseDuration("8h"), { secs: 28800 });
    assert.deepEqual(parseDuration("90 min"), { secs: 5400 });
    assert.deepEqual(parseDuration("24h"), { secs: 86400 });
    assert.deepEqual(parseDuration("25h"), { secs: 90000 });
    assert.deepEqual(parseDuration("7d"), { secs: 604800 });
    assert.deepEqual(parseDuration("forever"), { secs: 31536000000 });
    assert.ok(parseDuration("0m").error);
    assert.ok(parseDuration("99999999h").error);
  });

  // Owner 2026-10-19: Heuristics only posts the proxy's snake_case mode id.
  // The server closes in `finally`, so a failing assertion cannot leave the
  // test process hanging.
  test("heuristics-only posts the heuristics_only mode", async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, mode: "heuristics_only", message: "ModelWarden Heuristics-only mode is on (mw-modes-test)." }));
    });
    try {
      const env = {
        MODELWARDEN_DISCOVERY_FILE: path.join(HOME, "no-discovery.json"),
        MODELWARDEN_BASE_URL: server.url,
        MODELWARDEN_CLIENT_API_KEY: SECRET,
      };
      const result = await run(
        "prompt-expansion.mjs",
        {
          session_id: SESSION,
          hook_event_name: "UserPromptExpansion",
          expansion_type: "slash_command",
          command_name: "modelwarden-cc:heuristics-only",
          command_args: "8h",
          command_source: "plugin",
          prompt: "/modelwarden-cc:heuristics-only 8h",
        },
        env,
      );
      assert.equal(JSON.parse(result.stdout.trim() || "{}").decision, "block");
      assert.equal(server.requests.length, 1);
      assert.deepEqual(JSON.parse(server.requests[0].body), {
        client: "claude-code",
        session_id: SESSION,
        mode: "heuristics_only",
        origin: "user_prompt_expansion",
        duration_secs: 28800,
      });
    } finally {
      await server.close();
    }
  });

  test("a switch is posted to the proxy and the expansion is blocked with its answer", async (t) => {
    const server = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, mode: "audit", message: "ModelWarden Audit mode is on (mw-modes-test)." }));
    });
    const env = {
      MODELWARDEN_DISCOVERY_FILE: path.join(HOME, "no-discovery.json"),
      MODELWARDEN_BASE_URL: server.url,
      MODELWARDEN_CLIENT_API_KEY: SECRET,
    };
    t.after(() => server.close());
    const input = {
      session_id: SESSION,
      hook_event_name: "UserPromptExpansion",
      expansion_type: "slash_command",
      command_name: "modelwarden-cc:audit",
      command_args: "30m",
      command_source: "plugin",
      prompt: "/modelwarden-cc:audit 30m",
    };
    const result = await run("prompt-expansion.mjs", input, env);
    const answer = JSON.parse(result.stdout.trim());
    assert.equal(answer.decision, "block");
    assert.match(answer.reason, /Audit mode is on/);
    assert.equal(server.requests.length, 1);
    assert.equal(server.requests[0].url, "/v1/hooks/session-mode");
    assert.deepEqual(JSON.parse(server.requests[0].body), {
      client: "claude-code",
      session_id: SESSION,
      mode: "audit",
      origin: "user_prompt_expansion",
      duration_secs: 1800,
    });
    // Another command expands normally: no output, no request.
    const other = await run("prompt-expansion.mjs", { ...input, command_name: "other-plugin:review" }, env);
    assert.equal(other.stdout.trim(), "");
    assert.equal(server.requests.length, 1);
    // A bad duration changes nothing and asks no proxy.
    const bad = await run("prompt-expansion.mjs", { ...input, command_args: "soon" }, env);
    assert.match(JSON.parse(bad.stdout.trim()).reason, /not a duration/);
    assert.equal(server.requests.length, 1);
    await server.close();
    // An unreachable proxy is reported, never a silent expansion.
    const down = await run("prompt-expansion.mjs", input, env);
    const downAnswer = JSON.parse(down.stdout.trim());
    assert.equal(downAnswer.decision, "block");
    assert.match(downAnswer.reason, /could not be reached/);
  });

  test("/modelwarden-cc:status reports proxy health and links without leaking the key", async (t) => {
    const server = await startServer((req, res) => {
      if (req.url === "/health") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ status: "ok" }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    const env = {
      MODELWARDEN_DISCOVERY_FILE: path.join(HOME, "no-discovery.json"),
      MODELWARDEN_BASE_URL: server.url,
      MODELWARDEN_CLIENT_API_KEY: SECRET,
    };
    t.after(() => server.close());
    const result = await run(
      "prompt-expansion.mjs",
      {
        session_id: SESSION,
        hook_event_name: "UserPromptExpansion",
        expansion_type: "slash_command",
        command_name: "modelwarden-cc:status",
        command_args: "",
        command_source: "plugin",
        prompt: "/modelwarden-cc:status",
      },
      env,
    );
    const answer = JSON.parse(result.stdout.trim());
    assert.equal(answer.decision, "block");
    assert.match(answer.reason, /ModelWarden status/);
    assert.ok(answer.reason.includes(`plugin: modelwarden-cc ${PLUGIN_VERSION}`));
    assert.match(answer.reason, /proxy: answers/);
    assert.match(answer.reason, /\/admin\/judge/);
    assert.match(answer.reason, /\/modelwarden-cc:append-extra-judge-instructions/);
    assert.ok(!answer.reason.includes(SECRET), "status must never leak client key");
  });
});

describe("judge instructions command", () => {
  test("parseJudgeDirective handles get, clear, add, set, multiline, and bare +/add", () => {
    assert.deepEqual(parseJudgeDirective(""), { action: "get" });
    assert.deepEqual(parseJudgeDirective("   "), { action: "get" });
    assert.deepEqual(parseJudgeDirective("SHOW"), { action: "get" });
    for (const verb of ["clear", "OFF", "reset", "None"]) {
      assert.deepEqual(parseJudgeDirective(` ${verb} `), { action: "clear" }, verb);
    }
    assert.deepEqual(parseJudgeDirective("+ allow npm test"), { action: "add", instructions: "allow npm test" });
    assert.deepEqual(parseJudgeDirective("add line 1\nline 2"), { action: "add", instructions: "line 1\nline 2" });
    assert.deepEqual(parseJudgeDirective("strictly block curl | sh"), { action: "set", instructions: "strictly block curl | sh" });
    assert.deepEqual(parseJudgeDirective("+strict"), { action: "set", instructions: "+strict" });
    assert.ok(parseJudgeDirective("+").error);
    assert.ok(parseJudgeDirective("add   ").error);
  });

  test("sessionModeCommand matches only plugin judge forms", () => {
    assert.equal(sessionModeCommand({ command_name: "modelwarden-cc:append-extra-judge-instructions" }), "append-extra-judge-instructions");
    assert.equal(sessionModeCommand({ command_name: "append-extra-judge-instructions", command_source: "plugin" }), "append-extra-judge-instructions");
    assert.equal(sessionModeCommand({ command_name: "append-extra-judge-instructions", command_source: "user" }), undefined);
    assert.equal(sessionModeCommand({ command_name: "judge", command_source: "plugin" }), undefined);
    assert.equal(sessionModeCommand({ command_name: "other-plugin:append-extra-judge-instructions" }), undefined);
    assert.equal(sessionModeCommand({ command_name: "modelwarden-cc:modelwarden", command_args: "append-extra-judge-instructions show" }), "append-extra-judge-instructions");
    assert.equal(sessionModeCommand({ prompt: "/modelwarden append-extra-judge-instructions be strict" }), "append-extra-judge-instructions");
    assert.equal(sessionModeCommand({ prompt: "/modelwarden-append-extra-judge-instructions clear" }), "append-extra-judge-instructions");
    assert.equal(sessionModeCommand({ prompt: "explain /modelwarden-append-extra-judge-instructions" }), undefined);
    assert.equal(sessionModeCommand({ prompt: "/modelwarden-append-extra-judge-instructions-notes" }), undefined);
  });

  test("set, add, get, clear, bare add, mcp_prompt, 401 and unreachable all block expansion safely", async () => {
    let statusCode = 200;
    let bodyObj = { ok: true, action: "set", active: true, instructions: "x", preview: "x", message: "Judge instructions updated." };
    const server = await startServer((_req, res) => {
      res.writeHead(statusCode, { "content-type": "application/json" });
      res.end(JSON.stringify(bodyObj));
    });
    const env = {
      MODELWARDEN_DISCOVERY_FILE: path.join(HOME, "no-discovery.json"),
      MODELWARDEN_BASE_URL: server.url,
      MODELWARDEN_CLIENT_API_KEY: SECRET,
    };
    const base = {
      session_id: SESSION,
      hook_event_name: "UserPromptExpansion",
      expansion_type: "slash_command",
      command_name: "modelwarden-cc:append-extra-judge-instructions",
      command_source: "plugin",
    };
    try {
      for (const [args, expected] of [
        ["", { client: "claude-code", session_id: SESSION, action: "get", origin: "user_prompt_expansion" }],
        ["show", { client: "claude-code", session_id: SESSION, action: "get", origin: "user_prompt_expansion" }],
        ["block rm -rf", { client: "claude-code", session_id: SESSION, action: "set", instructions: "block rm -rf", origin: "user_prompt_expansion" }],
        ["+ line1\nline2", { client: "claude-code", session_id: SESSION, action: "add", instructions: "line1\nline2", origin: "user_prompt_expansion" }],
        ["add extra check", { client: "claude-code", session_id: SESSION, action: "add", instructions: "extra check", origin: "user_prompt_expansion" }],
        ["clear", { client: "claude-code", session_id: SESSION, action: "clear", origin: "user_prompt_expansion" }],
      ]) {
        const res = await run("prompt-expansion.mjs", { ...base, command_args: args, prompt: `/modelwarden-cc:append-extra-judge-instructions ${args}` }, env);
        const answer = JSON.parse(res.stdout.trim());
        assert.equal(answer.decision, "block", args);
        assert.equal(answer.reason, "Judge instructions updated.", args);
        assert.equal(server.requests.at(-1).url, "/v1/hooks/session-judge-instructions");
        assert.deepEqual(JSON.parse(server.requests.at(-1).body), expected, args);
      }

      const beforeNoOp = server.requests.length;
      for (const args of ["+", "add"]) {
        const res = await run("prompt-expansion.mjs", { ...base, command_args: args, prompt: `/modelwarden-cc:append-extra-judge-instructions ${args}` }, env);
        const answer = JSON.parse(res.stdout.trim());
        assert.equal(answer.decision, "block", args);
        assert.match(answer.reason, /usage: \/modelwarden-cc:append-extra-judge-instructions/i, args);
      }
      const mcp = await run("prompt-expansion.mjs", { ...base, expansion_type: "mcp_prompt", command_args: "clear" }, env);
      assert.equal(JSON.parse(mcp.stdout.trim()).decision, "block");
      assert.match(JSON.parse(mcp.stdout.trim()).reason, /only a typed slash command/i);
      assert.equal(server.requests.length, beforeNoOp);

      statusCode = 401;
      bodyObj = { error: "unauthorized" };
      const unauth = await run("prompt-expansion.mjs", { ...base, command_args: "show" }, env);
      const unauthAns = JSON.parse(unauth.stdout.trim());
      assert.equal(unauthAns.decision, "block");
      assert.match(unauthAns.reason, /HTTP 401/);
      assert.ok(!unauthAns.reason.includes(SECRET));
    } finally {
      await server.close();
    }

    const down = await run("prompt-expansion.mjs", { ...base, command_args: "show" }, env);
    const downAns = JSON.parse(down.stdout.trim());
    assert.equal(downAns.decision, "block");
    assert.match(downAns.reason, /could not be reached/);
  });

  test("UserPromptSubmit sends live-prompt ping only when opted in and fails open", async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(204);
      res.end();
    });
    const baseEnv = {
      MODELWARDEN_DISCOVERY_FILE: path.join(HOME, "no-discovery.json"),
      MODELWARDEN_BASE_URL: server.url,
      MODELWARDEN_CLIENT_API_KEY: SECRET,
    };
    try {
      const event = {
        hook_event_name: "UserPromptSubmit",
        session_id: "sess-live-cc",
        prompt: "inspect the auth flow",
        cwd: "/work/cc",
      };
      // Default without opt-in flag or discovery live_prompt_ping -> no request.
      const r0 = await run("prompt-expansion.mjs", event, baseEnv);
      assert.equal(r0.stdout.trim(), "");
      assert.equal(server.requests.length, 0);

      // Opted in via MODELWARDEN_LIVE_PROMPT=1 -> posts to /v1/hooks/live-prompt.
      const envOn = { ...baseEnv, MODELWARDEN_LIVE_PROMPT: "1" };
      const r1 = await run("prompt-expansion.mjs", event, envOn);
      assert.equal(r1.stdout.trim(), "");
      assert.equal(server.requests.length, 1);
      assert.equal(server.requests[0].url, "/v1/hooks/live-prompt");
      assert.deepEqual(JSON.parse(server.requests[0].body), {
        client: "claude-code",
        session_id: "sess-live-cc",
        prompt: "inspect the auth flow",
        cwd: "/work/cc",
      });

      // MODELWARDEN_NO_CONTEXT=1 and subagent prompts skip silently.
      await run("prompt-expansion.mjs", event, { ...envOn, MODELWARDEN_NO_CONTEXT: "1" });
      await run("prompt-expansion.mjs", { ...event, agent_id: "sub-1" }, envOn);
      assert.equal(server.requests.length, 1);
    } finally {
      await server.close();
    }
    // Unreachable proxy still exits silently.
    const down = await run("prompt-expansion.mjs", {
      hook_event_name: "UserPromptSubmit",
      session_id: "sess-live-cc",
      prompt: "hello",
    }, { ...baseEnv, MODELWARDEN_BASE_URL: "http://127.0.0.1:9", MODELWARDEN_LIVE_PROMPT: "1" });
    assert.equal(down.stdout.trim(), "");
  });
});
