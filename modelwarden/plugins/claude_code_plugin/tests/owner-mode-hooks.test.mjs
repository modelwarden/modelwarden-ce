// K-72 s1 process rows: private HOME/XDG, owned ephemeral servers, no real
// proxy/provider. The small transport counter below is only for this packet;
// legacy tests run normally. New fixture files are retained for inspection.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import http from "node:http";
import path from "node:path";
import { tmpdir } from "node:os";
import { test as nativeTest } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const PACKAGE = process.env.MODELWARDEN_TEST_PACKAGE_ROOT
  ? path.resolve(process.env.MODELWARDEN_TEST_PACKAGE_ROOT)
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HOOKS = path.join(PACKAGE, "modelwarden-cc/hooks");
const { effectiveOfflineMode, endOfflineNote, KEY_CACHE_FILE, offlineMode, offlineNoteFile, ownerModeRecordFile, setOwnerMode, writeOfflineNote } =
  await import(pathToFileURL(path.join(HOOKS, "common.mjs")));
const SESSION = "k72-process-fixture";
const test = (name, run) => nativeTest(name, {
  skip: process.platform === "win32" ? "POSIX local owner intent is deferred on Windows" : false,
}, run);

function fixture() {
  const root = mkdtempSync(path.join(tmpdir(), "mw-k72-hooks-"));
  const env = { PATH: process.env.PATH, HOME: root,
    MODELWARDEN_DISCOVERY_FILE: path.join(root, "ledger/client.json") };
  for (const name of ["CONFIG", "DATA", "STATE", "CACHE", "RUNTIME"]) {
    const folder = path.join(root, name.toLowerCase());
    mkdirSync(folder, { mode: 0o700 });
    env[name === "RUNTIME" ? "XDG_RUNTIME_DIR" : `XDG_${name}_HOME`] = folder;
  }
  env.CLAUDE_PLUGIN_DATA = env.XDG_DATA_HOME;
  const counter = path.join(root, "transport.cjs");
  const events = path.join(root, "transport.jsonl");
  // Count before the real transport; a regression cannot contact 3758. The
  // positive control below proves this shim sees real hook HTTP + connect.
  writeFileSync(counter, `const fs=require('node:fs'),http=require('node:http'),https=require('node:https'),net=require('node:net'),dns=require('node:dns');
const log=k=>fs.appendFileSync(${JSON.stringify(events)},JSON.stringify({kind:k})+'\\n');
for(const p of [http,https]){const request=p.request;p.request=function(...a){log('request');if(process.env.MW_K72_NO_NETWORK==='1')throw Error('private zero-send guard');return request.apply(this,a)}}
const connect=net.Socket.prototype.connect;net.Socket.prototype.connect=function(...a){log('connect');const x=Array.isArray(a[0])?a[0][0]:a[0];if(Number(x?.port??x)===3758)throw Error('owner port forbidden');return connect.apply(this,a)};
for(const name of ['lookup','resolve','resolve4','resolve6']){const call=dns[name];dns[name]=function(...a){log('dns');if(process.env.MW_K72_NO_NETWORK==='1')throw Error('private zero-DNS guard');return call.apply(this,a)}}
if(globalThis.fetch){const fetch=globalThis.fetch;globalThis.fetch=function(...a){log('fetch');if(process.env.MW_K72_NO_NETWORK==='1')throw Error('private zero-fetch guard');return fetch.apply(this,a)}}
require('node:module').syncBuiltinESMExports();log('loaded');`, { mode: 0o600 });
  return { root, env, counter, events };
}

function counts(f) {
  const rows = existsSync(f.events) ? readFileSync(f.events, "utf8").trim().split("\n").map(JSON.parse) : [];
  return Object.fromEntries(["loaded", "request", "connect", "dns", "fetch"].map((kind) => [kind, rows.filter((row) => row.kind === kind).length]));
}

function typed(mode = "offline", args = "24h", extra = {}) {
  return { hook_event_name: "UserPromptExpansion", expansion_type: "slash_command",
    command_name: `modelwarden-cc:${mode}`, command_source: "plugin", command_args: args,
    session_id: SESSION, ...extra };
}

function run(f, script, input, extra = {}, hooks = HOOKS) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--require", f.counter, path.join(hooks, script)], {
      env: { ...f.env, ...extra }, stdio: ["pipe", "pipe", "pipe"], timeout: 5000,
    });
    let stdout = "", stderr = "";
    child.stdout.on("data", (data) => { stdout += data; });
    child.stderr.on("data", (data) => { stderr += data; });
    child.on("error", reject);
    child.on("close", (code) => {
      try { assert.equal(code, 0, stderr); resolve({ stdout, stderr, output: JSON.parse(stdout || "{}") }); }
      catch (error) { reject(error); }
    });
    child.stdin.on("error", (error) => { if (error.code !== "EPIPE") reject(error); });
    child.stdin.end(JSON.stringify(input));
  });
}

async function server(t, handler) {
  const requests = [];
  const listener = http.createServer((request, response) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString() || "{}");
      requests.push({ path: request.url, body });
      handler?.(request, response, body);
    });
  });
  await new Promise((resolve) => listener.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => { listener.closeAllConnections(); listener.close(resolve); }));
  return { url: `http://127.0.0.1:${listener.address().port}`, requests };
}

function receipt(response, body) {
  const started = Math.floor(Date.now() / 1000);
  response.setHeader("content-type", "application/json");
  response.end(JSON.stringify(body.mode === "on" ? { ok: true, ended: true } : {
    ok: true, mode: "offline", started_at: started, expires_at: started + body.duration_secs, grant_id: "k72-proxy-receipt",
  }));
}

test("positive hook transport control records exactly one explicit POST and matching receipt", async (t) => {
  const f = fixture();
  const proxy = await server(t, (_request, response, body) => receipt(response, body));
  const result = await run(f, "prompt-expansion.mjs", typed(), { MODELWARDEN_BASE_URL: proxy.url });
  assert.equal(result.output.decision, "block");
  assert.match(result.output.reason, /proxy recorded/);
  assert.equal(proxy.requests.length, 1);
  assert.equal(proxy.requests[0].path, "/v1/hooks/session-mode");
  assert.equal(proxy.requests[0].body.duration_secs, 86400);
  assert.equal(counts(f).request, 1);
  assert.ok(counts(f).connect > 0);
  assert.equal(counts(f).loaded, 1);
  const record = JSON.parse(readFileSync(ownerModeRecordFile("claude-code", SESSION, f.env)));
  assert.equal(record.accepted_grants[0].grant_id, "k72-proxy-receipt");
});

test("no address never falls back, keyless or keyed, and local intent still commits", async () => {
  for (const key of [undefined, "k72-synthetic-client-key"]) {
    const f = fixture();
    const env = { MW_K72_NO_NETWORK: "1", ...(key ? { MODELWARDEN_CLIENT_API_KEY: key } : {}) };
    const result = await run(f, "prompt-expansion.mjs", typed(), env);
    assert.match(result.output.reason, /Local Offline is on/);
    assert.match(result.output.reason, /recording was not confirmed/);
    assert.equal(effectiveOfflineMode("claude-code", SESSION, f.env).mode, "offline");
    assert.deepEqual(counts(f), { loaded: 1, request: 0, connect: 0, dns: 0, fetch: 0 });
  }
});

test("rendered/packaged fallback is never a control target at any host or port", async (t) => {
  const proxy = await server(t, (_request, response, body) => receipt(response, body));
  for (const address of [proxy.url, "https://k72-fallback.example.test:8443"]) {
    const f = fixture();
    const rendered = path.join(f.root, "rendered");
    cpSync(PACKAGE, rendered, { recursive: true });
    const hooks = path.join(rendered, "modelwarden-cc/hooks");
    writeFileSync(path.join(hooks, "defaults.json"), JSON.stringify({ proxy_url: address }), { mode: 0o644 });
    await run(f, "prompt-expansion.mjs", typed(), { MW_K72_NO_NETWORK: "1" }, hooks);
    assert.equal(counts(f).request + counts(f).connect + counts(f).dns + counts(f).fetch, 0);
  }
  assert.equal(proxy.requests.length, 0);
});

test("the typed origin gate precedes all local mutation and reachable POSTs", async (t) => {
  const proxy = await server(t, (_request, response, body) => receipt(response, body));
  for (const expansion_type of [undefined, "mcp_prompt", "api", "rpc", "subagent", "workflow", "replay"]) {
    for (const mode of ["offline", "on", "audit", "heuristics-only"]) {
      const f = fixture();
      const result = await run(f, "prompt-expansion.mjs", typed(mode, mode === "on" ? "" : "2h", { expansion_type }), { MODELWARDEN_BASE_URL: proxy.url });
      assert.match(result.output.reason, /only a typed slash command/);
      assert.equal(existsSync(path.join(f.root, "ledger")), false);
      assert.equal(counts(f).request, 0);
    }
  }
  assert.equal(proxy.requests.length, 0);
});

test("bad/trailing/overflow arguments change nothing and never contact a proxy", async (t) => {
  const f = fixture();
  const proxy = await server(t, (_request, response, body) => receipt(response, body));
  for (const [mode, args] of [["offline", "0h"], ["offline", "30s"], ["offline", "1001y"], ["offline", "2h trailing"], ["offline", "999999999999999999h"], ["on", "2h"]]) {
    const result = await run(f, "prompt-expansion.mjs", typed(mode, args), { MODELWARDEN_BASE_URL: proxy.url });
    assert.match(result.output.reason, /Nothing changed/);
  }
  assert.equal(existsSync(path.join(f.root, "ledger")), false);
  assert.equal(proxy.requests.length, 0);
});

test("every check/health/outcome/permission hook skips before helper and HTTP; outcome and permission stay stdout-silent", async (t) => {
  const f = fixture();
  setOwnerMode("claude-code", SESSION, "offline", 86400, f.env);
  const marker = path.join(f.root, "helper-ran");
  const helper = `printf x >> '${marker}'; printf 'k72-helper-key\\n'`;
  const proxy = await server(t, (_request, response) => response.end(JSON.stringify({ decision: "deny" })));
  const base = { session_id: SESSION, tool_name: "Bash", tool_use_id: "k72-fixture-call", tool_input: { command: "echo inert" } };
  for (const [script, event] of [["pre-tool-use.mjs", "PreToolUse"], ["session-start.mjs", "SessionStart"]]) {
    const silent = await run(f, script, { ...base, hook_event_name: event }, {
      MODELWARDEN_BASE_URL: proxy.url, CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER: helper,
    });
    assert.equal(silent.stdout, "", `${script} (${event}) must stay silent by default while Offline`);
    const result = await run(f, script, { ...base, hook_event_name: event }, {
      MODELWARDEN_BASE_URL: proxy.url, CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER: helper,
      MODELWARDEN_DEBUG_HOOKS: "1",
    });
    assert.match(result.output.systemMessage, /not checked/);
    assert.match(result.output.systemMessage, /recorded writer claude-code/);
    assert.match(result.output.systemMessage, new RegExp(SESSION));
    assert.equal(result.output.hookSpecificOutput, undefined, "Offline never invents native Allow");
  }
  for (const [script, event] of [
    ["tool-outcome.mjs", "PostToolUse"], ["tool-outcome.mjs", "PostToolUseFailure"],
    ["tool-outcome.mjs", "PermissionDenied"], ["permission-request.mjs", "PermissionRequest"],
  ]) {
    const result = await run(f, script, { ...base, hook_event_name: event }, {
      MODELWARDEN_BASE_URL: proxy.url, CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER: helper,
    });
    assert.equal(result.stdout, "", `${script} (${event}) must not leak JSON onto stdout while Offline`);
  }
  assert.equal(proxy.requests.length, 0);
  assert.equal(existsSync(marker), false);
  assert.equal(counts(f).request + counts(f).connect + counts(f).dns + counts(f).fetch, 0);
});

test("a cold helper is not launched; a cached helper records once without refresh on 401", async (t) => {
  const f = fixture();
  const marker = path.join(f.root, "helper-ran");
  const helper = `printf x >> '${marker}'; printf 'k72-helper-key\\n'`;
  const proxy = await server(t, (_request, response) => { response.statusCode = 401; response.end("{}"); });
  const env = { MODELWARDEN_BASE_URL: proxy.url, CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER: helper };
  await run(f, "prompt-expansion.mjs", typed(), env);
  assert.equal(proxy.requests.length, 0);
  const cache = path.join(f.env.CLAUDE_PLUGIN_DATA, KEY_CACHE_FILE);
  writeFileSync(cache, JSON.stringify({ helper: createHash("sha256").update(helper).digest("hex"), token: "k72-cached-key", expires_at: Date.now() + 60000 }), { mode: 0o600 });
  const before = readFileSync(cache, "utf8");
  await run(f, "prompt-expansion.mjs", typed(), env);
  assert.equal(proxy.requests.length, 1);
  assert.equal(existsSync(marker), false);
  assert.equal(readFileSync(cache, "utf8"), before);
  assert.equal(effectiveOfflineMode("claude-code", SESSION, f.env).mode, "offline");
});

test("valid discovery records once; missing discovery credentials never become keyless POSTs", async (t) => {
  const proxy = await server(t, (_request, response, body) => receipt(response, body));
  for (const credential of [{ kind: "none" }, { kind: "file", path: "/no-such-k72-fixture-key" }, { kind: "unavailable" }]) {
    const f = fixture();
    mkdirSync(path.dirname(f.env.MODELWARDEN_DISCOVERY_FILE), { mode: 0o700 });
    if (credential.kind === "file") credential.path = path.join(f.root, "missing-fixture-key");
    writeFileSync(f.env.MODELWARDEN_DISCOVERY_FILE, JSON.stringify({ version: 1, pid: process.pid, base_url: proxy.url, client_key: credential }), { mode: 0o600 });
    const before = proxy.requests.length;
    await run(f, "prompt-expansion.mjs", typed());
    assert.equal(proxy.requests.length - before, credential.kind === "none" ? 1 : 0);
    assert.equal(effectiveOfflineMode("claude-code", SESSION, f.env).mode, "offline");
  }
});

test("recording HTTP/invalid/legacy-cap failures never shorten a 24-hour intent", async (t) => {
  for (const responseBody of [{ status: 500, body: "{}" }, { status: 200, body: "not JSON" },
    { status: 200, body: '{"ok":true}' }, { status: 422, body: '{"error":"maximum is 24 hours"}' }]) {
    const f = fixture();
    const proxy = await server(t, (_request, response) => { response.statusCode = responseBody.status; response.end(responseBody.body); });
    const result = await run(f, "prompt-expansion.mjs", typed(), { MODELWARDEN_BASE_URL: proxy.url });
    assert.match(result.output.reason, /recording was not confirmed/);
    const record = JSON.parse(readFileSync(ownerModeRecordFile("claude-code", SESSION, f.env)));
    assert.equal(record.expires_at - record.created_at, 86400);
    assert.equal(proxy.requests.length, 1);
  }
});

test("one-second best-effort budget leaves local intent active when the server never answers", async (t) => {
  const f = fixture();
  const proxy = await server(t, () => {});
  const started = performance.now();
  const result = await run(f, "prompt-expansion.mjs", typed(), { MODELWARDEN_BASE_URL: proxy.url });
  assert.ok(performance.now() - started < 1600);
  assert.match(result.output.reason, /recording was not confirmed/);
  assert.equal(proxy.requests.length, 1);
  assert.equal(effectiveOfflineMode("claude-code", SESSION, f.env).mode, "offline");
});

test("On while recording fails suppresses known and late old signed grants", async (t) => {
  const f = fixture();
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const key = publicKey.export({ format: "der", type: "spki" }).subarray(12).toString("hex");
  mkdirSync(path.dirname(f.env.MODELWARDEN_DISCOVERY_FILE), { mode: 0o700 });
  const directory = path.dirname(f.env.MODELWARDEN_DISCOVERY_FILE);
  writeFileSync(path.join(directory, "session-mode-policy.json"), JSON.stringify({ public_key: key }), { mode: 0o600 });
  const expires = Math.floor(Date.now() / 1000) + 3600;
  function ledger(id) {
    const message = `mw-session-mode-v1\nclaude-code\n${SESSION}\noffline\n${expires}\n${id}`;
    writeFileSync(path.join(directory, "session-modes.json"), JSON.stringify({ entries: [{ harness: "claude-code", session_id: SESSION,
      mode: "offline", expires_at: expires, grant_id: id, signature: sign(null, Buffer.from(message), privateKey).toString("hex") }] }), { mode: 0o600 });
  }
  ledger("known-old-grant");
  assert.ok(offlineMode("claude-code", SESSION, f.env));
  const on = await run(f, "prompt-expansion.mjs", typed("on", ""), { MW_K72_NO_NETWORK: "1" });
  assert.match(on.output.reason, /hook requests are enabled/);
  assert.match(on.output.reason, /recording was not confirmed/);
  assert.match(on.output.reason, /proxy Offline grant may still skip checks/);
  assert.match(on.output.reason, /retry \/modelwarden-cc:on/i);
  let record = JSON.parse(readFileSync(ownerModeRecordFile("claude-code", SESSION, f.env)));
  assert.equal(record.mode, "on");
  assert.equal(record.accepted_grants[0].grant_id, "known-old-grant");
  ledger("late-unknown-old-grant");
  assert.ok(offlineMode("claude-code", SESSION, f.env), "unchanged v1 verifier still accepts the legacy copy");
  assert.equal(effectiveOfflineMode("claude-code", SESSION, f.env), undefined, "local On suppresses it");
  const proxy = await server(t, (_request, response) => response.end(JSON.stringify({ decision: "deny", reason: "checked fixture" })));
  const checked = await run(f, "pre-tool-use.mjs", { session_id: SESSION, tool_name: "Bash", tool_input: { command: "echo inert" } }, { MODELWARDEN_BASE_URL: proxy.url });
  assert.equal(checked.output.hookSpecificOutput.permissionDecision, "deny");
  assert.equal(proxy.requests.length, 1);
});

test("failed Audit and Heuristics changes say local Offline is unchanged", async (t) => {
  const proxy = await server(t, (_request, response) => response.destroy());
  for (const command of ["audit", "heuristics-only"]) {
    const f = fixture();
    setOwnerMode("claude-code", SESSION, "offline", 600, f.env);
    const result = await run(f, "prompt-expansion.mjs", typed(command, "1h"), {
      MODELWARDEN_BASE_URL: proxy.url, MODELWARDEN_CLIENT_API_KEY: "k72-private-fixture-key",
    });
    assert.match(result.output.reason, /local Offline.*unchanged/i);
    assert.match(result.output.reason, /\/modelwarden-cc:on/);
    assert.ok(effectiveOfflineMode("claude-code", SESSION, f.env));
  }
  assert.equal(proxy.requests.length, 2);
});

test("an unconfirmed local save says state may already have changed", async () => {
  const f = fixture();
  const ledger = path.dirname(f.env.MODELWARDEN_DISCOVERY_FILE);
  mkdirSync(ledger, { mode: 0o700 });
  chmodSync(ledger, 0o777);
  const result = await run(f, "prompt-expansion.mjs", typed("offline", "1h"), { MW_K72_NO_NETWORK: "1" });
  assert.match(result.output.reason, /save could not be confirmed/i);
  assert.match(result.output.reason, /state may have changed/i);
  assert.match(result.output.reason, /proxy was not contacted/i);
});

test("an unchecked session can forge another session's unsigned record and its call shows claimed provenance", async (t) => {
  const f = fixture();
  const attacker = "k72-unchecked-source";
  const victim = "k72-forged-victim";
  setOwnerMode("claude-code", attacker, "offline", 3600, f.env);
  setOwnerMode("claude-code", victim, "on", undefined, f.env);
  const file = ownerModeRecordFile("claude-code", victim, f.env);
  // Raw same-user filesystem access represents an already unchecked process.
  // It is not a signed grant or a legitimate new native owner command.
  const forged = JSON.parse(readFileSync(file));
  forged.mode = "offline";
  forged.expires_at = forged.created_at + 3600;
  writeFileSync(file, JSON.stringify(forged));
  const proxy = await server(t, (_request, response) => response.end(JSON.stringify({ decision: "deny", reason: "checked control" })));
  const silentResult = await run(f, "pre-tool-use.mjs", { session_id: victim, tool_name: "Bash",
    tool_input: { command: "echo inert forgery demo" } }, { MODELWARDEN_BASE_URL: proxy.url });
  assert.equal(proxy.requests.length, 0);
  assert.equal(silentResult.stdout, "");
  const result = await run(f, "pre-tool-use.mjs", { session_id: victim, tool_name: "Bash",
    tool_input: { command: "echo inert forgery demo" } }, { MODELWARDEN_BASE_URL: proxy.url, MODELWARDEN_DEBUG_HOOKS: "1" });
  assert.equal(proxy.requests.length, 0);
  assert.match(result.output.systemMessage, /not checked/);
  assert.match(result.output.systemMessage, /unsigned/);
  assert.match(result.output.systemMessage, /recorded writer claude-code/);
  assert.match(result.output.systemMessage, new RegExp(victim));
  assert.equal(result.output.hookSpecificOutput, undefined);
});

test("a legacy cleanup/report cannot flush while new local Offline is active", async (t) => {
  const f = fixture();
  setOwnerMode("claude-code", SESSION, "offline", 3600, f.env);
  const written = writeOfflineNote("claude-code", SESSION, {
    public_key: "ab".repeat(32), max_duration_secs: 600,
    instance: { pid: 424242, started_at: "private-fixture" },
  }, { kind: "refused", durationSecs: 600, env: f.env });
  assert.equal(written.written, true, "positive control: compatibility note exists");
  const proxy = await server(t, (_request, response) => response.end("{}"));
  await endOfflineNote("claude-code", SESSION, {
    baseUrl: proxy.url, keySource: { kind: "none" },
  }, { env: f.env });
  assert.equal(proxy.requests.length, 0);
  assert.equal(existsSync(offlineNoteFile("claude-code", SESSION, f.env)), true);
});
