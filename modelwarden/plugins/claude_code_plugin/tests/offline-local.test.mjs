// Node tests for Offline while ModelWarden is unreachable (modelwarden-cc
// 0.3.23; design settled with review #8530/#8620/#8702 and Coordinator #8605).
//
// The legacy conditional writer/readers retain their opt-in, reachability,
// instance, duration and format rules. New typed commands use separate v2
// owner intent; tests distinguish that authority from old compatibility.
//
// Every input is inert: fake servers, a closed loopback port, a fake resolver,
// process-local DNS answers and a controlled pre-connect transport. No real
// proxy is contacted, and no hook here talks to 127.0.0.1:3758.

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { IS_WINDOWS, POSIX_ONLY, SYSTEM_ENV } from "./platform.mjs";

const PACKAGE = process.env.MODELWARDEN_TEST_PACKAGE_ROOT
  ? path.resolve(process.env.MODELWARDEN_TEST_PACKAGE_ROOT)
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HOOKS = path.join(PACKAGE, "modelwarden-cc", "hooks");
const COMMANDS = path.join(PACKAGE, "modelwarden-cc", "commands");
const {
  allowOfflineNote,
  effectiveOfflineMode,
  offlineInstanceAllows,
  offlineNoteFile,
  ownerModeRecordFile,
  readOfflinePolicy,
  prepareRequest,
  request: controlledRequest,
  resolveSettings,
  unreachableKind,
  writeOfflineNote,
} = await import(pathToFileURL(path.join(HOOKS, "common.mjs")).href);
const { typedExpansion } = await import(pathToFileURL(path.join(HOOKS, "prompt-expansion.mjs")).href);

const SECRET = "mw-offline-test-client-key";
const SESSION = "0f9a3c1e-7b2d-4e8f-a1c4-5d6e7f809a1b";
const HOME = mkdtempSync(path.join(tmpdir(), "mw-offline-home-"));
const DNS_STUB = path.join(HOME, "dns-fixture.cjs");
writeFileSync(DNS_STUB, `const dns=require('node:dns'),net=require('node:net');
dns.lookup=function(host,options,callback){if(typeof options==='function'){callback=options;options={}};const ip=String(host).replace(/^\\[(.*)\\]$/,'$1');process.nextTick(()=>{if(ip.startsWith('127.')||ip==='::1'){if(options?.all)callback(null,[{address:ip,family:net.isIP(ip)}]);else callback(null,ip,net.isIP(ip));return}callback(Object.assign(new Error('getaddrinfo ENOTFOUND fixture'),{code:'ENOTFOUND'}))})};require('node:module').syncBuiltinESMExports();`, { mode: 0o600 });

// These low-level network fixtures make an explicit address choice. The
// transport still receives the same opaque capability as production hooks.
function request(method, url, options) {
  const settings = resolveSettings({ HOME,
    MODELWARDEN_DISCOVERY_FILE: path.join(HOME, "missing-discovery.json"),
    MODELWARDEN_BASE_URL: url,
  });
  return controlledRequest(method, prepareRequest(settings, ""), options);
}
const INSTANCE = Object.freeze({ pid: 424242, started_at: "2026-11-03T03:00:00Z" });
// 64 lowercase hex: the policy only compares it; nothing is verified with it here.
const KEY = "ab".repeat(32);
const OTHER_KEY = "cd".repeat(32);
const NOTE_FIELDS = ["created_at", "expires_at", "harness", "instance", "kind", "mode", "policy_key", "session_id", "version"];

/** A loopback address nothing listens on: bound once, then closed. */
async function closedUrl() {
  const server = net.createServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  await new Promise((resolve) => server.close(resolve));
  return `http://127.0.0.1:${port}`;
}
const CLOSED = await closedUrl();
const DNS_FAILS = "http://nonexistent.example.test:1";

const nowSecs = () => Math.floor(Date.now() / 1000);

function policyDocument(overrides = {}) {
  return {
    version: 1,
    signed: true,
    public_key: KEY,
    max_duration_secs: 86_400,
    offline_when_unreachable: true,
    instance: { ...INSTANCE },
    ...overrides,
  };
}

function noteDocument(overrides = {}) {
  const created = nowSecs();
  return {
    version: 1,
    harness: "claude-code",
    session_id: SESSION,
    mode: "offline",
    created_at: created,
    expires_at: created + 1_800,
    policy_key: KEY,
    instance: { ...INSTANCE },
    kind: "refused",
    ...overrides,
  };
}

function writeFile(file, value, mode = 0o600) {
  writeFileSync(file, typeof value === "string" ? value : JSON.stringify(value));
  chmodSync(file, mode);
}

const policyFile = (dir) => path.join(dir, "session-mode-policy.json");
const clientFile = (dir) => path.join(dir, "client.json");
const localDir = (dir) => path.join(dir, "session-mode-local");
const digest = createHash("sha256").update(SESSION, "utf8").digest("hex").slice(0, 32);
const noteFile = (dir) => path.join(localDir(dir), `claude-code-${digest}.json`);

/**
 * The folder of client.json as the proxy lays it out: private, with the
 * policy and the private note folder. `client` writes client.json too.
 */
function stateDir({ policy = policyDocument(), local = true, client } = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), "mw-offline-state-"));
  chmodSync(dir, 0o700);
  if (policy !== null) writeFile(policyFile(dir), policy);
  if (local) {
    mkdirSync(localDir(dir));
    chmodSync(localDir(dir), 0o700);
  }
  if (client) writeClient(dir, client);
  return dir;
}

function writeClient(dir, { pid = INSTANCE.pid, started_at = INSTANCE.started_at, mode = 0o600 } = {}) {
  writeFile(
    clientFile(dir),
    { version: 1, base_url: CLOSED, pid, started_at, client_key: { kind: "none" } },
    mode,
  );
}

function plantNote(dir, overrides = {}, mode = 0o600) {
  const note = noteDocument(overrides);
  writeFile(noteFile(dir), note, mode);
  return note;
}

const readNote = (dir) => JSON.parse(readFileSync(noteFile(dir), "utf8"));

const envFor = (dir, baseUrl) => ({
  MODELWARDEN_DISCOVERY_FILE: clientFile(dir),
  MODELWARDEN_BASE_URL: baseUrl,
  MODELWARDEN_CLIENT_API_KEY: SECRET,
  HOME,
});

function run(script, input, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--require", DNS_STUB, path.join(HOOKS, script)], {
      env: { ...SYSTEM_ENV, PATH: process.env.PATH, HOME, ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (data) => (stdout += data));
    child.stderr.on("data", (data) => (stderr += data));
    child.on("close", (code) => resolve({ code, stdout, stderr }));
    // A hook that exits before reading its input closes the pipe first; the
    // assertions on its output decide, not the EPIPE.
    child.stdin.on("error", (error) => {
      if (error.code !== "EPIPE") reject(error);
    });
    child.stdin.end(JSON.stringify(input));
  });
}

function typedOffline(overrides = {}) {
  return {
    session_id: SESSION,
    hook_event_name: "UserPromptExpansion",
    expansion_type: "slash_command",
    command_name: "modelwarden-cc:offline",
    command_args: "30m",
    command_source: "plugin",
    prompt: "/modelwarden-cc:offline 30m",
    ...overrides,
  };
}

const TOOL_CALL = {
  session_id: SESSION,
  hook_event_name: "PreToolUse",
  tool_name: "Bash",
  tool_input: { command: "echo mw-offline-marker" },
  tool_use_id: "toolu_offline",
  cwd: "/work/project",
};

const goOffline = (dir, url, overrides) => run("prompt-expansion.mjs", typedOffline(overrides), envFor(dir, url));
// The old conditional writer remains a compatibility API. New typed commands
// use owner-v2 instead, so test this legacy contract directly, including its
// opt-in, private policy, old field set, caps and refusal behavior.
function legacyWrite(dir, durationSecs = 1800) {
  const env = envFor(dir, CLOSED);
  const policy = readOfflinePolicy(env);
  return policy ? writeOfflineNote("claude-code", SESSION, policy, { kind: "refused", durationSecs, env }) : { refused: true };
}
const toolCall = (dir, url, extra = {}) => run("pre-tool-use.mjs", TOOL_CALL, { ...envFor(dir, url), ...extra });

function blockReason(result) {
  const answer = JSON.parse(result.stdout.trim() || "{}");
  assert.equal(answer.decision, "block", result.stdout);
  return answer.reason;
}

function assertDenied(result, name) {
  assert.match(result.stdout, /"permissionDecision":"deny"/, `${name}: ${result.stdout} ${result.stderr}`);
  assert.doesNotMatch(result.stderr, /local Offline note is in force/, name);
}

function assertRanOffline(result, name) {
  assert.equal(result.stdout.trim(), "", `${name}: ${result.stdout} ${result.stderr}`);
  assert.match(result.stderr, /local Offline note is in force until \d{4}-\d\d-\d\dT/, name);
}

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
        close: () =>
          new Promise((done) => {
            server.closeAllConnections?.();
            server.close(() => done());
          }),
      });
    });
  });
}

/** Accepts connections and never answers; `close` drops them. */
function startSilentServer() {
  const sockets = new Set();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("error", () => {});
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({
        url: `http://127.0.0.1:${server.address().port}`,
        close: () =>
          new Promise((done) => {
            for (const socket of sockets) socket.destroy();
            server.close(() => done());
          }),
      });
    });
  });
}

/** Reads the request, then resets the connection. */
function startResettingServer() {
  return startServer((req) => req.socket.destroy());
}

async function failure(promise) {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  assert.fail("the request was expected to fail");
}

/** A pid that belonged to a process that has exited. */
function deadPid() {
  const child = spawnSync(process.execPath, ["-e", ""]);
  return child.pid;
}

// ---------------------------------------------------------------------------

describe("the unreachable classifier", () => {
  test("only a refused connection or a timeout before connecting counts", () => {
    assert.equal(unreachableKind(Object.assign(new Error("refused"), { code: "ECONNREFUSED" })), "refused");
    assert.equal(unreachableKind(Object.assign(new Error("slow"), { mwConnectTimeout: true })), "connect_timeout");
    const others = [
      ["reset after connect", Object.assign(new Error("reset"), { code: "ECONNRESET", mwConnected: true })],
      ["socket hang up", Object.assign(new Error("socket hang up"), { code: "ECONNRESET" })],
      ["timeout after connect", Object.assign(new Error("no answer"), { mwConnected: true })],
      ["DNS name not found", { code: "ENOTFOUND" }],
      ["DNS try again", { code: "EAI_AGAIN" }],
      ["kernel connect timeout", { code: "ETIMEDOUT" }],
      ["no route to host", { code: "EHOSTUNREACH" }],
      ["network unreachable", { code: "ENETUNREACH" }],
      ["a truthy flag that is not true", { mwConnectTimeout: "true" }],
      ["a plain error", new Error("boom")],
      ["a string", "ECONNREFUSED"],
      ["null", null],
      ["undefined", undefined],
    ];
    for (const [name, error] of others) assert.equal(unreachableKind(error), undefined, name);
  });

  test("a refused loopback port is refused", async () => {
    const error = await failure(request("POST", `${CLOSED}/v1/hooks/tool-call`, { body: {}, timeoutMs: 2_000 }));
    assert.equal(unreachableKind(error), "refused", String(error?.code));
  });

  test("a server that accepts and never answers is not unreachable", async () => {
    const server = await startSilentServer();
    try {
      const error = await failure(request("POST", `${server.url}/v1/hooks/tool-call`, { body: {}, timeoutMs: 300 }));
      assert.equal(error.mwConnected, true, "the socket connected");
      assert.notEqual(error.mwConnectTimeout, true);
      assert.equal(unreachableKind(error), undefined);
    } finally {
      await server.close();
    }
  });

  test("a reset after connecting is not unreachable", async () => {
    const server = await startResettingServer();
    try {
      const error = await failure(request("POST", `${server.url}/v1/hooks/tool-call`, { body: {}, timeoutMs: 2_000 }));
      assert.equal(unreachableKind(error), undefined, String(error?.code));
    } finally {
      await server.close();
    }
  });

  test("DNS failures are not unreachable, a lookup that never answers included", { timeout: 30_000 }, async () => {
    const notFound = (host, _options, callback) =>
      setImmediate(() => callback(Object.assign(new Error(`getaddrinfo ENOTFOUND ${host}`), { code: "ENOTFOUND" })));
    let error = await failure(request("GET", "http://offline-nx.example.test:9/", { timeoutMs: 300, lookup: notFound }));
    assert.equal(unreachableKind(error), undefined, "not found");
    const tryAgain = (_host, _options, callback) =>
      setImmediate(() => callback(Object.assign(new Error("fixture DNS retry"), { code: "EAI_AGAIN" })));
    error = await failure(request("GET", `${DNS_FAILS}/`, { timeoutMs: 2_000, lookup: tryAgain }));
    assert.equal(unreachableKind(error), undefined, `synthetic resolver: ${error?.code}`);
    // A lookup that never answers: the timeout fires before any address is
    // known, which is a DNS failure. The interval holds the event loop open
    // the way a pending getaddrinfo would.
    const hold = setInterval(() => {}, 1_000);
    try {
      error = await failure(request("GET", "http://offline-dns-hang.example.test:9/", { timeoutMs: 300, lookup: () => {} }));
    } finally {
      clearInterval(hold);
    }
    assert.notEqual(error.mwConnected, true);
    assert.equal(unreachableKind(error), undefined, "hung lookup");
  });

  test("a controlled pre-connect timeout at a known address is connect_timeout", { timeout: 30_000 }, async () => {
    // Keep the actual request/classification code, but supply its pre-connect
    // socket events locally. No physical route to TEST-NET is attempted.
    const original = http.request;
    http.request = (target, options) => {
      const req = new EventEmitter();
      let timer;
      req.setTimeout = (ms, callback) => { timer = setTimeout(callback, ms); return req; };
      req.destroy = (error) => { clearTimeout(timer); queueMicrotask(() => req.emit("error", error)); return req; };
      req.end = () => {
        queueMicrotask(() => {
          const socket = new EventEmitter();
          socket.connecting = true;
          req.emit("socket", socket);
          options.lookup?.(target.hostname, { all: true }, (error) => socket.emit("lookup", error));
        });
        return req;
      };
      return req;
    };
    const resolved = (_host, options, callback) =>
      setImmediate(() =>
        options?.all ? callback(null, [{ address: "192.0.2.1", family: 4 }]) : callback(null, "192.0.2.1", 4),
      );
    try {
      for (const [name, url, lookup] of [
        ["IP literal", "http://192.0.2.1:9/", undefined],
        ["resolved name", "http://offline-testnet.example.test:9/", resolved],
      ]) {
        const error = await failure(request("GET", url, { timeoutMs: 30, lookup }));
        assert.notEqual(error.mwConnected, true, name);
        assert.equal(unreachableKind(error), "connect_timeout", `${name}: ${error?.code} ${error?.message}`);
      }
    } finally { http.request = original; }
  });
});

describe("native Windows stays closed", () => {
  // A relative discovery path resolves the same way under both path flavours,
  // so the win32 calls below reach real files: only the platform guards keep
  // them closed. readOwnedFile has no owner or mode checks on win32.
  test("no policy, no instance match, no note written or honoured on win32", () => {
    const dir = stateDir();
    const previous = process.cwd();
    process.chdir(dir);
    try {
      // Wave 4/5 R8-1 (commit b2c3cf99/b80c76642) rejects relative MODELWARDEN_DISCOVERY_FILE
      // paths on POSIX; use an absolute path so the POSIX control passes while win32 stays closed.
      const env = { MODELWARDEN_DISCOVERY_FILE: path.join(dir, "client.json"), HOME };
      if (!IS_WINDOWS) {
        assert.ok(readOfflinePolicy(env), "the same files pass on this platform");
        assert.equal(offlineInstanceAllows(policyDocument(), env), true, "the same files pass on this platform");
      }
      assert.equal(readOfflinePolicy(env, { platform: "win32" }), undefined, "readOfflinePolicy");
      assert.equal(offlineInstanceAllows(policyDocument(), env, { platform: "win32" }), false, "offlineInstanceAllows");
      const before = readdirSync(".").sort();
      assert.deepEqual(
        writeOfflineNote("claude-code", SESSION, policyDocument(), {
          kind: "refused",
          durationSecs: 600,
          env,
          platform: "win32",
        }),
        { refused: true },
        "writeOfflineNote",
      );
      assert.deepEqual(readdirSync(".").sort(), before, "nothing was written");
      assert.equal(allowOfflineNote("claude-code", SESSION, env, { platform: "win32" }), undefined, "allowOfflineNote");
    } finally {
      process.chdir(previous);
    }
  });
});

describe("legacy notes and the separate owner-command authority", { skip: POSIX_ONLY }, () => {
  test("the legacy writer retains its private format and conditional tool-call behavior", async () => {
    const dir = stateDir();
    const before = nowSecs();
    const result = legacyWrite(dir);
    const after = nowSecs();
    assert.equal(result.written, true);
    assert.equal(offlineNoteFile("claude-code", SESSION, envFor(dir, CLOSED)), noteFile(dir));
    const stat = lstatSync(noteFile(dir));
    assert.ok(stat.isFile());
    assert.equal(stat.mode & 0o777, 0o600);
    const note = readNote(dir);
    assert.deepEqual(Object.keys(note).sort(), NOTE_FIELDS);
    assert.equal(note.version, 1);
    assert.equal(note.harness, "claude-code");
    assert.equal(note.session_id, SESSION);
    assert.equal(note.mode, "offline");
    assert.equal(note.kind, "refused");
    assert.equal(note.policy_key, KEY);
    assert.deepEqual(note.instance, { ...INSTANCE });
    assert.ok(note.created_at >= before && note.created_at <= after);
    assert.equal(note.expires_at - note.created_at, 1_800);

    assertRanOffline(await toolCall(dir, CLOSED), "the proxy is still down");

    // The compatibility writer never renews an existing accepted note.
    assert.equal(legacyWrite(dir).already, true);
    assert.equal(readNote(dir).created_at, note.created_at);
  });

  test("the policy must opt in, be signed, version 1 and well-formed", async () => {
    const withoutOptIn = policyDocument();
    delete withoutOptIn.offline_when_unreachable;
    const cases = [
      ["opt-in false", policyDocument({ offline_when_unreachable: false })],
      ["opt-in missing", withoutOptIn],
      ["opt-in truthy, not true", policyDocument({ offline_when_unreachable: 1 })],
      ["unsigned", policyDocument({ signed: false })],
      ["version 2", policyDocument({ version: 2 })],
      ["version as a string", policyDocument({ version: "1" })],
      ["key in capitals", policyDocument({ public_key: KEY.toUpperCase() })],
      ["short key", policyDocument({ public_key: "ab" })],
      ["no maximum", policyDocument({ max_duration_secs: 0 })],
      ["fractional maximum", policyDocument({ max_duration_secs: 1.5 })],
      ["pid as a string", policyDocument({ instance: { pid: "424242", started_at: INSTANCE.started_at } })],
      ["no start time", policyDocument({ instance: { pid: INSTANCE.pid } })],
      ["no instance", policyDocument({ instance: null })],
      ["not JSON", "{"],
      ["no policy file", null],
    ];
    for (const [name, policy] of cases) {
      const dir = stateDir({ policy });
      assert.deepEqual(legacyWrite(dir), { refused: true }, name);
      assert.equal(existsSync(noteFile(dir)), false, `${name}: no note`);
      assertDenied(await toolCall(dir, CLOSED), name);
    }
  });

  test("the policy must be private and the user's own", async () => {
    for (const mode of [0o644, 0o640, 0o604]) {
      const dir = stateDir();
      chmodSync(policyFile(dir), mode);
      assert.deepEqual(legacyWrite(dir), { refused: true }, mode.toString(8));
      assert.equal(existsSync(noteFile(dir)), false, `mode ${mode.toString(8)}: no note`);
    }
    // Another owner: readOwnedFile compares the file's uid with this process's.
    const dir = stateDir();
    const env = envFor(dir, CLOSED);
    assert.ok(readOfflinePolicy(env), "the fixture passes as this user");
    const getuid = process.getuid;
    process.getuid = () => getuid.call(process) + 1;
    try {
      assert.equal(readOfflinePolicy(env), undefined, "owned by another user");
    } finally {
      process.getuid = getuid;
    }
  });

  test("only the user's typed command writes a note", async () => {
    const dir = stateDir();
    for (const expansion of ["mcp_prompt", "skill", "", "SLASH_COMMAND", undefined]) {
      const input = typedOffline({ expansion_type: expansion });
      if (expansion === undefined) delete input.expansion_type;
      const result = await run("prompt-expansion.mjs", input, envFor(dir, CLOSED));
      assert.match(blockReason(result), /only a typed slash command/, String(expansion));
      assert.equal(existsSync(noteFile(dir)), false, `${expansion}: no note`);
      assert.equal(existsSync(ownerModeRecordFile("claude-code", SESSION, envFor(dir, CLOSED))), false, `${expansion}: no v2 state`);
    }
    // Another mode command typed while the proxy is down writes nothing either.
    const audit = await goOffline(dir, CLOSED, { command_name: "modelwarden-cc:audit", prompt: "/modelwarden-cc:audit 30m" });
    assert.match(blockReason(audit), /could not be reached/);
    assert.equal(existsSync(noteFile(dir)), false, "audit: no note");
    assert.equal(typedExpansion({ expansion_type: "slash_command" }), true);
    assert.equal(typedExpansion({ expansion_type: "mcp_prompt" }), false);
    assert.equal(typedExpansion({}), false);
    // The same input, typed, does write: the refusals above are the gate's.
    assert.match(blockReason(await goOffline(dir, CLOSED)), /Local Offline is on/);
    assert.equal(existsSync(noteFile(dir)), false, "the new command does not forge a legacy conditional note");
    assert.equal(effectiveOfflineMode("claude-code", SESSION, envFor(dir, CLOSED)).mode, "offline");
  });

  test("the command file keeps the model from invoking it", () => {
    const text = readFileSync(path.join(COMMANDS, "offline.md"), "utf8");
    const match = /^---\r?\n([\s\S]*?)\r?\n---\r?\n/.exec(text);
    assert.ok(match, "offline.md has frontmatter");
    assert.ok(
      match[1].split(/\r?\n/).some((line) => line.trim() === "disable-model-invocation: true"),
      match[1],
    );
  });

  test("HTTP, DNS and reset recording failures keep new local intent without a legacy note", async () => {
    for (const status of [401, 500]) {
      const server = await startServer((_req, res) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: `mw-offline-test ${status}` }));
      });
      try {
        const dir = stateDir();
        const reason = blockReason(await goOffline(dir, server.url));
        assert.match(reason, /Local Offline is on/, String(status));
        assert.equal(existsSync(noteFile(dir)), false, `HTTP ${status}: no note`);
        assert.equal(effectiveOfflineMode("claude-code", SESSION, envFor(dir, server.url)).mode, "offline");
        assert.equal(server.requests.length, 1, "one recording attempt");
      } finally {
        await server.close();
      }
    }
    const resetting = await startResettingServer();
    try {
      const dir = stateDir();
      assert.match(blockReason(await goOffline(dir, resetting.url)), /Local Offline is on/);
      assert.equal(existsSync(noteFile(dir)), false, "reset: no note");
    } finally {
      await resetting.close();
    }
    const dir = stateDir();
    assert.match(blockReason(await goOffline(dir, DNS_FAILS)), /Local Offline is on/);
    assert.equal(existsSync(noteFile(dir)), false, "DNS: no note");
  });

  test("the legacy writer still requires an existing private real note directory", () => {
    let dir = stateDir({ local: false });
    assert.deepEqual(legacyWrite(dir), { refused: true }, "missing");
    assert.equal(existsSync(localDir(dir)), false, "the folder is never created");

    dir = stateDir();
    chmodSync(localDir(dir), 0o755);
    assert.deepEqual(legacyWrite(dir), { refused: true }, "0755");
    assert.equal(existsSync(noteFile(dir)), false, "0755: no note");

    dir = stateDir({ local: false });
    const target = mkdtempSync(path.join(tmpdir(), "mw-offline-target-"));
    chmodSync(target, 0o700);
    symlinkSync(target, localDir(dir));
    assert.deepEqual(legacyWrite(dir), { refused: true }, "symlink");
    assert.deepEqual(readdirSync(target), [], "nothing written through the link");
  });

  test("legacy durations retain their policy and 24-hour cap", () => {
    let dir = stateDir({ policy: policyDocument({ max_duration_secs: 600 }) });
    assert.equal(legacyWrite(dir, 8 * 3600).written, true);
    let note = readNote(dir);
    assert.equal(note.expires_at - note.created_at, 600, "the policy's maximum");

    dir = stateDir({ policy: policyDocument({ max_duration_secs: 172_800 }) });
    assert.equal(legacyWrite(dir, 24 * 3600).written, true);
    note = readNote(dir);
    assert.equal(note.expires_at - note.created_at, 86_400, "never more than 24 hours");
  });

  test("the legacy writer replaces a stale file once and refuses a symlink", () => {
    let dir = stateDir();
    plantNote(dir, { session_id: "another-session" });
    assert.equal(legacyWrite(dir).written, true);
    assert.equal(readNote(dir).session_id, SESSION);

    dir = stateDir();
    const elsewhere = path.join(mkdtempSync(path.join(tmpdir(), "mw-offline-elsewhere-")), "note.json");
    writeFile(elsewhere, noteDocument({ session_id: "another-session" }));
    symlinkSync(elsewhere, noteFile(dir));
    assert.deepEqual(legacyWrite(dir), { refused: true });
    assert.ok(lstatSync(noteFile(dir)).isSymbolicLink(), "the link is left alone");
    assert.equal(JSON.parse(readFileSync(elsewhere, "utf8")).session_id, "another-session", "its target is untouched");
  });

  test("the duration must be a positive whole number of seconds", () => {
    for (const durationSecs of [1.5, 0, -60, "60", undefined, Number.NaN, Number.POSITIVE_INFINITY]) {
      const dir = stateDir();
      const result = writeOfflineNote("claude-code", SESSION, policyDocument(), {
        kind: "refused",
        durationSecs,
        env: envFor(dir, CLOSED),
      });
      assert.deepEqual(result, { refused: true }, String(durationSecs));
      assert.equal(existsSync(noteFile(dir)), false, `${durationSecs}: no note`);
    }
    const dir = stateDir();
    const written = writeOfflineNote("claude-code", SESSION, policyDocument(), {
      kind: "refused",
      durationSecs: 60,
      env: envFor(dir, CLOSED),
    });
    assert.equal(written.written, true, "60 s is written");
  });
});

describe("the note is honoured only while the proxy is unreachable", { skip: POSIX_ONLY }, () => {
  test("graceful stop: no client.json, a valid note, the call runs with a stderr line", async () => {
    const dir = stateDir();
    plantNote(dir);
    assertRanOffline(await toolCall(dir, CLOSED), "graceful stop");
  });

  test("crash: client.json names this instance, its process is gone", async () => {
    const pid = deadPid();
    const instance = { pid, started_at: INSTANCE.started_at };
    const dir = stateDir({ policy: policyDocument({ instance }), client: instance });
    plantNote(dir, { instance });
    assertRanOffline(await toolCall(dir, CLOSED), "crash");
  });

  test("the same pid and start time with a live pid counts; another start time does not", async () => {
    const instance = { pid: process.pid, started_at: INSTANCE.started_at };
    let dir = stateDir({ policy: policyDocument({ instance }), client: instance });
    plantNote(dir, { instance });
    assertRanOffline(await toolCall(dir, CLOSED), "pid alive, port refused");

    dir = stateDir({
      policy: policyDocument({ instance }),
      client: { pid: process.pid, started_at: "2026-11-03T04:00:00Z" },
    });
    plantNote(dir, { instance });
    assertDenied(await toolCall(dir, CLOSED), "same pid, another start time");
  });

  test("a client.json naming another instance closes it", async () => {
    const cases = [
      ["another pid", { pid: INSTANCE.pid + 1 }],
      ["another start time", { started_at: "2026-11-03T04:00:00Z" }],
      ["pid as a string", { pid: String(INSTANCE.pid) }],
    ];
    for (const [name, client] of cases) {
      const dir = stateDir({ client });
      plantNote(dir);
      assertDenied(await toolCall(dir, CLOSED), name);
    }
  });

  test("a client.json that cannot be read safely closes it", async () => {
    let dir = stateDir();
    writeFile(clientFile(dir), "{");
    plantNote(dir);
    assertDenied(await toolCall(dir, CLOSED), "malformed");

    dir = stateDir({ client: {} });
    chmodSync(clientFile(dir), 0o644);
    plantNote(dir);
    assertDenied(await toolCall(dir, CLOSED), "readable by others");

    dir = stateDir();
    const copy = path.join(mkdtempSync(path.join(tmpdir(), "mw-offline-client-")), "client.json");
    writeFile(copy, { version: 1, base_url: CLOSED, ...INSTANCE, client_key: { kind: "none" } });
    symlinkSync(copy, clientFile(dir));
    plantNote(dir);
    assertDenied(await toolCall(dir, CLOSED), "a symlink to a matching file");

    dir = stateDir();
    mkdirSync(clientFile(dir));
    plantNote(dir);
    assertDenied(await toolCall(dir, CLOSED), "a directory");

    // Unreadable: only an absent file (ENOENT) leaves the decision to the policy.
    if (process.getuid?.() !== 0) {
      dir = stateDir({ client: {} });
      chmodSync(clientFile(dir), 0o000);
      plantNote(dir);
      assertDenied(await toolCall(dir, CLOSED), "unreadable");
    }
  });

  test("a new proxy instance voids the note (restart race)", async () => {
    const restarted = { pid: INSTANCE.pid, started_at: "2026-11-03T04:00:00Z" };
    let dir = stateDir({ policy: policyDocument({ instance: restarted }) });
    plantNote(dir);
    assertDenied(await toolCall(dir, CLOSED), "republished, no client.json");

    dir = stateDir({ policy: policyDocument({ instance: restarted }), client: restarted });
    plantNote(dir);
    assertDenied(await toolCall(dir, CLOSED), "republished, client.json of the new instance");
  });

  test("a new policy key voids the note", async () => {
    const dir = stateDir({ policy: policyDocument({ public_key: OTHER_KEY }) });
    plantNote(dir);
    assertDenied(await toolCall(dir, CLOSED), "key changed");
  });

  test("expired, over-long and future notes are refused", async () => {
    const now = nowSecs();
    const cases = [
      ["expired", policyDocument(), { created_at: now - 3_600, expires_at: now - 1 }],
      ["longer than the policy allows", policyDocument({ max_duration_secs: 600 }), { expires_at: now + 1_800 }],
      [
        "longer than 24 hours",
        policyDocument({ max_duration_secs: 172_800 }),
        { created_at: now - 10, expires_at: now - 10 + 90_000 },
      ],
      ["created in the future", policyDocument(), { created_at: now + 120, expires_at: now + 1_800 }],
      ["ends when it starts", policyDocument(), { created_at: now, expires_at: now }],
    ];
    for (const [name, policy, overrides] of cases) {
      const dir = stateDir({ policy });
      plantNote(dir, overrides);
      assertDenied(await toolCall(dir, CLOSED), name);
    }
  });

  test("the note must be a private regular file with exactly the note's fields", async () => {
    const cases = [
      ["readable by others", {}, 0o644],
      ["read-only", {}, 0o400],
      ["an extra field", { extra: 1 }],
      ["an unknown kind", { kind: "dns" }],
      ["another session inside", { session_id: "another-session" }],
      ["another harness", { harness: "codex" }],
      ["another mode", { mode: "audit" }],
      ["version 2", { version: 2 }],
      ["an extra instance field", { instance: { ...INSTANCE, host: "x" } }],
    ];
    for (const [name, overrides, mode] of cases) {
      const dir = stateDir();
      plantNote(dir, overrides, mode);
      assertDenied(await toolCall(dir, CLOSED), name);
    }
    let dir = stateDir();
    const note = noteDocument();
    delete note.kind;
    writeFile(noteFile(dir), note);
    assertDenied(await toolCall(dir, CLOSED), "a missing field");

    dir = stateDir();
    writeFile(noteFile(dir), JSON.stringify(noteDocument()) + " ".repeat(5_000));
    assertDenied(await toolCall(dir, CLOSED), "larger than 4 KiB");

    dir = stateDir();
    const elsewhere = path.join(mkdtempSync(path.join(tmpdir(), "mw-offline-elsewhere-")), "note.json");
    writeFile(elsewhere, noteDocument());
    symlinkSync(elsewhere, noteFile(dir));
    assertDenied(await toolCall(dir, CLOSED), "a symlink to a valid note");
  });

  test("turning the policy off voids every note", async () => {
    let dir = stateDir();
    plantNote(dir);
    writeFile(policyFile(dir), policyDocument({ offline_when_unreachable: false }));
    assertDenied(await toolCall(dir, CLOSED), "opt-in withdrawn");

    dir = stateDir();
    plantNote(dir);
    rmSync(policyFile(dir));
    assertDenied(await toolCall(dir, CLOSED), "policy removed");
  });

  test("only an unreachable proxy consults the note", async () => {
    let dir = stateDir();
    plantNote(dir);
    assertDenied(await toolCall(dir, DNS_FAILS), "DNS error");
    assert.ok(existsSync(noteFile(dir)), "no answer: the note stays");

    const resetting = await startResettingServer();
    try {
      dir = stateDir();
      plantNote(dir);
      assertDenied(await toolCall(dir, resetting.url), "reset after connect");
      assert.ok(existsSync(noteFile(dir)), "no answer: the note stays");
    } finally {
      await resetting.close();
    }

    // fail_open is applied first; the note is not what lets the call through.
    dir = stateDir();
    plantNote(dir);
    const open = await toolCall(dir, CLOSED, { CLAUDE_PLUGIN_OPTION_FAIL_OPEN: "1" });
    assert.equal(open.stdout.trim(), "");
    assert.match(open.stderr, /fail_open is set/);
    assert.doesNotMatch(open.stderr, /local Offline note is in force/);
  });
});

describe("every answered reply ends the note", { skip: POSIX_ONLY }, () => {
  function proxy({ verdict = { decision: "none" }, toolStatus = 200, reportStatus = 200 } = {}) {
    return startServer((req, res) => {
      const report = req.url === "/v1/hooks/session-mode/local-report";
      res.writeHead(report ? reportStatus : toolStatus, { "content-type": "application/json" });
      res.end(JSON.stringify(report ? { ok: true } : verdict));
    });
  }

  test("an answer removes the note and reports it once; every answer does", async () => {
    const server = await proxy();
    try {
      const dir = stateDir();
      let note = plantNote(dir, { kind: "connect_timeout" });
      const before = nowSecs();
      let result = await toolCall(dir, server.url);
      assert.equal(result.stdout.trim(), "", "checked normally: decision none");
      assert.equal(existsSync(noteFile(dir)), false, "the note is gone");
      assert.deepEqual(
        server.requests.map((entry) => entry.url),
        ["/v1/hooks/tool-call", "/v1/hooks/session-mode/local-report"],
      );
      const report = server.requests[1];
      assert.equal(report.headers.authorization, `Bearer ${SECRET}`);
      const body = JSON.parse(report.body);
      assert.deepEqual(Object.keys(body).sort(), ["client", "created_at", "ended_at", "expires_at", "kind", "origin", "session_id"]);
      assert.equal(body.client, "claude-code");
      assert.equal(body.session_id, SESSION);
      assert.equal(body.origin, "unsigned_local");
      assert.equal(body.created_at, note.created_at);
      assert.equal(body.expires_at, note.expires_at);
      assert.equal(body.kind, "connect_timeout");
      assert.ok(body.ended_at >= before && body.ended_at <= nowSecs() + 1);

      // A note that turns up between two answered calls is removed by the second.
      note = plantNote(dir);
      result = await toolCall(dir, server.url);
      assert.equal(result.stdout.trim(), "");
      assert.equal(existsSync(noteFile(dir)), false, "removed again");
      assert.equal(server.requests.length, 4, "one more report");
      assert.equal(JSON.parse(server.requests[3].body).created_at, note.created_at);

      // No note, no report.
      await toolCall(dir, server.url);
      assert.equal(server.requests.length, 5);
    } finally {
      await server.close();
    }
  });

  test("an error status is an answer too: the note goes and the call is denied", async () => {
    const server = await proxy({ toolStatus: 500, verdict: { error: "mw-offline-test" } });
    try {
      const dir = stateDir();
      plantNote(dir);
      assertDenied(await toolCall(dir, server.url), "HTTP 500");
      assert.equal(existsSync(noteFile(dir)), false);
      assert.equal(server.requests.at(-1).url, "/v1/hooks/session-mode/local-report");
    } finally {
      await server.close();
    }
  });

  test("an invalid file at the note path is removed without a report; a link is left alone", async () => {
    const server = await proxy();
    try {
      let dir = stateDir();
      plantNote(dir, {}, 0o644);
      await toolCall(dir, server.url);
      assert.equal(existsSync(noteFile(dir)), false, "the invalid note is removed");
      assert.deepEqual(server.requests.map((entry) => entry.url), ["/v1/hooks/tool-call"], "no report");

      dir = stateDir();
      const elsewhere = path.join(mkdtempSync(path.join(tmpdir(), "mw-offline-elsewhere-")), "note.json");
      writeFile(elsewhere, noteDocument());
      symlinkSync(elsewhere, noteFile(dir));
      await toolCall(dir, server.url);
      assert.ok(lstatSync(noteFile(dir)).isSymbolicLink(), "the link is left alone");
      assert.ok(existsSync(elsewhere), "its target is untouched");
      assert.equal(server.requests.length, 2, "no report");
    } finally {
      await server.close();
    }
  });

  test("a failed report never changes the verdict", async () => {
    const server = await proxy({ verdict: { decision: "deny", reason: "mw-offline-test deny" }, reportStatus: 500 });
    try {
      const dir = stateDir();
      plantNote(dir);
      const result = await toolCall(dir, server.url);
      assert.match(result.stdout, /"permissionDecision":"deny"/);
      assert.match(result.stdout, /mw-offline-test deny/);
      assert.equal(existsSync(noteFile(dir)), false);
    } finally {
      await server.close();
    }
  });
});
