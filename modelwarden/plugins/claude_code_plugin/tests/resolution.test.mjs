// Node tests for settings resolution: proxy discovery, packaged defaults and
// the client key helper.
// Run: node --test plugins/claude_code_plugin/tests/*.test.mjs
//
// Hook processes run against in-process fake endpoints on loopback. Every
// hook process gets an explicit address or discovery file, so no test can
// reach a real proxy on this machine.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { IS_WINDOWS, POSIX_ONLY, SYSTEM_ENV } from "./platform.mjs";

const PACKAGE = process.env.MODELWARDEN_TEST_PACKAGE_ROOT
  ? path.resolve(process.env.MODELWARDEN_TEST_PACKAGE_ROOT)
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HOOKS = path.join(PACKAGE, "modelwarden-cc", "hooks");

const {
  DEFAULT_BASE_URL,
  DEFAULT_KEY_HELPER_TTL_SECONDS,
  KEY_CACHE_FILE,
  discoveryFilePath,
  dropHelperCache,
  obtainClientKey,
  packagedDefaultBaseUrl,
  readDiscovery,
  resolveSettings,
  runKeyHelper,
} = await import(pathToFileURL(path.join(HOOKS, "common.mjs")).href);


const DISCOVERY_KEY = "mw-discovery-key-never-printed";
const INLINE_KEY = "mw-inline-key-never-printed";
const HELPER_PREFIX = "mw-helper-token-never-printed";
const outputs = [];
const alive = () => true;
const dead = () => false;

const HOOK_INPUT = {
  session_id: "7c3f1b52-8d3e-4b6a-9f10-2a5b6c7d8e9f",
  hook_event_name: "PreToolUse",
  tool_name: "Bash",
  tool_input: { command: "echo hi" },
  tool_use_id: "toolu_resolution",
};

const scratchDirs = [];
function scratch(prefix) {
  const dir = mkdtempSync(path.join(tmpdir(), `mw-${prefix}-`));
  scratchDirs.push(dir);
  return dir;
}

function writePrivate(file, text) {
  writeFileSync(file, text, { mode: 0o600 });
  chmodSync(file, 0o600);
  return file;
}

function writeDiscovery(dir, document, mode = 0o600) {
  const file = path.join(dir, "client.json");
  writeFileSync(file, typeof document === "string" ? document : JSON.stringify(document));
  chmodSync(file, mode);
  return file;
}

function discoveryDoc(overrides = {}) {
  return {
    version: 1,
    base_url: "http://127.0.0.1:4555",
    pid: process.pid,
    started_at: "2026-09-30T20:00:00Z",
    config_path: "/home/user/.config/modelwarden/config.json",
    client_key: { kind: "none" },
    ...overrides,
  };
}

/** A packaged hooks directory without defaults.json. */
const NO_PACKAGED_DEFAULTS = scratch("no-defaults");

function startServer(handler) {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      requests.push({ url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString("utf8") });
      handler(req, res);
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({
        url: `http://127.0.0.1:${server.address().port}`,
        requests,
        close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(() => r()); }),
      });
    });
  });
}

function reply(res, status, value) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(value));
}

function runHook(script, env) {
  const home = scratch("hook-home");
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [path.join(HOOKS, script)], {
      env: {
        ...SYSTEM_ENV,
        PATH: process.env.PATH,
        HOME: home,
        MODELWARDEN_DISCOVERY_FILE: path.join(home, "no-discovery.json"),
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
    child.stdin.end(JSON.stringify(HOOK_INPUT));
  });
}

function decisionOf(stdout) {
  const lines = stdout.split("\n").filter((l) => l !== "");
  assert.equal(lines.length, 1, `expected one JSON line, got: ${stdout}`);
  return JSON.parse(lines[0]).hookSpecificOutput;
}

/** A helper script that prints a numbered token and counts its runs. */
function counterHelper(dir, { exit = 0, blankFirst = true } = {}) {
  const counter = path.join(dir, "runs");
  // runKeyHelper starts the helper through %ComSpec% on Windows, so it is a
  // batch file there.
  if (IS_WINDOWS) {
    const script = path.join(dir, "helper.cmd");
    writeFileSync(
      script,
      [
        "@echo off",
        "set n=0",
        `if exist "${counter}" set /p n=<"${counter}"`,
        "set /a n=n+1",
        `>"${counter}" echo %n%`,
        blankFirst ? "echo." : "",
        `echo ${HELPER_PREFIX}-%n%`,
        `exit /b ${exit}`,
        "",
      ].join("\r\n"),
    );
    // Unquoted: Node escapes quotes for cmd.exe in a way cmd does not parse.
    return {
      command: script,
      runs: () => (existsSync(counter) ? Number(readFileSync(counter, "utf8").trim()) : 0),
    };
  }
  const script = path.join(dir, "helper.sh");
  writeFileSync(
    script,
    [
      "#!/bin/sh",
      `n=$(cat "${counter}" 2>/dev/null || echo 0)`,
      "n=$((n+1))",
      `echo "$n" > "${counter}"`,
      blankFirst ? "echo" : "",
      `echo "${HELPER_PREFIX}-$n"`,
      `exit ${exit}`,
      "",
    ].join("\n"),
  );
  return {
    command: `/bin/sh ${script}`,
    runs: () => (existsSync(counter) ? Number(readFileSync(counter, "utf8").trim()) : 0),
  };
}

after(() => {
  for (const { stdout, stderr } of outputs) {
    for (const secret of [DISCOVERY_KEY, INLINE_KEY, HELPER_PREFIX]) {
      assert.ok(!stdout.includes(secret) && !stderr.includes(secret), `key leaked: ${secret}`);
    }
    assert.doesNotMatch(stdout, /"permissionDecision":"allow"/);
  }
  for (const dir of scratchDirs) rmSync(dir, { recursive: true, force: true });
});

describe("discovery file location", () => {
  test("follows the proxy's platform config directory", () => {
    assert.equal(discoveryFilePath({ HOME: "/home/u" }, "linux"), "/home/u/.config/modelwarden/client.json");
    assert.equal(
      discoveryFilePath({ HOME: "/home/u", XDG_CONFIG_HOME: "/xdg" }, "linux"),
      "/xdg/modelwarden/client.json",
    );
    assert.equal(
      discoveryFilePath({ HOME: "/home/u", XDG_CONFIG_HOME: "relative" }, "linux"),
      "/home/u/.config/modelwarden/client.json",
    );
    assert.equal(
      discoveryFilePath({ HOME: "/Users/u" }, "darwin"),
      "/Users/u/Library/Application Support/modelwarden/client.json",
    );
    assert.equal(
      discoveryFilePath({ APPDATA: "C:\\Users\\u\\AppData\\Roaming" }, "win32"),
      "C:\\Users\\u\\AppData\\Roaming\\modelwarden\\client.json",
    );
    assert.equal(discoveryFilePath({ MODELWARDEN_DISCOVERY_FILE: "/x/c.json", HOME: "/h" }, "linux"), "/x/c.json");
    assert.equal(discoveryFilePath({}, "linux"), "");
  });
});

describe("discovery file validation", () => {
  const read = (dir, document, mode, isAlive = alive) =>
    readDiscovery({ MODELWARDEN_DISCOVERY_FILE: writeDiscovery(dir, document, mode) }, { isAlive });

  test("a valid file with a running proxy is used", () => {
    const found = read(scratch("disc"), discoveryDoc({ base_url: "http://127.0.0.1:4555/v1/" }));
    assert.equal(found.baseUrl, "http://127.0.0.1:4555");
    assert.deepEqual(found.clientKey, { kind: "none" });
  });

  test("a missing file is silently absent", () => {
    assert.deepEqual(readDiscovery({ MODELWARDEN_DISCOVERY_FILE: "/nonexistent/mw/client.json" }), {});
  });

  const rejected = [
    ["a dead proxy pid", discoveryDoc(), 0o600, dead, /not running/],
    ["malformed JSON", "{not json", 0o600, alive, /not valid JSON/],
    ["an unknown version", discoveryDoc({ version: 2 }), 0o600, alive, /unsupported version/],
    ["a non-http base_url", discoveryDoc({ base_url: "file:///etc/passwd" }), 0o600, alive, /base_url/],
    ["a missing pid", discoveryDoc({ pid: undefined }), 0o600, alive, /pid/],
    ["a negative pid", discoveryDoc({ pid: -4 }), 0o600, alive, /pid/],
    ["a file others can write", discoveryDoc(), 0o666, alive, /writable by other users/],
  ];
  for (const [name, document, mode, isAlive, why] of rejected) {
    test(`${name} is ignored with a note`, { skip: mode !== 0o600 && POSIX_ONLY }, () => {
      const found = read(scratch("disc"), document, mode, isAlive);
      assert.equal(found.baseUrl, undefined);
      assert.match(found.note, why);
    });
  }

  test("an ignored discovery file falls back to the next address source", () => {
    const dir = scratch("disc");
    const settings = resolveSettings(
      { MODELWARDEN_DISCOVERY_FILE: writeDiscovery(dir, discoveryDoc()) },
      { isAlive: dead, hooksDir: NO_PACKAGED_DEFAULTS },
    );
    assert.equal(settings.baseUrl, DEFAULT_BASE_URL);
    assert.equal(settings.addressSource, "built-in default");
    assert.match(settings.notes[0], /not running/);
  });
});

describe("address resolution order", () => {
  const packaged = scratch("packaged");
  writeFileSync(path.join(packaged, "defaults.json"), JSON.stringify({ proxy_url: "http://10.1.2.3:4000" }), { mode: 0o644 });
  const discovery = writeDiscovery(scratch("disc"), discoveryDoc({ base_url: "http://127.0.0.1:4666" }));
  const full = {
    MODELWARDEN_BASE_URL: "http://127.0.0.1:4001",
    CLAUDE_PLUGIN_OPTION_PROXY_URL: "http://127.0.0.1:4002",
    MODELWARDEN_DISCOVERY_FILE: discovery,
  };
  const resolve = (env, hooksDir = packaged) => resolveSettings(env, { isAlive: alive, hooksDir });

  test("1. MODELWARDEN_BASE_URL", () => {
    const s = resolve(full);
    assert.deepEqual([s.baseUrl, s.addressSource], ["http://127.0.0.1:4001", "MODELWARDEN_BASE_URL"]);
  });
  test("2. plugin option proxy_url", () => {
    const s = resolve({ ...full, MODELWARDEN_BASE_URL: "" });
    assert.deepEqual([s.baseUrl, s.addressSource], ["http://127.0.0.1:4002", "plugin option proxy_url"]);
  });
  test("3. running proxy's discovery file", () => {
    const s = resolve({ MODELWARDEN_DISCOVERY_FILE: discovery });
    assert.deepEqual([s.baseUrl, s.addressSource], ["http://127.0.0.1:4666", "discovery file"]);
  });
  test("4. packaged defaults.json", () => {
    const s = resolve({ MODELWARDEN_DISCOVERY_FILE: "/nonexistent/client.json" });
    assert.deepEqual([s.baseUrl, s.addressSource], ["http://10.1.2.3:4000", "packaged default"]);
  });
  test("5. built-in default", () => {
    const s = resolve({ MODELWARDEN_DISCOVERY_FILE: "/nonexistent/client.json" }, NO_PACKAGED_DEFAULTS);
    assert.deepEqual([s.baseUrl, s.addressSource], [DEFAULT_BASE_URL, "built-in default"]);
  });
  test("the shipped defaults.json names the local proxy", () => {
    // Under Linux default umask 0002 a git checkout can leave defaults.json 0664,
    // which packagedDefaultBaseUrl rightly refuses (mode & 0o022); test the exact
    // shipped bytes at 0644 so the test is deterministic across any checkout umask.
    const copyDir = scratch("shipped-defaults");
    const copyFile = path.join(copyDir, "defaults.json");
    writeFileSync(copyFile, readFileSync(path.join(HOOKS, "defaults.json")));
    if (!IS_WINDOWS) chmodSync(copyFile, 0o644);
    assert.equal(packagedDefaultBaseUrl(copyDir), DEFAULT_BASE_URL);
  });
  test("a malformed defaults.json is ignored", () => {
    const dir = scratch("bad-defaults");
    writeFileSync(path.join(dir, "defaults.json"), "{\"proxy_url\": \"ftp://x\"}");
    assert.equal(packagedDefaultBaseUrl(dir), "");
  });
});

describe("key resolution order", () => {
  const dir = scratch("keys");
  const keyFile = writePrivate(path.join(dir, "client-key"), `${DISCOVERY_KEY}\n`);
  const discovery = writeDiscovery(
    scratch("disc"),
    discoveryDoc({ base_url: "http://127.0.0.1:4777", client_key: { kind: "file", path: keyFile } }),
  );
  const resolve = (env) => resolveSettings(env, { isAlive: alive, hooksDir: NO_PACKAGED_DEFAULTS });
  const full = {
    MODELWARDEN_CLIENT_API_KEY: "env-key",
    CLAUDE_PLUGIN_OPTION_CLIENT_API_KEY: "option-key",
    CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER: "/bin/echo helper",
    MODELWARDEN_DISCOVERY_FILE: discovery,
  };

  test("1. MODELWARDEN_CLIENT_API_KEY", async () => {
    assert.equal(await obtainClientKey(resolve(full)), "env-key");
  });
  test("2. plugin option client_api_key", async () => {
    assert.equal(await obtainClientKey(resolve({ ...full, MODELWARDEN_CLIENT_API_KEY: "" })), "option-key");
  });
  test("3. client_key_helper", () => {
    const s = resolve({ ...full, MODELWARDEN_CLIENT_API_KEY: "", CLAUDE_PLUGIN_OPTION_CLIENT_API_KEY: "" });
    assert.equal(s.keySource.kind, "helper");
    assert.equal(s.keySource.command, "/bin/echo helper");
    assert.equal(s.keySource.ttlSeconds, DEFAULT_KEY_HELPER_TTL_SECONDS);
  });
  test("3b. cacheOnly never runs the key helper on a cold cache", async () => {
    const s = resolve({ ...full, MODELWARDEN_CLIENT_API_KEY: "", CLAUDE_PLUGIN_OPTION_CLIENT_API_KEY: "" });
    assert.equal(s.keySource.kind, "helper");
    let ran = false;
    const key = await obtainClientKey(s, {
      cacheOnly: true,
      now: Date.now() + 365 * 24 * 3600 * 1000, // past any cached entry's TTL
      runHelper: async () => {
        ran = true;
        return "helper-token";
      },
    });
    assert.equal(key, null);
    assert.equal(ran, false);
  });
  test("4. discovery key file", async () => {
    assert.equal(await obtainClientKey(resolve({ MODELWARDEN_DISCOVERY_FILE: discovery })), DISCOVERY_KEY);
  });
  test("5. none", async () => {
    assert.equal(await obtainClientKey(resolve({ MODELWARDEN_DISCOVERY_FILE: "/nonexistent/client.json" })), "");
  });

  test("the discovery key is never sent to an address from another source", async () => {
    const s = resolve({ MODELWARDEN_DISCOVERY_FILE: discovery, CLAUDE_PLUGIN_OPTION_PROXY_URL: "https://elsewhere.example:3758" });
    assert.equal(s.baseUrl, "https://elsewhere.example:3758");
    assert.equal(await obtainClientKey(s), "");
  });

  test("an inline discovery key is used", async () => {
    const d = writeDiscovery(scratch("disc"), discoveryDoc({ client_key: { kind: "inline", value: INLINE_KEY } }));
    assert.equal(await obtainClientKey(resolve({ MODELWARDEN_DISCOVERY_FILE: d })), INLINE_KEY);
  });

  test("an environment-held proxy key yields no key and a hint", async () => {
    const d = writeDiscovery(scratch("disc"), discoveryDoc({ client_key: { kind: "unavailable" } }));
    const s = resolve({ MODELWARDEN_DISCOVERY_FILE: d });
    assert.equal(await obtainClientKey(s), "");
    assert.match(s.keySource.hint, /environment variable/);
  });

  test("a missing key file is a key error", async () => {
    const d = writeDiscovery(
      scratch("disc"),
      discoveryDoc({ client_key: { kind: "file", path: path.join(dir, "missing-key") } }),
    );
    await assert.rejects(obtainClientKey(resolve({ MODELWARDEN_DISCOVERY_FILE: d })), /could not be read \(ENOENT\)/);
  });

  test("a key file other users can read is refused", { skip: POSIX_ONLY }, async () => {
    const loose = path.join(dir, "loose-key");
    writeFileSync(loose, "loose\n");
    chmodSync(loose, 0o644);
    const d = writeDiscovery(scratch("disc"), discoveryDoc({ client_key: { kind: "file", path: loose } }));
    await assert.rejects(
      obtainClientKey(resolve({ MODELWARDEN_DISCOVERY_FILE: d })),
      /readable by other users/,
    );
  });
});

describe("client key helper", () => {
  const helperSettings = (command, cacheDir, ttlSeconds = 300) => {
    const home = cacheDir || scratch("helper-settings");
    return resolveSettings({
      HOME: home,
      MODELWARDEN_DISCOVERY_FILE: path.join(home, "missing-discovery.json"),
      MODELWARDEN_BASE_URL: "https://proxy.example.test",
      CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER: command,
      CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER_TTL_SECONDS: String(ttlSeconds),
      CLAUDE_PLUGIN_DATA: cacheDir,
    });
  };

  test("the first non-empty output line is the key", async () => {
    const helper = counterHelper(scratch("helper"));
    assert.equal(await runKeyHelper(helper.command), `${HELPER_PREFIX}-1`);
  });

  test("a non-zero exit fails", async () => {
    const helper = counterHelper(scratch("helper"), { exit: 3 });
    await assert.rejects(runKeyHelper(helper.command), /exited with status 3/);
  });

  test("empty output fails", async () => {
    await assert.rejects(runKeyHelper(IS_WINDOWS ? "rem" : "true"), /printed no key/);
  });

  test("a slow helper fails at its deadline", async () => {
    const started = Date.now();
    await assert.rejects(runKeyHelper(IS_WINDOWS ? "ping -n 6 127.0.0.1 >nul" : "sleep 5", { timeoutMs: 200 }), /did not finish within 200 ms/);
    assert.ok(Date.now() - started < 3000);
  });

  test("the default helper deadline is 10 seconds", async () => {
    const { KEY_HELPER_TIMEOUT_MS } = await import("../modelwarden-cc/hooks/common.mjs");
    assert.equal(KEY_HELPER_TIMEOUT_MS, 10_000);
  });

  test("keys are cached owner-only for the TTL, then refreshed", async () => {
    const dir = scratch("helper");
    const helper = counterHelper(dir);
    const cacheDir = path.join(dir, "plugin-data");
    const settings = helperSettings(helper.command, cacheDir, 300);
    const now = 1_000_000;
    assert.equal(await obtainClientKey(settings, { now }), `${HELPER_PREFIX}-1`);
    assert.equal(await obtainClientKey(settings, { now: now + 299_000 }), `${HELPER_PREFIX}-1`);
    assert.equal(helper.runs(), 1);
    if (!IS_WINDOWS) assert.equal(statSync(path.join(cacheDir, KEY_CACHE_FILE)).mode & 0o777, 0o600);
    assert.equal(await obtainClientKey(settings, { now: now + 300_001 }), `${HELPER_PREFIX}-2`);
    assert.equal(helper.runs(), 2);
  });

  test("refresh skips the cache and dropHelperCache removes it", async () => {
    const dir = scratch("helper");
    const helper = counterHelper(dir);
    const settings = helperSettings(helper.command, path.join(dir, "data"));
    await obtainClientKey(settings);
    assert.equal(await obtainClientKey(settings, { refresh: true }), `${HELPER_PREFIX}-2`);
    dropHelperCache(settings.keySource);
    assert.ok(!existsSync(path.join(dir, "data", KEY_CACHE_FILE)));
  });

  test("TTL 0 never caches", async () => {
    const dir = scratch("helper");
    const helper = counterHelper(dir);
    const settings = helperSettings(helper.command, path.join(dir, "data"), 0);
    await obtainClientKey(settings);
    await obtainClientKey(settings);
    assert.equal(helper.runs(), 2);
    assert.ok(!existsSync(path.join(dir, "data", KEY_CACHE_FILE)));
  });

  test("a cache written for another helper command is ignored", async () => {
    const dir = scratch("helper");
    const first = counterHelper(dir);
    const cacheDir = path.join(dir, "data");
    await obtainClientKey(helperSettings(first.command, cacheDir));
    const other = `${first.command} --other`;
    await obtainClientKey(helperSettings(other, cacheDir));
    assert.equal(first.runs(), 2);
  });

  test("a TTL option is parsed and bounded", () => {
    const ttl = (value) =>
      resolveSettings(
        {
          MODELWARDEN_DISCOVERY_FILE: "/nonexistent/client.json",
          CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER: "true",
          CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER_TTL_SECONDS: value,
        },
        { hooksDir: NO_PACKAGED_DEFAULTS },
      ).keySource.ttlSeconds;
    assert.equal(ttl("60"), 60);
    assert.equal(ttl("0"), 0);
    assert.equal(ttl("-5"), DEFAULT_KEY_HELPER_TTL_SECONDS);
    assert.equal(ttl("soon"), DEFAULT_KEY_HELPER_TTL_SECONDS);
    assert.equal(ttl("999999"), 86_400);
  });
});

describe("pre-tool-use with discovery and helpers (hook processes)", () => {
  test("zero-config: the discovery file supplies address and key", async () => {
    const srv = await startServer((_req, res) => reply(res, 200, { decision: "deny", reason: "via discovery" }));
    const keyFile = writePrivate(path.join(scratch("keys"), "client-key"), `${DISCOVERY_KEY}\n`);
    const discovery = writeDiscovery(
      scratch("disc"),
      discoveryDoc({ base_url: srv.url, client_key: { kind: "file", path: keyFile } }),
    );
    const r = await runHook("pre-tool-use.mjs", { MODELWARDEN_DISCOVERY_FILE: discovery });
    await srv.close();
    assert.equal(srv.requests.length, 1);
    assert.equal(srv.requests[0].headers.authorization, `Bearer ${DISCOVERY_KEY}`);
    assert.equal(decisionOf(r.stdout).permissionDecision, "deny");
    assert.match(decisionOf(r.stdout).permissionDecisionReason, /via discovery/);
  });

  test("a rejected helper key is refreshed once and retried", async () => {
    const srv = await startServer((req, res) =>
      req.headers.authorization === `Bearer ${HELPER_PREFIX}-2`
        ? reply(res, 200, { decision: "deny", reason: "fresh key accepted" })
        : reply(res, 401, { error: "invalid key" }),
    );
    const dir = scratch("helper");
    const helper = counterHelper(dir);
    const env = {
      MODELWARDEN_BASE_URL: srv.url,
      CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER: helper.command,
      CLAUDE_PLUGIN_DATA: path.join(dir, "data"),
    };
    const first = await runHook("pre-tool-use.mjs", env);
    assert.match(decisionOf(first.stdout).permissionDecisionReason, /fresh key accepted/);
    assert.equal(helper.runs(), 2);
    assert.equal(srv.requests.length, 2);

    // The refreshed key was cached: the next call does not run the helper.
    const second = await runHook("pre-tool-use.mjs", env);
    await srv.close();
    assert.match(decisionOf(second.stdout).permissionDecisionReason, /fresh key accepted/);
    assert.equal(helper.runs(), 2);
  });

  test("a helper key rejected twice fails closed", async () => {
    const srv = await startServer((_req, res) => reply(res, 401, { error: "invalid key" }));
    const dir = scratch("helper");
    const helper = counterHelper(dir);
    const r = await runHook("pre-tool-use.mjs", {
      MODELWARDEN_BASE_URL: srv.url,
      CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER: helper.command,
      CLAUDE_PLUGIN_DATA: path.join(dir, "data"),
    });
    await srv.close();
    assert.equal(helper.runs(), 2);
    assert.equal(srv.requests.length, 2);
    assert.match(decisionOf(r.stdout).permissionDecisionReason, /rejected the client key \(HTTP 401\)/);
  });

  test("a failing helper fails closed without contacting the proxy", async () => {
    const srv = await startServer((_req, res) => reply(res, 200, { decision: "none" }));
    const helper = counterHelper(scratch("helper"), { exit: 3 });
    const r = await runHook("pre-tool-use.mjs", {
      MODELWARDEN_BASE_URL: srv.url,
      CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER: helper.command,
    });
    await srv.close();
    assert.equal(srv.requests.length, 0);
    const out = decisionOf(r.stdout);
    assert.equal(out.permissionDecision, "deny");
    assert.match(out.permissionDecisionReason, /client key helper exited with status 3/);
  });

  test("a failing helper with fail_open stays silent", async () => {
    const helper = counterHelper(scratch("helper"), { exit: 3 });
    const r = await runHook("pre-tool-use.mjs", {
      MODELWARDEN_BASE_URL: "http://127.0.0.1:9",
      CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER: helper.command,
      CLAUDE_PLUGIN_OPTION_FAIL_OPEN: "true",
    });
    assert.equal(r.stdout, "");
    assert.match(r.stderr, /fail_open is set/);
  });

  test("a 401 for an environment-held proxy key explains what to set", async () => {
    const srv = await startServer((_req, res) => reply(res, 401, { error: "invalid key" }));
    const d = writeDiscovery(scratch("disc"), discoveryDoc({ base_url: srv.url, client_key: { kind: "unavailable" } }));
    const r = await runHook("pre-tool-use.mjs", { MODELWARDEN_DISCOVERY_FILE: d });
    await srv.close();
    assert.match(decisionOf(r.stdout).permissionDecisionReason, /environment variable; set client_api_key or client_key_helper/);
  });

  test("session start names the address source when unreachable", async () => {
    const srv = await startServer(() => {});
    const url = srv.url;
    await srv.close();
    const d = writeDiscovery(scratch("disc"), discoveryDoc({ base_url: url }));
    const r = await runHook("session-start.mjs", { MODELWARDEN_DISCOVERY_FILE: d });
    const lines = r.stdout.split("\n").filter((l) => l !== "");
    assert.equal(lines.length, 1);
    assert.match(JSON.parse(lines[0]).systemMessage, /address from discovery file/);
  });
});
