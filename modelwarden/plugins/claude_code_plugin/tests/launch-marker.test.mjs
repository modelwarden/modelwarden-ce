// The launch marker (0.3.31; Security #2, the depth canary): SessionStart
// appends one fixed line to Claude Code's CLAUDE_ENV_FILE, so every process the
// session starts through Bash inherits MODELWARDEN_LAUNCHED_BY. Measured with
// real Claude Code 2.1.332 in a disposable lab (dossier waveb-canary-20261129):
// the line reaches the session's Bash commands, a child shell and a nested
// `claude -p`, for a settings hook and for a plugin hook.

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { IS_WINDOWS, NO_POSIX_SH, POSIX_ONLY, POSIX_SH, SYSTEM_ENV } from "./platform.mjs";

const PACKAGE = process.env.MODELWARDEN_TEST_PACKAGE_ROOT
  ? path.resolve(process.env.MODELWARDEN_TEST_PACKAGE_ROOT)
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PLUGIN = path.join(PACKAGE, "modelwarden-cc");
const HOOKS = path.join(PLUGIN, "hooks");
const { LAUNCH_MARKER_LINE, markLaunchedProcesses } = await import(pathToFileURL(path.join(HOOKS, "common.mjs")).href);

const LINE = "\nexport MODELWARDEN_LAUNCHED_BY=claude-code\n";
const HOME = mkdtempSync(path.join(tmpdir(), "mw-launch-marker-"));
const SESSION = "6f1e2d3c-4b5a-4987-8a1b-2c3d4e5f6a7b";

function input(overrides = {}) {
  return { session_id: SESSION, transcript_path: path.join(HOME, "no-transcript.jsonl"), cwd: HOME,
    hook_event_name: "SessionStart", source: "startup", ...overrides };
}

// The test runner's own environment never reaches the hook (it may carry a
// marker of its own): only these variables do. Every spawn names its proxy:
// without MODELWARDEN_BASE_URL the packaged defaults.json would be used.
function run(args, { env = {}, stdin = JSON.stringify(input()) } = {}) {
  assert.ok(env.MODELWARDEN_BASE_URL, "a hook spawn must name its proxy (MODELWARDEN_BASE_URL)");
  return new Promise((resolve, reject) => {
    const child = spawn(args[0], args.slice(1), {
      env: { ...SYSTEM_ENV, PATH: process.env.PATH, HOME,
        MODELWARDEN_DISCOVERY_FILE: path.join(HOME, "no-discovery.json"), ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "", stderr = "";
    child.stdout.on("data", (d) => { stdout += d; });
    child.stderr.on("data", (d) => { stderr += d; });
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
    child.stdin.on("error", (error) => { if (error.code !== "EPIPE") reject(error); });
    child.stdin.end(stdin);
  });
}
const sessionStart = (options) => run([process.execPath, path.join(HOOKS, "session-start.mjs")], options);

async function healthyProxy() {
  const server = http.createServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ status: "ok" }));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { url: `http://127.0.0.1:${server.address().port}`,
    close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(() => r()); }) };
}

async function closedUrl() {
  const proxy = await healthyProxy();
  await proxy.close();
  return proxy.url;
}

const freshDir = () => mkdtempSync(path.join(HOME, "env-"));

describe("launch marker", () => {
  test("the line is a fixed literal on its own line", () => {
    assert.equal(LAUNCH_MARKER_LINE, LINE);
  });

  test("no CLAUDE_ENV_FILE, or an empty one: nothing is written", () => {
    assert.equal(markLaunchedProcesses({}), false);
    assert.equal(markLaunchedProcesses({ CLAUDE_ENV_FILE: "" }), false);
    assert.equal(markLaunchedProcesses({ CLAUDE_ENV_FILE: 7 }), false);
  });

  test("every SessionStart source appends the line once; a healthy proxy still prints nothing", async () => {
    const proxy = await healthyProxy();
    try {
      for (const source of ["startup", "resume", "clear", "compact"]) {
        const file = path.join(freshDir(), "env.sh");
        writeFileSync(file, "export MW_OTHER_HOOK=1"); // another hook's line, with no newline
        if (!IS_WINDOWS) chmodSync(file, 0o600);
        const r = await sessionStart({ env: { MODELWARDEN_BASE_URL: proxy.url, CLAUDE_ENV_FILE: file },
          stdin: JSON.stringify(input({ source })) });
        assert.equal(r.code, 0, r.stderr);
        assert.equal(r.stdout, "", source);
        assert.equal(readFileSync(file, "utf8"), `export MW_OTHER_HOOK=1${LINE}`, source);
      }
    } finally {
      await proxy.close();
    }
  });

  test("the written file sets both variables when a shell applies it", { skip: NO_POSIX_SH }, async () => {
    const file = path.join(freshDir(), "env.sh");
    writeFileSync(file, "export MW_OTHER_HOOK=1");
    if (!IS_WINDOWS) chmodSync(file, 0o600);
    assert.equal(markLaunchedProcesses({ CLAUDE_ENV_FILE: file }), true);
    const seen = execFileSync(POSIX_SH, ["-c", '. "$1"; printf "%s|%s" "$MW_OTHER_HOOK" "$MODELWARDEN_LAUNCHED_BY"',
      "sh", file], { env: { ...SYSTEM_ENV, PATH: process.env.PATH }, encoding: "utf8" });
    assert.equal(seen, "1|claude-code");
  });

  test("an unreachable proxy gives the same warning with the marker as without", async () => {
    const url = await closedUrl();
    const without = await sessionStart({ env: { MODELWARDEN_BASE_URL: url } });
    const file = path.join(freshDir(), "env.sh");
    const marked = await sessionStart({ env: { MODELWARDEN_BASE_URL: url, CLAUDE_ENV_FILE: file } });
    assert.equal(without.code, 0);
    assert.equal(marked.code, 0);
    assert.match(without.stdout, /not reachable/);
    assert.equal(marked.stdout, without.stdout);
    assert.equal(readFileSync(file, "utf8"), LINE);
  });

  test("a settings error returns early, after the marker is written", async () => {
    const file = path.join(freshDir(), "env.sh");
    const r = await sessionStart({ env: { MODELWARDEN_BASE_URL: "ftp://proxy.example.test", CLAUDE_ENV_FILE: file } });
    assert.equal(r.code, 0, r.stderr);
    assert.match(r.stdout, /destination refused/); // prepareRequest's error: the return before /health
    assert.equal(readFileSync(file, "utf8"), LINE);
  });

  test("a missing file is created private", { skip: POSIX_ONLY }, () => {
    const file = path.join(freshDir(), "env.sh");
    assert.equal(markLaunchedProcesses({ CLAUDE_ENV_FILE: file }), true);
    assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.equal(readFileSync(file, "utf8"), LINE);
  });

  test("a path that cannot be written leaves the hook's answer unchanged", async () => {
    const url = await closedUrl();
    const folder = freshDir();
    mkdirSync(path.join(folder, "a-folder"));
    const without = await sessionStart({ env: { MODELWARDEN_BASE_URL: url } });
    const r = await sessionStart({ env: { MODELWARDEN_BASE_URL: url, CLAUDE_ENV_FILE: path.join(folder, "a-folder") } });
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, without.stdout);
    assert.deepEqual(readdirSync(path.join(folder, "a-folder")), []);
    assert.equal(markLaunchedProcesses({ CLAUDE_ENV_FILE: path.join(folder, "no-such-dir", "env.sh") }), false);
  });

  test("input never reaches the line", async () => {
    const proxy = await healthyProxy();
    try {
      const file = path.join(freshDir(), "env.sh");
      const r = await sessionStart({ env: { MODELWARDEN_BASE_URL: proxy.url, CLAUDE_ENV_FILE: file },
        stdin: JSON.stringify(input({ session_id: "x'; export MW_INJECTED=1; '", cwd: "$(id)", source: "`id`" })) });
      assert.equal(r.code, 0, r.stderr);
      assert.equal(readFileSync(file, "utf8"), LINE);
    } finally {
      await proxy.close();
    }
  });

  test("under Codex the hook writes nothing", async () => {
    const data = freshDir();
    const file = path.join(freshDir(), "env.sh");
    const r = await sessionStart({ env: { PLUGIN_ROOT: PLUGIN, CLAUDE_PLUGIN_ROOT: PLUGIN, PLUGIN_DATA: data,
      CLAUDE_PLUGIN_DATA: data, CODEX_THREAD_ID: "codex-launch-thread",
      CLAUDE_ENV_FILE: file, MODELWARDEN_BASE_URL: await closedUrl() } });
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, "");
    assert.equal(existsSync(file), false);
  });

  test("through the shipped launcher (run-hook.sh)", { skip: NO_POSIX_SH || (IS_WINDOWS && "launcher env on Windows is covered by hooks.test.mjs") }, async () => {
    const proxy = await healthyProxy();
    try {
      const file = path.join(freshDir(), "env.sh");
      const r = await run([POSIX_SH, path.join(HOOKS, "run-hook.sh"), "session-start"],
        { env: { MODELWARDEN_BASE_URL: proxy.url, CLAUDE_ENV_FILE: file } });
      assert.equal(r.code, 0, r.stderr);
      assert.equal(r.stdout, "");
      assert.equal(readFileSync(file, "utf8"), LINE);
    } finally {
      await proxy.close();
    }
  });
});
