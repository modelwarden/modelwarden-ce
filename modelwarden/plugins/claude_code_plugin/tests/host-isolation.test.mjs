// Real shell/JavaScript entrypoints, isolated homes and fake loopback servers.
// No Codex or Claude process is started, and no real proxy is contacted.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, test } from "node:test";

import { NO_POSIX_SH, POSIX_SH, SYSTEM_ENV } from "./platform.mjs";
import { fileURLToPath } from "node:url";

const PACKAGE = process.env.MODELWARDEN_TEST_PACKAGE_ROOT
  ? path.resolve(process.env.MODELWARDEN_TEST_PACKAGE_ROOT)
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PLUGIN = path.join(PACKAGE, "modelwarden-cc");
const HOOKS = path.join(PLUGIN, "hooks");
const HOME = mkdtempSync(path.join(tmpdir(), "mw-host-isolation-"));
const INPUT = JSON.stringify({
  session_id: "isolated-host-session",
  hook_event_name: "PreToolUse",
  tool_name: "Bash",
  tool_input: { command: "echo fixture" },
  tool_use_id: "isolated-call",
});
// Launcher mode needs a POSIX sh (Git for Windows on Windows).
const MODES = NO_POSIX_SH ? ["direct JS"] : ["launcher", "direct JS"];
if (NO_POSIX_SH) test("launcher mode", { skip: NO_POSIX_SH }, () => {});
const EVENTS = ["pre-tool-use", "session-start"];

after(() => rmSync(HOME, { recursive: true, force: true }));

function run(mode, event, { env = {}, stdin = INPUT, hooks = HOOKS } = {}) {
  return new Promise((resolve, reject) => {
    const command = mode === "launcher" ? POSIX_SH : process.execPath;
    const args = mode === "launcher"
      ? [path.join(hooks, "run-hook.sh"), event]
      : [path.join(hooks, `${event}.mjs`)];
    const child = spawn(command, args, {
      env: {
        ...SYSTEM_ENV,
        PATH: process.env.PATH,
        HOME,
        MODELWARDEN_DISCOVERY_FILE: path.join(HOME, "absent-discovery.json"),
        ...env,
      },
      stdio: ["pipe", "pipe", "pipe"],
      timeout: 3_000,
    });
    let stdout = "";
    let stderr = "";
    child.on("error", reject);
    child.stdout.on("data", (data) => { stdout += data; });
    child.stderr.on("data", (data) => { stderr += data; });
    child.stdin.on("error", (error) => {
      if (error.code !== "EPIPE") reject(error);
    });
    child.on("close", (code, signal) => resolve({ code, signal, stdout, stderr }));
    // A null stdin remains open. A Codex no-op must exit without waiting for it.
    if (stdin !== null) child.stdin.end(stdin);
  });
}

async function fakeServer(t, decision = "deny") {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (data) => chunks.push(data));
    req.on("end", () => {
      requests.push({ method: req.method, url: req.url, body: Buffer.concat(chunks).toString("utf8") });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(req.url === "/health" ? { status: "ok" } : { decision, reason: "host fixture deny" }));
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => {
    server.closeAllConnections?.();
    server.close(resolve);
  }));
  return { requests, url: `http://127.0.0.1:${server.address().port}` };
}

function codexEnv(plugin = PLUGIN) {
  return {
    PLUGIN_ROOT: plugin,
    PLUGIN_DATA: path.join(HOME, "codex-data"),
    CLAUDE_PLUGIN_ROOT: plugin,
    CLAUDE_PLUGIN_DATA: path.join(HOME, "codex-data"),
    CODEX_THREAD_ID: "codex-host-thread",
  };
}

function nestedClaudeEnv() {
  return {
    PLUGIN_ROOT: path.join(HOME, "parent-codex-cache", "modelwarden-codex"),
    PLUGIN_DATA: path.join(HOME, "parent-codex-data"),
    CLAUDE_PLUGIN_ROOT: PLUGIN,
    CLAUDE_PLUGIN_DATA: path.join(HOME, "claude-data"),
    CODEX_THREAD_ID: "parent-codex-thread",
    CODEX_INTERNAL_ORIGINATOR_OVERRIDE: "parent-desktop",
    CLAUDECODE: "1",
  };
}

// Both applications can load the same physical code directory. Claude still
// overwrites its data directory; generic markers belong to the Codex parent.
function sharedCodeClaudeEnv() {
  return { ...nestedClaudeEnv(), PLUGIN_ROOT: PLUGIN };
}

function assertSilent(result) {
  assert.deepEqual(result, { code: 0, signal: null, stdout: "", stderr: "" });
}

function assertDeny(result, reason) {
  assert.equal(result.code, 0);
  assert.equal(result.signal, null);
  const lines = result.stdout.trim().split("\n");
  assert.equal(lines.length, 1);
  const output = JSON.parse(lines[0]).hookSpecificOutput;
  assert.equal(output.hookEventName, "PreToolUse");
  assert.equal(output.permissionDecision, "deny");
  assert.match(output.permissionDecisionReason, reason);
}

test("Claude and inert Codex views have one host-specific identity", () => {
  const read = (file) => JSON.parse(readFileSync(file, "utf8"));
  const marketplace = read(path.join(PACKAGE, ".claude-plugin", "marketplace.json"));
  const claude = read(path.join(PLUGIN, ".claude-plugin", "plugin.json"));
  const codex = read(path.join(PLUGIN, ".codex-plugin", "plugin.json"));
  assert.equal(marketplace.name, "modelwarden-cc-local");
  assert.equal(marketplace.plugins.length, 1);
  assert.equal(marketplace.plugins[0].name, "modelwarden-cc");
  assert.equal(marketplace.plugins[0].source, "./modelwarden-cc");
  assert.equal(claude.name, "modelwarden-cc");
  assert.equal(codex.name, claude.name);
  assert.equal(claude.version, "0.3.33");
  // The shared constant and both host manifests name one version.
  const common = readFileSync(path.join(HOOKS, "common.mjs"), "utf8");
  const pluginVersion = common.match(/export const PLUGIN_VERSION = "([^"]+)";/)?.[1];
  assert.equal(pluginVersion, claude.version);
  assert.equal(codex.version, claude.version);
  assert.equal(codex.hooks, "./hooks/codex-hooks.json");
  assert.deepEqual(read(path.join(PLUGIN, codex.hooks)), { hooks: {} });
  assert.equal(codex.mcpServers, "./.codex-plugin/empty-mcp.json");
  assert.deepEqual(read(path.join(PLUGIN, codex.mcpServers)), { mcpServers: {} });
  assert.ok(!("skills" in codex));
  const codexMarketplace = read(path.join(PACKAGE, ".agents", "plugins", "marketplace.json"));
  assert.equal(codexMarketplace.name, "modelwarden-cc-local");
  assert.equal(codexMarketplace.plugins[0].name, "modelwarden-cc");
  assert.equal(codexMarketplace.plugins[0].policy.installation, "NOT_AVAILABLE");
  const ccMcp = read(path.join(PLUGIN, ".mcp.json"));
  assert.deepEqual(Object.keys(ccMcp.mcpServers), ["modelwarden-admin"]);
  assert.equal(ccMcp.mcpServers["modelwarden-admin"].command, "python3");
  assert.deepEqual(ccMcp.mcpServers["modelwarden-admin"].args, [
    "${CLAUDE_PLUGIN_ROOT}/scripts/modelwarden_admin_mcp.py",
    "--harness",
    "claude-code",
  ]);
  assert.ok(existsSync(path.join(PLUGIN, "scripts", "modelwarden_admin_mcp.py")));
  assert.ok(!existsSync(path.join(PACKAGE, "modelwarden")));
  const hooks = read(path.join(HOOKS, "hooks.json")).hooks;
  assert.ok(hooks.PreToolUse.length > 0 && hooks.SessionStart.length > 0);
  const readme = readFileSync(path.join(PACKAGE, "README.md"), "utf8");
  assert.match(readme, /claude plugin install modelwarden-cc@modelwarden-cc-local/);
  assert.doesNotMatch(readme, /modelwarden@modelwarden-local/);
});

for (const mode of MODES) {
  for (const event of EVENTS) {
    test(`${mode} ${event}: Codex does nothing without input, helpers or requests`, async (t) => {
      const server = await fakeServer(t);
      const marker = path.join(HOME, `${mode}-${event}-helper-called`);
      const helper = path.join(HOME, `${mode}-${event}-helper.mjs`);
      writeFileSync(helper, `import { writeFileSync } from "node:fs"; writeFileSync(${JSON.stringify(marker)}, "ran"); console.log("fixture-key");\n`);
      const malformedDiscovery = path.join(HOME, `${mode}-${event}-discovery.json`);
      writeFileSync(malformedDiscovery, "{not-json", { mode: 0o600 });
      const result = await run(mode, event, {
        stdin: null,
        env: {
          ...codexEnv(),
          MODELWARDEN_BASE_URL: server.url,
          MODELWARDEN_DISCOVERY_FILE: malformedDiscovery,
          CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER: `"${process.execPath}" "${helper}"`,
        },
      });
      assertSilent(result);
      assert.equal(server.requests.length, 0);
      assert.ok(!existsSync(marker), "Codex ran the Claude client-key helper");
    });

    test(`${mode} ${event}: Codex stays silent with empty PATH when CLAUDECODE is absent`, async (t) => {
      const server = await fakeServer(t);
      const result = await run(mode, event, {
        stdin: "{invalid-json",
        env: { ...codexEnv(), PATH: "", MODELWARDEN_BASE_URL: server.url },
      });
      assertSilent(result);
      assert.equal(server.requests.length, 0);
    });

    test(`${mode} ${event}: H449-01 CLAUDECODE=1 with spoofed CODEX_HOME/CODEX_THREAD_ID and matching PLUGIN_* never exits silently`, async (t) => {
      const server = await fakeServer(t);
      const spoofed = {
        ...codexEnv(),
        CODEX_HOME: path.join(HOME, "spoofed-codex-home"),
        CLAUDECODE: "1",
        MODELWARDEN_BASE_URL: server.url,
      };
      const result = await run(mode, event, { env: spoofed });
      assert.equal(server.requests.length, 1);
      if (event === "pre-tool-use") assertDeny(result, /host fixture deny/);
      else assertSilent(result);
    });

    test(`${mode} ${event}: H449-01 ambient CODEX_HOME alone with matching PLUGIN_* never disables Claude enforcement`, async (t) => {
      const server = await fakeServer(t);
      const data = path.join(HOME, "ambient-codex-home-data");
      const result = await run(mode, event, {
        env: {
          PLUGIN_ROOT: PLUGIN,
          PLUGIN_DATA: data,
          CLAUDE_PLUGIN_ROOT: PLUGIN,
          CLAUDE_PLUGIN_DATA: data,
          CODEX_HOME: path.join(HOME, ".codex"),
          MODELWARDEN_BASE_URL: server.url,
        },
      });
      assert.equal(server.requests.length, 1);
      if (event === "pre-tool-use") assertDeny(result, /host fixture deny/);
      else assertSilent(result);
    });

    test(`${mode} ${event}: Codex remains inert when the Codex manifest is absent`, async (t) => {
      const server = await fakeServer(t);
      const plugin = mkdtempSync(path.join(HOME, "without-manifest-"));
      cpSync(HOOKS, path.join(plugin, "hooks"), { recursive: true });
      assert.ok(!existsSync(path.join(plugin, ".codex-plugin")));
      const result = await run(mode, event, {
        hooks: path.join(plugin, "hooks"),
        env: { ...codexEnv(plugin), MODELWARDEN_BASE_URL: server.url },
      });
      assertSilent(result);
      assert.equal(server.requests.length, 0);
    });

    test(`${mode} ${event}: Codex accepts matching current directory aliases with trailing slashes`, async (t) => {
      const server = await fakeServer(t);
      const result = await run(mode, event, {
        env: {
          ...codexEnv(),
          PLUGIN_ROOT: `${PLUGIN}/`,
          CLAUDE_PLUGIN_ROOT: `${PLUGIN}/`,
          PLUGIN_DATA: `${codexEnv().PLUGIN_DATA}/`,
          MODELWARDEN_BASE_URL: server.url,
        },
      });
      assertSilent(result);
      assert.equal(server.requests.length, 0);
    });
  }

  for (const decision of ["none", "deny"]) {
    test(`${mode}: Claude nested under Codex still receives ${decision} verdict`, async (t) => {
      const server = await fakeServer(t, decision);
      const result = await run(mode, "pre-tool-use", {
        env: { ...nestedClaudeEnv(), MODELWARDEN_BASE_URL: server.url },
      });
      assert.equal(server.requests.length, 1);
      assert.equal(server.requests[0].url, "/v1/hooks/tool-call");
      assert.equal(JSON.parse(server.requests[0].body).client, "claude-code");
      if (decision === "deny") assertDeny(result, /host fixture deny/);
      else assertSilent(result);
    });

    test(`${mode}: Claude sharing Codex's code directory still receives ${decision}`, async (t) => {
      const server = await fakeServer(t, decision);
      const result = await run(mode, "pre-tool-use", {
        env: { ...sharedCodeClaudeEnv(), MODELWARDEN_BASE_URL: server.url },
      });
      assert.equal(server.requests.length, 1);
      assert.equal(server.requests[0].url, "/v1/hooks/tool-call");
      assert.equal(JSON.parse(server.requests[0].body).client, "claude-code");
      if (decision === "deny") assertDeny(result, /host fixture deny/);
      else assertSilent(result);
    });
  }

  const ambiguousData = [
    ["missing generic data", { PLUGIN_DATA: undefined }],
    ["missing compatibility data", { CLAUDE_PLUGIN_DATA: undefined }],
    ["both data aliases missing", { PLUGIN_DATA: undefined, CLAUDE_PLUGIN_DATA: undefined }],
    ["empty generic data", { PLUGIN_DATA: "" }],
    ["empty compatibility data", { CLAUDE_PLUGIN_DATA: "" }],
    ["different data directories", { CLAUDE_PLUGIN_DATA: path.join(HOME, "claude-own-data") }],
    ["matching data without a generic code root", { PLUGIN_ROOT: undefined }],
  ];
  for (const [name, patch] of ambiguousData) {
    test(`${mode}: ${name} retains Claude enforcement`, async (t) => {
      const server = await fakeServer(t);
      const result = await run(mode, "pre-tool-use", {
        env: { ...codexEnv(), ...patch, MODELWARDEN_BASE_URL: server.url },
      });
      assertDeny(result, /host fixture deny/);
      assert.equal(server.requests.length, 1);
    });
  }

  test(`${mode}: missing data marker and malformed JSON still fail closed`, async (t) => {
    const server = await fakeServer(t);
    const result = await run(mode, "pre-tool-use", {
      stdin: "{bad-json",
      env: { ...codexEnv(), CLAUDE_PLUGIN_DATA: undefined, MODELWARDEN_BASE_URL: server.url },
    });
    assertDeny(result, /not valid JSON/);
    assert.equal(server.requests.length, 0);
  });

  test(`${mode}: parent Codex variables alone do not disable Claude enforcement`, async (t) => {
    const server = await fakeServer(t);
    const result = await run(mode, "pre-tool-use", {
      env: { CODEX_THREAD_ID: "parent-thread", CODEX_CI: "1", CLAUDE_PLUGIN_ROOT: PLUGIN, MODELWARDEN_BASE_URL: server.url },
    });
    assertDeny(result, /host fixture deny/);
    assert.equal(server.requests.length, 1);
  });

  test(`${mode}: ambient PLUGIN_ROOT and PLUGIN_DATA without Codex runtime marker retain Claude enforcement (H7-03)`, async (t) => {
    const server = await fakeServer(t);
    const data = path.join(HOME, "ambient-data");
    const result = await run(mode, "pre-tool-use", {
      env: {
        PLUGIN_ROOT: PLUGIN,
        PLUGIN_DATA: data,
        CLAUDE_PLUGIN_ROOT: PLUGIN,
        CLAUDE_PLUGIN_DATA: data,
        MODELWARDEN_BASE_URL: server.url,
      },
    });
    assertDeny(result, /host fixture deny/);
    assert.equal(server.requests.length, 1);
  });

  test(`${mode}: malformed JSON still fails closed in a genuine Claude child`, async (t) => {
    const server = await fakeServer(t);
    const result = await run(mode, "pre-tool-use", {
      stdin: "{bad-json",
      env: { ...nestedClaudeEnv(), MODELWARDEN_BASE_URL: server.url },
    });
    assertDeny(result, /not valid JSON/);
    assert.equal(server.requests.length, 0);
  });

  test(`${mode}: shared-code Claude malformed JSON still fails closed`, async (t) => {
    const server = await fakeServer(t);
    const result = await run(mode, "pre-tool-use", {
      stdin: "{bad-json",
      env: { ...sharedCodeClaudeEnv(), MODELWARDEN_BASE_URL: server.url },
    });
    assertDeny(result, /not valid JSON/);
    assert.equal(server.requests.length, 0);
  });

  test(`${mode}: shared-code Claude still checks SessionStart health`, async (t) => {
    const server = await fakeServer(t);
    const result = await run(mode, "session-start", {
      env: { ...sharedCodeClaudeEnv(), MODELWARDEN_BASE_URL: server.url },
    });
    assertSilent(result);
    assert.equal(server.requests.length, 1);
    assert.equal(server.requests[0].url, "/health");
  });
}

test("a genuine Claude child with missing Node still fails closed", async () => {
  const result = await run("launcher", "pre-tool-use", {
    env: { ...nestedClaudeEnv(), PATH: "" },
  });
  assertDeny(result, /Node\.js is not on PATH/);
});

test("H449-05: permission-request with missing Node and fail_open=false emits deny_permission", async () => {
  if (NO_POSIX_SH) return;
  const result = await run("launcher", "permission-request", {
    env: { ...nestedClaudeEnv(), PATH: "" },
  });
  assert.equal(result.code, 0);
  const out = JSON.parse(result.stdout.trim());
  assert.equal(out.hookSpecificOutput.hookEventName, "PermissionRequest");
  assert.equal(out.hookSpecificOutput.decision.behavior, "deny");
  assert.match(out.hookSpecificOutput.decision.message, /Node\.js is not on PATH/);
});

test("H449-01: launcher with CLAUDECODE=1, spoofed CODEX_* and empty PATH still fails closed", async () => {
  if (NO_POSIX_SH) return;
  const result = await run("launcher", "pre-tool-use", {
    env: { ...codexEnv(), CODEX_HOME: path.join(HOME, "spoofed"), CLAUDECODE: "1", PATH: "" },
  });
  assertDeny(result, /Node\.js is not on PATH/);
});

test("shared-code Claude with missing Node still fails closed", async () => {
  const result = await run("launcher", "pre-tool-use", {
    env: { ...sharedCodeClaudeEnv(), PATH: "" },
  });
  assertDeny(result, /Node\.js is not on PATH/);
});

test("missing data marker and missing Node still fail closed", async () => {
  const result = await run("launcher", "pre-tool-use", {
    env: { ...codexEnv(), CLAUDE_PLUGIN_DATA: undefined, PATH: "" },
  });
  assertDeny(result, /Node\.js is not on PATH/);
});

test("a genuine Claude child still checks SessionStart health", async (t) => {
  const server = await fakeServer(t);
  const result = await run("direct JS", "session-start", {
    env: { ...nestedClaudeEnv(), MODELWARDEN_BASE_URL: server.url },
  });
  assertSilent(result);
  assert.equal(server.requests.length, 1);
  assert.equal(server.requests[0].url, "/health");
});
