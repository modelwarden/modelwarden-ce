// Node tests for the 0.3.9 host identity (user04 S8b): the PreToolUse payload
// carries this machine's host name and Claude Code's project folder, so the
// dashboard can tell terminals and machines apart. Display only.
// Run: node --test plugins/claude_code_plugin/tests/*.test.mjs
//
// Every case runs the real PreToolUse hook as a child process against an
// in-process fake endpoint on loopback. Each child gets an environment built
// from scratch, so the CLAUDE_PROJECT_DIR of a session running these tests
// never leaks in. Payloads are inert echo commands.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import { hostname, tmpdir } from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";

import { SYSTEM_ENV } from "./platform.mjs";
import { fileURLToPath, pathToFileURL } from "node:url";

const PACKAGE = process.env.MODELWARDEN_TEST_PACKAGE_ROOT
  ? path.resolve(process.env.MODELWARDEN_TEST_PACKAGE_ROOT)
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HOOKS = path.join(PACKAGE, "modelwarden-cc", "hooks");

const { PLUGIN_VERSION, hostIdentity, resolveSettings } = await import(pathToFileURL(path.join(HOOKS, "common.mjs")).href);

// Hook processes never see the real home directory or a real discovery file.
const ISOLATED_HOME = mkdtempSync(path.join(tmpdir(), "mw-host-identity-"));
const NO_DISCOVERY = path.join(ISOLATED_HOME, "no-discovery.json");
const OS_HOST = hostname().trim();
const PROJECT = "/var/tmp/mw-s8b/project-alpha";
const HOOK_INPUT = {
  session_id: "3a7d2c10-5b9e-4f21-8c6d-9e8faaaaaaaa",
  prompt_id: "prompt-s8b",
  transcript_path: path.join(ISOLATED_HOME, "no-transcript.jsonl"),
  cwd: "/var/tmp/mw-s8b/project-alpha/sub/dir",
  permission_mode: "default",
  hook_event_name: "PreToolUse",
  tool_name: "Bash",
  tool_input: { command: "echo mw-s8b-marker", description: "user04 S8b test" },
  tool_use_id: "toolu_s8b",
};
const SUBAGENT_INPUT = { ...HOOK_INPUT, agent_id: "agent-s8b-1", agent_type: "plugin:Explore" };

/** A preload module that replaces os.hostname() inside the hook process. */
function hostnameStub(body) {
  return `data:text/javascript,import os from "node:os"; os.hostname = () => ${body};`;
}

function startServer() {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      requests.push({ url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString("utf8") });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ decision: "none" }));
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

function runPreToolUse(srv, { env = {}, input = HOOK_INPUT, nodeArgs = [] } = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [...nodeArgs, path.join(HOOKS, "pre-tool-use.mjs")], {
      env: {
        ...SYSTEM_ENV,
        PATH: process.env.PATH,
        HOME: ISOLATED_HOME,
        MODELWARDEN_DISCOVERY_FILE: NO_DISCOVERY,
        MODELWARDEN_BASE_URL: srv.url,
        ...env,
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("close", (code) => resolve({ code, stdout, stderr }));
    child.stdin.end(JSON.stringify(input));
  });
}

/** Runs the hook once and returns the request it sent (an allowed call). */
async function sent(srv, options) {
  const before = srv.requests.length;
  const r = await runPreToolUse(srv, options);
  assert.equal(r.code, 0, r.stderr);
  assert.equal(r.stdout, "", "an allowed call prints nothing");
  assert.equal(srv.requests.length, before + 1, "the call was checked");
  const request = srv.requests[before];
  assert.equal(request.url, "/v1/hooks/tool-call");
  return { ...request, json: JSON.parse(request.body), stderr: r.stderr };
}

after(() => rmSync(ISOLATED_HOME, { recursive: true, force: true }));

describe("0.3.9 host identity (user04 S8b)", () => {
  test("sends_host_from_the_os_and_omits_it_when_unavailable", async () => {
    assert.ok(OS_HOST, "this machine reports a host name");
    const srv = await startServer();
    try {
      assert.equal((await sent(srv)).json.host, OS_HOST);
      // The value is os.hostname()'s, trimmed.
      const stubbed = await sent(srv, { nodeArgs: ["--import", hostnameStub('" mw-s8b-host "')] });
      assert.equal(stubbed.json.host, "mw-s8b-host");
      // Failing, empty or blank: no host, and the call is still checked.
      for (const body of ['{ throw new Error("mw-s8b no host name"); }', '""', '"   "']) {
        const { json } = await sent(srv, { nodeArgs: ["--import", hostnameStub(body)] });
        assert.ok(!("host" in json), `${body}: ${JSON.stringify(json)}`);
        assert.equal(json.cwd, HOOK_INPUT.cwd);
        assert.equal(json.session_id, HOOK_INPUT.session_id);
      }
    } finally {
      await srv.close();
    }
    // The helper itself, with an injected host name source.
    const failing = () => { throw new Error("no name"); };
    assert.deepEqual(hostIdentity({}, { hostname: failing }), {});
    assert.deepEqual(hostIdentity({}, { hostname: () => "" }), {});
    assert.deepEqual(hostIdentity({}, { hostname: () => " box-a\n" }), { host: "box-a" });
    assert.deepEqual(hostIdentity({}), { host: OS_HOST });
  });

  test("sends_project_dir_only_when_set", async () => {
    const srv = await startServer();
    try {
      const unset = await sent(srv);
      assert.ok(!("project_dir" in unset.json), JSON.stringify(unset.json));
      for (const value of ["", "   "]) {
        const { json } = await sent(srv, { env: { CLAUDE_PROJECT_DIR: value } });
        assert.ok(!("project_dir" in json), `${JSON.stringify(value)}: ${JSON.stringify(json)}`);
      }
      const set = await sent(srv, { env: { CLAUDE_PROJECT_DIR: PROJECT } });
      assert.equal(set.json.project_dir, PROJECT);
      // The working directory is still the one Claude Code reported.
      assert.equal(set.json.cwd, HOOK_INPUT.cwd);
    } finally {
      await srv.close();
    }
    assert.deepEqual(hostIdentity({ CLAUDE_PROJECT_DIR: PROJECT }, { hostname: () => "" }), { project_dir: PROJECT });
    assert.deepEqual(hostIdentity({ CLAUDE_PROJECT_DIR: " " }, { hostname: () => "" }), {});
  });

  test("no_other_env_values_are_sent", async () => {
    const seeded = {
      AWS_SECRET_ACCESS_KEY: "mw-s8b-seed-aws-secret",
      GITHUB_TOKEN: "mw-s8b-seed-github-token",
      ANTHROPIC_API_KEY: "mw-s8b-seed-anthropic-key",
      HOSTNAME: "mw-s8b-seed-env-hostname",
      COMPUTERNAME: "MW-S8B-SEED-NETBIOS",
      PWD: "/var/tmp/mw-s8b-seed-pwd",
      USER: "mw-s8b-seed-user",
      TERM_PROGRAM: "mw-s8b-seed-term-program",
      TMUX_PANE: "mw-s8b-seed-tmux-pane",
      WT_SESSION: "mw-s8b-seed-wt-session",
      CLAUDE_ENV_FILE: "/var/tmp/mw-s8b-seed-env-file",
      CLAUDE_CODE_ENTRYPOINT: "mw-s8b-seed-entrypoint",
      // The plugin's own options: read for settings, never sent in the body.
      CLAUDE_PLUGIN_OPTION_CLIENT_API_KEY: "mw-s8b-seed-client-key",
      CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER: "echo mw-s8b-seed-helper",
      CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER_TTL_SECONDS: "mw-s8b-seed-helper-ttl",
      CLAUDE_PLUGIN_OPTION_PROXY_URL: "http://127.0.0.1:9/mw-s8b-seed-option-url",
      CLAUDE_PLUGIN_OPTION_FAIL_OPEN: "mw-s8b-seed-fail-open",
      CLAUDE_PLUGIN_DATA: path.join(ISOLATED_HOME, "mw-s8b-seed-plugin-data"),
    };
    const srv = await startServer();
    let request;
    try {
      request = await sent(srv, { env: { ...seeded, CLAUDE_PROJECT_DIR: PROJECT } });
    } finally {
      await srv.close();
    }
    for (const [name, value] of Object.entries(seeded)) {
      assert.ok(!request.body.includes(value), `${name} leaked into the request body`);
    }
    // Exactly the hook fields plus host and project_dir, and since 0.3.30 the
    // hook's own declared wait (a number from its deadline, never an env value).
    assert.deepEqual(Object.keys(request.json).sort(), [
      "client", "client_deadline_ms", "client_os", "cwd", "host", "permission_mode", "plugin_version", "project_dir",
      "session_id", "tool_input", "tool_name", "tool_use_id",
    ]);
    assert.ok(Number.isSafeInteger(request.json.client_deadline_ms) && request.json.client_deadline_ms > 0);
    assert.equal(request.json.plugin_version, PLUGIN_VERSION);
    assert.equal(request.json.host, OS_HOST, "the host comes from the OS, not HOSTNAME");
    assert.equal(request.json.project_dir, PROJECT);
    // The client key option was read: it is the Bearer header, never body text.
    assert.equal(request.headers.authorization, "Bearer mw-s8b-seed-client-key");
    assert.ok(!request.stderr.includes("mw-s8b-seed-client-key"), "client key printed");
  });

  test("send_host_identity_false_omits_host_and_project_dir_only", async () => {
    const srv = await startServer();
    try {
      for (const off of ["false", "0", "no", "OFF", " Off "]) {
        const { json } = await sent(srv, {
          input: SUBAGENT_INPUT,
          env: { CLAUDE_PROJECT_DIR: PROJECT, CLAUDE_PLUGIN_OPTION_SEND_HOST_IDENTITY: off },
        });
        assert.ok(!("host" in json) && !("project_dir" in json), `${off}: ${JSON.stringify(json)}`);
        // The declared wait (since 0.3.30) is not host identity: it stays.
        assert.ok(Number.isSafeInteger(json.client_deadline_ms) && json.client_deadline_ms > 0, off);
        delete json.client_deadline_ms;
        // cwd, agent_id and agent_type are sent as before.
        assert.deepEqual(json, {
          client: "claude-code",
          plugin_version: PLUGIN_VERSION,
          session_id: SUBAGENT_INPUT.session_id,
          tool_use_id: SUBAGENT_INPUT.tool_use_id,
          tool_name: "Bash",
          tool_input: SUBAGENT_INPUT.tool_input,
          cwd: SUBAGENT_INPUT.cwd,
          agent_id: "agent-s8b-1",
          agent_type: "plugin:Explore",
          permission_mode: "default",
          client_os: process.platform,
        });
      }
      // Any other value, like an unset option, leaves it on (as send_context).
      for (const on of [undefined, "true", "1", "yes", "mw-s8b-other"]) {
        const env = { CLAUDE_PROJECT_DIR: PROJECT };
        if (on !== undefined) env.CLAUDE_PLUGIN_OPTION_SEND_HOST_IDENTITY = on;
        const { json } = await sent(srv, { input: SUBAGENT_INPUT, env });
        assert.equal(json.host, OS_HOST, String(on));
        assert.equal(json.project_dir, PROJECT, String(on));
        assert.equal(json.agent_type, "plugin:Explore");
      }
    } finally {
      await srv.close();
    }
    const settings = (env) => resolveSettings({ MODELWARDEN_DISCOVERY_FILE: NO_DISCOVERY, ...env });
    assert.equal(settings({}).sendHostIdentity, true);
    assert.equal(settings({ CLAUDE_PLUGIN_OPTION_SEND_HOST_IDENTITY: "false" }).sendHostIdentity, false);
    // Turning it off changes nothing else.
    assert.equal(settings({ CLAUDE_PLUGIN_OPTION_SEND_HOST_IDENTITY: "false" }).sendContext, true);
  });
});
