import assert from "node:assert/strict";
import http from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const PLUGIN_FILE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../modelwarden-opencode.js");
const mod = await import(pathToFileURL(PLUGIN_FILE).href);
const plugin = mod.default;
const contract = mod.ModelWardenPlugin._contract;

const TMP = mkdtempSync(path.join(os.tmpdir(), "mw-opencode-judge-test-"));
after(() => rmSync(TMP, { recursive: true, force: true }));

function startServer(handler) {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      let body;
      try { body = raw ? JSON.parse(raw) : undefined; } catch { body = raw; }
      requests.push({ method: req.method, url: req.url, headers: req.headers, body });
      handler(req, res, body);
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

function withEnv(overrides, fn) {
  const prev = {};
  for (const [k, v] of Object.entries(overrides)) {
    prev[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      for (const [k, v] of Object.entries(prev)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    });
}

describe("OpenCode /modelwarden-append-extra-judge-instructions", () => {
  test("parseJudgeDirective handles all sub-verbs and empty +/add", () => {
    assert.deepEqual(contract.parseJudgeDirective(""), { action: "get" });
    assert.deepEqual(contract.parseJudgeDirective("show"), { action: "get" });
    assert.deepEqual(contract.parseJudgeDirective("CLEAR"), { action: "clear" });
    assert.deepEqual(contract.parseJudgeDirective("off"), { action: "clear" });
    assert.deepEqual(contract.parseJudgeDirective("reset"), { action: "clear" });
    assert.deepEqual(contract.parseJudgeDirective("none"), { action: "clear" });
    assert.deepEqual(contract.parseJudgeDirective("+ be extra strict"), { action: "add", instructions: "be extra strict" });
    assert.deepEqual(contract.parseJudgeDirective("add line1\nline2"), { action: "add", instructions: "line1\nline2" });
    assert.deepEqual(contract.parseJudgeDirective("block curl"), { action: "set", instructions: "block curl" });
    assert.ok(contract.parseJudgeDirective("+").error);
    assert.ok(contract.parseJudgeDirective("add   ").error);
  });

  test("OpenCode 2 and OpenCode 1 register modelwarden-append-extra-judge-instructions, toast/throw, and hit /v1/hooks/session-judge-instructions", async () => {
    let statusCode = 200;
    let bodyObj = { ok: true, action: "set", active: true, instructions: "x", preview: "x", message: "Judge updated." };
    const srv = await startServer((_req, res) => {
      res.writeHead(statusCode, { "content-type": "application/json" });
      res.end(JSON.stringify(bodyObj));
    });
    try {
      await withEnv(
        {
          MODELWARDEN_BASE_URL: srv.url,
          MODELWARDEN_API_KEY: "secret-oc-key",
          MODELWARDEN_DISCOVERY_FILE: path.join(TMP, "none.json"),
        },
        async () => {
          // Run OpenCode 2 setup() BEFORE server() so serverStarted is still false.
          const v2Commands = new Map();
          await plugin.setup({
            tool: { hook: async () => {} },
            command: {
              transform: async (fn) => fn({ add: (cmd) => v2Commands.set(cmd.name, cmd) }),
            },
          });
          assert.ok(v2Commands.has("modelwarden-append-extra-judge-instructions"), "v2 registry must include modelwarden-append-extra-judge-instructions");
          await assert.rejects(
            () => v2Commands.get("modelwarden-append-extra-judge-instructions").execute({ sessionID: "oc-v2", prompt: { text: "+ allow tests" } }),
            /Judge updated\./,
          );
          assert.equal(srv.requests.at(-1).url, "/v1/hooks/session-judge-instructions");
          assert.deepEqual(srv.requests.at(-1).body, {
            client: "opencode",
            session_id: "oc-v2",
            action: "add",
            instructions: "allow tests",
            origin: "opencode_command",
          });

          // Now verify OpenCode 1 server() config + command.execute.before.
          const toasts = [];
          const hooks = await plugin.server({
            directory: TMP,
            client: {
              tui: { showToast: async (arg) => toasts.push(arg) },
              session: { get: async () => ({ data: { parentID: null } }) },
            },
          });
          const config = {};
          await hooks.config(config);
          assert.ok(config.command["modelwarden-append-extra-judge-instructions"], "v1 config must include modelwarden-append-extra-judge-instructions");

          for (const [args, expected] of [
            ["", { client: "opencode", session_id: "oc-v1", action: "get", origin: "opencode_command" }],
            ["show", { client: "opencode", session_id: "oc-v1", action: "get", origin: "opencode_command" }],
            ["block rm -rf", { client: "opencode", session_id: "oc-v1", action: "set", instructions: "block rm -rf", origin: "opencode_command" }],
            ["add extra", { client: "opencode", session_id: "oc-v1", action: "add", instructions: "extra", origin: "opencode_command" }],
            ["clear", { client: "opencode", session_id: "oc-v1", action: "clear", origin: "opencode_command" }],
          ]) {
            await assert.rejects(
              () => hooks["command.execute.before"]({ command: "modelwarden-append-extra-judge-instructions", sessionID: "oc-v1", arguments: args }, {}),
              /Judge updated\./,
            );
            assert.equal(srv.requests.at(-1).url, "/v1/hooks/session-judge-instructions");
            assert.deepEqual(srv.requests.at(-1).body, expected, args);
            assert.equal(toasts.at(-1).body.message, "Judge updated.");
            assert.equal(toasts.at(-1).body.variant, "success");
          }

          const beforeNoOp = srv.requests.length;
          await assert.rejects(
            () => hooks["command.execute.before"]({ command: "modelwarden-append-extra-judge-instructions", sessionID: "oc-v1", arguments: "+" }, {}),
            /usage: \/modelwarden-append-extra-judge-instructions/i,
          );
          assert.equal(toasts.at(-1).body.variant, "error");
          assert.equal(srv.requests.length, beforeNoOp);

          statusCode = 401;
          bodyObj = { error: "unauthorized" };
          await assert.rejects(
            () => hooks["command.execute.before"]({ command: "modelwarden-append-extra-judge-instructions", sessionID: "oc-v1", arguments: "show" }, {}),
            (err) => /HTTP 401/.test(err.message) && !err.message.includes("secret-oc-key"),
          );
          assert.equal(toasts.at(-1).body.variant, "error");
        },
      );
    } finally {
      await srv.close();
    }
  });
});
