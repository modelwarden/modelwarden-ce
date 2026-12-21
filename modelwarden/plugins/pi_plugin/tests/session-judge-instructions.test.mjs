import assert from "node:assert/strict";
import http from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const PLUGIN_FILE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../modelwarden-pi.ts");
const mod = await import(pathToFileURL(PLUGIN_FILE).href);
const setupPi = mod.default;
const contract = mod._contract;

const TMP = mkdtempSync(path.join(os.tmpdir(), "mw-pi-judge-test-"));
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

describe("pi /modelwarden-append-extra-judge-instructions", () => {
  test("parseJudgeDirective handles all sub-verbs and empty +/add", () => {
    assert.deepEqual(contract.parseJudgeDirective(""), { action: "get" });
    assert.deepEqual(contract.parseJudgeDirective("show"), { action: "get" });
    assert.deepEqual(contract.parseJudgeDirective("clear"), { action: "clear" });
    assert.deepEqual(contract.parseJudgeDirective("off"), { action: "clear" });
    assert.deepEqual(contract.parseJudgeDirective("reset"), { action: "clear" });
    assert.deepEqual(contract.parseJudgeDirective("none"), { action: "clear" });
    assert.deepEqual(contract.parseJudgeDirective("+ be strict"), { action: "add", instructions: "be strict" });
    assert.deepEqual(contract.parseJudgeDirective("add line1\nline2"), { action: "add", instructions: "line1\nline2" });
    assert.deepEqual(contract.parseJudgeDirective("block rm"), { action: "set", instructions: "block rm" });
    assert.ok(contract.parseJudgeDirective("+").error);
    assert.ok(contract.parseJudgeDirective("add ").error);
  });

  test("registers modelwarden-append-extra-judge-instructions and handles set/add/get/clear, usage, subagent, 401 and unreachable", async () => {
    let statusCode = 200;
    let bodyObj = { ok: true, action: "set", active: true, instructions: "x", preview: "x", message: "Pi judge updated." };
    const srv = await startServer((req, res) => {
      if (req.url === "/v1/models") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ data: [] }));
        return;
      }
      res.writeHead(statusCode, { "content-type": "application/json" });
      res.end(JSON.stringify(bodyObj));
    });
    const commands = new Map();
    const notices = [];
    const pi = {
      on: () => {},
      registerCommand: (name, def) => commands.set(name, def),
      registerProvider: () => {},
    };
    const ctx = {
      hasUI: true,
      sessionManager: { getSessionId: () => "pi-sess-judge" },
      ui: { notify: (msg, level) => notices.push({ msg, level }) },
    };
    try {
      await withEnv(
        {
          PI_OFFLINE: "1",
          MODELWARDEN_BASE_URL: srv.url,
          MODELWARDEN_API_KEY: "secret-pi-key",
          MODELWARDEN_DISCOVERY_FILE: path.join(TMP, "none.json"),
          MODELWARDEN_PARENT_SESSION: undefined,
        },
        async () => {
          await setupPi(pi);
          const judge = commands.get("modelwarden-append-extra-judge-instructions");
          assert.ok(judge, "modelwarden-append-extra-judge-instructions command must be registered");

          for (const [args, expected] of [
            ["", { client: "pi", session_id: "pi-sess-judge", action: "get", origin: "pi_command" }],
            ["show", { client: "pi", session_id: "pi-sess-judge", action: "get", origin: "pi_command" }],
            ["block curl", { client: "pi", session_id: "pi-sess-judge", action: "set", instructions: "block curl", origin: "pi_command" }],
            ["+ allow pytest", { client: "pi", session_id: "pi-sess-judge", action: "add", instructions: "allow pytest", origin: "pi_command" }],
            ["clear", { client: "pi", session_id: "pi-sess-judge", action: "clear", origin: "pi_command" }],
          ]) {
            await judge.handler(args, ctx);
            assert.equal(srv.requests.at(-1).url, "/v1/hooks/session-judge-instructions");
            assert.deepEqual(srv.requests.at(-1).body, expected, args);
            assert.deepEqual(notices.at(-1), { msg: "Pi judge updated.", level: "info" });
          }

          const beforeNoOp = srv.requests.length;
          await judge.handler("+", ctx);
          assert.equal(notices.at(-1).level, "error");
          assert.match(notices.at(-1).msg, /usage: \/modelwarden-append-extra-judge-instructions/i);

          await withEnv({ MODELWARDEN_PARENT_SESSION: "pi-parent-1" }, async () => {
            await judge.handler("clear", ctx);
            assert.equal(notices.at(-1).level, "error");
            assert.match(notices.at(-1).msg, /subagent/);
          });
          assert.equal(srv.requests.length, beforeNoOp);

          statusCode = 401;
          bodyObj = { error: "unauthorized" };
          await judge.handler("show", ctx);
          assert.equal(notices.at(-1).level, "error");
          assert.match(notices.at(-1).msg, /HTTP 401/);
          assert.ok(!notices.at(-1).msg.includes("secret-pi-key"));
        },
      );

      await srv.close();
      await withEnv(
        {
          PI_OFFLINE: "1",
          MODELWARDEN_BASE_URL: srv.url,
          MODELWARDEN_API_KEY: "secret-pi-key",
          MODELWARDEN_DISCOVERY_FILE: path.join(TMP, "none.json"),
          MODELWARDEN_PARENT_SESSION: undefined,
        },
        async () => {
          await commands.get("modelwarden-append-extra-judge-instructions").handler("show", ctx);
          assert.equal(notices.at(-1).level, "error");
          assert.match(notices.at(-1).msg, /could not be reached/);
        },
      );
    } finally {
      await srv.close().catch(() => {});
    }
  });
});
