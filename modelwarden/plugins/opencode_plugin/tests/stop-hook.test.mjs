import assert from "node:assert/strict";
import http from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const PLUGIN_FILE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../modelwarden-opencode.js");
const mod = await import(pathToFileURL(PLUGIN_FILE).href);
const contract = mod.ModelWardenPlugin._contract;

const TMP = mkdtempSync(path.join(os.tmpdir(), "mw-opencode-stop-test-"));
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

describe("OpenCode Stop / session.idle hook", () => {
  test("bounce surfaces notification + continuation once, then anti-loop guard blocks re-entry", async () => {
    contract.resetStopHookGuard();
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ action: "bounce", challenge: "Run npm test after editing app.js." }));
    });
    const toasts = [];
    const prompts = [];
    const client = {
      tui: { showToast: async (arg) => toasts.push(arg) },
      session: {
        promptAsync: async (arg) => prompts.push(arg),
        get: async () => ({ data: { parentID: null } }),
        messages: async () => ({
          data: [
            { info: { role: "user" }, parts: [{ type: "text", text: "Fix app.js" }] },
            { info: { role: "assistant" }, parts: [{ type: "text", text: "Fixed app.js, tests pass!" }] },
          ],
        }),
      },
    };
    try {
      await withEnv(
        { MODELWARDEN_BASE_URL: srv.url, MODELWARDEN_DISCOVERY_FILE: path.join(TMP, "none.json") },
        async () => {
          const first = await contract.handleSessionStop({ client }, "oc-sess-1");
          assert.equal(first.action, "bounce");
          assert.equal(first.challenge, "Run npm test after editing app.js.");
          assert.equal(srv.requests.length, 1);
          assert.equal(srv.requests[0].url, "/v1/hooks/stop");
          assert.equal(srv.requests[0].body.client, "opencode");
          assert.equal(srv.requests[0].body.session_id, "oc-sess-1");
          assert.equal(srv.requests[0].body.final_response, "Fixed app.js, tests pass!");
          assert.equal(srv.requests[0].body.user_prompt, "Fix app.js");
          assert.equal(prompts.length, 1);
          assert.equal(toasts.length, 1);

          // Immediate duplicate idle within cooldown window skips without POSTing
          // and preserves stopHookActiveSessions for the bounced turn's real stop!
          const dup = await contract.handleSessionStop({ client }, "oc-sess-1");
          assert.equal(dup.action, "allow");
          assert.equal(dup.skipped, "stop_dedupe_cooldown");
          assert.equal(contract.stopHookActiveSessions.has("oc-sess-1"), true);
          assert.equal(srv.requests.length, 1);

          // Once the bounced turn actually ends (past cooldown or after tool activity),
          // anti-loop guard fires and clears stopHookActiveSessions without POSTing!
          const second = await contract.handleSessionStop(
            { client },
            "oc-sess-1",
            { nowMs: Date.now() + contract.STOP_DEDUPE_COOLDOWN_MS + 50 },
          );
          assert.equal(second.action, "allow");
          assert.equal(second.skipped, "stop_hook_active");
          assert.equal(contract.stopHookActiveSessions.has("oc-sess-1"), false);
          assert.equal(srv.requests.length, 1);
        },
      );
    } finally {
      await srv.close();
    }
  });

  test("subagent isolation forwards agent_id and truncates multibyte UTF-8 to <= 16 KiB", async () => {
    contract.resetStopHookGuard();
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ action: "allow" }));
    });
    try {
      const huge = "🧪日本語é".repeat(4000);
      await withEnv(
        { MODELWARDEN_BASE_URL: srv.url, MODELWARDEN_DISCOVERY_FILE: path.join(TMP, "none.json") },
        async () => {
          const res = await contract.handleSessionStop(
            { client: undefined },
            "oc-parent-1",
            { agentId: "oc-sub-7", finalResponse: huge },
          );
          assert.equal(res.action, "allow");
          const stopReqs = srv.requests.filter((r) => r.url === "/v1/hooks/stop");
          assert.equal(stopReqs.length, 1);
          const sent = stopReqs[0].body;
          assert.equal(sent.agent_id, "oc-sub-7");
          const bytes = Buffer.byteLength(sent.final_response, "utf8");
          assert.ok(bytes > 0 && bytes <= 16 * 1024);
          assert.ok(!sent.final_response.includes("\ufffd"));
        },
      );
    } finally {
      await srv.close();
    }
  });

  test("strictly fail-open on unreachable proxy and explicit stopHookActive=true", async () => {
    contract.resetStopHookGuard();
    const probe = http.createServer();
    await new Promise((r) => probe.listen(0, "127.0.0.1", r));
    const deadUrl = `http://127.0.0.1:${probe.address().port}`;
    await new Promise((r) => probe.close(r));

    await withEnv(
      { MODELWARDEN_BASE_URL: deadUrl, MODELWARDEN_DISCOVERY_FILE: path.join(TMP, "none.json") },
      async () => {
        const res = await contract.handleSessionStop({ client: undefined }, "oc-dead", { finalResponse: "done" });
        assert.equal(res.action, "allow");
        const skipped = await contract.handleSessionStop(
          { client: undefined },
          "oc-dead",
          { stopHookActive: true, finalResponse: "done" },
        );
        assert.equal(skipped.skipped, "stop_hook_active");
      },
    );
  });

  test("evicted sessionInfos child session still sends non-empty agent_id and never omits it", async () => {
    contract.resetStopHookGuard();
    contract.sessionInfos.clear();
    contract.sessionRoots.clear();

    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ action: "allow" }));
    });
    const childId = "oc-child-evicted-42";
    const parentId = "oc-parent-root-42";
    const client = {
      session: {
        get: async ({ path: p }) => {
          if (p.id === childId) return { data: { parentID: parentId, agent: "worker" } };
          return { data: { parentID: null } };
        },
        messages: async () => ({ data: [] }),
      },
    };
    try {
      await withEnv(
        { MODELWARDEN_BASE_URL: srv.url, MODELWARDEN_DISCOVERY_FILE: path.join(TMP, "none.json") },
        async () => {
          // Simulate a child whose root was resolved earlier, then LRU-evicted from sessionInfos (>256 sessions).
          const plugin = await mod.ModelWardenPlugin({ client, directory: TMP });
          await plugin.event({
            event: {
              type: "session.created",
              properties: { info: { id: parentId, parentID: null } },
            },
          });
          await plugin.event({
            event: {
              type: "session.created",
              properties: { info: { id: childId, parentID: parentId, agent: "worker" } },
            },
          });
          contract.sessionRoots.set(childId, parentId);
          for (let i = 0; i < 300; i += 1) {
            await plugin.event({
              event: {
                type: "session.created",
                properties: { info: { id: `oc-filler-${i}`, parentID: null } },
              },
            });
          }
          assert.equal(
            contract.sessionInfos.has(childId),
            false,
            "child session must have been LRU-evicted from sessionInfos",
          );
          assert.equal(contract.sessionRoots.get(childId), parentId);

          const res = await contract.handleSessionStop(
            { client },
            childId,
            { finalResponse: "Subagent finished." },
          );
          assert.equal(res.action, "allow");
          const stopReqs = srv.requests.filter((r) => r.url === "/v1/hooks/stop");
          assert.equal(stopReqs.length, 1);
          const sent = stopReqs[0].body;
          assert.equal(sent.session_id, parentId);
          assert.equal(
            sent.agent_id,
            contract.sanitizeLabel(childId, 128),
            "evicted child session MUST still send non-empty sanitized agent_id so parent leases stay intact",
          );
        },
      );
    } finally {
      await srv.close();
    }
  });

  test("v2 simultaneous session.idle + session.status=idle invokes /v1/hooks/stop once and preserves stopHookActiveSessions", async () => {
    contract.resetStopHookGuard();
    let releaseFirst;
    const firstResponded = new Promise((resolve) => {
      releaseFirst = resolve;
    });
    const srv = await startServer(async (req, res) => {
      if (req.url === "/v1/hooks/tool-call") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ decision: "none" }));
        return;
      }
      if (req.url === "/v1/hooks/stop") {
        await firstResponded;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ action: "bounce", challenge: "Verify tests before finishing." }));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    const client = {
      session: {
        get: async () => ({ data: { parentID: null } }),
        messages: async () => ({ data: [] }),
        promptAsync: async () => {},
      },
    };
    const sid = "oc-v2-dual-idle";
    try {
      await withEnv(
        { MODELWARDEN_BASE_URL: srv.url, MODELWARDEN_DISCOVERY_FILE: path.join(TMP, "none.json") },
        async () => {
          // 1. Concurrent dual-event (`session.idle` + `session.status=idle` fired together while in-flight)
          const pIdle = contract.handleSessionStop({ client }, sid, { finalResponse: "Done!" });
          const pStatusIdle = contract.handleSessionStop({ client }, sid, { finalResponse: "Done!" });

          const statusRes = await pStatusIdle;
          assert.equal(statusRes.action, "allow");
          assert.equal(statusRes.skipped, "stop_in_flight");

          releaseFirst();
          const idleRes = await pIdle;
          assert.equal(idleRes.action, "bounce");
          assert.equal(contract.stopHookActiveSessions.has(sid), true);

          // 2. Immediate trailing duplicate event within cooldown window MUST NOT delete stopHookActiveSessions!
          const trailingDup = await contract.handleSessionStop({ client }, sid, { finalResponse: "Done!" });
          assert.equal(trailingDup.action, "allow");
          assert.equal(trailingDup.skipped, "stop_dedupe_cooldown");
          assert.equal(
            contract.stopHookActiveSessions.has(sid),
            true,
            "duplicate idle inside cooldown must preserve stopHookActiveSessions",
          );

          const stopCallsAfterDual = srv.requests.filter((r) => r.url === "/v1/hooks/stop");
          assert.equal(stopCallsAfterDual.length, 1, "dual idle must call /v1/hooks/stop exactly once");

          // 3. New tool activity during the bounced turn clears the short cooldown,
          //    then when the bounced turn actually ends, stopHookActiveSessions stops re-entry!
          const plugin = await mod.ModelWardenPlugin({ client, directory: TMP });
          await plugin["tool.execute.before"](
            { tool: "bash", sessionID: sid, callID: "call-after-bounce" },
            { args: { command: "npm test" } },
          );
          assert.equal(
            contract.stopLastHandledAt.has(sid),
            false,
            "new tool activity must clear stopLastHandledAt cooldown",
          );
          assert.equal(
            contract.stopHookActiveSessions.has(sid),
            true,
            "tool activity must keep stopHookActiveSessions until the bounced turn actually ends",
          );

          // Bounced turn ends with dual events again: first consumes stopHookActiveSessions,
          // second is caught by cooldown -> STILL zero extra /v1/hooks/stop requests!
          const bouncedEnd1 = await contract.handleSessionStop({ client }, sid, { finalResponse: "Tests passed." });
          assert.equal(bouncedEnd1.action, "allow");
          assert.equal(bouncedEnd1.skipped, "stop_hook_active");
          assert.equal(contract.stopHookActiveSessions.has(sid), false);

          const bouncedEnd2 = await contract.handleSessionStop({ client }, sid, { finalResponse: "Tests passed." });
          assert.equal(bouncedEnd2.action, "allow");
          assert.equal(bouncedEnd2.skipped, "stop_dedupe_cooldown");

          const stopCallsFinal = srv.requests.filter((r) => r.url === "/v1/hooks/stop");
          assert.equal(stopCallsFinal.length, 1, "bounced turn end must never trigger a second /v1/hooks/stop");
        },
      );
    } finally {
      releaseFirst();
      await srv.close();
    }
  });

  test("H7-02: non-loopback plaintext HTTP endpoint is refused for /hooks/stop", async () => {
    contract.resetStopHookGuard();
    const client = {
      session: {
        get: async () => ({ data: { parentID: null } }),
        messages: async () => ({ data: [] }),
        promptAsync: async () => {
          throw new Error("must not bounce on untrusted remote HTTP");
        },
      },
    };
    await withEnv(
      { MODELWARDEN_BASE_URL: "http://proxy.example.test:3758", MODELWARDEN_DISCOVERY_FILE: path.join(TMP, "none.json") },
      async () => {
        const res = await contract.handleSessionStop({ client }, "oc-remote-http", { finalResponse: "Done." });
        assert.equal(res.action, "allow");
      },
    );
  });
});
