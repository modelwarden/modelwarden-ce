import assert from "node:assert/strict";
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { ModelWardenPlugin } from "../modelwarden-opencode.js";

const C = ModelWardenPlugin._contract;
const IS_WIN = process.platform === "win32";

async function startServer(handler, port = 0) {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      let json;
      try { json = raw ? JSON.parse(raw) : undefined; } catch { /* ignore */ }
      requests.push({ method: req.method, url: req.url, headers: req.headers, body: json });
      handler({ req, res, body: json, requests });
    });
  });
  await new Promise((resolve) => server.listen(port, "127.0.0.1", resolve));
  const actualPort = server.address().port;
  return {
    server,
    port: actualPort,
    baseUrl: `http://127.0.0.1:${actualPort}`,
    requests,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

function withEnv(overrides, fn) {
  const saved = {};
  const keys = new Set([
    ...Object.keys(overrides),
    ...Object.keys(process.env).filter((k) => k.startsWith("MODELWARDEN_")),
  ]);
  for (const k of keys) {
    saved[k] = process.env[k];
    if (Object.prototype.hasOwnProperty.call(overrides, k) && overrides[k] !== undefined) {
      process.env[k] = overrides[k];
    } else {
      delete process.env[k];
    }
  }
  const restore = () => {
    for (const k of keys) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
  };
  try {
    const out = fn();
    if (out && typeof out.then === "function") {
      return out.finally(restore);
    }
    restore();
    return out;
  } catch (err) {
    restore();
    throw err;
  }
}

test("orderEndpoints: priority, cooldown skip, last-resort cooling, auto-failback, and sticky FNV-1a", () => {
  const eps = [
    { origin: "http://127.0.0.1:6102", priority: 2 },
    { origin: "http://127.0.0.1:6101", priority: 1 },
    { origin: "http://127.0.0.1:6103", priority: 3 },
  ];
  assert.deepEqual(
    C.orderEndpoints(eps, { sessionId: "oc-1", healthState: { version: 1, unhealthy: {} }, nowMs: 1000 }).map((e) => e.origin),
    ["http://127.0.0.1:6101", "http://127.0.0.1:6102", "http://127.0.0.1:6103"],
  );

  const health = {
    version: 1,
    unhealthy: {
      "http://127.0.0.1:6101": { unhealthy_until_ms: 20_000 },
      "http://127.0.0.1:9995": { unhealthy_until_ms: 99_000 },
    },
  };
  assert.deepEqual(
    C.orderEndpoints(eps, { sessionId: "oc-1", healthState: health, nowMs: 10_000 }).map((e) => e.origin),
    ["http://127.0.0.1:6102", "http://127.0.0.1:6103", "http://127.0.0.1:6101"],
  );
  assert.deepEqual(
    C.orderEndpoints(eps, { sessionId: "oc-1", healthState: health, nowMs: 20_000 }).map((e) => e.origin),
    ["http://127.0.0.1:6101", "http://127.0.0.1:6102", "http://127.0.0.1:6103"],
  );

  const tied = [
    { origin: "http://127.0.0.1:6201", priority: 1 },
    { origin: "http://127.0.0.1:6202", priority: 1 },
    { origin: "http://127.0.0.1:6203", priority: 1 },
  ];
  const r1 = C.orderEndpoints(tied, { sessionId: "oc-sticky-55", nowMs: 1000 }).map((e) => e.origin);
  const r2 = C.orderEndpoints(tied, { sessionId: "oc-sticky-55", nowMs: 1000 }).map((e) => e.origin);
  assert.deepEqual(r1, r2);
  assert.equal(r1[0], tied[C.fnv1a32("oc-sticky-55") % 3].origin);
  const seen = new Set();
  for (let i = 0; i < 60; i += 1) {
    seen.add(C.orderEndpoints(tied, { sessionId: `oc-s-${i}`, nowMs: 1000 })[0].origin);
  }
  assert.equal(seen.size, 3);
});

test("endpoint-health.json security invariants: 0600 write, rejects symlink/corrupt/oversized/loose-mode", () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "mw-oc-health-"));
  const discFile = path.join(tmp, "client.json");
  const env = { MODELWARDEN_DISCOVERY_FILE: discFile };
  try {
    const healthPath = C.endpointHealthFilePath(env);
    assert.equal(C.markEndpointUnhealthy("http://127.0.0.1:6101", { env, nowMs: 5_000, cooldownMs: 15_000 }), true);
    if (!IS_WIN) {
      assert.equal(statSync(healthPath).mode & 0o777, 0o600);
    }
    assert.equal(C.readEndpointHealth(env).unhealthy["http://127.0.0.1:6101"]?.unhealthy_until_ms, 20_000);
    assert.equal(C.clearEndpointUnhealthy("http://127.0.0.1:6101", { env, nowMs: 6_000 }), true);
    assert.deepEqual(C.readEndpointHealth(env), { version: 1, unhealthy: {} });

    writeFileSync(healthPath, "{bad", { mode: 0o600 });
    assert.deepEqual(C.readEndpointHealth(env), { version: 1, unhealthy: {} });

    writeFileSync(healthPath, "x".repeat(20_000), { mode: 0o600 });
    assert.deepEqual(C.readEndpointHealth(env), { version: 1, unhealthy: {} });

    if (!IS_WIN) {
      C.writeEndpointHealth({ version: 1, unhealthy: { "http://127.0.0.1:6101": { unhealthy_until_ms: 99_999 } } }, env);
      chmodSync(healthPath, 0o644);
      assert.deepEqual(C.readEndpointHealth(env), { version: 1, unhealthy: {} });

      const decoy = path.join(tmp, "decoy.json");
      writeFileSync(decoy, JSON.stringify({ version: 1, unhealthy: { "http://127.0.0.1:6101": { unhealthy_until_ms: 99_999 } } }), { mode: 0o600 });
      rmSync(healthPath, { force: true });
      symlinkSync(decoy, healthPath);
      assert.deepEqual(C.readEndpointHealth(env), { version: 1, unhealthy: {} });
      assert.equal(C.markEndpointUnhealthy("http://127.0.0.1:6102", { env, nowMs: 5_000 }), false);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("multi-endpoint resolution: MODELWARDEN_URLS, sticky, settings.json, client.json", () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "mw-oc-resolve-"));
  const discFile = path.join(tmp, "client.json");
  const settingsFile = path.join(tmp, "settings.json");
  const keyFile = path.join(tmp, "ep2.key");
  writeFileSync(keyFile, "oc-ep2-key\n", { mode: 0o600 });
  try {
    const seq = C.resolveProxy({
      MODELWARDEN_DISCOVERY_FILE: discFile,
      MODELWARDEN_URLS: "http://127.0.0.1:6301,http://127.0.0.1:6302",
    });
    assert.deepEqual(seq.endpoints.map((e) => [e.origin, e.priority]), [
      ["http://127.0.0.1:6301", 1],
      ["http://127.0.0.1:6302", 2],
    ]);

    const sticky = C.resolveProxy({
      MODELWARDEN_DISCOVERY_FILE: discFile,
      MODELWARDEN_URLS: "http://127.0.0.1:6301,http://127.0.0.1:6302",
      MODELWARDEN_LOAD_BALANCE: "sticky",
    });
    assert.deepEqual(sticky.endpoints.map((e) => [e.origin, e.priority]), [
      ["http://127.0.0.1:6301", 1],
      ["http://127.0.0.1:6302", 1],
    ]);

    writeFileSync(
      settingsFile,
      JSON.stringify({
        apiKey: "oc-settings-global",
        endpoints: [
          { baseUrl: "http://127.0.0.1:6311", priority: 1 },
          { baseUrl: "http://127.0.0.1:6312", priority: 2, apiKeyFile: keyFile },
        ],
      }),
      { mode: 0o600 },
    );
    const fromSettings = C.resolveProxy({
      MODELWARDEN_DISCOVERY_FILE: discFile,
      MODELWARDEN_SETTINGS_FILE: settingsFile,
    });
    assert.equal(fromSettings.endpoints.length, 2);
    assert.deepEqual(fromSettings.endpoints[0].keySpec, { kind: "inline", value: "oc-settings-global" });
    assert.deepEqual(fromSettings.endpoints[1].keySpec, { kind: "file", path: keyFile });

    // Explicit MODELWARDEN_URL does NOT inherit settings.json global key.
    const override = C.resolveProxy({
      MODELWARDEN_DISCOVERY_FILE: discFile,
      MODELWARDEN_SETTINGS_FILE: settingsFile,
      MODELWARDEN_URL: "http://127.0.0.1:6321",
    });
    assert.equal(override.endpoints.length, 1);
    assert.equal(override.keySpec, null);

    // client.json endpoints with dead local pid when >=2 endpoints.
    rmSync(settingsFile, { force: true });
    writeFileSync(
      discFile,
      JSON.stringify({
        version: 1,
        pid: 999999999,
        endpoints: [
          { base_url: "http://127.0.0.1:6331", priority: 1, client_key: { kind: "inline", value: "odk1" } },
          { base_url: "http://127.0.0.1:6332", priority: 2, client_key: { kind: "file", path: keyFile } },
        ],
      }),
      { mode: 0o600 },
    );
    const fromDisc = C.resolveProxy({ MODELWARDEN_DISCOVERY_FILE: discFile });
    assert.deepEqual(fromDisc.endpoints.map((e) => [e.origin, e.priority]), [
      ["http://127.0.0.1:6331", 1],
      ["http://127.0.0.1:6332", 2],
    ]);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("failover policy: 400/401/403/429 do NOT fail over; 503 without MW body DOES fail over", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "mw-oc-policy-"));
  const discFile = path.join(tmp, "client.json");
  let primaryResponse = { status: 401, body: JSON.stringify({ error: "unauthorized" }) };

  const s1 = await startServer(({ res }) => {
    res.writeHead(primaryResponse.status, { "Content-Type": "application/json" });
    res.end(primaryResponse.body);
  });
  const s2 = await startServer(({ res }) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ decision: "none" }));
  });

  try {
    const env = {
      MODELWARDEN_DISCOVERY_FILE: discFile,
      MODELWARDEN_URLS: `${s1.baseUrl},${s2.baseUrl}`,
    };
    await withEnv(env, async () => {
      const proxy = C.resolveProxy(process.env);
      for (const status of [400, 401, 403, 429]) {
        primaryResponse = { status, body: JSON.stringify({ error: `http-${status}` }) };
        const { response } = await C.modelWardenFetch(
          "/hooks/tool-call",
          { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ client: "opencode", session_id: "oc-pol" }) },
          proxy,
          { sessionId: "oc-pol", env: process.env },
        );
        assert.equal(response.status, status);
        assert.equal(s2.requests.length, 0);
      }

      primaryResponse = { status: 503, body: "<html>503 Service Unavailable</html>" };
      const { response: foRes } = await C.modelWardenFetch(
        "/hooks/tool-call",
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ client: "opencode", session_id: "oc-pol" }) },
        proxy,
        { sessionId: "oc-pol", env: process.env },
      );
      assert.equal(foRes.status, 200);
      assert.equal(s2.requests.length, 1);
      assert.ok(C.readEndpointHealth(process.env).unhealthy[s1.baseUrl]);
    });
  } finally {
    await s1.close();
    await s2.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("live 2-server OpenCode tool.execute.before E2E: primary -> shutdown -> failover <2s & 0600 cache -> cooldown skip -> restart & expire -> auto-failback & clears cooldown", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "mw-oc-live2-"));
  const discFile = path.join(tmp, "client.json");
  let s1 = await startServer(({ res }) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ decision: "deny", reason: "oc-primary-1" }));
  });
  const s1Port = s1.port;
  const s1Url = s1.baseUrl;
  const s2 = await startServer(({ res }) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ decision: "deny", reason: "oc-secondary-2" }));
  });

  const env = {
    MODELWARDEN_DISCOVERY_FILE: discFile,
    MODELWARDEN_URLS: `${s1Url},${s2.baseUrl}`,
    MODELWARDEN_CONNECT_TIMEOUT_MS: "500",
    MODELWARDEN_FAILOVER_COOLDOWN_MS: "15000",
    MODELWARDEN_SEND_CONTEXT: "0",
  };

  try {
    await withEnv(env, async () => {
      const fakeClient = {
        tui: { showToast: async () => {} },
        session: { get: async () => ({ data: { id: "oc-live-failover" } }), messages: async () => ({ data: [] }) },
      };
      const hooks = await ModelWardenPlugin({ client: fakeClient, directory: tmp });
      const callBefore = () =>
        hooks["tool.execute.before"](
          { tool: "bash", sessionID: "oc-live-failover", callID: "call-live-1" },
          { args: { command: "echo hi" } },
        );

      // 1. Primary #1 serves.
      await assert.rejects(callBefore, /oc-primary-1/);
      assert.equal(s1.requests.length, 1);
      assert.equal(s2.requests.length, 0);

      // 2. Shut down #1 -> fails over to #2 in < 2s and writes 0600 endpoint-health.json.
      await s1.close();
      s1 = null;
      const t0 = Date.now();
      await assert.rejects(callBefore, /oc-secondary-2/);
      const elapsedMs = Date.now() - t0;
      assert.ok(elapsedMs < 2000, `failover took ${elapsedMs} ms, expected < 2000 ms`);
      assert.equal(s2.requests.length, 1);

      const healthFile = C.endpointHealthFilePath(process.env);
      assert.equal(existsSync(healthFile), true);
      if (!IS_WIN) {
        assert.equal(statSync(healthFile).mode & 0o777, 0o600);
      }
      assert.ok(C.readEndpointHealth(process.env).unhealthy[s1Url]?.unhealthy_until_ms > Date.now());

      // 3. Restart #1 during cooldown -> skips #1, hits #2.
      s1 = await startServer(({ res }) => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ decision: "deny", reason: "oc-primary-1-back" }));
      }, s1Port);
      await assert.rejects(callBefore, /oc-secondary-2/);
      assert.equal(s1.requests.length, 0);
      assert.equal(s2.requests.length, 2);

      // 4. Expire cooldown -> snaps back to #1 and clears cooldown!
      writeFileSync(
        healthFile,
        JSON.stringify({ version: 1, unhealthy: { [s1Url]: { unhealthy_until_ms: Date.now() - 100 } } }),
        { mode: 0o600 },
      );
      await assert.rejects(callBefore, /oc-primary-1-back/);
      assert.equal(s1.requests.length, 1);
      assert.equal(C.readEndpointHealth(process.env).unhealthy[s1Url], undefined);
    });
  } finally {
    if (s1) await s1.close();
    await s2.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("connect timeout never shortens post-connect response wait", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "mw-oc-slow-"));
  const discFile = path.join(tmp, "client.json");
  const slow = await startServer(({ res }) => {
    setTimeout(() => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ decision: "none" }));
    }, 250);
  });
  try {
    await withEnv({
      MODELWARDEN_DISCOVERY_FILE: discFile,
      MODELWARDEN_URL: slow.baseUrl,
      MODELWARDEN_CONNECT_TIMEOUT_MS: "80",
    }, async () => {
      const proxy = C.resolveProxy(process.env);
      const { response } = await C.modelWardenFetch(
        "/hooks/tool-call",
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ client: "opencode", session_id: "oc-slow" }) },
        proxy,
        { env: process.env },
      );
      assert.equal(response.status, 200);
      assert.equal((await response.json()).decision, "none");
    });
  } finally {
    await slow.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});
