import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  clearEndpointUnhealthy,
  endpointHealthFilePath,
  fnv1a32,
  markEndpointUnhealthy,
  orderEndpoints,
  readEndpointHealth,
  requestWithFailover,
  resolveSettings,
  writeEndpointHealth,
} from "../modelwarden-agy/hooks/common.mjs";

const HOOKS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../modelwarden-agy/hooks");
const IS_WIN = process.platform === "win32";

function runHook(script, stdinObj, envOverrides = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [path.join(HOOKS_DIR, script)], {
      env: {
        PATH: process.env.PATH ?? "",
        ...envOverrides,
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (c) => (stdout += c));
    child.stderr.on("data", (c) => (stderr += c));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
    child.stdin.end(typeof stdinObj === "string" ? stdinObj : JSON.stringify(stdinObj));
  });
}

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

test("orderEndpoints: priority ordering, cooldown skip, last-resort fallback, auto-failback, and sticky FNV-1a", () => {
  const eps = [
    { baseUrl: "http://127.0.0.1:4002", priority: 2 },
    { baseUrl: "http://127.0.0.1:4001", priority: 1 },
    { baseUrl: "http://127.0.0.1:4003", priority: 3 },
  ];

  // Ascending priority when all ready.
  assert.deepEqual(
    orderEndpoints(eps, { sessionId: "sess-a", healthState: { version: 1, unhealthy: {} }, nowMs: 1000 }).map((e) => e.baseUrl),
    ["http://127.0.0.1:4001", "http://127.0.0.1:4002", "http://127.0.0.1:4003"],
  );

  // Cooldown moves #1 to end (last-resort cooling partition); #2 becomes first.
  const health = {
    version: 1,
    unhealthy: {
      "http://127.0.0.1:4001": { unhealthy_until_ms: 16_000 },
      "http://127.0.0.1:9999": { unhealthy_until_ms: 99_000 }, // unauthorized URL in cache is never injected
    },
  };
  assert.deepEqual(
    orderEndpoints(eps, { sessionId: "sess-a", healthState: health, nowMs: 5_000 }).map((e) => e.baseUrl),
    ["http://127.0.0.1:4002", "http://127.0.0.1:4003", "http://127.0.0.1:4001"],
  );

  // Expired cooldown (nowMs >= unhealthy_until_ms) automatically puts #1 back at the front.
  assert.deepEqual(
    orderEndpoints(eps, { sessionId: "sess-a", healthState: health, nowMs: 16_000 }).map((e) => e.baseUrl),
    ["http://127.0.0.1:4001", "http://127.0.0.1:4002", "http://127.0.0.1:4003"],
  );

  // Equal-priority sticky load balancing via deterministic 32-bit FNV-1a.
  const tied = [
    { baseUrl: "http://127.0.0.1:5001", priority: 1 },
    { baseUrl: "http://127.0.0.1:5002", priority: 1 },
    { baseUrl: "http://127.0.0.1:5003", priority: 1 },
  ];
  const firstRun = orderEndpoints(tied, { sessionId: "session-sticky-42", nowMs: 1000 }).map((e) => e.baseUrl);
  const secondRun = orderEndpoints(tied, { sessionId: "session-sticky-42", nowMs: 1000 }).map((e) => e.baseUrl);
  assert.deepEqual(firstRun, secondRun);
  const expectedStart = fnv1a32("session-sticky-42") % 3;
  assert.equal(firstRun[0], tied[expectedStart].baseUrl);

  // Distribution across many sessions hits all 3 tied endpoints.
  const picks = new Set();
  for (let i = 0; i < 60; i += 1) {
    picks.add(orderEndpoints(tied, { sessionId: `sticky-session-${i}`, nowMs: 1000 })[0].baseUrl);
  }
  assert.equal(picks.size, 3);
});

test("endpoint-health.json security: 0600 atomic write, ignores corrupt/symlink/oversized/world-readable", () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "mw-agy-health-"));
  const discFile = path.join(tmp, "client.json");
  const env = { MODELWARDEN_DISCOVERY_FILE: discFile };
  try {
    const healthPath = endpointHealthFilePath(env);
    assert.equal(healthPath, path.join(tmp, "endpoint-health.json"));

    assert.equal(markEndpointUnhealthy("http://127.0.0.1:4001/", { env, nowMs: 10_000, cooldownMs: 15_000 }), true);
    assert.equal(existsSync(healthPath), true);
    if (!IS_WIN) {
      assert.equal(statSync(healthPath).mode & 0o777, 0o600);
    }
    const read1 = readEndpointHealth(env);
    assert.equal(read1.unhealthy["http://127.0.0.1:4001"]?.unhealthy_until_ms, 25_000);

    // Clear removes entry.
    assert.equal(clearEndpointUnhealthy("http://127.0.0.1:4001", { env, nowMs: 11_000 }), true);
    assert.deepEqual(readEndpointHealth(env), { version: 1, unhealthy: {} });

    // Corrupt JSON ignored gracefully.
    writeFileSync(healthPath, "{not-valid-json", { mode: 0o600 });
    assert.deepEqual(readEndpointHealth(env), { version: 1, unhealthy: {} });

    // Oversized (>16 KiB) ignored gracefully.
    writeFileSync(healthPath, JSON.stringify({ version: 1, unhealthy: { a: { unhealthy_until_ms: 999999, pad: "x".repeat(20_000) } } }), { mode: 0o600 });
    assert.deepEqual(readEndpointHealth(env), { version: 1, unhealthy: {} });

    if (!IS_WIN) {
      // Loose permissions (0644) ignored gracefully.
      writeEndpointHealth({ version: 1, unhealthy: { "http://127.0.0.1:4001": { unhealthy_until_ms: 99_999 } } }, env);
      chmodSync(healthPath, 0o644);
      assert.deepEqual(readEndpointHealth(env), { version: 1, unhealthy: {} });

      // Symlink refused for both read and write.
      const decoy = path.join(tmp, "decoy.json");
      writeFileSync(decoy, JSON.stringify({ version: 1, unhealthy: { "http://127.0.0.1:4001": { unhealthy_until_ms: 99_999 } } }), { mode: 0o600 });
      rmSync(healthPath, { force: true });
      symlinkSync(decoy, healthPath);
      assert.deepEqual(readEndpointHealth(env), { version: 1, unhealthy: {} });
      assert.equal(markEndpointUnhealthy("http://127.0.0.1:4002", { env, nowMs: 10_000 }), false);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("multi-endpoint resolution: MODELWARDEN_URL, MODELWARDEN_URLS (priority vs sticky), settings.json, client.json", () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "mw-agy-resolve-"));
  const discFile = path.join(tmp, "client.json");
  const settingsFile = path.join(tmp, "settings.json");
  const keyFile = path.join(tmp, "ep2.key");
  writeFileSync(keyFile, "secret-ep2-key\n", { mode: 0o600 });

  try {
    // 1. MODELWARDEN_URLS sequential priorities 1, 2
    const seq = resolveSettings({
      MODELWARDEN_DISCOVERY_FILE: discFile,
      MODELWARDEN_URLS: "http://127.0.0.1:4101, http://127.0.0.1:4102",
    });
    assert.deepEqual(
      seq.endpoints.map((e) => [e.baseUrl, e.priority]),
      [["http://127.0.0.1:4101", 1], ["http://127.0.0.1:4102", 2]],
    );

    // 2. MODELWARDEN_URLS + MODELWARDEN_LOAD_BALANCE=sticky => equal priority 1
    const sticky = resolveSettings({
      MODELWARDEN_DISCOVERY_FILE: discFile,
      MODELWARDEN_URLS: "http://127.0.0.1:4101,http://127.0.0.1:4102",
      MODELWARDEN_LOAD_BALANCE: "sticky",
    });
    assert.deepEqual(
      sticky.endpoints.map((e) => [e.baseUrl, e.priority]),
      [["http://127.0.0.1:4101", 1], ["http://127.0.0.1:4102", 1]],
    );

    // 3. Settings file endpoints with global key/CA inheritance & per-endpoint key override
    writeFileSync(
      settingsFile,
      JSON.stringify({
        apiKey: "global-settings-key",
        endpoints: [
          { baseUrl: "http://127.0.0.1:4201", priority: 1 },
          { baseUrl: "http://127.0.0.1:4202", priority: 2, apiKeyFile: keyFile },
        ],
      }),
      { mode: 0o600 },
    );
    const fromSettings = resolveSettings({
      MODELWARDEN_DISCOVERY_FILE: discFile,
      MODELWARDEN_SETTINGS_FILE: settingsFile,
    });
    assert.deepEqual(
      fromSettings.endpoints.map((e) => [e.baseUrl, e.priority, e.addressSource]),
      [
        ["http://127.0.0.1:4201", 1, "settings file"],
        ["http://127.0.0.1:4202", 2, "settings file"],
      ],
    );
    assert.equal(fromSettings.keySource.kind, "static");

    // Explicit MODELWARDEN_URL must NOT inherit settings.json global key!
    const override = resolveSettings({
      MODELWARDEN_DISCOVERY_FILE: discFile,
      MODELWARDEN_SETTINGS_FILE: settingsFile,
      MODELWARDEN_URL: "http://127.0.0.1:4301",
    });
    assert.equal(override.endpoints.length, 1);
    assert.equal(override.baseUrl, "http://127.0.0.1:4301");
    assert.equal(override.keySource.kind, "none");

    // 4. client.json endpoints array (remove settings.json so discovery file applies; works even if local pid exited when >=2 endpoints)
    rmSync(settingsFile, { force: true });
    writeFileSync(
      discFile,
      JSON.stringify({
        version: 1,
        pid: 999999999,
        endpoints: [
          { base_url: "http://127.0.0.1:4401", priority: 1, client_key: { kind: "inline", value: "k1" } },
          { base_url: "http://127.0.0.1:4402", priority: 2, client_key: { kind: "file", path: keyFile } },
        ],
      }),
      { mode: 0o600 },
    );
    const fromDisc = resolveSettings({ MODELWARDEN_DISCOVERY_FILE: discFile });
    assert.deepEqual(
      fromDisc.endpoints.map((e) => [e.baseUrl, e.priority, e.addressSource]),
      [
        ["http://127.0.0.1:4401", 1, "discovery file"],
        ["http://127.0.0.1:4402", 2, "discovery file"],
      ],
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("failover policy: 401/403/429/400/valid-verdict NEVER fail over; 502/503/504 without MW body DOES fail over", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "mw-agy-policy-"));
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
    const settings = resolveSettings(env);

    for (const status of [400, 401, 403, 429]) {
      primaryResponse = { status, body: JSON.stringify({ error: `http-${status}` }) };
      const r = await requestWithFailover(settings, "POST", "/v1/hooks/tool-call", {
        body: { client: "antigravity", session_id: "sess-no-fo" },
        env,
        sessionId: "sess-no-fo",
      });
      assert.equal(r.response.status, status);
      assert.equal(s2.requests.length, 0, `HTTP ${status} must not fail over to #2`);
    }

    // Valid ModelWarden deny verdict must never fail over.
    primaryResponse = { status: 200, body: JSON.stringify({ decision: "deny", reason: "blocked" }) };
    const denyRes = await requestWithFailover(settings, "POST", "/v1/hooks/tool-call", {
      body: { client: "antigravity", session_id: "sess-no-fo" },
      env,
      sessionId: "sess-no-fo",
    });
    assert.equal(denyRes.response.status, 200);
    assert.equal(JSON.parse(denyRes.response.body).decision, "deny");
    assert.equal(s2.requests.length, 0);

    // 503 gateway error without ModelWarden verdict body DOES fail over to #2.
    primaryResponse = { status: 503, body: "<html>503 Service Temporarily Unavailable</html>" };
    const foRes = await requestWithFailover(settings, "POST", "/v1/hooks/tool-call", {
      body: { client: "antigravity", session_id: "sess-no-fo" },
      env,
      sessionId: "sess-no-fo",
    });
    assert.equal(foRes.response.status, 200);
    assert.equal(s2.requests.length, 1);
    assert.ok(readEndpointHealth(env).unhealthy[s1.baseUrl], "#1 marked unhealthy on 503 gateway error");
  } finally {
    await s1.close();
    await s2.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("live 2-server PreToolUse E2E: primary -> shutdown -> failover <2s & 0600 cache -> cooldown skip -> restart & expire -> auto-failback to #1 & clears cooldown", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "mw-agy-live2-"));
  const discFile = path.join(tmp, "client.json");
  let s1 = await startServer(({ res }) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ decision: "deny", reason: "from-primary-1" }));
  });
  const s1Port = s1.port;
  const s1Url = s1.baseUrl;
  const s2 = await startServer(({ res }) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ decision: "deny", reason: "from-secondary-2" }));
  });

  const env = {
    MODELWARDEN_DISCOVERY_FILE: discFile,
    MODELWARDEN_URLS: `${s1Url},${s2.baseUrl}`,
    MODELWARDEN_CONNECT_TIMEOUT_MS: "500",
    MODELWARDEN_FAILOVER_COOLDOWN_MS: "15000",
  };
  const hookInput = {
    conversationId: "traj-live-failover",
    cwd: tmp,
    workspacePaths: [tmp],
    toolCall: {
      id: "call_live_1",
      name: "run_command",
      args: { CommandLine: "echo hi" },
    },
  };

  try {
    // 1. Primary #1 serves.
    const r1 = await runHook("pre-tool-use.mjs", hookInput, env);
    assert.equal(r1.code, 0);
    assert.match(r1.stdout, /from-primary-1/);
    assert.equal(s1.requests.length, 1);
    assert.equal(s2.requests.length, 0);

    // 2. Shut down #1 -> fails over to #2 in < 2s and writes 0600 endpoint-health.json.
    await s1.close();
    s1 = null;
    const t0 = Date.now();
    const r2 = await runHook("pre-tool-use.mjs", hookInput, env);
    const elapsedMs = Date.now() - t0;
    assert.equal(r2.code, 0);
    assert.match(r2.stdout, /from-secondary-2/);
    assert.ok(elapsedMs < 2000, `failover took ${elapsedMs} ms, expected < 2000 ms`);
    assert.equal(s2.requests.length, 1);

    const healthFile = endpointHealthFilePath(env);
    assert.equal(existsSync(healthFile), true);
    if (!IS_WIN) {
      assert.equal(statSync(healthFile).mode & 0o777, 0o600);
    }
    const healthAfterFailover = readEndpointHealth(env);
    assert.ok(healthAfterFailover.unhealthy[s1Url]?.unhealthy_until_ms > Date.now());

    // 3. Restart #1 on same port while STILL in cooldown -> next call skips #1 and hits #2 directly.
    s1 = await startServer(({ res }) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ decision: "deny", reason: "from-primary-1-recovered" }));
    }, s1Port);
    const r3 = await runHook("pre-tool-use.mjs", hookInput, env);
    assert.equal(r3.code, 0);
    assert.match(r3.stdout, /from-secondary-2/);
    assert.equal(s1.requests.length, 0, "#1 must be skipped while cooling down");
    assert.equal(s2.requests.length, 2);

    // 4. Expire cooldown -> next call automatically snaps back to #1 and clears cooldown!
    writeFileSync(
      healthFile,
      JSON.stringify({ version: 1, unhealthy: { [s1Url]: { unhealthy_until_ms: Date.now() - 100 } } }),
      { mode: 0o600 },
    );
    const r4 = await runHook("pre-tool-use.mjs", hookInput, env);
    assert.equal(r4.code, 0);
    assert.match(r4.stdout, /from-primary-1-recovered/);
    assert.equal(s1.requests.length, 1, "auto-failback must route back to #1");
    assert.equal(s2.requests.length, 2);
    assert.equal(readEndpointHealth(env).unhealthy[s1Url], undefined, "successful #1 clears stale cooldown entry");
  } finally {
    if (s1) await s1.close();
    await s2.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("connect timeout never shortens post-connect response hold duration", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "mw-agy-slow-"));
  const discFile = path.join(tmp, "client.json");
  const slow = await startServer(({ res }) => {
    setTimeout(() => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ decision: "none" }));
    }, 250);
  });
  try {
    const env = {
      MODELWARDEN_DISCOVERY_FILE: discFile,
      MODELWARDEN_URL: slow.baseUrl,
      MODELWARDEN_CONNECT_TIMEOUT_MS: "80",
    };
    const settings = resolveSettings(env);
    const res = await requestWithFailover(settings, "POST", "/v1/hooks/tool-call", {
      body: { client: "antigravity", session_id: "sess-slow" },
      timeoutMs: 5_000,
      env,
    });
    assert.equal(res.response.status, 200);
    assert.equal(JSON.parse(res.response.body).decision, "none");
  } finally {
    await slow.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});
