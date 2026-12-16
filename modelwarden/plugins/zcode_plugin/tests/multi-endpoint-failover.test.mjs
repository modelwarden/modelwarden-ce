import assert from "node:assert/strict";
import { spawn } from "node:child_process";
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
import { fileURLToPath, pathToFileURL } from "node:url";

const PACKAGE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HOOKS_DIR = path.join(PACKAGE, "modelwarden-zcode", "hooks");
const common = await import(pathToFileURL(path.join(HOOKS_DIR, "common.mjs")).href);

const {
  clearEndpointUnhealthy,
  endpointHealthFilePath,
  fnv1a32,
  markEndpointUnhealthy,
  orderEndpoints,
  readEndpointHealth,
  requestWithFailover,
  resolveSettings,
  writeEndpointHealth,
} = common;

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

test("orderEndpoints: priority, cooldown skip, last-resort cooling, auto-failback, and sticky FNV-1a", () => {
  const eps = [
    { baseUrl: "http://127.0.0.1:4702", priority: 2 },
    { baseUrl: "http://127.0.0.1:4701", priority: 1 },
    { baseUrl: "http://127.0.0.1:4703", priority: 3 },
  ];
  assert.deepEqual(
    orderEndpoints(eps, { sessionId: "zc-1", healthState: { version: 1, unhealthy: {} }, nowMs: 1000 }).map((e) => e.baseUrl),
    ["http://127.0.0.1:4701", "http://127.0.0.1:4702", "http://127.0.0.1:4703"],
  );

  const health = {
    version: 1,
    unhealthy: {
      "http://127.0.0.1:4701": { unhealthy_until_ms: 20_000 },
      "http://127.0.0.1:9997": { unhealthy_until_ms: 99_000 },
    },
  };
  assert.deepEqual(
    orderEndpoints(eps, { sessionId: "zc-1", healthState: health, nowMs: 10_000 }).map((e) => e.baseUrl),
    ["http://127.0.0.1:4702", "http://127.0.0.1:4703", "http://127.0.0.1:4701"],
  );
  assert.deepEqual(
    orderEndpoints(eps, { sessionId: "zc-1", healthState: health, nowMs: 20_000 }).map((e) => e.baseUrl),
    ["http://127.0.0.1:4701", "http://127.0.0.1:4702", "http://127.0.0.1:4703"],
  );

  const tied = [
    { baseUrl: "http://127.0.0.1:5201", priority: 1 },
    { baseUrl: "http://127.0.0.1:5202", priority: 1 },
    { baseUrl: "http://127.0.0.1:5203", priority: 1 },
  ];
  const r1 = orderEndpoints(tied, { sessionId: "zc-sticky-7", nowMs: 1000 }).map((e) => e.baseUrl);
  const r2 = orderEndpoints(tied, { sessionId: "zc-sticky-7", nowMs: 1000 }).map((e) => e.baseUrl);
  assert.deepEqual(r1, r2);
  assert.equal(r1[0], tied[fnv1a32("zc-sticky-7") % 3].baseUrl);
  const seen = new Set();
  for (let i = 0; i < 60; i += 1) {
    seen.add(orderEndpoints(tied, { sessionId: `zc-sess-${i}`, nowMs: 1000 })[0].baseUrl);
  }
  assert.equal(seen.size, 3);
});

test("endpoint-health.json security invariants: 0600 write, ignores corrupt/symlink/oversized/loose-mode", () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "mw-zc-health-"));
  const discFile = path.join(tmp, "client.json");
  const env = { HOME: tmp, MODELWARDEN_DISCOVERY_FILE: discFile };
  try {
    const healthPath = endpointHealthFilePath(env);
    assert.equal(markEndpointUnhealthy("http://127.0.0.1:4701", { env, nowMs: 5_000, cooldownMs: 15_000 }), true);
    if (!IS_WIN) {
      assert.equal(statSync(healthPath).mode & 0o777, 0o600);
    }
    assert.equal(readEndpointHealth(env).unhealthy["http://127.0.0.1:4701"]?.unhealthy_until_ms, 20_000);
    assert.equal(clearEndpointUnhealthy("http://127.0.0.1:4701", { env, nowMs: 6_000 }), true);
    assert.deepEqual(readEndpointHealth(env), { version: 1, unhealthy: {} });

    writeFileSync(healthPath, "{bad", { mode: 0o600 });
    assert.deepEqual(readEndpointHealth(env), { version: 1, unhealthy: {} });

    writeFileSync(healthPath, "z".repeat(20_000), { mode: 0o600 });
    assert.deepEqual(readEndpointHealth(env), { version: 1, unhealthy: {} });

    if (!IS_WIN) {
      writeEndpointHealth({ version: 1, unhealthy: { "http://127.0.0.1:4701": { unhealthy_until_ms: 99_999 } } }, env);
      chmodSync(healthPath, 0o644);
      assert.deepEqual(readEndpointHealth(env), { version: 1, unhealthy: {} });

      const decoy = path.join(tmp, "decoy.json");
      writeFileSync(decoy, JSON.stringify({ version: 1, unhealthy: { "http://127.0.0.1:4701": { unhealthy_until_ms: 99_999 } } }), { mode: 0o600 });
      rmSync(healthPath, { force: true });
      symlinkSync(decoy, healthPath);
      assert.deepEqual(readEndpointHealth(env), { version: 1, unhealthy: {} });
      assert.equal(markEndpointUnhealthy("http://127.0.0.1:4702", { env, nowMs: 5_000 }), false);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("multi-endpoint resolution: MODELWARDEN_URLS, sticky, settings.json, client.json", () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "mw-zc-resolve-"));
  const discFile = path.join(tmp, "client.json");
  const settingsFile = path.join(tmp, "settings.json");
  const keyFile = path.join(tmp, "ep2.key");
  writeFileSync(keyFile, "zc-ep2-key\n", { mode: 0o600 });

  try {
    const seq = resolveSettings({
      HOME: tmp,
      MODELWARDEN_DISCOVERY_FILE: discFile,
      MODELWARDEN_URLS: "http://127.0.0.1:4801,http://127.0.0.1:4802",
    });
    assert.deepEqual(seq.endpoints.map((e) => [e.baseUrl, e.priority]), [
      ["http://127.0.0.1:4801", 1],
      ["http://127.0.0.1:4802", 2],
    ]);

    const sticky = resolveSettings({
      HOME: tmp,
      MODELWARDEN_DISCOVERY_FILE: discFile,
      MODELWARDEN_URLS: "http://127.0.0.1:4801,http://127.0.0.1:4802",
      MODELWARDEN_LOAD_BALANCE: "sticky",
    });
    assert.deepEqual(sticky.endpoints.map((e) => [e.baseUrl, e.priority]), [
      ["http://127.0.0.1:4801", 1],
      ["http://127.0.0.1:4802", 1],
    ]);

    writeFileSync(
      settingsFile,
      JSON.stringify({
        api_key: "zc-global-key",
        endpoints: [
          { baseUrl: "http://127.0.0.1:4811", priority: 1 },
          { baseUrl: "http://127.0.0.1:4812", priority: 2, apiKeyFile: keyFile },
        ],
      }),
      { mode: 0o600 },
    );
    const fromSettings = resolveSettings({
      HOME: tmp,
      MODELWARDEN_DISCOVERY_FILE: discFile,
      MODELWARDEN_SETTINGS_FILE: settingsFile,
    });
    assert.deepEqual(fromSettings.endpoints.map((e) => [e.baseUrl, e.priority, e.key]), [
      ["http://127.0.0.1:4811", 1, "zc-global-key"],
      ["http://127.0.0.1:4812", 2, "zc-ep2-key"],
    ]);

    // Explicit MODELWARDEN_URL must not inherit settings.json global key.
    const override = resolveSettings({
      HOME: tmp,
      MODELWARDEN_DISCOVERY_FILE: discFile,
      MODELWARDEN_SETTINGS_FILE: settingsFile,
      MODELWARDEN_URL: "http://127.0.0.1:4821",
    });
    assert.equal(override.endpoints.length, 1);
    assert.equal(override.key, undefined);

    // client.json endpoints with dead local pid when >=2 endpoints.
    rmSync(settingsFile, { force: true });
    writeFileSync(
      discFile,
      JSON.stringify({
        version: 1,
        pid: 999999999,
        endpoints: [
          { base_url: "http://127.0.0.1:4831", priority: 1, client_key: { kind: "inline", value: "zdk1" } },
          { base_url: "http://127.0.0.1:4832", priority: 2, client_key: { kind: "file", path: keyFile } },
        ],
      }),
      { mode: 0o600 },
    );
    const fromDisc = resolveSettings({ HOME: tmp, MODELWARDEN_DISCOVERY_FILE: discFile });
    assert.deepEqual(fromDisc.endpoints.map((e) => [e.baseUrl, e.priority, e.key]), [
      ["http://127.0.0.1:4831", 1, "zdk1"],
      ["http://127.0.0.1:4832", 2, "zc-ep2-key"],
    ]);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("failover policy: 400/401/403/429 do NOT fail over; 504 gateway error DOES fail over", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "mw-zc-policy-"));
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
      HOME: tmp,
      MODELWARDEN_DISCOVERY_FILE: discFile,
      MODELWARDEN_URLS: `${s1.baseUrl},${s2.baseUrl}`,
    };
    const settings = resolveSettings(env);
    for (const status of [400, 401, 403, 429]) {
      primaryResponse = { status, body: JSON.stringify({ error: `status-${status}` }) };
      const r = await requestWithFailover(settings, "POST", "/v1/hooks/tool-call", {
        body: { client: "zcode", session_id: "zc-pol" },
        env,
        sessionId: "zc-pol",
      });
      assert.equal(r.response.status, status);
      assert.equal(s2.requests.length, 0);
    }

    primaryResponse = { status: 504, body: "Gateway Timeout" };
    const fo = await requestWithFailover(settings, "POST", "/v1/hooks/tool-call", {
      body: { client: "zcode", session_id: "zc-pol" },
      env,
      sessionId: "zc-pol",
    });
    assert.equal(fo.response.status, 200);
    assert.equal(s2.requests.length, 1);
    assert.ok(readEndpointHealth(env).unhealthy[s1.baseUrl]);
  } finally {
    await s1.close();
    await s2.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("live 2-server PreToolUse E2E: primary -> shutdown -> failover <2s & 0600 cache -> cooldown skip -> restart & expire -> auto-failback to #1 & clears cooldown", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "mw-zc-live2-"));
  const discFile = path.join(tmp, "client.json");
  let s1 = await startServer(({ res }) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ decision: "deny", reason: "zc-primary-1" }));
  });
  const s1Port = s1.port;
  const s1Url = s1.baseUrl;
  const s2 = await startServer(({ res }) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ decision: "deny", reason: "zc-secondary-2" }));
  });

  const env = {
    HOME: tmp,
    MODELWARDEN_DISCOVERY_FILE: discFile,
    MODELWARDEN_URLS: `${s1Url},${s2.baseUrl}`,
    MODELWARDEN_CONNECT_TIMEOUT_MS: "500",
    MODELWARDEN_FAILOVER_COOLDOWN_MS: "15000",
  };
  const hookInput = {
    hookEventName: "PreToolUse",
    sessionId: "zc-live-failover",
    toolName: "Bash",
    toolInput: { command: "echo hi" },
    cwd: tmp,
  };

  try {
    // 1. Primary #1 serves.
    const r1 = await runHook("pre-tool-use.mjs", hookInput, env);
    assert.equal(r1.code, 0);
    assert.match(r1.stdout, /zc-primary-1/);
    assert.equal(s1.requests.length, 1);
    assert.equal(s2.requests.length, 0);

    // 2. Shut down #1 -> fails over to #2 in < 2s and writes 0600 endpoint-health.json.
    await s1.close();
    s1 = null;
    const t0 = Date.now();
    const r2 = await runHook("pre-tool-use.mjs", hookInput, env);
    const elapsedMs = Date.now() - t0;
    assert.equal(r2.code, 0);
    assert.match(r2.stdout, /zc-secondary-2/);
    assert.ok(elapsedMs < 2000, `failover took ${elapsedMs} ms, expected < 2000 ms`);
    assert.equal(s2.requests.length, 1);

    const healthFile = endpointHealthFilePath(env);
    assert.equal(existsSync(healthFile), true);
    if (!IS_WIN) {
      assert.equal(statSync(healthFile).mode & 0o777, 0o600);
    }
    assert.ok(readEndpointHealth(env).unhealthy[s1Url]?.unhealthy_until_ms > Date.now());

    // 3. Restart #1 during cooldown -> skips #1, hits #2.
    s1 = await startServer(({ res }) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ decision: "deny", reason: "zc-primary-1-back" }));
    }, s1Port);
    const r3 = await runHook("pre-tool-use.mjs", hookInput, env);
    assert.equal(r3.code, 0);
    assert.match(r3.stdout, /zc-secondary-2/);
    assert.equal(s1.requests.length, 0);
    assert.equal(s2.requests.length, 2);

    // 4. Expire cooldown -> snaps back to #1 and clears cooldown.
    writeFileSync(
      healthFile,
      JSON.stringify({ version: 1, unhealthy: { [s1Url]: { unhealthy_until_ms: Date.now() - 100 } } }),
      { mode: 0o600 },
    );
    const r4 = await runHook("pre-tool-use.mjs", hookInput, env);
    assert.equal(r4.code, 0);
    assert.match(r4.stdout, /zc-primary-1-back/);
    assert.equal(s1.requests.length, 1);
    assert.equal(readEndpointHealth(env).unhealthy[s1Url], undefined);
  } finally {
    if (s1) await s1.close();
    await s2.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("connect timeout never shortens post-connect response wait", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "mw-zc-slow-"));
  const discFile = path.join(tmp, "client.json");
  const slow = await startServer(({ res }) => {
    setTimeout(() => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ decision: "none" }));
    }, 250);
  });
  try {
    const env = {
      HOME: tmp,
      MODELWARDEN_DISCOVERY_FILE: discFile,
      MODELWARDEN_URL: slow.baseUrl,
      MODELWARDEN_CONNECT_TIMEOUT_MS: "80",
    };
    const settings = resolveSettings(env);
    const res = await requestWithFailover(settings, "POST", "/v1/hooks/tool-call", {
      body: { client: "zcode", session_id: "zc-slow" },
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
