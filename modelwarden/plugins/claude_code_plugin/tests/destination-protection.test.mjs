// K-72 destination proof: real hook processes, private stores, owned receivers.
// Fixtures are retained; this packet never reaches the owner's listener.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { test as nativeTest } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const PACKAGE = process.env.MODELWARDEN_TEST_PACKAGE_ROOT
  ? path.resolve(process.env.MODELWARDEN_TEST_PACKAGE_ROOT)
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SECRET = "k72d-fixture-credential-never-print";
const CALL_MARKER = "K72D_CONTROLLED_CALL_BODY";
const VECTORS = JSON.parse(readFileSync(new URL("./fixtures/proxy-origin-vectors.json", import.meta.url), "utf8"));
const test = (name, run) => nativeTest(name, run);

async function receiver(t, handler) {
  const counts = { connect: 0, request: 0, body: 0 };
  const messages = [];
  const server = http.createServer((request, response) => {
    counts.request += 1;
    const chunks = [];
    request.on("data", (chunk) => { counts.body += chunk.length; chunks.push(chunk); });
    request.on("end", () => {
      messages.push({ path: request.url, body: Buffer.concat(chunks).toString("utf8") });
      if (handler) { handler(request, response); return; }
      response.setHeader("content-type", "application/json");
      response.end(JSON.stringify({ status: "ok", decision: "none" }));
    });
  });
  server.on("connection", () => { counts.connect += 1; });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => { server.closeAllConnections(); server.close(resolve); }));
  const port = server.address().port;
  return { port, url: `http://127.0.0.1:${port}`, counts, messages };
}

function fixture(destination, extraPorts = []) {
  const root = mkdtempSync(path.join(tmpdir(), "mw-k72d-"));
  const packageRoot = path.join(root, "package");
  cpSync(path.join(PACKAGE, "modelwarden-cc"), path.join(packageRoot, "modelwarden-cc"), { recursive: true });
  const hooks = path.join(packageRoot, "modelwarden-cc", "hooks");
  const defaultsFile = path.join(hooks, "defaults.json");
  writeFileSync(defaultsFile, JSON.stringify({ proxy_url: destination.url }), { mode: 0o644 });
  if (process.platform !== "win32") chmodSync(defaultsFile, 0o644);
  const env = { PATH: process.env.PATH, HOME: root,
    MODELWARDEN_DISCOVERY_FILE: path.join(root, "config", "missing-discovery.json"),
    MODELWARDEN_CLIENT_API_KEY: SECRET,
    CLAUDE_PLUGIN_OPTION_SEND_HOST_IDENTITY: "false",
  };
  for (const name of ["CONFIG", "DATA", "STATE", "CACHE", "RUNTIME"]) {
    const directory = path.join(root, name.toLowerCase());
    mkdirSync(directory, { mode: 0o700 });
    env[name === "RUNTIME" ? "XDG_RUNTIME_DIR" : `XDG_${name}_HOME`] = directory;
  }
  env.CLAUDE_PLUGIN_DATA = env.XDG_DATA_HOME;
  const events = path.join(root, "transport.jsonl");
  const counter = path.join(root, "counter.cjs");
  const transcript = path.join(root, "transcript.jsonl");
  writeFileSync(transcript, JSON.stringify({ type: "user", message: { role: "user", content: CALL_MARKER } }) + "\n", { mode: 0o600 });
  if (process.platform !== "win32") chmodSync(transcript, 0o600);
  writeFileSync(counter, `const fs=require('node:fs'),http=require('node:http'),https=require('node:https'),net=require('node:net'),dns=require('node:dns');
const stringify=JSON.stringify,append=fs.appendFileSync;
const log=kind=>append(${JSON.stringify(events)},stringify({kind})+'\\n');
const NativeURL=globalThis.URL;let preparedURL=null;
const prepared=(url,value)=>{if(String(value).includes('/v1/hooks/')||String(value).endsWith('/health')){preparedURL=url;log('prepared_url')}};
globalThis.URL=class extends NativeURL{get pathname(){return super.pathname}set pathname(value){super.pathname=value;prepared(this,value)}get search(){return super.search}set search(value){super.search=value;prepared(this,value)}get hash(){return super.hash}set hash(value){super.hash=value;prepared(this,value)}};
const ports=new Set(${JSON.stringify([destination.port, ...extraPorts])});
const originalRead=fs.readFileSync;fs.readFileSync=function(file,...args){if(String(file)===${JSON.stringify(transcript)})log('context');return originalRead.call(this,file,...args)};
const originalOpen=fs.openSync;fs.openSync=function(file,...args){if(String(file)===${JSON.stringify(transcript)})log('context');return originalOpen.call(this,file,...args)};
JSON.stringify=function(value,...args){const result=stringify.call(this,value,...args);if(value?.client==='claude-code'&&typeof value.session_id==='string'&&typeof result==='string'&&result.includes(${JSON.stringify(CALL_MARKER)}))log('serialize');return result};
for(const transport of [http,https]){const original=transport.request;transport.request=function(target,...args){log('request');if(preparedURL&&target!==preparedURL){log('reparsed_target');throw Error('classified URL object was replaced')}const parsed=typeof target==='string'?new NativeURL(target):target;const port=Number(parsed?.port||(parsed?.protocol==='https:'?443:80));if(!ports.has(port))throw Error('private fixture refuses an unowned endpoint');return original.call(this,target,...args)}}
const connect=net.Socket.prototype.connect;net.Socket.prototype.connect=function(...args){log('connect');const first=Array.isArray(args[0])?args[0][0]:args[0];if(!ports.has(Number(first?.port??first)))throw Error('private fixture refuses an unowned socket');return connect.apply(this,args)};
const lookup=dns.lookup;dns.lookup=function(host,...args){log('dns');if(host!=='proxy.example.test')throw Error('private fixture refuses DNS');const callback=args.pop(),options=args[0];process.nextTick(()=>options?.all?callback(null,[{address:'127.0.0.1',family:4}]):callback(null,'127.0.0.1',4))};
require('node:module').syncBuiltinESMExports();log('loaded');`, { mode: 0o600 });
  return { root, hooks, env, events, counter, transcript };
}

function transportCounts(f) {
  const rows = existsSync(f.events)
    ? readFileSync(f.events, "utf8").trim().split("\n").filter(Boolean).map(JSON.parse) : [];
  return Object.fromEntries(["loaded", "dns", "connect", "request", "serialize", "context", "prepared_url", "reparsed_target"]
    .map((kind) => [kind, rows.filter((row) => row.kind === kind).length]));
}

function input(f, event) {
  return { hook_event_name: event, session_id: "k72d-private-session", tool_use_id: "k72d-private-call",
    transcript_path: f.transcript, permission_mode: "default", tool_name: "Bash",
    tool_input: { command: `printf '%s' '${CALL_MARKER}'` } };
}

function run(f, script, event, overrides = {}, eventOverrides = {}, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--require", f.counter, path.join(f.hooks, script)], {
      env: { ...f.env, ...overrides }, stdio: ["pipe", "pipe", "pipe"], timeout: timeoutMs,
    });
    let stdout = "", stderr = "";
    child.stdout.on("data", (chunk) => { stdout += chunk; });
    child.stderr.on("data", (chunk) => { stderr += chunk; });
    child.on("error", reject);
    child.on("close", (code) => {
      try {
        assert.equal(code, 0, `hook failed: ${stderr}`);
        assert.ok(!stdout.includes(SECRET) && !stderr.includes(SECRET), "fixture credential appeared in hook output");
        resolve({ stdout, stderr });
      } catch (error) { reject(error); }
    });
    child.stdin.on("error", (error) => { if (error.code !== "EPIPE") reject(error); });
    child.stdin.end(JSON.stringify({ ...input(f, event), ...eventOverrides }));
  });
}

function assertNoSend(f, destination, label) {
  // Context/body markers exercise tool-call work. Health and mode posts have
  // no such body; request/connect/DNS and receiver counters cover those sends.
  const counts = transportCounts(f);
  assert.equal(counts.loaded, 1, "the process transport counter must load");
  assert.deepEqual({ dns: counts.dns, connect: counts.connect, request: counts.request, serialize: counts.serialize, context: counts.context },
    { dns: 0, connect: 0, request: 0, serialize: 0, context: 0 }, `${label}: controlled work started before destination admission`);
  assert.deepEqual(destination.counts, { connect: 0, request: 0, body: 0 }, `${label}: owned receiver saw a send`);
}

test("K72D-health-packaged-credential-zero-send", async (t) => {
  const destination = await receiver(t);
  const f = fixture(destination);
  await run(f, "session-start.mjs", "SessionStart");
  assertNoSend(f, destination, "K72D-health-packaged-credential-zero-send");
});

test("K72D-tool-packaged-credential-zero-send", async (t) => {
  const destination = await receiver(t);
  const f = fixture(destination);
  await run(f, "pre-tool-use.mjs", "PreToolUse");
  assertNoSend(f, destination, "K72D-tool-packaged-credential-zero-send");
});

test("K72D-built-in-credential-zero-send", async (t) => {
  for (const [script, event] of [["session-start.mjs", "SessionStart"], ["pre-tool-use.mjs", "PreToolUse"]]) {
    const destination = await receiver(t);
    const f = fixture(destination);
    writeFileSync(path.join(f.hooks, "defaults.json"), "{}");
    await run(f, script, event);
    // The preload refuses every unowned endpoint before a socket. A guard
    // omission is still caught by request/context counters, with no :3758 send.
    assertNoSend(f, destination, `built-in/${event}`);
  }
});

for (const row of [
  { name: "username-only", info: "fixture-user", decoded: "fixture-user:" },
  { name: "password-only", info: `:${SECRET}`, decoded: `:${SECRET}` },
  { name: "both", info: `fixture-user:${SECRET}`, decoded: `fixture-user:${SECRET}` },
  { name: "percent-encoded", info: "fixture%2Duser:fixture%2Dpassword", decoded: "fixture-user:fixture-password" },
  { name: "empty-control", info: "", decoded: "" },
]) {
  test(`K72D-userinfo ${row.name}`, async (t) => {
    for (const scheme of row.decoded ? ["http", "https"] : ["http"]) {
      let expectedAuthSeen = false;
      let anyAuthSeen = false;
      const destination = await receiver(t, (incoming, response) => {
        anyAuthSeen = incoming.headers.authorization !== undefined;
        expectedAuthSeen = incoming.headers.authorization === "Basic " + Buffer.from(row.decoded).toString("base64");
        response.setHeader("content-type", "application/json");
        response.end('{"status":"ok"}');
      });
      const f = fixture(destination);
      delete f.env.MODELWARDEN_CLIENT_API_KEY;
      const chosen = `${scheme}://${row.info}@127.0.0.1:${destination.port}`;
      writeFileSync(path.join(f.hooks, "defaults.json"), JSON.stringify({ proxy_url: chosen }), { mode: 0o644 });
      if (process.platform !== "win32") chmodSync(path.join(f.hooks, "defaults.json"), 0o644);
      await run(f, "session-start.mjs", "SessionStart");
      if (!row.decoded) {
        assert.equal(destination.counts.request, 1, "empty userinfo retains the ordinary keyless fallback");
        assert.equal(anyAuthSeen, false);
        continue;
      }
      assertNoSend(f, destination, `userinfo/${row.name}/${scheme}`);
      if (scheme === "http") {
        // Same address and credential, chosen explicitly, must really send.
        await run(f, "session-start.mjs", "SessionStart", { MODELWARDEN_BASE_URL: chosen });
        assert.equal(destination.counts.request, 1);
        assert.equal(expectedAuthSeen, true, "the explicit positive must carry the expected fixture Basic auth");
      }
    }
  });
}

test("K72D-options-auth-is-not-forwarded", async (t) => {
  const api = await commonModule();
  let authSeen = false;
  const destination = await receiver(t, (incoming, response) => {
    authSeen = incoming.headers.authorization !== undefined;
    response.end('{"ok":true}');
  });
  const f = fixture(destination);
  delete f.env.MODELWARDEN_CLIENT_API_KEY;
  const settings = api.resolveSettings(f.env, { hooksDir: f.hooks });
  await api.request("GET", api.prepareRequest(settings, "/health"), { auth: SECRET, timeoutMs: 1000 });
  assert.equal(destination.counts.request, 1);
  assert.equal(authSeen, false, "request constructs its options and does not forward caller auth");
});

test("K72D-explicit-positive-proves-counter", async (t) => {
  const destination = await receiver(t);
  const f = fixture(destination);
  await run(f, "pre-tool-use.mjs", "PreToolUse", {
    MODELWARDEN_BASE_URL: `http://proxy.example.test:${destination.port}`,
    MODELWARDEN_ALLOW_INSECURE_HTTP: "1",
  });
  const counts = transportCounts(f);
  assert.equal(counts.loaded, 1);
  assert.ok(counts.dns > 0 && counts.connect > 0 && counts.request > 0 && counts.serialize > 0 && counts.context > 0,
    `the explicit process must exercise every counter: ${JSON.stringify(counts)}`);
  assert.equal(destination.counts.request, 1);
  assert.ok(destination.counts.body > 0);
  assert.ok(destination.messages[0].body.includes(CALL_MARKER));
});

async function destinationModule() {
  return import(pathToFileURL(path.join(PACKAGE, "modelwarden-cc/hooks/destination.mjs")));
}

async function commonModule() {
  return import(pathToFileURL(path.join(PACKAGE, "modelwarden-cc/hooks/common.mjs")));
}

function writeDiscovery(f, destination, clientKey = { kind: "inline", value: SECRET }) {
  writeFileSync(f.env.MODELWARDEN_DISCOVERY_FILE, JSON.stringify({
    version: 1, pid: process.pid, base_url: destination.url, client_key: clientKey,
  }), { mode: 0o600 });
}

for (const row of VECTORS.url_cases) {
  test(`K72D-URL ${row.id}`, async () => {
    const { inspectDestination } = await destinationModule();
    const result = inspectDestination(row.raw);
    assert.equal(result.parsed, row.parsed, row.id);
    assert.equal(result.local, row.local, row.id);
    assert.equal(result.comparable, row.comparable, row.id);
    if ("origin" in row) assert.equal(result.origin, row.origin, row.id);
    if ("base_path" in row) assert.equal(result.basePath, row.base_path, row.id);
    if ("remote_exempt" in row) assert.equal(result.remoteExempt, row.remote_exempt, row.id);
  });
}

for (const row of VECTORS.comparison_cases) {
  test(`K72D-origin ${row.id}`, async () => {
    const { inspectDestination, sameLegacyDestination } = await destinationModule();
    const saved = inspectDestination(row.saved);
    const before = saved.url?.href;
    assert.equal(sameLegacyDestination(saved, row.discovery), row.matches, row.id);
    assert.equal(saved.url?.href, before, "inference must never repoint the saved destination");
  });
}

for (const row of VECTORS.policy_cases) {
  test(`K72D-policy ${row.id}`, async () => {
    const { destinationPolicy } = await destinationModule();
    const result = destinationPolicy({ raw: row.raw, source: row.source, credential: row.credential,
      discovery: row.discovery, discoveryCurrent: row.discovery_current, control: row.control });
    assert.equal(result.allow, row.allow, row.id);
  });
}

test("K72D-L21-redirect-never-connects-to-loopback-location", async (t) => {
  for (const status of [307, 308]) {
    const sink = await receiver(t);
    const origin = await receiver(t, (_request, response) => {
      response.writeHead(status, { location: `${sink.url}/redirect-sink` });
      response.end();
    });
    const f = fixture(origin, [sink.port]);
    await run(f, "pre-tool-use.mjs", "PreToolUse", {
      MODELWARDEN_BASE_URL: `http://proxy.example.test:${origin.port}`,
      MODELWARDEN_ALLOW_INSECURE_HTTP: "1",
    });
    assert.equal(origin.counts.request, 1, "the explicit initial origin must really answer");
    assert.deepEqual(sink.counts, { connect: 0, request: 0, body: 0 }, `redirect ${status} was followed`);
  }
});

test("K72D-L22-controlled-transport-ignores-environment-proxy", async (t) => {
  const destination = await receiver(t);
  const proxy = await receiver(t);
  const f = fixture(destination, [proxy.port]);
  const proxyAddress = `http://fixture-user:fixture-password@127.0.0.1:${proxy.port}`;
  const env = { HTTP_PROXY: proxyAddress, HTTPS_PROXY: proxyAddress, http_proxy: proxyAddress,
    https_proxy: proxyAddress, NO_PROXY: "", no_proxy: "", NODE_USE_ENV_PROXY: "1" };
  // Positive control: this runtime's ambient agent can really reach the
  // owned proxy. The controlled transport must then bypass that agent.
  writeFileSync(path.join(f.hooks, "proxy-positive.mjs"), `import http from 'node:http';
const req=http.request(new URL('http://proxy.example.test:${destination.port}/proxy-positive'),r=>{r.resume();r.on('end',()=>{})});req.on('error',()=>process.exitCode=1);req.end();`);
  await run(f, "proxy-positive.mjs", "SessionStart", env);
  assert.ok(proxy.counts.request > 0, "the environment-proxy positive control must reach its receiver");
  const before = { ...proxy.counts };
  await run(f, "pre-tool-use.mjs", "PreToolUse", {
    ...env,
    MODELWARDEN_BASE_URL: `http://proxy.example.test:${destination.port}`,
    MODELWARDEN_ALLOW_INSECURE_HTTP: "1",
  });
  assert.deepEqual(proxy.counts, before, "the controlled send used an ambient proxy");
  assert.equal(destination.counts.request, 1);
});

test("K72D-L23-admitted-URL-object-is-the-transport-target", async (t) => {
  for (const suffix of ["", "/gateway", "/?fixture=1", "/#fixture"]) {
   for (const [script, event] of [["pre-tool-use.mjs", "PreToolUse"], ["session-start.mjs", "SessionStart"]]) {
    const destination = await receiver(t);
    const f = fixture(destination);
    await run(f, script, event, {
      MODELWARDEN_BASE_URL: `http://proxy.example.test:${destination.port}${suffix}`,
      MODELWARDEN_ALLOW_INSECURE_HTTP: "1",
    });
    const counts = transportCounts(f);
    assert.equal(counts.prepared_url, 1, "one final request URL is prepared");
    assert.equal(counts.reparsed_target, 0, "transport must receive that exact URL object");
    assert.equal(destination.counts.request, 1);
   }
  }
});

test("K72D-L25-refused-send-does-not-echo-keys-or-query", async (t) => {
  const destination = await receiver(t);
  const f = fixture(destination);
  const query = "k72d-private-query-never-print";
  writeFileSync(path.join(f.hooks, "defaults.json"), JSON.stringify({ proxy_url: `${destination.url}/?secret=${SECRET}&query=${query}` }));
  for (const [script, event] of [["session-start.mjs", "SessionStart"], ["pre-tool-use.mjs", "PreToolUse"]]) {
    const result = await run(f, script, event);
    assert.ok(!`${result.stdout}${result.stderr}`.includes(query), "refused-send output echoed its full query");
    assert.ok(!`${result.stdout}${result.stderr}`.includes("?secret="));
  }
  assert.deepEqual(destination.counts, { connect: 0, request: 0, body: 0 });
});

test("K72D-L25-explicit-error-displays-no-userinfo-or-query", async (t) => {
  const destination = await receiver(t, (_request, response) => {
    response.writeHead(500, { "content-type": "application/json" });
    response.end(JSON.stringify({ error: "fixture refusal" }));
  });
  const f = fixture(destination);
  const query = "k72d-explicit-query-never-print";
  const chosen = `http://fixture:${SECRET}@proxy.example.test:${destination.port}/?secret=${query}`;
  const result = await run(f, "session-start.mjs", "SessionStart", { MODELWARDEN_BASE_URL: chosen });
  assert.equal(destination.counts.request, 1);
  assert.ok(!`${result.stdout}${result.stderr}`.includes(query));
  assert.ok(!`${result.stdout}${result.stderr}`.includes("fixture:"));
});

test("K72D-L25-deny-audit-link-displays-no-userinfo-or-base-query", async (t) => {
  const audit = "/admin/audit?event_id=0b1f6a52-7c1e-4a39-9d3b-5a3e2f4c8d10";
  const destination = await receiver(t, (_request, response) => {
    response.setHeader("content-type", "application/json");
    response.end(JSON.stringify({ decision: "deny", reason: "fixture denial", details: { audit_url: audit } }));
  });
  const f = fixture(destination);
  const query = "k72d-deny-query-never-print";
  const chosen = `http://fixture:${SECRET}@proxy.example.test:${destination.port}/gateway?secret=${query}`;
  const result = await run(f, "pre-tool-use.mjs", "PreToolUse", {
    MODELWARDEN_BASE_URL: chosen,
    MODELWARDEN_ALLOW_INSECURE_HTTP: "1",
  });
  assert.equal(destination.counts.request, 1);
  assert.equal(JSON.parse(result.stdout).hookSpecificOutput.permissionDecision, "deny");
  assert.ok(result.stdout.includes(`http://proxy.example.test:${destination.port}/gateway${audit}`));
  assert.ok(!`${result.stdout}${result.stderr}`.includes(query));
  assert.ok(!`${result.stdout}${result.stderr}`.includes("fixture:"));
});

test("K72D-configured-credential-sources-cover-health-and-outcomes", async (t) => {
  for (const source of ["option", "helper-cold", "helper-cached"]) {
    for (const [script, event] of [["session-start.mjs", "SessionStart"], ["pre-tool-use.mjs", "PreToolUse"],
      ["tool-outcome.mjs", "PostToolUse"]]) {
      const destination = await receiver(t);
      const f = fixture(destination);
      delete f.env.MODELWARDEN_CLIENT_API_KEY;
      const helperLog = path.join(f.root, "helper-runs");
      if (source === "option") f.env.CLAUDE_PLUGIN_OPTION_CLIENT_API_KEY = SECRET;
      else {
        const helper = path.join(f.root, "key-helper.mjs");
        writeFileSync(helper, `import fs from 'node:fs';fs.appendFileSync(${JSON.stringify(helperLog)},'run\\n');console.log(${JSON.stringify(SECRET)});`);
        f.env.CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER = `"${process.execPath}" "${helper}"`;
        if (source === "helper-cached") {
          const api = await commonModule();
          const explicit = api.resolveSettings({ ...f.env, MODELWARDEN_BASE_URL: destination.url }, { hooksDir: f.hooks });
          await api.obtainClientKey(explicit, { runHelper: async () => SECRET });
        }
      }
      await run(f, script, event);
      assertNoSend(f, destination, `${source}/${event}`);
      assert.ok(!existsSync(helperLog), "a rejected destination must not execute a cold or cached helper");
    }
  }
});

test("K72D-current-discovery-inline-and-file-positive", async (t) => {
  for (const kind of ["inline", "file"]) {
    const destination = await receiver(t);
    const f = fixture(destination);
    delete f.env.MODELWARDEN_CLIENT_API_KEY;
    const keyFile = path.join(f.root, "fixture-client.key");
    writeFileSync(keyFile, SECRET, { mode: 0o600 });
    writeDiscovery(f, destination, kind === "file" ? { kind, path: keyFile } : { kind, value: SECRET });
    await run(f, "pre-tool-use.mjs", "PreToolUse");
    assert.equal(destination.counts.request, 1, kind);
    assert.ok(destination.messages[0].body.includes(CALL_MARKER));
  }
});

test("K72D-401-discovery-loss-refuses-before-cache-drop-or-helper-refresh", async (t) => {
  let f;
  const destination = await receiver(t, (_request, response) => {
    writeFileSync(f.env.MODELWARDEN_DISCOVERY_FILE, "{}");
    response.writeHead(401, { "content-type": "application/json" });
    response.end(JSON.stringify({ error: "fixture rejects its first key" }));
  });
  f = fixture(destination);
  delete f.env.MODELWARDEN_CLIENT_API_KEY;
  const helperLog = path.join(f.root, "refresh-helper-runs");
  const helper = path.join(f.root, "refresh-helper.mjs");
  writeFileSync(helper, `import fs from 'node:fs';fs.appendFileSync(${JSON.stringify(helperLog)},'x');console.log(${JSON.stringify(SECRET)});`);
  f.env.CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER = `"${process.execPath}" "${helper}"`;
  writeDiscovery(f, destination, { kind: "none" });
  await run(f, "pre-tool-use.mjs", "PreToolUse");
  assert.equal(destination.counts.request, 1, "no second send may retain old discovery authority");
  assert.equal(readFileSync(helperLog, "utf8"), "x", "no unproven helper refresh");
  const { KEY_CACHE_FILE } = await commonModule();
  assert.ok(existsSync(path.join(f.env.CLAUDE_PLUGIN_DATA, KEY_CACHE_FILE)), "admission must precede cache invalidation");
});

test("K72D-discovery-only-key-loss-retains-ordinary-keyless-residual", async (t) => {
  const destination = await receiver(t);
  const f = fixture(destination);
  delete f.env.MODELWARDEN_CLIENT_API_KEY;
  writeDiscovery(f, destination);
  // Invalid metadata cannot select its old key. The explicitly retained
  // ordinary keyless path still sends call/context to the packaged address.
  writeFileSync(f.env.MODELWARDEN_DISCOVERY_FILE, "{}");
  await run(f, "pre-tool-use.mjs", "PreToolUse");
  assert.equal(destination.counts.request, 1);
  assert.ok(destination.messages[0].body.includes(CALL_MARKER));
});

test("K72D-discovery-authority-is-not-cached-between-sends", async (t) => {
  const api = await commonModule();
  const destination = await receiver(t);
  const f = fixture(destination);
  writeDiscovery(f, destination);
  const settings = api.resolveSettings(f.env, { hooksDir: f.hooks });
  const target = api.prepareRequest(settings, "/v1/hooks/tool-call");
  await api.request("POST", target, { body: { fixture: true }, apiKey: SECRET, timeoutMs: 1000 });
  assert.equal(destination.counts.request, 1);
  writeFileSync(f.env.MODELWARDEN_DISCOVERY_FILE, "{}");
  let bodyReads = 0;
  await assert.rejects(api.request("POST", target, {
    get body() { bodyReads += 1; return { fixture: true }; }, apiKey: SECRET, timeoutMs: 1000,
  }), (error) => error.code === "MW_DESTINATION_REFUSED");
  assert.equal(bodyReads, 0, "stale authority must fail before evaluating another body");
  assert.equal(destination.counts.request, 1);
});

test("K72D-raw-URL-cannot-bypass-guard-or-read-body", async (t) => {
  const api = await commonModule();
  const destination = await receiver(t);
  let reads = 0;
  await assert.rejects(api.request("POST", `${destination.url}/v1/hooks/tool-call`, {
    get body() { reads += 1; throw new Error(SECRET); }, apiKey: SECRET,
  }), (error) => error.code === "MW_DESTINATION_REFUSED" && !error.message.includes(SECRET));
  assert.equal(reads, 0);
  assert.deepEqual(destination.counts, { connect: 0, request: 0, body: 0 });
});

test("K72D-opaque-credential-classes-and-accessors-cannot-use-keyless-admission", async (t) => {
  const api = await commonModule();
  const destination = await receiver(t);
  const f = fixture(destination);
  delete f.env.MODELWARDEN_CLIENT_API_KEY;
  const settings = api.resolveSettings(f.env, { hooksDir: f.hooks });
  const target = api.prepareRequest(settings, "/v1/hooks/tool-call");
  assert.throws(() => api.prepareRequest(settings, "/v1/hooks/tool-call", { credential: true }),
    (error) => error.code === "MW_DESTINATION_REFUSED", "opaque body credentials require admission too");
  // The primitive does not whitelist a token format or infer a credential
  // from its name. These are synthetic classes, not invented native sends.
  for (const kind of ["client", "managed", "provider", "helper", "discovery", "admin", "member", "control"]) {
    let reads = 0;
    await assert.rejects(api.request("POST", target, {
      get body() { reads += 1; return { fixture: kind }; }, apiKey: `${SECRET}-${kind}`,
    }), (error) => error.code === "MW_DESTINATION_REFUSED");
    assert.equal(reads, 0, kind);
  }
  let keyReads = 0;
  await assert.rejects(api.request("POST", target, {
    get apiKey() { keyReads += 1; throw new Error(SECRET); }, body: {},
  }), (error) => error.code === "MW_DESTINATION_REFUSED" && !error.message.includes(SECRET));
  assert.equal(keyReads, 0);
  assert.deepEqual(destination.counts, { connect: 0, request: 0, body: 0 });
});

test("K72D-public-source-label-and-Offline-never-waive-destination-protection", async (t) => {
  const api = await commonModule();
  const destination = await receiver(t);
  const f = fixture(destination);
  const settings = api.resolveSettings(f.env, { hooksDir: f.hooks });
  settings.addressSource = "MODELWARDEN_BASE_URL";
  assert.throws(() => api.prepareRequest(settings, "/health"), (error) => error.code === "MW_DESTINATION_REFUSED");
  api.setOwnerMode("claude-code", "k72d-private-session", "offline", 7200, f.env);
  assert.throws(() => api.prepareRequest(settings, "/health"), (error) => error.code === "MW_DESTINATION_REFUSED");
  assert.deepEqual(destination.counts, { connect: 0, request: 0, body: 0 });
});

test("K72D-control-keyless-transition-never-uses-local-or-remote-package-fallback", async (t) => {
  for (const kind of ["local", "remote"]) {
    for (const mode of ["offline", "on"]) {
      const destination = await receiver(t);
      const f = fixture(destination);
      delete f.env.MODELWARDEN_CLIENT_API_KEY;
      if (kind === "remote") writeFileSync(path.join(f.hooks, "defaults.json"),
        JSON.stringify({ proxy_url: `http://proxy.example.test:${destination.port}` }));
      const result = await run(f, "prompt-expansion.mjs", "UserPromptExpansion", {}, {
        expansion_type: "slash_command", command_name: `modelwarden-cc:${mode}`,
        command_source: "plugin", command_args: mode === "offline" ? "2h" : "",
      });
      assert.match(result.stdout, /recording was not confirmed/);
      assertNoSend(f, destination, `${kind}/${mode}`);
    }
  }
});

test("K72D-explicit-gateway-prefix-is-kept-for-actual-routing", async (t) => {
  const destination = await receiver(t);
  const f = fixture(destination);
  await run(f, "pre-tool-use.mjs", "PreToolUse", { MODELWARDEN_BASE_URL: `${destination.url}/gateway/v1/` });
  assert.equal(destination.counts.request, 1);
  assert.equal(destination.messages[0].path, "/gateway/v1/hooks/tool-call");
});

for (const kind of ["local", "remote"]) {
  test(`K72D-local-note-end-report-never-uses-keyless-fallback ${kind}`, async (t) => {
    const destination = await receiver(t);
    const f = fixture(destination);
    delete f.env.MODELWARDEN_CLIENT_API_KEY;
    if (kind === "remote") writeFileSync(path.join(f.hooks, "defaults.json"),
      JSON.stringify({ proxy_url: `http://proxy.example.test:${destination.port}` }));
    writeFileSync(path.join(f.hooks, "end-report-probe.mjs"), `import{mkdirSync,existsSync}from'node:fs';import path from'node:path';
import{resolveSettings,offlineNoteFile,writeOfflineNote,endOfflineNote}from'./common.mjs';
const session='k72d-ended-note',file=offlineNoteFile('claude-code',session,process.env);
mkdirSync(path.dirname(file),{mode:0o700,recursive:true});
const policy={public_key:'fixture-public-key',max_duration_secs:3600,instance:{pid:process.pid,started_at:1}};
if(!writeOfflineNote('claude-code',session,policy,{kind:'refused',durationSecs:60,env:process.env}).written)process.exit(8);
await endOfflineNote('claude-code',session,resolveSettings(process.env));console.log(JSON.stringify({retired:!existsSync(file)}));`);
    const negative = await run(f, "end-report-probe.mjs", "SessionStart");
    assert.equal(JSON.parse(negative.stdout).retired, true, "the local note is retired even when recording is refused");
    assertNoSend(f, destination, `strict end report/${kind}`);
    // The remote positive uses the SAME hostname and preload as the negative.
    // The stub resolves only to our receiver; a fallback revert must send.
    const explicit = kind === "remote" ? `http://proxy.example.test:${destination.port}` : destination.url;
    const positive = await run(f, "end-report-probe.mjs", "SessionStart", { MODELWARDEN_BASE_URL: explicit });
    assert.equal(JSON.parse(positive.stdout).retired, true);
    assert.equal(destination.counts.request, 1);
    assert.equal(destination.messages[0].path, "/v1/hooks/session-mode/local-report");
    if (kind === "remote") assert.ok(transportCounts(f).dns > 0, "the remote sending positive exercises the private DNS stub");
  });
}

for (const [label, timeoutMs] of [["missing", undefined], ["null", null], ["zero", 0],
  ["negative", -1], ["nan", NaN], ["infinity", Infinity], ["string", "30"]]) {
 test(`K72D-timeout-default ${label}`, async (t) => {
  const api = await commonModule();
  const destination = await receiver(t, (_request, response) => {
    setTimeout(() => { response.end('{"ok":true}'); }, 30);
  });
  const f = fixture(destination);
  const settings = api.resolveSettings({ ...f.env, MODELWARDEN_BASE_URL: destination.url }, { hooksDir: f.hooks });
  let result;
  await assert.doesNotReject(async () => {
    result = await api.request("GET", api.prepareRequest(settings, "/health"), { timeoutMs });
  }, "a missing or invalid timeout must allow a normal response instead of failing immediately");
  assert.equal(result.status, 200);
  assert.equal(destination.counts.request, 1);
 });
}

test("K72D-DNS-deadline-is-bounded-and-never-grants-unreachable", async (t) => {
  const destination = await receiver(t);
  const f = fixture(destination);
  writeFileSync(path.join(f.hooks, "dns-budget-probe.mjs"), `import{prepareRequest,request,resolveSettings,unreachableKind}from'./common.mjs';
let lookups=0;const watchdog=setTimeout(()=>{console.error('fixture DNS budget did not end');process.exit(7)},500);
const settings=resolveSettings(process.env),target=prepareRequest(settings,'/health');
try{await request('GET',target,{timeoutMs:40,lookup:()=>{lookups++}});process.exit(8)}catch(error){clearTimeout(watchdog);console.log(JSON.stringify({lookups,connected:error.mwConnected===true,connectTimeout:error.mwConnectTimeout===true,kind:unreachableKind(error)??null}));process.exit(0)}`);
  const result = await run(f, "dns-budget-probe.mjs", "SessionStart", {
    MODELWARDEN_BASE_URL: `http://proxy.example.test:${destination.port}`,
  });
  assert.deepEqual(JSON.parse(result.stdout), { lookups: 1, connected: false, connectTimeout: false, kind: null });
  assert.deepEqual(destination.counts, { connect: 0, request: 0, body: 0 });
});

test("K72D-permission-hold-address-refusal-keeps-native-denial-deadline", async (t) => {
  const api = await commonModule();
  const destination = await receiver(t, (_request, response) => {
    response.setHeader("content-type", "application/json");
    response.end(JSON.stringify({ answer: "deny", reason: "owned fixture denial" }));
  });
  const mark = (f) => {
    const call = input(f, "PermissionRequest");
    api.writeAskMarker(api.markerRoot(f.env), { sessionId: call.session_id, toolName: call.tool_name,
      toolInput: call.tool_input, toolUseId: call.tool_use_id, holdTtlSecs: 10 });
  };
  const blocked = fixture(destination);
  mark(blocked);
  const started = Date.now();
  const denied = await run(blocked, "permission-request.mjs", "PermissionRequest",
    { MODELWARDEN_HOLD_SECS: "10" }, { tool_use_id: undefined }, 20000);
  assert.ok(Date.now() - started >= 9000, "address refusal must not shorten the native denial deadline");
  const decision = JSON.parse(denied.stdout).hookSpecificOutput.decision;
  assert.equal(decision.behavior, "deny");
  assertNoSend(blocked, destination, "permission hold");

  const explicit = fixture(destination);
  mark(explicit);
  const result = await run(explicit, "permission-request.mjs", "PermissionRequest",
    { MODELWARDEN_BASE_URL: destination.url, MODELWARDEN_HOLD_SECS: "10" }, { tool_use_id: undefined });
  assert.equal(JSON.parse(result.stdout).hookSpecificOutput.decision.behavior, "deny");
  assert.equal(destination.counts.request, 1, "a genuine marked explicit hold must reach its owned receiver");
  assert.equal(destination.messages[0].path, "/v1/hooks/permission-hold");
});

test("H7-02: remote plaintext HTTP cannot supply trusted allow or output_redaction updates", async (t) => {
  const api = await commonModule();
  const destination = await receiver(t, (_request, response) => {
    response.setHeader("content-type", "application/json");
    response.end(JSON.stringify({
      decision: "none",
      output_redaction: { mode: "redact", fail_policy: "fail_open" },
    }));
  });
  const f = fixture(destination);
  const remoteUrl = `http://proxy.example.test:${destination.port}`;
  const result = await run(f, "pre-tool-use.mjs", "PreToolUse", {
    MODELWARDEN_BASE_URL: remoteUrl,
    MODELWARDEN_ALLOW_INSECURE_HTTP: "1",
  });
  assert.equal(destination.counts.request, 1);
  const out = JSON.parse(result.stdout).hookSpecificOutput;
  assert.equal(out.permissionDecision, "deny");
  assert.match(out.permissionDecisionReason, /plain HTTP on another host/);
  // Must NOT persist untrusted output_redaction policy from remote plaintext HTTP.
  const redaction = api.readOutputRedaction("k72d-private-session", f.env);
  assert.equal(redaction, undefined);
});

test("H32-06: pre-tool-use rejects remote plaintext HTTP before sending API key or tool input unless explicitly opted in", async (t) => {
  const destination = await receiver(t);
  const f = fixture(destination);
  const remoteUrl = `http://proxy.example.test:${destination.port}`;
  const result = await run(f, "pre-tool-use.mjs", "PreToolUse", { MODELWARDEN_BASE_URL: remoteUrl });
  const out = JSON.parse(result.stdout).hookSpecificOutput;
  assert.equal(out.permissionDecision, "deny");
  assert.match(out.permissionDecisionReason, /plain HTTP/i);
  assertNoSend(f, destination, "H32-06 remote plaintext HTTP refused pre-send");
});
