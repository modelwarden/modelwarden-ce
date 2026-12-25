import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import pluginDefault from "../modelwarden-pi.ts";

const PLUGIN_FILE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../modelwarden-pi.ts");
const README_FILE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../README.md");

function runAsync(command, args, { env, timeoutMs = 15000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      try { child.kill("SIGKILL"); } catch { /* ignore */ }
    }, timeoutMs);
    child.stdout.on("data", (chunk) => { stdout += chunk; });
    child.stderr.on("data", (chunk) => { stderr += chunk; });
    child.on("error", (err) => { clearTimeout(timer); reject(err); });
    child.on("close", (status) => { clearTimeout(timer); resolve({ status, stdout, stderr }); });
  });
}

function withMockProxy(handler, fn) {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      let json = null;
      try { json = raw ? JSON.parse(raw) : null; } catch { /* ignore */ }
      requests.push({ method: req.method, url: req.url, headers: req.headers, body: json });
      handler({ req, res, body: json, requests });
    });
  });
  return new Promise((resolve, reject) => {
    server.listen(0, "127.0.0.1", async () => {
      const baseUrl = `http://127.0.0.1:${server.address().port}`;
      try {
        resolve(await fn({ baseUrl, requests }));
      } catch (error) {
        reject(error);
      } finally {
        server.close();
      }
    });
  });
}

test("modelwarden-pi.ts uses pi/pi-bolt-compatible imports and documents pi-bolt installation", () => {
  const src = readFileSync(PLUGIN_FILE, "utf8");
  // Type-only SDK import + standard node:* builtins ensure identical loading in both
  // Node-based `pi` and Bun-compiled `pi-bolt` (`~/.pi/agent/extensions/`).
  assert.match(src, /^import type \{ ExtensionAPI \} from "@earendil-works\/pi-coding-agent";/m);
  const nonNodeImports = [...src.matchAll(/^import (?!type\b).* from "([^"]+)";/gm)]
    .map((m) => m[1])
    .filter((spec) => !spec.startsWith("node:") && spec !== "http" && spec !== "https");
  assert.deepEqual(nonNodeImports, []);

  const readme = readFileSync(README_FILE, "utf8");
  assert.match(readme, /pi-bolt/);
  assert.match(readme, /~\/\.pi\/agent\/extensions\/modelwarden-pi\.ts/);
  assert.match(readme, /pi-bolt --list-models modelwarden/);
});

test("modelwarden-pi coexists non-destructively with sibling extensions (sibling-notes, other-ext, activity)", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "mw-pi-coexist-"));
  const extDir = path.join(tmp, "extensions");
  mkdirSync(extDir, { recursive: true });
  writeFileSync(path.join(extDir, "sibling-notes.js"), "export default function(pi) { pi.on('tool_call', () => undefined); }\n");
  writeFileSync(path.join(extDir, "other-ext.ts"), "export default function(pi) { pi.on('tool_call', () => undefined); }\n");
  writeFileSync(path.join(extDir, "activity-monitor.ts"), "export default function(pi) { pi.on('tool_call', () => undefined); }\n");

  const prevBase = process.env.MODELWARDEN_BASE_URL;
  const prevOffline = process.env.PI_OFFLINE;
  try {
    await withMockProxy(
      ({ req, res }) => {
        if (req.url === "/v1/models") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ data: [{ id: "mw-bolt-route", name: "MW Bolt Route", limit: { context: 128000, output: 16384 } }] }));
          return;
        }
        if (req.url === "/v1/hooks/tool-call") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ decision: "none" }));
          return;
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      },
      async ({ baseUrl, requests }) => {
        process.env.MODELWARDEN_BASE_URL = `${baseUrl}/v1`;
        delete process.env.PI_OFFLINE;

        const handlers = new Map();
        const commands = new Map();
        const providers = new Map();
        const fakeApi = {
          on(event, fn) {
            const list = handlers.get(event) ?? [];
            list.push(fn);
            handlers.set(event, list);
          },
          registerCommand(name, spec) {
            commands.set(name, spec);
          },
          registerProvider(name, spec) {
            providers.set(name, spec);
          },
        };

        // Sibling extension registers its own tool_call observer first.
        let siblingCalled = 0;
        fakeApi.on("tool_call", () => {
          siblingCalled += 1;
          return undefined;
        });

        await pluginDefault(fakeApi);

        assert.ok(providers.has("modelwarden"));
        assert.equal(providers.get("modelwarden").models[0].id, "mw-bolt-route");
        assert.ok(commands.has("modelwarden-status"));
        assert.ok(commands.has("modelwarden-audit"));
        assert.ok(commands.has("modelwarden-append-extra-judge-instructions"));

        // Run all registered tool_call handlers sequentially (as pi and pi-bolt do):
        // allowed verdict returns undefined so sibling handlers stay undisturbed.
        const ctx = {
          cwd: tmp,
          hasUI: false,
          sessionManager: { getSessionId: () => "sess-bolt-coexist" },
        };
        for (const fn of handlers.get("tool_call")) {
          const verdict = await fn({ toolName: "bash", toolCallId: "tc-1", input: { command: "pwd" } }, ctx);
          assert.equal(verdict, undefined);
        }
        assert.equal(siblingCalled, 1);
        assert.ok(requests.some((r) => r.url === "/v1/hooks/tool-call" && r.body.client === "pi"));

        // Sibling extension files in extensions/ remain untouched.
        assert.deepEqual(readdirSync(extDir).sort(), ["activity-monitor.ts", "other-ext.ts", "sibling-notes.js"]);

        // If `pi-bolt` is installed on this machine, verify live native catalog load too
        // (async spawn so this process's mock HTTP server stays responsive).
        const probe = spawnSync("pi-bolt", ["--version"], { encoding: "utf8", timeout: 5000 });
        if (probe.status === 0) {
          const live = await runAsync(
            "pi-bolt",
            ["--no-extensions", "-e", PLUGIN_FILE, "--list-models", "modelwarden"],
            {
              env: {
                ...process.env,
                PI_CODING_AGENT_DIR: tmp,
                MODELWARDEN_BASE_URL: `${baseUrl}/v1`,
              },
            },
          );
          assert.equal(live.status, 0, live.stderr);
          assert.match(live.stdout, /modelwarden\s+mw-bolt-route/);
        }
      },
    );
  } finally {
    if (prevBase === undefined) delete process.env.MODELWARDEN_BASE_URL;
    else process.env.MODELWARDEN_BASE_URL = prevBase;
    if (prevOffline === undefined) delete process.env.PI_OFFLINE;
    else process.env.PI_OFFLINE = prevOffline;
    rmSync(tmp, { recursive: true, force: true });
  }
});
