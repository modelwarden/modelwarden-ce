import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const SYNC_SCRIPT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../modelwarden-zcode/hooks/sync-models.mjs",
);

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

function withMockCatalog(models, fn) {
  const server = http.createServer((req, res) => {
    if (req.url === "/v1/models") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ data: models }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  return new Promise((resolve, reject) => {
    server.listen(0, "127.0.0.1", async () => {
      const baseUrl = `http://127.0.0.1:${server.address().port}/v1`;
      try {
        resolve(await fn({ baseUrl }));
      } catch (error) {
        reject(error);
      } finally {
        server.close();
      }
    });
  });
}

test("sync-models.mjs preserves third-party hooks (sibling-notes, other-ext), plugins, and providers in ZCode config.json", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "mw-zcode-coexist-"));
  const cfgDir = path.join(tmp, ".zcode", "v2");
  mkdirSync(cfgDir, { recursive: true, mode: 0o700 });
  const cfgPath = path.join(cfgDir, "config.json");
  const cacheDir = path.join(tmp, "xdg-cache");
  try {
    await withMockCatalog(
      [
        {
          id: "mw-route-1",
          context_length: 128000,
          max_completion_tokens: 16384,
          capabilities: { input: { text: true }, output: { text: true } },
        },
      ],
      async ({ baseUrl }) => {
        const initialConfig = {
          hooks: {
            PreToolUse: [
              { hooks: [{ type: "command", command: "/usr/local/bin/sibling-notes-hook" }] },
              { hooks: [{ type: "command", command: "/usr/local/bin/other-ext-hook" }] },
            ],
            Stop: [{ hooks: [{ type: "command", command: "/usr/local/bin/activity-hook" }] }],
          },
          plugins: {
            "sibling-notes@example": { enabled: true },
            "other-ext@local": { enabled: true },
          },
          mcp: {
            "sibling-notes": { command: "sibling-notes", args: ["mcp"] },
          },
          provider: {
            "existing-provider": {
              name: "Existing",
              models: { "custom-model": { limit: { context: 64000 } } },
            },
            modelwarden: {
              kind: "openai-compatible",
              source: "custom",
              name: "modelwarden",
              options: { baseURL: baseUrl },
              models: {},
            },
          },
        };
        writeFileSync(cfgPath, JSON.stringify(initialConfig, null, 2));
        if (process.platform !== "win32") chmodSync(cfgPath, 0o600);

        const res = await runAsync(process.execPath, [SYNC_SCRIPT, "--force"], {
          env: {
            PATH: process.env.PATH ?? "",
            HOME: tmp,
            USERPROFILE: tmp,
            XDG_CACHE_HOME: cacheDir,
            MODELWARDEN_API_BASE: baseUrl,
          },
        });
        assert.equal(res.status, 0, res.stderr);
        assert.equal(res.stdout, "", "sync-models.mjs must emit zero bytes on stdout");

        const after = JSON.parse(readFileSync(cfgPath, "utf8"));
        assert.ok(after.provider.modelwarden.models["mw-route-1"], "modelwarden model synced");
        assert.deepEqual(after.hooks, initialConfig.hooks, "third-party hooks preserved verbatim");
        assert.deepEqual(after.plugins, initialConfig.plugins, "third-party plugins preserved verbatim");
        assert.deepEqual(after.mcp, initialConfig.mcp, "third-party mcp config preserved verbatim");
        assert.deepEqual(
          after.provider["existing-provider"],
          initialConfig.provider["existing-provider"],
          "unrelated provider preserved verbatim",
        );
      },
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
