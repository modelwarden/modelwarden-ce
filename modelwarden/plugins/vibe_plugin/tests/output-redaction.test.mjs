import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import http from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const HOOK = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../modelwarden-vibe/hooks/vibe-hook.mjs");
const mod = await import(pathToFileURL(HOOK).href);

const TMP = mkdtempSync(path.join(os.tmpdir(), "mw-vibe-redact-"));
after(() => rmSync(TMP, { recursive: true, force: true }));

function startServer(handler) {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const body = raw ? JSON.parse(raw) : undefined;
      requests.push({ method: req.method, url: req.url, body });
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

function runPostTool(payload, url, dataDir) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [HOOK, "post_tool"], {
      env: {
        ...process.env,
        MODELWARDEN_BASE_URL: url,
        PLUGIN_DATA: dataDir,
        MODELWARDEN_CLIENT_API_KEY: "test-key",
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error("vibe-hook.mjs timed out"));
    }, 8000);
    child.stdout.on("data", (c) => { stdout += c; });
    child.stderr.on("data", (c) => { stderr += c; });
    child.on("error", (err) => { clearTimeout(timer); reject(err); });
    child.on("close", (status) => { clearTimeout(timer); resolve({ status, stdout, stderr }); });
    child.stdin.end(JSON.stringify(payload));
  });
}

describe("vibe post_tool output redaction", () => {
  test("off mode stays silent and sends no tool_result", async () => {
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ recorded: true }));
    });
    const dataDir = mkdtempSync(path.join(TMP, "off-"));
    try {
      const r = await runPostTool({
        hook_event_name: "post_tool",
        session_id: "ses-vibe-off",
        tool_name: "bash",
        tool_status: "success",
        tool_call_id: "c1",
        tool_output_text: "SECRET=abc",
      }, srv.url, dataDir);
      assert.equal(r.status, 0);
      assert.equal(r.stdout, "");
      assert.equal("tool_result" in srv.requests[0].body, false);
    } finally {
      await srv.close();
    }
  });

  test("redact mode emits raw redacted string as decision: deny reason without prefix", async () => {
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        recorded: true,
        extension_action: "redact",
        redacted_content: "SECRET=[redacted]",
      }));
    });
    const dataDir = mkdtempSync(path.join(TMP, "redact-"));
    mod.writeOutputRedaction(dataDir, "ses-vibe-red", {
      mode: "redact",
      fail_policy: "fail_open",
      codex_block_on_secret_leak: false,
    });
    try {
      const r = await runPostTool({
        hook_event_name: "post_tool",
        session_id: "ses-vibe-red",
        tool_name: "bash",
        tool_status: "success",
        tool_call_id: "c2",
        tool_output_text: "SECRET=abc",
      }, srv.url, dataDir);
      assert.equal(r.status, 0);
      assert.deepEqual(JSON.parse(r.stdout), { decision: "deny", reason: "SECRET=[redacted]" });
    } finally {
      await srv.close();
    }
  });

  test("fail_closed blocks unreachable proxy and oversize output", async () => {
    const dataDir = mkdtempSync(path.join(TMP, "fc-"));
    mod.writeOutputRedaction(dataDir, "ses-vibe-fc", {
      mode: "redact",
      fail_policy: "fail_closed",
      codex_block_on_secret_leak: false,
    });
    const rDown = await runPostTool({
      hook_event_name: "post_tool",
      session_id: "ses-vibe-fc",
      tool_name: "bash",
      tool_status: "success",
      tool_output_text: "ok",
    }, "http://127.0.0.1:1", dataDir);
    assert.equal(rDown.status, 0);
    assert.equal(JSON.parse(rDown.stdout).decision, "deny");

    const rBig = await runPostTool({
      hook_event_name: "post_tool",
      session_id: "ses-vibe-fc",
      tool_name: "bash",
      tool_status: "success",
      tool_output_text: "x".repeat(512 * 1024 + 16),
    }, "http://127.0.0.1:1", dataDir);
    assert.equal(rBig.status, 0);
    assert.match(JSON.parse(rBig.stdout).reason, /512 KiB/);
  });
});
