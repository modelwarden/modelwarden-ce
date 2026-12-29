import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import http from "node:http";
import { existsSync, mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from "node:fs";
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

describe("vibe post_tool output redaction (#29869)", () => {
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

  test("W1-1/W1-4: accepts >64 KiB redacted response without truncation while preserving 64 KiB default", async () => {
    const largeRedacted = `prefix-${"a".repeat(300 * 1024)}-[REDACTED]`;
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        recorded: true,
        extension_action: "redact",
        redacted_content: largeRedacted,
      }));
    });
    const dataDir = mkdtempSync(path.join(TMP, "large-"));
    mod.writeOutputRedaction(dataDir, "ses-vibe-large", {
      mode: "redact",
      fail_policy: "fail_closed",
      codex_block_on_secret_leak: false,
    });
    try {
      const r = await runPostTool({
        hook_event_name: "post_tool",
        session_id: "ses-vibe-large",
        tool_name: "bash",
        tool_status: "success",
        tool_call_id: "c_big_ok",
        tool_output_text: "x".repeat(300 * 1024),
      }, srv.url, dataDir);
      assert.equal(r.status, 0);
      assert.deepEqual(JSON.parse(r.stdout), { decision: "deny", reason: largeRedacted });

      // Default request() ceiling remains 64 KiB for non-redaction endpoints.
      await assert.rejects(
        () => mod.request("POST", `${srv.url}/v1/hooks/tool-call`, { body: {}, timeoutMs: 2000 }),
        /response too large/,
      );
    } finally {
      await srv.close();
    }
  });

  test("W1-2/W1-3: pre_tool persists output_redaction synchronously and preserves cache when omitted", async () => {
    let nextVerdict = {
      decision: "none",
      output_redaction: {
        mode: "redact",
        fail_policy: "fail_closed",
        codex_block_on_secret_leak: false,
      },
    };
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(nextVerdict));
    });
    const dataDir = mkdtempSync(path.join(TMP, "sync-"));
    const runPre = () => new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [HOOK, "pre_tool"], {
        env: {
          ...process.env,
          MODELWARDEN_BASE_URL: srv.url,
          PLUGIN_DATA: dataDir,
          MODELWARDEN_CLIENT_API_KEY: "test-key",
        },
        stdio: ["pipe", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      const timer = setTimeout(() => { child.kill("SIGKILL"); reject(new Error("pre_tool timed out")); }, 8000);
      child.stdout.on("data", (c) => { stdout += c; });
      child.stderr.on("data", (c) => { stderr += c; });
      child.on("close", (status) => { clearTimeout(timer); resolve({ status, stdout, stderr }); });
      child.stdin.end(JSON.stringify({
        hook_event_name: "pre_tool",
        session_id: "ses-vibe-sync",
        tool_name: "bash",
        tool_input: { command: "echo hi" },
      }));
    });
    try {
      const r1 = await runPre();
      assert.equal(r1.status, 0);
      // Immediately visible synchronously right after pre_tool exits (no polling).
      assert.deepEqual(mod.readOutputRedaction(dataDir, "ses-vibe-sync"), {
        mode: "redact",
        fail_policy: "fail_closed",
        codex_block_on_secret_leak: false,
        origin: srv.url,
      });

      // Omitted output_redaction (try_read contention / older peer) keeps cache.
      nextVerdict = { decision: "none" };
      const r2 = await runPre();
      assert.equal(r2.status, 0);
      assert.deepEqual(mod.readOutputRedaction(dataDir, "ses-vibe-sync"), {
        mode: "redact",
        fail_policy: "fail_closed",
        codex_block_on_secret_leak: false,
        origin: srv.url,
      });

      // Malformed output_redaction also keeps cache.
      nextVerdict = { decision: "none", output_redaction: "garbage" };
      const r3 = await runPre();
      assert.equal(r3.status, 0);
      assert.equal(mod.readOutputRedaction(dataDir, "ses-vibe-sync")?.fail_policy, "fail_closed");

      // Explicit { mode: "off" } clears cache.
      nextVerdict = { decision: "none", output_redaction: { mode: "off" } };
      const r4 = await runPre();
      assert.equal(r4.status, 0);
      assert.equal(mod.readOutputRedaction(dataDir, "ses-vibe-sync"), undefined);

      // Re-enable, then verify explicit null clears cache.
      nextVerdict = { decision: "none", output_redaction: { mode: "block", fail_policy: "fail_open" } };
      await runPre();
      assert.equal(mod.readOutputRedaction(dataDir, "ses-vibe-sync")?.mode, "block");
      nextVerdict = { decision: "none", output_redaction: null };
      await runPre();
      assert.equal(mod.readOutputRedaction(dataDir, "ses-vibe-sync"), undefined);
    } finally {
      await srv.close();
    }
  });

  test("W1-5: failure tool_error is scanned only when output redaction is enabled", async () => {
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        recorded: true,
        extension_action: "block",
        extension_block_reason: "blocked secret in error",
      }));
    });
    const dataOff = mkdtempSync(path.join(TMP, "fail-off-"));
    const dataOn = mkdtempSync(path.join(TMP, "fail-on-"));
    mod.writeOutputRedaction(dataOn, "ses-vibe-fail-on", {
      mode: "redact",
      fail_policy: "fail_open",
      codex_block_on_secret_leak: false,
    });
    try {
      const rOff = await runPostTool({
        hook_event_name: "post_tool",
        session_id: "ses-vibe-fail-off",
        tool_name: "bash",
        tool_status: "failure",
        tool_call_id: "cf1",
        tool_output_text: null,
        tool_error: "SECRET_OFF=should_not_leave",
      }, srv.url, dataOff);
      assert.equal(rOff.status, 0);
      assert.equal(rOff.stdout, "");
      assert.equal("tool_result" in srv.requests[0].body, false);

      const rOn = await runPostTool({
        hook_event_name: "post_tool",
        session_id: "ses-vibe-fail-on",
        tool_name: "bash",
        tool_status: "failure",
        tool_call_id: "cf2",
        tool_output_text: "partial out",
        tool_error: "SECRET_ON=should_scan",
      }, srv.url, dataOn);
      assert.equal(rOn.status, 0);
      assert.deepEqual(JSON.parse(rOn.stdout), { decision: "deny", reason: "blocked secret in error" });
      assert.equal(srv.requests[1].body.outcome, "failed");
      assert.match(srv.requests[1].body.tool_result, /partial out/);
      assert.match(srv.requests[1].body.tool_result, /SECRET_ON=should_scan/);
    } finally {
      await srv.close();
    }
  });

  test("W1-7: 400 KiB raw UTF-8 string with newlines (JSON > 512 KiB) is sent for inspection", async () => {
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ recorded: true }));
    });
    const dataDir = mkdtempSync(path.join(TMP, "nl-"));
    mod.writeOutputRedaction(dataDir, "ses-vibe-nl", {
      mode: "redact",
      fail_policy: "fail_closed",
      codex_block_on_secret_leak: false,
    });
    const text = "\n".repeat(400 * 1024);
    assert.ok(JSON.stringify(text).length > 512 * 1024);
    assert.ok(Buffer.byteLength(text, "utf8") <= 512 * 1024);
    try {
      const r = await runPostTool({
        hook_event_name: "post_tool",
        session_id: "ses-vibe-nl",
        tool_name: "bash",
        tool_status: "success",
        tool_call_id: "c_nl",
        tool_output_text: text,
      }, srv.url, dataDir);
      assert.equal(r.status, 0);
      assert.equal(r.stdout, "");
      assert.equal(srv.requests[0].body.tool_result.length, 400 * 1024);
    } finally {
      await srv.close();
    }
  });

  test("W1-9: fail_closed emits deny on schema errors and non-object/invalid proxy responses", async () => {
    const dataDir = mkdtempSync(path.join(TMP, "fc-err-"));
    mod.writeOutputRedaction(dataDir, "ses-vibe-fc-err", {
      mode: "redact",
      fail_policy: "fail_closed",
      codex_block_on_secret_leak: false,
    });
    let replyBody = "[]";
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(replyBody);
    });
    try {
      for (const badPayload of [
        { hook_event_name: "wrong_event", session_id: "ses-vibe-fc-err", tool_name: "bash", tool_status: "success" },
        { hook_event_name: "post_tool", session_id: "ses-vibe-fc-err", tool_name: "", tool_status: "success" },
        { hook_event_name: "post_tool", session_id: "ses-vibe-fc-err", tool_name: "bash", tool_status: "weird" },
      ]) {
        const r = await runPostTool(badPayload, srv.url, dataDir);
        assert.equal(r.status, 0);
        assert.equal(JSON.parse(r.stdout).decision, "deny", JSON.stringify(badPayload));
      }
      for (const body of ["[]", JSON.stringify({ extension_action: "redact", redacted_content: { not: "string" } })]) {
        replyBody = body;
        const r = await runPostTool({
          hook_event_name: "post_tool",
          session_id: "ses-vibe-fc-err",
          tool_name: "bash",
          tool_status: "success",
          tool_output_text: "ok",
        }, srv.url, dataDir);
        assert.equal(r.status, 0);
        assert.equal(JSON.parse(r.stdout).decision, "deny", body);
      }
    } finally {
      await srv.close();
    }
  });

  test("W1-12: writeOutputRedaction sweeps idle output-redaction files when sweep=true and skips when sweep=false", () => {
    const dataDir = mkdtempSync(path.join(TMP, "sweep-"));
    const dir = path.join(dataDir, mod.OUTPUT_REDACTION_DIR);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const stale = path.join(dir, `${"a".repeat(32)}.json`);
    const staleTmp = path.join(dir, ".tmp-123-456-abcd");
    writeFileSync(stale, "{}", { mode: 0o600 });
    writeFileSync(staleTmp, "{}", { mode: 0o600 });
    const oldSec = Math.floor((Date.now() - 8 * 24 * 3600 * 1000) / 1000);
    utimesSync(stale, oldSec, oldSec);
    utimesSync(staleTmp, oldSec, oldSec);

    mod.writeOutputRedaction(dataDir, "ses-no-sweep", { mode: "redact", fail_policy: "fail_open" }, { sweep: false });
    assert.equal(existsSync(stale), true);
    assert.equal(existsSync(staleTmp), true);

    mod.writeOutputRedaction(dataDir, "ses-do-sweep", { mode: "redact", fail_policy: "fail_open" }, { sweep: true });
    assert.equal(existsSync(stale), false);
    assert.equal(existsSync(staleTmp), false);
  });
});
