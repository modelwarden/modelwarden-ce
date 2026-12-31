import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import http from "node:http";
import { openSync, closeSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const HOOKS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../modelwarden-cc/hooks");
const common = await import(pathToFileURL(path.join(HOOKS, "common.mjs")).href);
const OUTCOME_SCRIPT = path.join(HOOKS, "tool-outcome.mjs");

const TMP = mkdtempSync(path.join(os.tmpdir(), "mw-cc-redact-"));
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

function runOutcome(payload, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [OUTCOME_SCRIPT], {
      env: { ...process.env, ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error("tool-outcome.mjs timed out"));
    }, 8000);
    child.stdout.on("data", (c) => { stdout += c; });
    child.stderr.on("data", (c) => { stderr += c; });
    child.on("error", (err) => { clearTimeout(timer); reject(err); });
    child.on("close", (status) => { clearTimeout(timer); resolve({ status, stdout, stderr }); });
    child.stdin.end(JSON.stringify(payload));
  });
}

function baseEnv(url, dataDir) {
  return {
    MODELWARDEN_BASE_URL: url,
    CLAUDE_PLUGIN_DATA: dataDir,
    MODELWARDEN_CLIENT_API_KEY: "test-key",
    MODELWARDEN_OFFLINE: "",
  };
}

describe("claude-code PostToolUse output redaction (#29869)", () => {
  test("off/absent mode stays silent and sends no tool_result", async () => {
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ recorded: true }));
    });
    const dataDir = mkdtempSync(path.join(TMP, "off-"));
    try {
      const r = await runOutcome({
        hook_event_name: "PostToolUse",
        session_id: "ses-off",
        tool_name: "Read",
        tool_use_id: "tu-1",
        tool_response: { type: "text", file: { content: "sk-proj-secret1234567890" } },
      }, baseEnv(srv.url, dataDir));
      assert.equal(r.status, 0);
      assert.equal(r.stdout, "");
      assert.equal(r.stderr, "");
      assert.equal(srv.requests.length, 1);
      assert.equal("tool_result" in srv.requests[0].body, false);
    } finally {
      await srv.close();
    }
  });

  test("redact mode preserves Read object shape and emits updatedToolOutput", async () => {
    const srv = await startServer((_req, res, body) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        recorded: true,
        extension_action: "redact",
        redacted_content: {
          ...body.tool_result,
          file: { ...body.tool_result.file, content: "TOKEN=[redacted]" },
        },
      }));
    });
    const dataDir = mkdtempSync(path.join(TMP, "redact-"));
    const env = baseEnv(srv.url, dataDir);
    assert.equal(common.writeOutputRedaction("ses-redact", {
      mode: "redact",
      fail_policy: "fail_open",
      codex_block_on_secret_leak: true,
    }, env), true);
    try {
      const r = await runOutcome({
        hook_event_name: "PostToolUse",
        session_id: "ses-redact",
        tool_name: "Read",
        tool_use_id: "tu-2",
        tool_response: { type: "text", file: { filePath: "/app/.env", content: "TOKEN=secret" } },
      }, env);
      assert.equal(r.status, 0);
      const out = JSON.parse(r.stdout);
      assert.equal(out.hookSpecificOutput.hookEventName, "PostToolUse");
      assert.equal(out.hookSpecificOutput.updatedToolOutput.file.filePath, "/app/.env");
      assert.equal(out.hookSpecificOutput.updatedToolOutput.file.content, "TOKEN=[redacted]");
    } finally {
      await srv.close();
    }
  });

  test("block action emits decision: block", async () => {
    const srv = await startServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        recorded: true,
        extension_action: "block",
        extension_block_reason: "Blocked secret",
      }));
    });
    const dataDir = mkdtempSync(path.join(TMP, "block-"));
    const env = baseEnv(srv.url, dataDir);
    common.writeOutputRedaction("ses-block", {
      mode: "block",
      fail_policy: "fail_open",
      codex_block_on_secret_leak: false,
    }, env);
    try {
      const r = await runOutcome({
        hook_event_name: "PostToolUse",
        session_id: "ses-block",
        tool_name: "Bash",
        tool_response: { stdout: "secret" },
      }, env);
      assert.equal(r.status, 0);
      assert.deepEqual(JSON.parse(r.stdout), { decision: "block", reason: "Blocked secret" });
    } finally {
      await srv.close();
    }
  });

  test("unreachable proxy honors fail_open vs fail_closed and oversize cap", async () => {
    const closedUrl = "http://127.0.0.1:1";
    const dataOpen = mkdtempSync(path.join(TMP, "open-"));
    const envOpen = baseEnv(closedUrl, dataOpen);
    common.writeOutputRedaction("ses-open", {
      mode: "redact",
      fail_policy: "fail_open",
      codex_block_on_secret_leak: false,
    }, envOpen);
    const rOpen = await runOutcome({
      hook_event_name: "PostToolUse",
      session_id: "ses-open",
      tool_name: "Bash",
      tool_response: { stdout: "ok" },
    }, envOpen);
    assert.equal(rOpen.status, 0);
    assert.equal(rOpen.stdout, "");

    const dataClosed = mkdtempSync(path.join(TMP, "closed-"));
    const envClosed = baseEnv(closedUrl, dataClosed);
    common.writeOutputRedaction("ses-closed", {
      mode: "redact",
      fail_policy: "fail_closed",
      codex_block_on_secret_leak: false,
    }, envClosed);
    const rClosed = await runOutcome({
      hook_event_name: "PostToolUse",
      session_id: "ses-closed",
      tool_name: "Bash",
      tool_response: { stdout: "ok" },
    }, envClosed);
    assert.equal(rClosed.status, 0);
    assert.equal(JSON.parse(rClosed.stdout).decision, "block");

    const rBig = await runOutcome({
      hook_event_name: "PostToolUse",
      session_id: "ses-closed",
      tool_name: "Bash",
      tool_response: "x".repeat(512 * 1024 + 32),
    }, envClosed);
    assert.equal(rBig.status, 0);
    assert.match(JSON.parse(rBig.stdout).reason, /512 KiB/);
  });

  test("writeOutputRedaction removes cache file when mode becomes off/absent", () => {
    const dataDir = mkdtempSync(path.join(TMP, "clear-"));
    const env = baseEnv("http://127.0.0.1:3758", dataDir);
    assert.equal(common.writeOutputRedaction("ses-clear", {
      mode: "redact",
      fail_policy: "fail_open",
      codex_block_on_secret_leak: true,
    }, env), true);
    assert.ok(common.readOutputRedaction("ses-clear", env));
    assert.equal(common.writeOutputRedaction("ses-clear", undefined, env), true);
    assert.equal(common.readOutputRedaction("ses-clear", env), undefined);
  });

  test("W5-1/W5-2/W5-5/W5-6: >64 KiB response flushes whole, failed output scans, omitted policy preserves cache, and fail_closed catches invalid answers", async () => {
    const PRE_SCRIPT = path.join(HOOKS, "pre-tool-use.mjs");
    const runScript = (script, payload, env) => new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [script], { env: { ...process.env, ...env }, stdio: ["pipe", "pipe", "pipe"] });
      let stdout = "";
      let stderr = "";
      const timer = setTimeout(() => { child.kill("SIGKILL"); reject(new Error("script timed out")); }, 8000);
      child.stdout.on("data", (c) => { stdout += c; });
      child.stderr.on("data", (c) => { stderr += c; });
      child.on("error", (err) => { clearTimeout(timer); reject(err); });
      child.on("close", (status) => { clearTimeout(timer); resolve({ status, stdout, stderr }); });
      child.stdin.end(JSON.stringify(payload));
    });

    // W5-1: > 64 KiB raw string with newlines (JSON > 512 KiB) returns full redacted output without truncation.
    const bigText = `${"a".repeat(200 * 1024)}${"\n".repeat(120 * 1024)}`;
    let nextReply = (_body) => ({
      recorded: true,
      extension_action: "redact",
      redacted_content: bigText.replace("aaa", "RED"),
    });
    const srv = await startServer((req, res, body) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(req.url === "/v1/hooks/tool-call" ? nextReply(body) : nextReply(body)));
    });
    const dataDir = mkdtempSync(path.join(TMP, "w5-"));
    const env = baseEnv(srv.url, dataDir);
    try {
      // W5-2: pre-tool-use writes synchronously, preserves on omitted/malformed, clears on off/null.
      nextReply = () => ({ decision: "none", output_redaction: { mode: "redact", fail_policy: "fail_closed", codex_block_on_secret_leak: true } });
      const r1 = await runScript(PRE_SCRIPT, { hook_event_name: "PreToolUse", session_id: "ses-w5", tool_name: "Bash", tool_input: { command: "echo hi" } }, env);
      assert.equal(r1.status, 0);
      assert.deepEqual(common.readOutputRedaction("ses-w5", env), { mode: "redact", fail_policy: "fail_closed", codex_block_on_secret_leak: true });

      nextReply = () => ({ decision: "none" });
      await runScript(PRE_SCRIPT, { hook_event_name: "PreToolUse", session_id: "ses-w5", tool_name: "Bash", tool_input: { command: "echo hi" } }, env);
      assert.ok(common.readOutputRedaction("ses-w5", env), "omitted output_redaction must preserve cache");

      nextReply = () => ({ decision: "none", output_redaction: "garbage" });
      await runScript(PRE_SCRIPT, { hook_event_name: "PreToolUse", session_id: "ses-w5", tool_name: "Bash", tool_input: { command: "echo hi" } }, env);
      assert.ok(common.readOutputRedaction("ses-w5", env), "malformed output_redaction must preserve cache");

      // W5-1: large redacted response flushes intact.
      const expectedRedacted = "R".repeat(300 * 1024);
      nextReply = () => ({ recorded: true, extension_action: "redact", redacted_content: expectedRedacted });
      const rBig = await runOutcome({
        hook_event_name: "PostToolUse",
        session_id: "ses-w5",
        tool_name: "Read",
        tool_response: bigText,
      }, env);
      assert.equal(rBig.status, 0);
      const parsedBig = JSON.parse(rBig.stdout);
      assert.equal(parsedBig.hookSpecificOutput.updatedToolOutput.length, expectedRedacted.length);

      // W5-5: PostToolUseFailure scans error/output and blocks secret leak.
      nextReply = () => ({ recorded: true, extension_action: "block", extension_block_reason: "secret in error" });
      const rFail = await runOutcome({
        hook_event_name: "PostToolUseFailure",
        session_id: "ses-w5",
        tool_name: "Bash",
        error: "TOKEN=leaked",
      }, env);
      assert.equal(rFail.status, 0);
      assert.deepEqual(JSON.parse(rFail.stdout), { decision: "block", reason: "secret in error" });
      assert.equal(srv.requests.at(-1).body.outcome, "failed");
      assert.equal(srv.requests.at(-1).body.tool_result, "TOKEN=leaked");

      // W5-6: non-object JSON and invalid redact payload fail closed.
      nextReply = () => [];
      const rArr = await runOutcome({ hook_event_name: "PostToolUse", session_id: "ses-w5", tool_name: "Bash", tool_response: "ok" }, env);
      assert.equal(JSON.parse(rArr.stdout).decision, "block");
      nextReply = () => ({ recorded: true, extension_action: "redact" });
      const rBadRed = await runOutcome({ hook_event_name: "PostToolUse", session_id: "ses-w5", tool_name: "Bash", tool_response: "ok" }, env);
      assert.equal(JSON.parse(rBadRed.stdout).decision, "block");

      // Explicit off / null clears cache.
      nextReply = () => ({ decision: "none", output_redaction: { mode: "off" } });
      await runScript(PRE_SCRIPT, { hook_event_name: "PreToolUse", session_id: "ses-w5", tool_name: "Bash", tool_input: { command: "echo hi" } }, env);
      assert.equal(common.readOutputRedaction("ses-w5", env), undefined);
    } finally {
      await srv.close();
    }
  });

  test("H312-02: fail_closed output redaction blocks on malformed JSON or oversize stdin", async () => {
    const dataDir = mkdtempSync(path.join(TMP, "h312-02-"));
    const env = baseEnv("http://127.0.0.1:1", dataDir);
    assert.equal(common.writeOutputRedaction("ses-h312", {
      mode: "redact",
      fail_policy: "fail_closed",
      codex_block_on_secret_leak: true,
    }, env), true);

    const runRaw = (rawStdin, extraEnv = {}) => new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [OUTCOME_SCRIPT], {
        env: { ...process.env, ...env, ...extraEnv },
        stdio: ["pipe", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      const timer = setTimeout(() => { child.kill("SIGKILL"); reject(new Error("timed out")); }, 8000);
      child.stdout.on("data", (c) => { stdout += c; });
      child.stderr.on("data", (c) => { stderr += c; });
      child.on("error", (err) => { clearTimeout(timer); reject(err); });
      child.on("close", (status) => { clearTimeout(timer); resolve({ status, stdout, stderr }); });
      child.stdin.on("error", () => {});
      child.stdin.end(rawStdin);
    });

    const badJson = await runRaw("{not-valid-json");
    assert.equal(badJson.status, 0);
    assert.equal(JSON.parse(badJson.stdout).decision, "block");

    const oversize = await runRaw(Buffer.alloc(5000, 0x61), { MODELWARDEN_MAX_STDIN_BYTES: "4096" });
    assert.equal(oversize.status, 0);
    assert.equal(JSON.parse(oversize.stdout).decision, "block");
  });
});

test("stdin accounts in bytes and a configured maximum cannot raise a caller limit", () => {
  const prior = process.env.MODELWARDEN_MAX_STDIN_BYTES;
  const file = path.join(TMP, "unicode-input");
  const read = (text, cap) => {
    writeFileSync(file, text, "utf8");
    const fd = openSync(file, "r");
    try { return common.readBoundedStdin(cap, fd); } finally { closeSync(fd); }
  };
  try {
    process.env.MODELWARDEN_MAX_STDIN_BYTES = "9";
    assert.equal(read("éééé!", 9), "éééé!");
    assert.throws(() => read("éééé!", 8), { code: "STDIN_TOO_LARGE" });
    assert.throws(() => read("ééééé", 20), { code: "STDIN_TOO_LARGE" });
    process.env.MODELWARDEN_MAX_STDIN_BYTES = "invalid";
    assert.throws(() => read("éééé!", 8), { code: "STDIN_TOO_LARGE" });
  } finally {
    if (prior === undefined) delete process.env.MODELWARDEN_MAX_STDIN_BYTES;
    else process.env.MODELWARDEN_MAX_STDIN_BYTES = prior;
  }
});
