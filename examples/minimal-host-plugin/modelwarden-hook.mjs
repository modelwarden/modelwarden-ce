#!/usr/bin/env node
// Minimal zero-dependency ModelWarden host plugin reference (Node.js 18+).
//
// Usage:
//   echo '{"session_id":"s1","tool_name":"bash","tool_input":{"command":"ls"},"cwd":"/work"}' \
//     | node modelwarden-hook.mjs pre_tool
//
//   echo '{"session_id":"s1","tool_name":"bash","outcome":"ran"}' \
//     | node modelwarden-hook.mjs post_tool
//
// Environment variables:
//   MODELWARDEN_BASE_URL        Proxy URL (default: http://127.0.0.1:3758)
//   MODELWARDEN_CLIENT_API_KEY  Client API key (sent only as Authorization: Bearer)
//   MODELWARDEN_FAIL_OPEN       Set to 1/true to allow calls when the proxy cannot be reached

import { readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";

const CLIENT_NAME = "minimal-example";
const PLUGIN_VERSION = "0.1.0";
const DEFAULT_BASE_URL = "http://127.0.0.1:3758";
const PRE_TOOL_TIMEOUT_MS = 120_000;
const POST_TOOL_TIMEOUT_MS = 2_000;
const TRUE_VALUES = new Set(["1", "true", "yes", "on"]);

function postJson(urlStr, body, { apiKey, timeoutMs }) {
  return new Promise((resolve, reject) => {
    const url = new URL(urlStr);
    const transport = url.protocol === "https:" ? https : http;
    const payload = Buffer.from(JSON.stringify(body), "utf8");
    const headers = {
      "content-type": "application/json",
      "content-length": String(payload.length),
      accept: "application/json",
    };
    if (apiKey) headers.authorization = `Bearer ${apiKey}`;

    const req = transport.request(url, { method: "POST", headers, agent: false }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }));
      res.on("error", reject);
    });
    const timer = setTimeout(() => req.destroy(new Error(`timeout after ${timeoutMs}ms`)), timeoutMs);
    req.on("close", () => clearTimeout(timer));
    req.on("error", reject);
    req.write(payload);
    req.end();
  });
}

function deny(reason) {
  process.stdout.write(`${JSON.stringify({ decision: "deny", reason })}\n`);
  process.exit(0);
}

function failClosedOrOpen(failOpen, why) {
  if (failOpen) {
    process.stderr.write(`[modelwarden] ${why}; MODELWARDEN_FAIL_OPEN is set, allowing call\n`);
    process.exit(0);
  }
  deny(`Blocked by ModelWarden (fail-closed): ${why}`);
}

async function main() {
  const mode = process.argv[2] ?? "pre_tool";
  const baseUrl = (process.env.MODELWARDEN_BASE_URL || DEFAULT_BASE_URL).replace(/\/+$/, "");
  const apiKey = (process.env.MODELWARDEN_CLIENT_API_KEY || "").trim();
  const failOpen = TRUE_VALUES.has((process.env.MODELWARDEN_FAIL_OPEN || "").trim().toLowerCase());

  let input;
  try {
    input = JSON.parse(readFileSync(0, "utf8"));
  } catch {
    if (mode === "pre_tool") failClosedOrOpen(failOpen, "hook stdin was not valid JSON");
    process.exit(0);
  }

  if (mode === "post_tool") {
    try {
      await postJson(
        `${baseUrl}/v1/hooks/tool-outcome`,
        {
          client: CLIENT_NAME,
          session_id: String(input.session_id || ""),
          tool_name: String(input.tool_name || ""),
          tool_use_id: input.tool_use_id ? String(input.tool_use_id) : undefined,
          outcome: String(input.outcome || "ran"),
        },
        { apiKey, timeoutMs: POST_TOOL_TIMEOUT_MS },
      );
    } catch {
      // Post-tool reporting is always best-effort and silent.
    }
    process.exit(0);
  }

  const payload = {
    client: CLIENT_NAME,
    plugin_version: PLUGIN_VERSION,
    client_os: process.platform,
    host: os.hostname(),
    session_id: String(input.session_id || ""),
    tool_name: String(input.tool_name || ""),
    tool_input: input.tool_input ?? {},
    cwd: typeof input.cwd === "string" ? input.cwd : undefined,
    tool_use_id: typeof input.tool_use_id === "string" ? input.tool_use_id : undefined,
    client_deadline_ms: PRE_TOOL_TIMEOUT_MS,
  };

  let res;
  try {
    res = await postJson(`${baseUrl}/v1/hooks/tool-call`, payload, { apiKey, timeoutMs: PRE_TOOL_TIMEOUT_MS });
  } catch (err) {
    failClosedOrOpen(failOpen, `proxy unreachable (${err.message})`);
    return;
  }
  if (res.status !== 200) {
    failClosedOrOpen(failOpen, `proxy returned HTTP ${res.status}`);
    return;
  }

  let verdict;
  try {
    verdict = JSON.parse(res.body);
  } catch {
    failClosedOrOpen(failOpen, "proxy returned invalid JSON");
    return;
  }

  if (verdict.decision === "none") {
    if (typeof verdict.notice === "string" && verdict.notice.trim() !== "") {
      process.stderr.write(`[modelwarden] ${verdict.notice.trim()}\n`);
    }
    process.exit(0);
  }
  if (verdict.decision === "deny" || verdict.decision === "ask") {
    deny(verdict.reason || "Blocked by ModelWarden safety policy");
    return;
  }
  failClosedOrOpen(failOpen, "proxy returned unknown decision");
}

main();
