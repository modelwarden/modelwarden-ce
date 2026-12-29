#!/usr/bin/env node
// ModelWarden Claude Code plugin: SessionStart launch marker and health check.
//
// CANARY: Canonical source is crates/dashboard/assets/claude-code-plugin/.
//
// Marks the processes this session starts (MODELWARDEN_LAUNCHED_BY through
// CLAUDE_ENV_FILE, before anything else). Warns the user at session start when
// the proxy is unreachable, because every tool call will then be blocked
// (fail-closed) or unchecked (fail-open). Prints nothing when the proxy
// answers. Never blocks the session.

import { readFileSync } from "node:fs";
import {
  displayProxyAddress,
  isCodexHook,
  log,
  markLaunchedProcesses,
  prepareRequest,
  reportOffline,
  requestWithFailover,
  resolveSettings,
  writeHookBudget,
  writeJson,
} from "./common.mjs";

const HEALTH_TIMEOUT_MS = 3_000;

async function main() {
  if (isCodexHook(process.env)) return;
  // First, so that no later return (Offline, a settings error, a failed
  // health check) leaves the session's processes unmarked.
  markLaunchedProcesses(process.env);
  let input;
  try { input = JSON.parse(readFileSync(0, "utf8")); } catch { /* health warning still works without an event */ }
  if (reportOffline("claude-code", input?.session_id)) return;
  const settings = resolveSettings(process.env);
  let target;
  try { target = prepareRequest(settings, "/health"); }
  catch (error) {
    log(error.message);
    writeJson({ systemMessage: error.message });
    return;
  }
  for (const note of settings.notes) log(note);
  let healthy = false;
  let detail = "";
  try {
    const { response } = await requestWithFailover(settings, "GET", "/health", {
      sessionId: input?.session_id,
      timeoutMs: HEALTH_TIMEOUT_MS,
      withAuth: false,
      target,
    });
    healthy = response.status === 200;
    detail = healthy ? "" : `HTTP ${response.status}`;
    // The proxy's time for one call (T), so this session's first PreToolUse
    // already waits for it (best effort; an old proxy sends none).
    if (healthy) {
      let health;
      try { health = JSON.parse(response.body); } catch { /* no T: the built-in wait stays */ }
      writeHookBudget(input?.session_id, health?.hook_budget_ms);
    }
  } catch (error) {
    detail = error.message;
  }
  if (healthy) return;
  const consequence = settings.failOpen
    ? "tool calls will run without ModelWarden checks until it is back (fail_open is set)"
    : "every tool call will be blocked until it is back (fail-closed)";
  const address = displayProxyAddress(settings);
  log(`health check failed at ${address} (from ${settings.addressSource}): ${detail}`);
  writeJson({
    systemMessage: `ModelWarden is not reachable at ${address} (${detail}; address from ${settings.addressSource}); ${consequence}.`,
  });
}

main().catch((error) => log(`session-start check failed: ${error?.message ?? error}`));
