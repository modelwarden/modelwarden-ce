#!/usr/bin/env node
// ModelWarden Antigravity plugin: SessionStart health check.
//
// CANARY: Canonical source is crates/dashboard/assets/agy-plugin/.
//
// Warms this session's `hook_budget_ms` (T) from GET /health so the first
// PreToolUse call already waits the proxy's full budget. Injects a warning
// step when the proxy is unreachable so the user knows calls will be blocked
// (fail-closed) or unchecked (fail-open). Never blocks the session.

import { readFileSync } from "node:fs";
import {
  HOOK_CLIENT,
  displayProxyAddress,
  effectiveOfflineMode,
  log,
  prepareRequest,
  requestWithFailover,
  resolveAttribution,
  resolveSettings,
  writeHookBudget,
  writeJson,
} from "./common.mjs";

const HEALTH_TIMEOUT_MS = 3_000;

function injectWarning(text) {
  writeJson({
    injectSteps: [
      {
        systemMessage: {
          systemMessage: text,
          metadata: { user_markdown: text },
        },
      },
    ],
  });
}

async function main() {
  let input;
  try {
    input = JSON.parse(readFileSync(0, "utf8"));
  } catch {
    // Health check still works without stdin JSON.
  }
  const attribution = resolveAttribution(input?.conversationId, process.env);
  if (attribution && effectiveOfflineMode(HOOK_CLIENT, attribution.sessionId)) {
    writeJson({});
    return;
  }
  const settings = resolveSettings(process.env);
  let target;
  try {
    target = prepareRequest(settings, "/health");
  } catch (error) {
    log(error.message);
    injectWarning(error.message);
    return;
  }
  for (const note of settings.notes) log(note);
  let healthy = false;
  let detail = "";
  try {
    const { response } = await requestWithFailover(settings, "GET", "/health", {
      sessionId: attribution?.sessionId,
      conversationId: input?.conversationId,
      timeoutMs: HEALTH_TIMEOUT_MS,
      withAuth: false,
      target,
    });
    healthy = response.status === 200;
    detail = healthy ? "" : `HTTP ${response.status}`;
    if (healthy && attribution) {
      let health;
      try {
        health = JSON.parse(response.body);
      } catch {
        // No T: built-in wait stays.
      }
      writeHookBudget(attribution.sessionId, health?.hook_budget_ms);
    }
  } catch (error) {
    detail = error.message;
  }
  if (healthy) {
    writeJson({});
    return;
  }
  const consequence = settings.failOpen
    ? "tool calls will run without ModelWarden checks until it is back (MODELWARDEN_FAIL_OPEN is set)"
    : "every tool call will be blocked until it is back (fail-closed)";
  const address = displayProxyAddress(settings);
  log(`health check failed at ${address} (from ${settings.addressSource}): ${detail}`);
  injectWarning(
    `ModelWarden is not reachable at ${address} (${detail}; address from ${settings.addressSource}); ${consequence}.`,
  );
}

main().catch((error) => {
  log(`session-start check failed: ${error?.message ?? error}`);
  try {
    writeJson({});
  } catch {
    // ignore
  }
});
