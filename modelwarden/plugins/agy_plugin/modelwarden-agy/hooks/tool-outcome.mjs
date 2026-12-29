#!/usr/bin/env node
// ModelWarden Antigravity plugin: PostToolUse tool-outcome report.
//
// CANARY: Canonical source is crates/dashboard/assets/agy-plugin/.
//
// Reports identifiers only (`POST /v1/hooks/tool-outcome`) after a tool
// executes (`ran` or `failed` when `error` is non-empty). Never blocks or
// alters the tool result, never sends tool input or output, never runs a key
// helper (cache-only), prints `{}` per Antigravity's PostToolUse contract,
// and always exits 0.

import { readFileSync } from "node:fs";
import {
  HOOK_CLIENT,
  OUTCOME_HTTP_TIMEOUT_MS,
  canonicalizeToolCall,
  correlationHeaders,
  effectiveOfflineMode,
  isHarnessOnlyTool,
  requestWithFailover,
  resolveAttribution,
  resolveSettings,
  sanitizeLabel,
  trustedForAllow,
  validSessionId,
} from "./common.mjs";

let written = false;
let hardTimer;
function finish() {
  if (written) return;
  written = true;
  if (hardTimer) {
    clearTimeout(hardTimer);
    hardTimer = undefined;
  }
  try {
    process.stdout.write("{}\n", () => process.exit(0));
  } catch {
    process.exit(0);
  }
}

process.stdout.on("error", () => {});

async function main() {
  const input = JSON.parse(readFileSync(0, "utf8"));
  const toolCall = input && typeof input === "object" ? input.toolCall : undefined;
  const rawName = typeof toolCall?.name === "string" ? toolCall.name : "";
  const ownSessionId = validSessionId(input?.conversationId);
  const attribution = resolveAttribution(input?.conversationId, process.env);
  if (!rawName || !attribution) return;
  if (ownSessionId && effectiveOfflineMode(HOOK_CLIENT, ownSessionId)) return;
  if (isHarnessOnlyTool(rawName)) return;

  const settings = resolveSettings(process.env);
  const canonical = canonicalizeToolCall(toolCall);
  const failed = typeof input.error === "string" && input.error.trim() !== "";
  await requestWithFailover(settings, "POST", "/v1/hooks/tool-outcome", {
    body: {
      client: HOOK_CLIENT,
      session_id: attribution.sessionId,
      tool_use_id: sanitizeLabel(toolCall?.id, 256),
      tool_name: canonical.name || undefined,
      outcome: failed ? "failed" : "ran",
    },
    sessionId: attribution.sessionId,
    conversationId: input?.conversationId,
    timeoutMs: OUTCOME_HTTP_TIMEOUT_MS,
    cacheOnly: true,
    headers: correlationHeaders(process.env),
    filterEndpoint: (ep) => trustedForAllow(ep.baseUrl),
    shouldContinue: () => !(ownSessionId && effectiveOfflineMode(HOOK_CLIENT, ownSessionId)),
  });
}

hardTimer = setTimeout(finish, OUTCOME_HTTP_TIMEOUT_MS + 500);
hardTimer.unref();

main().then(finish, finish);
