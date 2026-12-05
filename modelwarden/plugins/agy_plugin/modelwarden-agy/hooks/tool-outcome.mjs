#!/usr/bin/env node
// ModelWarden Antigravity plugin: PostToolUse tool-outcome report.
//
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
  effectiveOfflineMode,
  isHarnessOnlyTool,
  obtainClientKey,
  prepareRequest,
  request,
  resolveAttribution,
  resolveSettings,
  validCallId,
  writeJson,
} from "./common.mjs";

let written = false;
function finish() {
  if (!written) {
    written = true;
    try {
      writeJson({});
    } catch {
      // ignore
    }
  }
  process.exit(0);
}

async function main() {
  const input = JSON.parse(readFileSync(0, "utf8"));
  const toolCall = input && typeof input === "object" ? input.toolCall : undefined;
  const rawName = typeof toolCall?.name === "string" ? toolCall.name : "";
  const attribution = resolveAttribution(input?.conversationId, process.env);
  if (!rawName || !attribution) return;
  if (effectiveOfflineMode(HOOK_CLIENT, attribution.sessionId)) return;
  if (isHarnessOnlyTool(rawName)) return;

  const settings = resolveSettings(process.env);
  const target = prepareRequest(settings, "/v1/hooks/tool-outcome");
  const apiKey = await obtainClientKey(settings, { refresh: false, cacheOnly: true, target });
  if (apiKey === null) return;
  if (effectiveOfflineMode(HOOK_CLIENT, attribution.sessionId)) return;

  const canonical = canonicalizeToolCall(toolCall);
  const failed = typeof input.error === "string" && input.error.trim() !== "";
  await request("POST", target, {
    body: {
      client: HOOK_CLIENT,
      session_id: attribution.sessionId,
      tool_use_id: validCallId(toolCall?.id),
      tool_name: canonical.name || undefined,
      outcome: failed ? "failed" : "ran",
    },
    apiKey,
    timeoutMs: OUTCOME_HTTP_TIMEOUT_MS,
  });
}

setTimeout(finish, OUTCOME_HTTP_TIMEOUT_MS + 500).unref();

main().then(finish, finish);
