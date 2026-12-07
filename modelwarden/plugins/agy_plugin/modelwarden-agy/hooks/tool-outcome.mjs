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
  correlationHeaders,
  effectiveOfflineMode,
  isHarnessOnlyTool,
  obtainClientKey,
  prepareRequest,
  request,
  resolveAttribution,
  resolveSettings,
  sanitizeLabel,
  validSessionId,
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
  const ownSessionId = validSessionId(input?.conversationId);
  const attribution = resolveAttribution(input?.conversationId, process.env);
  if (!rawName || !attribution) return;
  if (ownSessionId && effectiveOfflineMode(HOOK_CLIENT, ownSessionId)) return;
  if (isHarnessOnlyTool(rawName)) return;

  const settings = resolveSettings(process.env);
  const target = prepareRequest(settings, "/v1/hooks/tool-outcome");
  const apiKey = await obtainClientKey(settings, { refresh: false, cacheOnly: true, target });
  if (apiKey === null) return;
  if (ownSessionId && effectiveOfflineMode(HOOK_CLIENT, ownSessionId)) return;

  const canonical = canonicalizeToolCall(toolCall);
  const failed = typeof input.error === "string" && input.error.trim() !== "";
  await request("POST", target, {
    body: {
      client: HOOK_CLIENT,
      session_id: attribution.sessionId,
      tool_use_id: sanitizeLabel(toolCall?.id, 256),
      tool_name: canonical.name || undefined,
      outcome: failed ? "failed" : "ran",
    },
    apiKey,
    timeoutMs: OUTCOME_HTTP_TIMEOUT_MS,
    headers: correlationHeaders(process.env),
  });
}

setTimeout(finish, OUTCOME_HTTP_TIMEOUT_MS + 500).unref();

main().then(finish, finish);
