#!/usr/bin/env node
// ModelWarden Claude Code plugin: bounded terminal metadata reports.
// PostToolUse/PostToolUseFailure/PermissionDenied are generic observers in
// Community Edition; they do not wait for a local Ask marker. Reports carry
// identifiers and outcome only, never tool input or output. Free validates
// the request and acknowledges recorded:false; sending is not proof of a
// persisted execution outcome or an approval decision.
// Offline/harness/Codex isolation, destination protection, cache-only keys,
// short deadline, silent errors and no effect on the tool are preserved.

import { readFileSync } from "node:fs";
import {
  OUTCOME_HTTP_TIMEOUT_MS,
  isCodexHook,
  isHarnessOnlyTool,
  obtainClientKey,
  prepareRequest,
  reportOffline,
  request,
  resolveSettings,
} from "./common.mjs";

const OUTCOME_BY_EVENT = {
  PostToolUse: "ran",
  PostToolUseFailure: "failed",
  PermissionDenied: "denied",
};

function optionalString(value) {
  return typeof value === "string" && value !== "" ? value : undefined;
}

async function main() {
  if (isCodexHook(process.env)) return;
  const input = JSON.parse(readFileSync(0, "utf8"));
  const outcome = OUTCOME_BY_EVENT[input?.hook_event_name];
  if (!outcome || typeof input.session_id !== "string" || input.session_id === "") return;
  // Offline mode: ModelWarden saw no call, so there is nothing to report.
  if (reportOffline("claude-code", input.session_id)) return;
  // Harness-only tools were never checked, so there is nothing to report.
  if (isHarnessOnlyTool(input.tool_name)) return;
  const settings = resolveSettings(process.env);
  const target = prepareRequest(settings, "/v1/hooks/tool-outcome");
  // Never run the key helper here (it may take seconds): a cold cache skips
  // the report rather than delaying the user's tool call.
  const apiKey = await obtainClientKey(settings, { refresh: false, cacheOnly: true, target });
  if (apiKey === null) return;
  if (reportOffline("claude-code", input.session_id)) return;
  await request("POST", target, {
    body: {
      client: "claude-code",
      session_id: input.session_id,
      tool_use_id: optionalString(input.tool_use_id),
      tool_name: optionalString(input.tool_name),
      outcome,
    },
    apiKey,
    timeoutMs: OUTCOME_HTTP_TIMEOUT_MS,
  });
}

// A hard overall deadline: whatever happens, this hook ends shortly after
// the HTTP deadline.
setTimeout(() => process.exit(0), OUTCOME_HTTP_TIMEOUT_MS + 500).unref();

// Every failure is swallowed on purpose.
main().then(
  () => process.exit(0),
  () => process.exit(0),
);
