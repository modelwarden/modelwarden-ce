#!/usr/bin/env node
// ModelWarden ZCode plugin: PreToolUse hook (hooks mode).
//
// Every tool call ZCode is about to run, on any provider, goes to the local
// ModelWarden proxy (POST /v1/hooks/tool-call, client "zcode") and the verdict
// comes back as ZCode's own permission result:
// - `deny`: ZCode refuses the call and shows ModelWarden's reason.
// - `ask`: ZCode shows its own approval card; the PermissionRequest hook
//   lists the same call on the ModelWarden Approvals page (first answer wins).
//   Where ZCode would run the call without its card (`cardSkipped`), the ask
//   is answered `deny` instead, so no asked call runs unanswered.
// - `none`: no decision is printed, so ZCode's own permission rules decide
//   (only a due licence warning is passed to the agent as context). This
//   hook never answers "allow".
// A due licence warning is appended to a deny or ask reason, the text the
// person sees; it never changes the decision. In an Offline session the hook
// prints nothing and asks nothing.
// A Bash call that a ModelWarden route already disarmed (the proxy replaced it
// with a printf of its block reason) is denied at once with that reason,
// without asking the proxy again.
//
// ZCode lets a call run when a hook times out, crashes or prints something it
// cannot read. So every failure this script sees (unreachable proxy, timeout,
// HTTP error, unreadable verdict or input) prints an explicit deny, unless
// MODELWARDEN_FAIL_OPEN is set. The wait, counted from the start of the hook,
// is 280 s moved by however much the proxy's time for a call (T,
// `hook_budget_ms`, kept per session) exceeds 240 s, and stays 10 s below the
// `timeoutMs` in hooks.json (3600 s since 0.2.4). The request declares what is
// left of it (`client_deadline_ms`), so the proxy answers before it. Whatever
// it prints, this script exits 0, never 2.
//
// hooks.json runs it as `node "…/pre-tool-use.mjs" || exit 2`, one line that
// means the same in sh and in cmd.exe (ZCode's shell on Windows). A missing
// Node.js, or a script that cannot load or crashes, exits non-zero, and
// `exit 2` makes ZCode deny the call with the error text as the reason.
// MODELWARDEN_FAIL_OPEN does not change that: it covers only an unreachable
// or failing proxy.

import { readFileSync } from "node:fs";
import {
  CLIENT,
  CONTEXT_LATEST_REQUESTS_MARK,
  CONTEXT_RECORDS_MARK,
  PLUGIN_VERSION,
  boundedReason,
  callIdOf,
  correlationHeaders,
  describeNetworkError,
  disarmedReason,
  displayBaseUrl,
  escapeRecords,
  explainDetails,
  field,
  fitContextToBody,
  formatStructuredReason,
  hasModeLine,
  hookBudgetFile,
  hostIdentity,
  inZCodeStorageMarkdown,
  isHarnessOnlyTool,
  keepHookBudgetLater,
  licenseNoticeForAgent,
  log,
  offlineGrant,
  touchesProtectedSelfState,
  pluginDataDir,
  preToolUseWaitMs,
  readHookBudget,
  readPrompts,
  requestWithFailover,
  resolveSettings,
  sessionIdOf,
  takeLicenseWarning,
  textField,
  trustedForAllow,
  validHookBudget,
  validateDestination,
  writeJson,
} from "./common.mjs";

const BELT_GRACE_MS = 5_000;
const FAIL_OPEN_VALUES = new Set(["1", "true", "yes", "on"]);
let emitted = false;
let belt;

function emitJson(value) {
  if (emitted) return;
  emitted = true;
  writeJson(value);
}

function exitWithFlush() {
  if (process.stdout.writableLength > 0) {
    process.stdout.write("", () => process.exit(0));
  } else {
    process.exit(0);
  }
}

function safeResolveSettings(env = process.env) {
  try {
    return resolveSettings(env);
  } catch {
    let failOpen = false;
    try {
      failOpen = FAIL_OPEN_VALUES.has(String(env?.MODELWARDEN_FAIL_OPEN ?? "").trim().toLowerCase());
    } catch {
      failOpen = false;
    }
    return { failOpen, notes: [] };
  }
}

function armBelt(delayMs) {
  if (belt !== undefined) clearTimeout(belt);
  belt = setTimeout(() => {
    fail(safeResolveSettings(process.env), "no verdict in time");
    exitWithFlush();
  }, Math.max(1, Math.floor(delayMs)));
  belt.unref();
}

function decision(kind, reason, additionalContext) {
  const output = {
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: kind,
      permissionDecisionReason: boundedReason(reason, 1_400),
    },
  };
  if (additionalContext !== undefined) output.hookSpecificOutput.additionalContext = boundedReason(additionalContext, 1_600);
  return output;
}

function fail(settings, why) {
  if (settings?.failOpen) {
    log(`could not check this tool call (${why}); MODELWARDEN_FAIL_OPEN is set, so it is not blocked`);
    return;
  }
  // Why an address or key was not used (an ignored ZCode config or discovery
  // file) is usually the cause, so the person sees it too.
  const notes = settings?.notes?.length ? ` Note: ${settings.notes.join("; ")}.` : "";
  emitJson(decision("deny", `ModelWarden could not check this tool call (${why}), so it is blocked (fail-closed).${notes}`));
}

/**
 * Why ZCode would run this call without showing its approval card although
 * the hook answers `ask` (ZCode 3.14.3), with what the person can do about
 * it; undefined when ZCode shows its card (build, edit, yolo and, for
 * read-only tools, plan; auto refuses the call itself).
 * 1. EvalWorkflowSnippet: its approval step proceeds without a card in every
 *    mode.
 * 2. Write/Edit of a Markdown file in ZCode's storage root (its memory notes)
 *    in build or plan mode, or with no mode: ZCode allows memory Markdown
 *    writes unless the ask is labelled as the hook's, which only edit and
 *    yolo do.
 */
function cardSkipped(input, toolName, toolInput) {
  if (toolName === "EvalWorkflowSnippet") {
    return {
      why: "ZCode runs a workflow snippet's approval step without a card in every mode",
      advice: "If the call is wanted, adjust the ModelWarden rule.",
    };
  }
  if (toolName !== "Write" && toolName !== "Edit") return undefined;
  const mode = textField(input, "permission_mode", "mode");
  if (mode !== undefined && mode !== "build" && mode !== "plan") return undefined;
  if (!inZCodeStorageMarkdown(toolInput?.file_path, textField(input, "cwd", "cwd"))) return undefined;
  return {
    why: `ZCode lets Markdown writes in its own memory folder run without a card in ${mode ?? "build"} mode`,
    advice: "Approve it by asking again in edit or yolo (full access) mode, where ZCode shows its card, or adjust the ModelWarden rule.",
  };
}

/**
 * Judge context from the user's recent prompts in this session (stored by the
 * UserPromptSubmit hook; ZCode gives PreToolUse no conversation). Every stored
 * prompt goes whole (owner 2026-11-24); the proxy's judge budget decides what
 * the Judge reads, and the body limit drops the oldest first. The newest is
 * declared the latest request only when it belongs to this turn.
 */
function promptContext(settings, sessionId, turnId) {
  if (!settings.sendContext) return undefined;
  const prompts = readPrompts(pluginDataDir(process.env), sessionId);
  if (prompts.length === 0) return undefined;
  const context = {
    messages: prompts.map((prompt) => ({ role: "user", content: escapeRecords(prompt.text) })),
    records: CONTEXT_RECORDS_MARK,
  };
  if (turnId !== undefined && prompts[prompts.length - 1].turn === turnId) {
    context.latest_requests = CONTEXT_LATEST_REQUESTS_MARK;
  }
  return context;
}

/** This check's verdict T ({dataDir, sessionId, budget}), kept after the answer. */
let received;

async function main() {
  const started = Date.now();
  armBelt(preToolUseWaitMs(undefined) + BELT_GRACE_MS);
  let input;
  try {
    input = JSON.parse(readFileSync(0, "utf8"));
  } catch {
    fail(safeResolveSettings(process.env), "the hook input was not valid JSON");
    return;
  }
  const toolName = textField(input, "tool_name", "toolName");
  const toolInput = field(input, "tool_input", "toolInput") ?? null;

  // Offline mode for this session (owner #2484): act as if ModelWarden were
  // not installed. The grant is read from the proxy's signed ledger beside
  // client.json, exactly as the OpenCode and pi plugins read theirs; no
  // request is made and nothing is printed.
  const offlineSession = sessionIdOf(input);
  if (offlineSession !== undefined && offlineGrant(offlineSession) !== undefined) {
    if (touchesProtectedSelfState(toolInput)) {
      emitJson(
        decision(
          "deny",
          "Blocked by ModelWarden: self-protection state and session-mode controls remain protected while Offline.",
          "ModelWarden blocked access to protected self-protection state while Offline.",
        ),
      );
    }
    return;
  }

  const settings = resolveSettings(process.env);
  for (const note of settings.notes) log(note);
  const sessionId = sessionIdOf(input);
  if (toolName === undefined || sessionId === undefined) {
    fail(settings, "the hook input had no tool name or session ID");
    return;
  }
  // ZCode's own to-do list, questions and notes: never checked or blocked.
  if (isHarnessOnlyTool(toolName)) return;
  // A scheduled automation's prompt reaches ZCode's UserPromptSubmit hook as
  // if you had typed it, so it must not carry a session-mode line: only you
  // switch a session's mode.
  if ((toolName === "CronCreate" || toolName === "CronUpdate") && hasModeLine(toolInput?.prompt)) {
    emitJson(
      decision(
        "deny",
        "Blocked by ModelWarden: a scheduled automation cannot carry a ModelWarden session-mode line (`modelwarden: …`), because ZCode would run it as if the user had typed it. Only the user switches a session's mode, by typing the line in the session.",
        "ModelWarden blocked this automation because its prompt contains a ModelWarden session-mode line; do not schedule one.",
      ),
    );
    return;
  }
  try {
    validateDestination(settings, { credential: Boolean(settings.key) });
  } catch (error) {
    fail(settings, error.message);
    return;
  }

  const payload = {
    client: CLIENT,
    plugin_version: `${CLIENT}/${PLUGIN_VERSION}`,
    client_os: process.platform,
    session_id: sessionId,
    tool_use_id: callIdOf(input),
    tool_name: toolName,
    tool_input: toolInput,
    cwd: textField(input, "cwd", "cwd"),
    context: promptContext(settings, sessionId, textField(input, "turn_id", "turnId")),
  };
  if (settings.sendHostIdentity) Object.assign(payload, hostIdentity(process.env));
  // Under the proxy's body limit: only the context shrinks, never the call.
  fitContextToBody(payload);

  const dataDir = pluginDataDir(process.env);
  const kept = readHookBudget(dataDir, sessionId);
  const deadline = started + preToolUseWaitMs(kept);
  armBelt(deadline - Date.now() + BELT_GRACE_MS);
  const extraHeaders = correlationHeaders(process.env);
  let safeBase = displayBaseUrl(settings.baseUrl);
  let activeBaseUrl = settings.baseUrl;
  let response;
  try {
    const result = await requestWithFailover(settings, "POST", "/v1/hooks/tool-call", {
      buildBody: (timeoutMs) => {
        payload.client_deadline_ms = Math.max(1, Math.floor(timeoutMs));
        return payload;
      },
      sessionId,
      deadline,
      headers: extraHeaders,
      softRestartRetry: true,
      filterEndpoint: (ep) => trustedForAllow(ep.baseUrl),
      env: process.env,
    });
    response = result.response;
    activeBaseUrl = result.endpoint?.baseUrl ?? settings.baseUrl;
    safeBase = displayBaseUrl(activeBaseUrl);
  } catch (error) {
    fail(settings, `ModelWarden at ${safeBase} is unreachable: ${describeNetworkError(error)}`);
    return;
  }
  if (response.status === 401) {
    fail(
      settings,
      `ModelWarden at ${safeBase} rejected the client key (HTTP 401); paste the proxy's client key into the modelwarden provider's API key in ZCode Settings`,
    );
    return;
  }
  if (response.status !== 200) {
    fail(settings, `ModelWarden returned HTTP ${response.status}`);
    return;
  }
  let verdict;
  try {
    verdict = JSON.parse(response.body);
  } catch {
    fail(settings, "ModelWarden returned an unreadable verdict");
    return;
  }
  // The proxy's time for a call, kept for this session's next check once the
  // answer is written (below main), never before it.
  received = { dataDir, sessionId, budget: verdict?.hook_budget_ms, kept };
  const { summary, link } = explainDetails(verdict?.details, activeBaseUrl);
  const denyText = formatStructuredReason(verdict, "ModelWarden safety policy");
  const askText = formatStructuredReason(verdict, "ModelWarden safety policy", { summary });
  const linkSuffix = link ? ` (details: ${link})` : "";
  // A licence warning rides on the text the person sees (a deny or ask
  // reason); it never changes the decision. Taken only for a known decision,
  // so an unusable answer does not use up its display slot.
  const warning = ["none", "deny", "ask"].includes(verdict?.decision)
    ? takeLicenseWarning(verdict?.license_warning)
    : undefined;
  const plusWarning = (text) => (warning === undefined ? text : `${text} ${warning}`);
  const agentNotice = warning === undefined ? "" : ` ${licenseNoticeForAgent(warning)}`;
  switch (verdict?.decision) {
    case "none": {
      // After the proxy consumed `dedupe::take_disarmed` for a routed disarmed
      // Bash command, show ZCode's native denial instead of executing the inert stub.
      if (toolName === "Bash") {
        const disarmed = disarmedReason(toolInput);
        if (disarmed !== undefined) {
          emitJson(decision("deny", plusWarning(disarmed), agentNotice.trim() || undefined));
          return;
        }
      }
      // ZCode has no notice field for a hook: without a decision only the
      // agent can be told, and it is asked to pass the warning on.
      if (warning !== undefined) {
        emitJson({ hookSpecificOutput: { hookEventName: "PreToolUse", additionalContext: licenseNoticeForAgent(warning) } });
      }
      return;
    }
    case "deny":
      emitJson(
        decision("deny", plusWarning(`Blocked by ModelWarden: ${denyText}${linkSuffix}`), agentNotice.trim() || undefined),
      );
      return;
    case "ask": {
      const why = `${askText}${linkSuffix}`;
      // An ask ZCode would not show is a call nobody answers: block it.
      const skipped = cardSkipped(input, toolName, toolInput);
      if (skipped !== undefined) {
        emitJson(
          decision(
            "deny",
            plusWarning(
              `ModelWarden asks for your confirmation (${why}), but ZCode would run this call without showing its approval card (${skipped.why}), so it is blocked. ${skipped.advice}`,
            ),
            `ModelWarden blocked this call instead of asking, because ZCode would not show the user an approval card for it (${skipped.why}). ModelWarden's reason: ${why}${agentNotice}`,
          ),
        );
        return;
      }
      const listed =
        verdict.hold_listed === true
          ? " It is also listed on the ModelWarden Approvals page while this card is open; the first answer wins, and an unanswered call is denied there."
          : "";
      emitJson(
        decision(
          "ask",
          plusWarning(`ModelWarden asks for confirmation: ${why}.${listed}`),
          `ModelWarden asked the user to confirm this tool call: ${why}${agentNotice}`,
        ),
      );
      return;
    }
    default:
      fail(settings, "ModelWarden returned an unknown decision");
  }
}

main().then(() => {
  if (belt !== undefined) clearTimeout(belt);
  // After the answer is written: keep the verdict's T for the session's next
  // check (best effort; an old proxy sends none and the built-in wait stays).
  // Never before the answer, so cache I/O can't delay a Deny,
  // and never in this process, so a stalled write can't hold its exit:
  // a detached writer does it, and only when T changed.
  if (received === undefined) return;
  const budget = validHookBudget(received.budget);
  const file = hookBudgetFile(received.dataDir, received.sessionId);
  if (budget !== undefined && budget !== received.kept && file) keepHookBudgetLater(file, budget);
}, (error) => {
  if (belt !== undefined) clearTimeout(belt);
  // Last resort: an unexpected exception must still honour the fail policy.
  fail(safeResolveSettings(process.env), `unexpected error: ${error?.message ?? error}`);
});
