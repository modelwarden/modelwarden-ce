import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
// The release test points this at the unpacked dashboard downloads.
const ROOT = process.env.MW_TEST_PLUGIN_ROOT || path.resolve(HERE, "..");
const VECTORS = JSON.parse(readFileSync(path.join(HERE, "plugin_contract_vectors.json"), "utf8"));

const importPlugin = (rel) => import(pathToFileURL(path.join(ROOT, rel)).href);

const ccCommon = await importPlugin("plugins/claude_code_plugin/modelwarden-cc/hooks/common.mjs");
const ccDest = await importPlugin("plugins/claude_code_plugin/modelwarden-cc/hooks/destination.mjs");
const ccPrompt = await importPlugin("plugins/claude_code_plugin/modelwarden-cc/hooks/prompt-expansion.mjs");
const ccOwner = await importPlugin("plugins/claude_code_plugin/modelwarden-cc/hooks/owner-mode.mjs");

const agyCommon = await importPlugin("plugins/agy_plugin/modelwarden-agy/hooks/common.mjs");
const agyDest = await importPlugin("plugins/agy_plugin/modelwarden-agy/hooks/destination.mjs");
const agyPreInv = await importPlugin("plugins/agy_plugin/modelwarden-agy/hooks/pre-invocation.mjs");
const agyOwner = await importPlugin("plugins/agy_plugin/modelwarden-agy/hooks/owner-mode.mjs");

const zcodeCommon = await importPlugin("plugins/zcode_plugin/modelwarden-zcode/hooks/common.mjs");
const vibeHook = await importPlugin("plugins/vibe_plugin/modelwarden-vibe/hooks/vibe-hook.mjs");

const opencodeMod = await importPlugin("plugins/opencode_plugin/modelwarden-opencode.js");
const opencode = opencodeMod.ModelWardenPlugin._contract;
const piMod = await importPlugin("plugins/pi_plugin/modelwarden-pi.ts");
const pi = piMod._contract;

describe("plugin_contract_vectors.json cross-JS/TS parity", () => {
  test("native command and skill manifests expose each shared owner control", () => {
    const cc = path.join(ROOT, "plugins/claude_code_plugin/modelwarden-cc");
    const zcode = path.join(ROOT, "plugins/zcode_plugin/modelwarden-zcode");
    const agy = path.join(ROOT, "plugins/agy_plugin/modelwarden-agy");
    const codex = process.env.MW_TEST_CODEX_PLUGIN_ROOT || path.join(ROOT, "plugins/codex_plugin");
    const hooks = JSON.parse(readFileSync(path.join(cc, "hooks/hooks.json"), "utf8")).hooks;
    for (const { command } of VECTORS.space_form_session_mode_commands.accepted) {
      for (const base of [cc, zcode]) {
        const definition = readFileSync(path.join(base, "commands", command + ".md"), "utf8");
        assert.match(definition, /^disable-model-invocation: true$/m, base + " owner command " + command);
      }
      assert.ok(hooks.UserPromptExpansion.some(({ matcher, hooks }) =>
        new RegExp(matcher).test("modelwarden-cc:" + command) && hooks.length > 0),
        "Claude Code must dispatch its namespaced " + command + " command to a hook");
      for (const base of [agy, codex]) {
        const name = "modelwarden-" + command;
        const skill = readFileSync(path.join(base, "skills", name, "SKILL.md"), "utf8");
        assert.ok(skill.split(/\r?\n/).includes("name: " + name), base + " skill " + name);
      }
    }
  });

  test("1. duration caps (60s..1000y/forever) match across CC, Agy, ZCode, OpenCode, Pi", () => {
    const parsers = [
      ["cc", ccPrompt.parseDuration],
      ["agy", agyPreInv.parseDuration],
      ["zcode", zcodeCommon.parseDuration],
      ["opencode", opencode.parseModeDuration],
      ["pi", pi.parseModeDuration],
    ];
    for (const [name, fn] of parsers) {
      for (const { input, expected_secs } of VECTORS.duration_caps.valid) {
        assert.deepEqual(fn(input), { secs: expected_secs }, `${name} valid ${JSON.stringify(input)}`);
      }
      for (const bad of VECTORS.duration_caps.invalid) {
        const res = fn(bad);
        assert.ok(typeof res?.error === "string" && res.error.length > 0, `${name} must reject ${JSON.stringify(bad)}`);
      }
    }
    assert.equal(ccOwner.MAX_DURATION_SECS, VECTORS.duration_caps.max_secs);
    assert.equal(agyOwner.MAX_DURATION_SECS, VECTORS.duration_caps.max_secs);
  });

  test("2. space-form `/modelwarden <cmd>` accepted across CC, Agy, ZCode", () => {
    for (const { prompt, command, args } of VECTORS.space_form_session_mode_commands.accepted) {
      assert.deepEqual(ccPrompt.parseSessionModeInvocation({ prompt }), { command, args }, `cc ${prompt}`);
      assert.deepEqual(agyPreInv.parseSessionModePrompt(prompt), { command, args }, `agy ${prompt}`);
      const z = zcodeCommon.parseModeLine(prompt);
      assert.ok(z, `zcode ${prompt}`);
      assert.equal(z.mode, command.replace("-", "_"), `zcode mode ${prompt}`);
      assert.equal(z.rest.trim(), args, `zcode args ${prompt}`);
    }
    for (const bad of VECTORS.space_form_session_mode_commands.rejected) {
      assert.equal(ccPrompt.parseSessionModeInvocation({ prompt: bad }), undefined, `cc reject ${bad}`);
      assert.equal(agyPreInv.parseSessionModePrompt(bad), undefined, `agy reject ${bad}`);
      assert.equal(zcodeCommon.parseModeLine(bad), undefined, `zcode reject ${bad}`);
    }
  });

  test("3. Vibe Offline uses native parent attribution and Agy keeps the child agent ID", () => {
    const { parent_session_id: parent, child_session_id: child } = VECTORS.subagent_parent_mode_refusal;
    // Vibe: env-only parent NEVER unlocks local Offline; native parent does.
    assert.equal(vibeHook.resolveOfflineSessionId({ session_id: child, parent_session_id: null }), child);
    assert.equal(vibeHook.resolveOfflineSessionId({ session_id: child, parent_session_id: parent }), parent);
    // Agy: resolveAttribution marks agentId when MODELWARDEN_PARENT_SESSION is set, while ownSessionId stays child.
    const agyAttr = agyCommon.resolveAttribution(child, { MODELWARDEN_PARENT_SESSION: parent });
    assert.equal(agyAttr.agentId, child);
    assert.equal(agyAttr.sessionId, parent);
  });

  test("4. MODELWARDEN_SEND_HOST_IDENTITY=0 opt-out across ZCode and Vibe", () => {
    for (const off of VECTORS.send_host_identity_opt_out.disable_values) {
      assert.equal(zcodeCommon.sendHostIdentityEnabled({ MODELWARDEN_SEND_HOST_IDENTITY: off }), false, `zcode ${off}`);
      assert.equal(vibeHook.sendHostIdentityEnabled({ MODELWARDEN_SEND_HOST_IDENTITY: off }), false, `vibe ${off}`);
    }
    for (const on of VECTORS.send_host_identity_opt_out.enable_values) {
      assert.equal(zcodeCommon.sendHostIdentityEnabled({ MODELWARDEN_SEND_HOST_IDENTITY: on }), true, `zcode ${on}`);
      assert.equal(vibeHook.sendHostIdentityEnabled({ MODELWARDEN_SEND_HOST_IDENTITY: on }), true, `vibe ${on}`);
    }
  });

  test("5. opt-in MODELWARDEN_WAKE_NOTICE_REGEX is inert by default and matches identically across ZCode and Vibe", () => {
    const prev = process.env.MODELWARDEN_WAKE_NOTICE_REGEX;
    try {
      delete process.env.MODELWARDEN_WAKE_NOTICE_REGEX;
      for (const line of VECTORS.wake_line.matches) {
        assert.equal(zcodeCommon.isWakeLine(line), false, `zcode default inert: ${line}`);
        assert.equal(vibeHook.isWakeLine(line), false, `vibe default inert: ${line}`);
      }
      process.env.MODELWARDEN_WAKE_NOTICE_REGEX = VECTORS.wake_line.pattern;
      for (const line of VECTORS.wake_line.matches) {
        assert.equal(zcodeCommon.isWakeLine(line), true, `zcode wake match: ${line}`);
        assert.equal(vibeHook.isWakeLine(line), true, `vibe wake match: ${line}`);
      }
      for (const line of VECTORS.wake_line.non_matches) {
        assert.equal(zcodeCommon.isWakeLine(line), false, `zcode wake non-match: ${line}`);
        assert.equal(vibeHook.isWakeLine(line), false, `vibe wake non-match: ${line}`);
      }
    } finally {
      if (prev === undefined) delete process.env.MODELWARDEN_WAKE_NOTICE_REGEX;
      else process.env.MODELWARDEN_WAKE_NOTICE_REGEX = prev;
    }
  });

  test("6. escapeRecords Unicode/NFKD parity + idempotence across all 6 JS/TS plugins", () => {
    const escapers = [
      ["cc", ccCommon.escapeRecords],
      ["agy", agyCommon.escapeRecords],
      ["zcode", zcodeCommon.escapeRecords],
      ["vibe", vibeHook.escapeRecords],
      ["opencode", opencode.escapeRecords],
      ["pi", pi.escapeRecords],
    ];
    for (const [name, fn] of escapers) {
      for (const { input, expected } of VECTORS.escape_records) {
        const out = fn(input);
        assert.equal(out, expected, `${name} escapeRecords(${JSON.stringify(input)})`);
        assert.equal(fn(out), out, `${name} escapeRecords idempotent(${JSON.stringify(input)})`);
      }
    }
  });

  test("7. CALL_ID deterministic label sanitization matches pinned SHA-256 across all 6 JS/TS plugins", () => {
    const sanitizers = [
      ["cc", ccCommon.sanitizeLabel],
      ["agy", agyCommon.sanitizeLabel],
      ["zcode", zcodeCommon.sanitizeLabel],
      ["vibe", vibeHook.sanitizeLabel],
      ["opencode", opencode.sanitizeLabel],
      ["pi", pi.sanitizeLabel],
    ];
    for (const [name, fn] of sanitizers) {
      for (const { input, max_bytes, expected } of VECTORS.call_id_sanitization) {
        const out = fn(input, max_bytes);
        assert.equal(out ?? null, expected, `${name} sanitizeLabel(${JSON.stringify(input)})`);
      }
    }
  });

  test("8. disarmedReason strict allowlist in ZCode", () => {
    for (const { command, expected_reason } of VECTORS.disarmed_reason.accepted) {
      assert.equal(zcodeCommon.disarmedReason({ command }), expected_reason, command);
    }
    for (const bad of VECTORS.disarmed_reason.rejected) {
      assert.equal(zcodeCommon.disarmedReason({ command: bad }), undefined, `reject ${bad}`);
    }
  });

  test("9. K-72 destination inspection & userinfo stripping across all 6 JS/TS plugins", () => {
    const inspectors = [
      ["cc", ccDest.inspectDestination],
      ["agy", agyDest.inspectDestination],
      ["zcode", zcodeCommon.inspectDestination],
      ["vibe", vibeHook.inspectDestination],
      ["opencode", opencode.inspectDestination],
      ["pi", pi.inspectDestination],
    ];
    for (const [name, fn] of inspectors) {
      for (const good of VECTORS.destination_inspection.comparable_true) {
        assert.equal(fn(good).comparable, true, `${name} comparable=true for ${good}`);
      }
      for (const bad of VECTORS.destination_inspection.comparable_false) {
        assert.equal(fn(bad).comparable, false, `${name} comparable=false for ${bad}`);
      }
    }
    const displayers = [
      ["zcode", zcodeCommon.displayBaseUrl],
      ["vibe", vibeHook.displayBaseUrl],
      ["opencode", opencode.displayOrigin],
      ["pi", pi.displayOrigin],
    ];
    for (const [name, fn] of displayers) {
      for (const { raw, expected } of VECTORS.destination_inspection.display_strip) {
        assert.equal(fn(raw), expected, `${name} display strip ${raw}`);
      }
    }
  });

  test("10. O_NOFOLLOW + O_NONBLOCK symlink and FIFO refusal without hanging across all 6 JS/TS plugins", () => {
    if (process.platform === "win32") return;
    const dir = mkdtempSync(path.join(tmpdir(), "mw-contract-fs-"));
    try {
      const target = path.join(dir, "real.json");
      writeFileSync(target, '{"ok":true}', { mode: 0o600 });
      chmodSync(target, 0o600);
      const link = path.join(dir, "link.json");
      symlinkSync(target, link);
      const fifo = path.join(dir, "pipe.json");
      execFileSync("mkfifo", [fifo]);

      const readers = [
        ["zcode", (f) => zcodeCommon.readOwnedFile(f)],
        ["vibe", (f) => vibeHook.readOwnedFile(f)],
        ["opencode", (f) => opencode.readOwnedFile(f)],
        ["pi", (f) => pi.readOwnedFile(f)],
      ];
      for (const [name, read] of readers) {
        assert.equal(read(target), '{"ok":true}', `${name} reads regular file`);
        assert.throws(() => read(link), `${name} must refuse symlink`);
        assert.throws(() => read(fifo), `${name} must refuse FIFO without hanging`);
      }
      // CC & Agy expose readDiscovery which delegates to readOwnedFile (O_NOFOLLOW | O_NONBLOCK)
      for (const [name, mod] of [["cc", ccCommon], ["agy", agyCommon]]) {
        const resLink = mod.readDiscovery({ MODELWARDEN_DISCOVERY_FILE: link });
        assert.ok(resLink.note && !resLink.baseUrl, `${name} readDiscovery must refuse symlink`);
        const resFifo = mod.readDiscovery({ MODELWARDEN_DISCOVERY_FILE: fifo });
        assert.ok(resFifo.note && !resFifo.baseUrl, `${name} readDiscovery must refuse FIFO without hanging`);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
