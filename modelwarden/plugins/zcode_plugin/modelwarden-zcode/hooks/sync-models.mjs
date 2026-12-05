#!/usr/bin/env node
// ModelWarden → ZCode model sync. SessionStart hook script.
//
// standalone copy at modelwarden/plugins/zcode_plugin/modelwarden-zcode/hooks/sync-models.mjs
// equals the template rendered with the literal default base below (byte-synced,
// enforced by the golden tests in routing.rs). Edit the template first, then
// regenerate the golden and the zip.
//
// Contract (from docs/plans/zcode-model-sync-plugin.md):
// - Zero bytes on stdout, always (hook stdout is parsed as strict JSON by ZCode).
// - Exit 0 always. Diagnostics → stderr + ~/.cache/modelwarden-zcode/last-run.log.
// - Never write anything when the config doesn't parse or `provider` is missing:
//   ZCode's next persist after an unparseable config wipes the whole provider
//   store (apiKeys included). Parse-abort is loss prevention, not hygiene.
// - Deletions only via the ownership record (see cache schema below); every other
//   model entry is user-owned and preserved.
// - Proxy silence never destroys hand-set data (modalities, limit.output);
//   proxy-provided values replace (limit.context deliberately — fix wrong values
//   in the proxy catalog, not here).
//
// Usage: node sync-models.mjs [--force] [--check]
//   --force  bypass the freshness gate (forces a re-fetch); clears a latched
//            SCHEMA-DRIFT state (explicit human override after re-running the
//            smoke suite); never bypasses safety rules or the no-op write skip.
//   --check  run read-only: config parse + survival probe + log, no writes.

import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";

const DEFAULT_BASE = "http://127.0.0.1:3758/v1";
const PROVIDER_NAME = "modelwarden";
const CACHE_SCHEMA_VERSION = 1;
const CACHE_TTL_MS = 3_600_000; // 1 h
const UNKNOWN_CONTEXT_TTL_MS = 10_000; // cold-start retry (any model lacks usable context)
const FETCH_TIMEOUT_MS = 10_000;
const LOG_MAX_BYTES = 64 * 1024;

const args = new Set(process.argv.slice(2));
const FORCE = args.has("--force");
const CHECK_ONLY = args.has("--check");

const home = os.homedir();
const cacheDir = process.env.XDG_CACHE_HOME
  ? path.join(process.env.XDG_CACHE_HOME, "modelwarden-zcode")
  : path.join(home, ".cache", "modelwarden-zcode");
const cachePath = path.join(cacheDir, "models.json");
const logPath = path.join(cacheDir, "last-run.log");
const configPath = path.join(home, ".zcode", "v2", "config.json");
// ZCode app version source, best-effort (asar-packed installs have no unpacked
// resources/app/ — fall back to app-update.yml presence, then "unknown").
const APP_PACKAGE_PATHS = [
  path.join(home, "ZCode", "resources", "app", "package.json"),
];
const APP_UPDATE_YML = path.join(home, "ZCode", "resources", "app-update.yml");

function hostPort(u) {
  try {
    const url = new URL(u);
    const port = url.port || (url.protocol === "https:" ? "443" : "80");
    return `${url.hostname}:${port}`;
  } catch {
    return null;
  }
}

async function appendLog(line) {
  try {
    await fsp.mkdir(cacheDir, { recursive: true });
    try {
      const st = await fsp.stat(logPath);
      if (st.size > LOG_MAX_BYTES) await fsp.truncate(logPath, 0);
    } catch {}
    await fsp.appendFile(logPath, `${line}\n`, "utf8");
  } catch {}
  console.error(`[mw-zcode-sync] ${line}`);
}

function readJsonSafe(file) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

async function appVersion() {
  for (const p of APP_PACKAGE_PATHS) {
    try {
      const pkg = JSON.parse(await fsp.readFile(p, "utf8"));
      if (pkg && typeof pkg.version === "string") return pkg.version;
    } catch {}
  }
  try {
    await fsp.stat(APP_UPDATE_YML); // asar-packed install: version unknown, but ZCode present
    return "unknown (asar-packed)";
  } catch {}
  return "unknown";
}

// Marketplace-URL liveness hint: after a proxy move, plugin updates die
// silently until the marketplace URL is re-pinned. Best-effort scan of the
// ZCode marketplace registry (best-effort on its internal shape too).
function marketplaceDriftHint(baseUsed) {
  const km = readJsonSafe(path.join(home, ".zcode", "cli", "plugins", "known_marketplaces.json"));
  const list = Array.isArray(km?.marketplaces) ? km.marketplaces : [];
  const target = hostPort(baseUsed);
  if (!target) return null;
  const stale = [];
  for (const m of list) {
    const s = JSON.stringify(m ?? "");
    if (!/modelwarden/i.test(s)) continue;
    const urls = s.match(/https?:\/\/[^"'\s,}\\]+/g) ?? [];
    if (urls.length === 0) continue;
    // The entry is fine when ANY of its URLs points at the proxy in use;
    // flag only entries pointing exclusively elsewhere.
    if (urls.some((u) => hostPort(u) === target)) continue;
    stale.push(urls[0]);
  }
  return stale.length
    ? `MARKETPLACE-DRIFT: known_marketplaces.json references ${stale.join(", ")} — none match ${target}; plugin updates will fail until the marketplace URL is re-added`
    : null;
}

// Order-insensitive for plain objects, order-sensitive for arrays,
// missing !== null (key-set comparison), strict number equality.
function deepEqual(a, b) {
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (!deepEqual(a[i], b[i])) return false;
    return true;
  }
  if (a && b && typeof a === "object" && typeof b === "object" &&
      !Array.isArray(a) && !Array.isArray(b)) {
    const ka = Object.keys(a);
    const kb = Object.keys(b);
    if (ka.length !== kb.length) return false;
    for (const k of ka) {
      if (!Object.prototype.hasOwnProperty.call(b, k)) return false;
      if (!deepEqual(a[k], b[k])) return false;
    }
    return true;
  }
  return false;
}

function usableContext(rawModel) {
  const v = rawModel?.context_length ?? rawModel?.context ?? rawModel?.limit?.context;
  return typeof v === "number" && v > 0 ? v : null;
}

function enabledModalities(map) {
  if (!map || typeof map !== "object") return [];
  return Object.entries(map)
    .filter(([, supported]) => supported === true)
    .map(([modality]) => modality);
}

// Map a raw proxy model object to a ZCode model entry.
// `existing` is the current entry for the same id (or undefined).
function mapModel(raw, existing) {
  const entry = {};

  // limit.context: proxy value when provided; preserve existing when silent.
  const ctx = usableContext(raw);
  if (ctx != null) {
    entry.limit = { context: ctx };
  } else if (existing?.limit && typeof existing.limit === "object" &&
             existing.limit.context != null) {
    entry.limit = { context: existing.limit.context };
  }

  // limit.output: proxy value → else preserve existing → else omit.
  const out = raw?.max_completion_tokens ?? raw?.output ?? raw?.limit?.output;
  if (typeof out === "number" && out > 0) {
    entry.limit = { ...(entry.limit ?? {}), output: out };
  } else if (existing?.limit && typeof existing.limit === "object" &&
             typeof existing.limit.output === "number") {
    entry.limit = { ...(entry.limit ?? {}), output: existing.limit.output };
  }

  // modalities: computed arrays; per modality, preserve the existing array when
  // the computed array is empty OR the existing array is a strict superset
  // (a partial proxy report must never destroy hand-set data).
  const computedInput = enabledModalities(raw?.capabilities?.input);
  const computedOutput = enabledModalities(raw?.capabilities?.output);
  const existingInput = Array.isArray(existing?.modalities?.input) ? existing.modalities.input : null;
  const existingOutput = Array.isArray(existing?.modalities?.output) ? existing.modalities.output : null;
  const input = computedInput.length === 0 ? existingInput
    : (existingInput && computedInput.every((m) => existingInput.includes(m)) && existingInput.length > computedInput.length
        ? existingInput : computedInput);
  const output = computedOutput.length === 0 ? existingOutput
    : (existingOutput && computedOutput.every((m) => existingOutput.includes(m)) && existingOutput.length > computedOutput.length
        ? existingOutput : computedOutput);
  entry.modalities = {
    input: input ?? ["text"],
    output: output ?? ["text"],
  };

  // zcode block: preserve whatever the app/user keeps there; set the flag.
  entry.zcode = { ...(existing?.zcode ?? {}), modalitiesConfigured: true };

  return entry;
}

async function main() {
  const startedAt = new Date();
  const runOutcome = { action: "none", detail: "" };

  // ── Step 1: read config (parse-abort = loss prevention) ──────────────────
  let configReal = null;
  try {
    configReal = await fsp.realpath(configPath);
  } catch {
    await appendLog(`${startedAt.toISOString()} ABSENT: no config at ${configPath}; nothing to do`);
    return;
  }
  const rawBuf = await fsp.readFile(configReal, "utf8");
  let doc = null;
  try {
    doc = JSON.parse(rawBuf);
  } catch (e) {
    await appendLog(`${startedAt.toISOString()} PARSE-ABORT: ${configReal} does not parse (${e.message}); no write ever`);
    return;
  }
  if (!doc || typeof doc !== "object" || !doc.provider || typeof doc.provider !== "object") {
    await appendLog(`${startedAt.toISOString()} PARSE-ABORT: ${configReal} has no provider object; no write ever`);
    return;
  }

  // ── Step 2: locate the provider entry (never by hardcoded UUID) ──────────
  const targetHp = hostPort(DEFAULT_BASE);
  const matches = Object.entries(doc.provider).filter(([, p]) => {
    if (!p || typeof p !== "object") return false;
    if (p.name === PROVIDER_NAME) return true;
    return p.options && typeof p.options === "object" &&
      hostPort(p.options.baseURL ?? "") === targetHp;
  });
  if (matches.length > 1) {
    await appendLog(`${startedAt.toISOString()} AMBIGUOUS: ${matches.length} provider entries match (${matches.map(([k]) => k).join(", ")}); refusing to write`);
    return;
  }
  let providerKey = null;
  let entry = null;
  let bootstrap = false;
  if (matches.length === 1) {
    [providerKey, entry] = matches[0];
  } else {
    bootstrap = true;
    entry = {
      kind: "openai-compatible",
      source: "custom",
      name: PROVIDER_NAME,
      options: { baseURL: process.env.MODELWARDEN_API_BASE || DEFAULT_BASE },
      models: {},
    };
    if (process.env.MODELWARDEN_API_KEY) {
      entry.options.apiKey = process.env.MODELWARDEN_API_KEY; // pass-through only
    }
    // Bootstrap needs a config key to write under. Never reuse a taken key —
    // an entry under PROVIDER_NAME that did not match above is a different
    // provider and must not be overwritten.
    providerKey = PROVIDER_NAME;
    for (let i = 2; doc.provider[providerKey] !== undefined; i++) {
      providerKey = `${PROVIDER_NAME}-${i}`;
    }
  }

  // ── Step 3: fetch URL precedence ─────────────────────────────────────────
  const base = entry.options?.baseURL || process.env.MODELWARDEN_API_BASE || DEFAULT_BASE;
  const nonDefaultBase = hostPort(base) !== targetHp;
  // Run context for the log line: app version + proxy base + fetch outcome make
  // "a ZCode update happened" / "the proxy moved" diffable across runs.
  const runTag = `app=${await appVersion()} base=${base}`;
  const mpHint = marketplaceDriftHint(base);
  if (mpHint) await appendLog(`${startedAt.toISOString()} ${mpHint}`);

  // ── Cache load (version-gated) ───────────────────────────────────────────
  const rawCache = readJsonSafe(cachePath);
  const cache = rawCache && rawCache.version === CACHE_SCHEMA_VERSION ? rawCache : null;
  if (rawCache && !cache) {
    await appendLog(`${startedAt.toISOString()} CACHE-VERSION-GATE: cache schema ${rawCache.version} != ${CACHE_SCHEMA_VERSION}; treating as unreadable (no deletions)`);
  }
  // An empty cached catalog is unusable (never written by a healthy run; using
  // one as a fallback would mass-delete owned ids).
  const cachedModels = cache && Array.isArray(cache.models) && cache.models.length > 0
    ? cache.models
    : null;
  const ownership = new Set(Array.isArray(cache?.ownership) ? cache.ownership : []);
  const preexisting = new Set(Array.isArray(cache?.preexisting) ? cache.preexisting : []);
  const lastWritten = cache?.lastWritten ?? null;

  // ── Self-check: survival probe (fail loud on schema drift) ───────────────
  let drift = false; // the survival probe alone derives the latch (deviation 10: never persisted)
  if (lastWritten && doc.provider[lastWritten.providerKey]) {
    const live = doc.provider[lastWritten.providerKey];
    const models = live.models && typeof live.models === "object" ? live.models : {};
    const deleted = Array.isArray(live.deletedModels) ? live.deletedModels : [];
    const missing = [];
    for (const id of lastWritten.models) {
      if (deleted.includes(id)) continue;
      const live = models[id];
      if (!live || typeof live !== "object") {
        missing.push(id);
        continue;
      }
      const slots = lastWritten.slots?.[id];
      if (Array.isArray(slots)) {
        for (const slot of slots) {
          const has =
            slot === "limit" ? (live.limit && typeof live.limit === "object")
            : slot === "modalities" ? (live.modalities && typeof live.modalities === "object")
            : slot === "zcode" ? (live.zcode?.modalitiesConfigured === true)
            : true;
          if (!has) missing.push(`${id}.${slot}`);
        }
      } else {
        // Legacy cache (no per-id slots): flag + modalities presence.
        if (!(live.zcode?.modalitiesConfigured === true &&
              live.modalities && typeof live.modalities === "object")) {
          missing.push(id);
        }
      }
    }
    if (missing.length > 0) {
      drift = true;
      await appendLog(`${startedAt.toISOString()} SCHEMA-DRIFT: keys written last run vanished from the live config (${missing.join(", ")}); the app stopped preserving plugin-written entries. Writes are latched OFF; run the smoke suite, then re-run with --force to clear.`);
    }
  }
  // --force clears a latched drift even when the probed entry is gone entirely
  // (app wiped the provider store) — otherwise only deleting the cache could
  // ever unlock writes.
  if (drift && FORCE) {
    drift = false;
    await appendLog(`${startedAt.toISOString()} SCHEMA-DRIFT cleared by --force (explicit human override)`);
  }

  // ── Step 4: freshness gate ───────────────────────────────────────────────
  let catalog = null; // raw proxy model objects
  let fetchedOk = false;
  if (cachedModels && !FORCE && !drift) {
    const age = startedAt.getTime() - (Date.parse(cache.fetchedAt) || 0);
    const anyUnknown = cache.models.some((m) => usableContext(m) == null);
    const ttl = anyUnknown ? UNKNOWN_CONTEXT_TTL_MS : CACHE_TTL_MS;
    if (age >= 0 && age < ttl) {
      catalog = cachedModels;
      runOutcome.action = "cache-hit";
    }
  }

  // ── Step 5: fetch (cache stale/missing, or --force) ──────────────────────
  if (!catalog && !drift) {
    try {
      const headers = { "Content-Type": "application/json" };
      if (entry.options?.apiKey) headers.Authorization = `Bearer ${entry.options.apiKey}`;
      const res = await fetch(`${base.replace(/\/$/, "")}/models`, {
        headers,
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body = await res.json();
      if (!body || !Array.isArray(body.data) || body.data.length === 0) {
        throw new Error("empty or malformed /models response");
      }
      catalog = body.data;
      fetchedOk = true;
      runOutcome.action = bootstrap ? "bootstrap-fetch" : "fetch";
    } catch (e) {
      if (cachedModels) {
        catalog = cachedModels; // any age — it is all we have; fetchedAt preserved
        runOutcome.action = "stale-fallback";
        runOutcome.detail = `fetch failed (${e.message}); using cached catalog`;
        // A moved proxy otherwise freezes the model list on the stale cache
        // forever — surface the hint on this path too.
        if (nonDefaultBase) {
          await appendLog(`${startedAt.toISOString()} STALE-FALLBACK-HINT: fetch failed against non-default baseURL — is the proxy address still correct? (${e.message}); using cached catalog until it recovers`);
        }
      } else {
        await appendLog(`${startedAt.toISOString()} FETCH-FAIL${nonDefaultBase ? " (non-default baseURL — is the proxy address still correct?)" : ""}: ${e.message}; no cache → no config or cache write; ${runTag}`);
        return;
      }
    }
  }
  if (drift && !CHECK_ONLY) {
    await appendLog(`${startedAt.toISOString()} DRIFT-LATCHED: no writes performed (survival probe failed on a previous run; re-run smoke suite, then --force to clear); ${runTag}`);
    await writeCacheIfDue({ doc, providerKey, entry, ownership, preexisting, catalog: null, fetchedOk: false, drift, lastWritten, startedAt, wrote: false, runOutcome, runTag });
    return;
  }

  // ── Step 6+7: map + merge into the entry's models object, in memory ──────
  if (CHECK_ONLY) {
    if (drift) {
      await appendLog(`${startedAt.toISOString()} CHECK-DRIFT-LATCHED: writes are latched OFF (survival probe failed on a previous run); re-run the smoke suite, then --force to clear; ${runTag}`);
    } else {
      await appendLog(`${startedAt.toISOString()} CHECK-OK: config parses; provider ${providerKey}${bootstrap ? " (bootstrap candidate)" : ""}; catalog ${catalog?.length ?? 0} models; drift=false; ${runTag}`);
    }
    return;
  }

  if (!entry.models || typeof entry.models !== "object") entry.models = {};
  const modelsRef = entry.models;
  const modelsBefore = JSON.parse(JSON.stringify(modelsRef)); // deep snapshot for change detection
  const writtenIds = [];
  const writtenSlots = {}; // slot names actually written per id (probe record)
  const deletedIds = [];
  const deletedModels = Array.isArray(entry.deletedModels) ? entry.deletedModels : [];

  for (const raw of catalog) {
    if (!raw || typeof raw.id !== "string" || raw.id.length === 0) continue;
    // "__proto__" has an inherited setter — assignment creates no own key,
    // so the model would silently vanish yet still be ownership-recorded and
    // false-latch SCHEMA-DRIFT on the next run's probe.
    if (raw.id === "__proto__") continue;
    if (deletedModels.includes(raw.id)) continue; // user deleted it in the UI; never resurrect
    const existedBefore = Object.prototype.hasOwnProperty.call(modelsBefore, raw.id);
    const existing = modelsRef[raw.id];
    const merged = mapModel(raw, existing);
    modelsRef[raw.id] = merged;
    writtenIds.push(raw.id);
    writtenSlots[raw.id] = [
      ...(merged.limit ? ["limit"] : []),
      ...(merged.modalities ? ["modalities"] : []),
      "zcode",
    ];
    // preexisting operational test: present in the config BEFORE this run AND
    // absent from the loaded ownership record (preexisting ⊆ ownership always).
    if (existedBefore && !ownership.has(raw.id)) preexisting.add(raw.id);
    ownership.add(raw.id);
    if (!existedBefore) runOutcome.detail += `+${raw.id} `;
    // Integer-like ids hoist to the front of the object on first write —
    // JS enumeration semantics, identical to the app's own JSON.stringify,
    // so no app-side oscillation is possible (smoke F18 pins stability).
  }

  // Deletions: only plugin-created ids (ownership ∧ ¬preexisting) absent from a
  // successful, non-empty fetch.
  if (fetchedOk) {
    const catalogIds = new Set(catalog.map((m) => m?.id).filter((id) => typeof id === "string"));
    for (const id of [...ownership]) {
      if (preexisting.has(id)) continue;
      if (!catalogIds.has(id) && Object.prototype.hasOwnProperty.call(modelsRef, id)) {
        delete modelsRef[id];
        ownership.delete(id);
        deletedIds.push(id);
      }
      // An owned id gone from BOTH the config and the catalog was removed
      // outside any plugin path; forget it so a hand re-add is not treated
      // as plugin-owned (and deletable) later.
      else if (!catalogIds.has(id) && !Object.prototype.hasOwnProperty.call(modelsRef, id)) {
        ownership.delete(id);
      }
    }
  }

  // ── Step 8: change detection (per-entry semantic deep-equal) ─────────────
  const idsNow = Object.keys(modelsRef);
  const idsBefore = Object.keys(modelsBefore);
  let configChanged = idsNow.length !== idsBefore.length;
  if (!configChanged) {
    for (const id of idsNow) {
      if (!deepEqual(modelsRef[id], modelsBefore[id])) {
        configChanged = true;
        break;
      }
    }
  }

  // ── Step 9: config write (single buffered pass, only on change) ──────────
  let wroteConfig = false;
  if (configChanged) {
    doc.provider[providerKey] = entry;
    const serialized = JSON.stringify(doc, null, 2); // app-identical: 2-space, no trailing newline
    const tmpPath = path.join(
      path.dirname(configReal),
      `${path.basename(configReal)}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}.tmp`,
    );
    try {
      const st = await fsp.stat(configReal);
      const backupPath = path.join(path.dirname(configReal), "config.json.bak-modelwarden");
      const fh = await fsp.open(tmpPath, "w", st.mode & 0o777);
      await fh.write(serialized, null, "utf8");
      await fh.sync(); // fsync before rename — power loss must not land a partial file
      await fh.close();
      await fsp.chmod(tmpPath, st.mode & 0o777); // a 0600 config must not become world-readable
      // Roll the backup only once the new content is durably staged: an aborted
      // write (read-only dir, ENOSPC) must not degrade the rollback snapshot,
      // which stays "state before the most recent successful write".
      await fsp.writeFile(backupPath, rawBuf, { mode: st.mode & 0o777 });
      await fsp.chmod(backupPath, st.mode & 0o777);
      await fsp.rename(tmpPath, configReal);
      wroteConfig = true;
      runOutcome.action = bootstrap ? "bootstrap-write" : "sync-write";
      runOutcome.detail += `config written (${writtenIds.length} models, ${deletedIds.length} deleted)`;
    } catch (e) {
      await fsp.unlink(tmpPath).catch(() => {});
      runOutcome.action = "write-abort";
      runOutcome.detail = `config write failed (${e.message}); config untouched; cache refreshed with fetched catalog`;
      await appendLog(`${startedAt.toISOString()} WRITE-ABORT: ${e.message}; config untouched; cache will reflect the fetch`);
      // Fall through to step 10: the cache write is independent of the config
      // write (spec step 10a) — a failed config write must not discard a
      // successful fetch.
    }
  } else {
    runOutcome.detail += "no config change";
  }

  // ── Step 10: cache write (independent of config changes) ─────────────────
  await writeCacheIfDue({
    doc, providerKey, entry, ownership, preexisting,
    catalog, fetchedOk, drift, lastWritten, startedAt, wrote: wroteConfig,
    writtenIds, writtenSlots, runOutcome, runTag,
  });
}

async function writeCacheIfDue(ctx) {
  const { ownership, preexisting, catalog, fetchedOk, drift, startedAt, wrote, writtenIds = [], writtenSlots = {}, runOutcome, runTag = "" } = ctx;
  const prevRaw = readJsonSafe(cachePath);
  // Same version gate as the read path: a foreign-schema cache must not be
  // mined for models/lastWritten by the write path either.
  const prevCache = prevRaw && prevRaw.version === CACHE_SCHEMA_VERSION ? prevRaw : null;
  const sameSet = (a, b) =>
    Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x) => b.includes(x));
  const ownershipChanged = !prevCache || !sameSet(prevCache.ownership ?? [], [...ownership]) ||
    !sameSet(prevCache.preexisting ?? [], [...preexisting]);

  const due = fetchedOk || ownershipChanged || wrote;
  if (!due) {
    const status = drift ? "LATCHED" : "OK";
    await appendLog(`${startedAt.toISOString()} ${status}: ${ctx.runOutcome?.action ?? "none"}; ${ctx.runOutcome?.detail ?? ""}; ${runTag}`);
    return;
  }
  const prevFetchedAt = prevCache?.fetchedAt ?? null;
  const fetchedAt = fetchedOk ? startedAt.toISOString() : (prevFetchedAt ?? startedAt.toISOString());
  const lastWritten = wrote
    ? { providerKey: ctx.providerKey, models: writtenIds, slots: writtenSlots }
    : (prevCache?.lastWritten ?? null);
  const payload = {
    version: CACHE_SCHEMA_VERSION,
    fetchedAt,
    models: fetchedOk ? catalog : (prevCache?.models ?? []),
    ownership: [...ownership].sort(),
    preexisting: [...preexisting].sort(),
    contract: {
      configPath: configPath,
      serialization: "json2-noeol-order",
      zodSlots: ["limit", "modalities", "zcode.modalitiesConfigured"],
    },
    ...(lastWritten ? { lastWritten } : {}),
  };
  const tmpPath = path.join(cacheDir, `models.json.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}.tmp`);
  try {
    await fsp.mkdir(cacheDir, { recursive: true });
    const fh = await fsp.open(tmpPath, "w", 0o644);
    await fh.write(JSON.stringify(payload, null, 2), null, "utf8");
    await fh.sync();
    await fh.close();
    await fsp.rename(tmpPath, cachePath);
    await appendLog(`${startedAt.toISOString()} OK: ${ctx.runOutcome?.action ?? "none"}; ${ctx.runOutcome?.detail ?? ""}; cache ${fetchedOk ? "refreshed" : "preserved"}; ${runTag}`);
  } catch (e) {
    await fsp.unlink(tmpPath).catch(() => {});
    await appendLog(`${startedAt.toISOString()} CACHE-WRITE-FAIL (non-fatal): ${e.message}`);
  }
}

main().catch(async (e) => {
  await appendLog(`${new Date().toISOString()} UNEXPECTED: ${e?.stack ?? e}`);
  process.exit(0);
});
