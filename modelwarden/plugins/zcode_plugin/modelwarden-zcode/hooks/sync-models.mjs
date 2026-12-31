#!/usr/bin/env node
// ModelWarden → ZCode model sync. SessionStart hook script.
//
// CANARY: Canonical source: crates/dashboard/assets/zcode-plugin.mjs.template.
// The dashboard serves this file with its API-base placeholder substituted; this
// standalone copy at modelwarden/plugins/zcode_plugin/modelwarden-zcode/hooks/sync-models.mjs
// equals the template rendered with the literal default base below (byte-synced,
// enforced by the golden tests in routing.rs). Edit the template first, then
// regenerate the golden and the zip.
//
// Contract:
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
import { createHash, randomUUID } from "node:crypto";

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

function isCanonicalIpv4(host) {
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(part)) return false;
    const n = Number(part);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

function isLoopbackHost(hostname) {
  const host = String(hostname ?? "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (host === "localhost" || host === "::1") return true;
  if (isCanonicalIpv4(host) && host.startsWith("127.")) return true;
  return /^::(?:ffff:)?7f[0-9a-f]{2}:[0-9a-f]{1,4}$/.test(host);
}

function validateSyncBaseUrl(raw) {
  try {
    const url = new URL(raw);
    if (url.username !== "" || url.password !== "" || url.search !== "" || url.hash !== "") return null;
    if (url.protocol === "https:") return url;
    if (url.protocol === "http:" && isLoopbackHost(url.hostname)) return url;
    return null;
  } catch {
    return null;
  }
}

function sanitizeUrlForLog(raw) {
  try {
    const url = new URL(raw);
    if (url.protocol !== "http:" && url.protocol !== "https:") return "invalid-url";
    return `${url.origin}${url.pathname.replace(/\/+$/, "")}`;
  } catch {
    return "invalid-url";
  }
}

const MAX_CONFIG_BYTES = 1024 * 1024;
const MAX_CATALOG_BYTES = 4 * 1024 * 1024;
const MAX_CATALOG_MODELS = 2000;
const ALLOWED_MODALITIES = new Set(["text", "image", "audio", "video", "pdf"]);

function readOwnedFileSync(filePath, maxBytes = MAX_CONFIG_BYTES) {
  const flags = fs.constants.O_RDONLY
    | (process.platform !== "win32" ? (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0) : 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) throw new Error("not a regular file");
    if (process.platform !== "win32" && typeof process.getuid === "function") {
      if (stat.uid !== process.getuid() || (stat.mode & 0o022) !== 0) {
        throw new Error("owned by another user or writable by others");
      }
    }
    if (stat.size > maxBytes) throw new Error("file exceeds maximum size");
    const buf = Buffer.alloc(Math.min(stat.size + 1, maxBytes + 1));
    const n = fs.readSync(fd, buf, 0, buf.length, 0);
    if (n > maxBytes) throw new Error("file exceeds maximum size");
    return { raw: buf.subarray(0, n), stat };
  } finally {
    fs.closeSync(fd);
  }
}

async function readBoundedResponseJson(res, maxBytes = MAX_CATALOG_BYTES) {
  if (!res.body || typeof res.body.getReader !== "function") {
    const text = await res.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) throw new Error("catalog response exceeds byte limit");
    return JSON.parse(text);
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error("catalog response exceeds byte limit");
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

function validateCatalogEntry(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return false;
  if (typeof raw.id !== "string" || raw.id.length === 0 || raw.id.length > 256 || raw.id === "__proto__") return false;
  if (raw.context_length !== undefined && (!Number.isFinite(raw.context_length) || raw.context_length < 0 || raw.context_length > 100_000_000)) return false;
  if (raw.max_output_tokens !== undefined && (!Number.isFinite(raw.max_output_tokens) || raw.max_output_tokens < 0 || raw.max_output_tokens > 100_000_000)) return false;
  if (raw.modalities !== undefined && typeof raw.modalities === "object" && !Array.isArray(raw.modalities)) {
    for (const k of Object.keys(raw.modalities)) {
      if (!ALLOWED_MODALITIES.has(k) && k !== "input" && k !== "output") return false;
    }
  }
  return true;
}

async function appendLog(line) {
  try {
    await fsp.mkdir(cacheDir, { recursive: true, mode: 0o700 });
    try {
      const st = await fsp.lstat(logPath);
      if (st.isSymbolicLink() || !st.isFile()) return;
      if (st.size > LOG_MAX_BYTES) await fsp.truncate(logPath, 0);
    } catch (e) {
      if (e?.code !== "ENOENT") return;
    }
    const fh = await fsp.open(logPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | (process.platform !== "win32" ? (fs.constants.O_NOFOLLOW ?? 0) : 0), 0o600);
    try {
      await fh.write(`${line}\n`, null, "utf8");
    } finally {
      await fh.close();
    }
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

async function fetchCatalog(base, apiKey) {
  const validatedBase = validateSyncBaseUrl(base);
  if (!validatedBase) {
    throw new Error("refusing unvalidated or plaintext non-loopback sync endpoint");
  }
  validatedBase.pathname = `${validatedBase.pathname.replace(/\/$/, "")}/models`;
  const headers = { "Content-Type": "application/json" };
  if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
  const res = await fetch(validatedBase.href, {
    headers,
    redirect: "error",
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const body = await readBoundedResponseJson(res, MAX_CATALOG_BYTES);
  if (!body || !Array.isArray(body.data) || body.data.length === 0 || body.data.length > MAX_CATALOG_MODELS) {
    throw new Error("empty or malformed /models response");
  }
  if (!body.data.every(validateCatalogEntry)) {
    throw new Error("catalog failed schema validation");
  }
  if (new Set(body.data.map(m => m.id)).size !== body.data.length) {
    throw new Error("duplicate model ID");
  }
  return body.data;
}

// Current ZCode stores provider-qualified rules separately from the legacy
// desktop settings. Each API accepts a different fixed option map. Only a
// validated level name comes from the catalog, never executable map text.
const effortMaps = new Map([
  ["openai-chat-completions", '{"reasoning_effort": reasoningLevel}'],
  ["openai-responses", '{"reasoning": {"effort": reasoningLevel}}'],
  ["anthropic-messages", 'reasoningLevel == "off" ? {"thinking":{"type":"disabled"}} : {"output_config":{"effort":reasoningLevel}}'],
]);
const effortOrder = ["off", "low", "medium", "high", "xhigh", "max"];
const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
const personalFile = path.join(home, ".zcode", "v2", "provider_config.json");
const personalCache = path.join(cacheDir, "personal-models.json");

function personalFields(model, api) {
  const fields = {};
  const context = usableContext(model);
  const output = model.limit?.output ?? model.output ?? model.max_completion_tokens;
  if (Number.isSafeInteger(context) && context > 0) fields["properties.contextWindow"] = context;
  if (Number.isSafeInteger(output) && output > 0) fields["optionSpecs.maxOutputTokens.max"] = output;
  const caps = model.capabilities;
  if (typeof caps?.toolcall === "boolean") fields["properties.supportsToolCall"] = caps.toolcall;
  for (const modality of ALLOWED_MODALITIES) {
    const value = caps?.input?.[modality];
    const label = modality[0].toUpperCase() + modality.slice(1);
    if (typeof value === "boolean") fields["properties.inputFormat.supports" + label] = value;
  }
  const levels = effortOrder.filter(level => Object.hasOwn(model.variants ?? {}, level));
  const preferred = model.options?.reasoning_effort ?? model.options?.reasoningEffort;
  if (model.reasoning === false || (!levels.length && Object.hasOwn(model.variants ?? {}, "default"))) {
    fields["optionSpecs.reasoningLevel"] = { values: ["default"], map: "{}" };
  } else if (levels.length) {
    // ZCode presents the last value as the default in the picker.
    if (levels.includes(preferred)) levels.push(...levels.splice(levels.indexOf(preferred), 1));
    fields["optionSpecs.reasoningLevel"] = { values: levels, map: effortMaps.get(api) };
  }
  return fields;
}

// Ownership is per field. Never restore an old snapshot over an operator
// edit or insert a second rule for a model managed manually by ZCode.
function mergePersonalFields(target, proposed, previous) {
  const owned = {};
  for (const [key, value] of Object.entries(proposed)) {
    const parts = key.split(".");
    const leaf = parts.pop();
    let parent = target;
    for (const property of parts) {
      if (!Object.hasOwn(parent, property)) parent[property] = {};
      parent = parent[property];
      if (!object(parent)) break;
    }
    if (!object(parent)) continue;
    if (Object.hasOwn(parent, leaf) && !deepEqual(parent[leaf], previous?.[key])) continue;
    if (!Object.hasOwn(parent, leaf) && Object.hasOwn(previous ?? {}, key)) continue;
    parent[leaf] = value;
    owned[key] = value;
  }
  return owned;
}

async function replacePrivate(file, bytes, original) {
  const temp = file + "." + process.pid + "." + randomUUID() + ".tmp";
  const handle = await fsp.open(temp, "wx", 0o600);
  try {
    try {
      await handle.writeFile(bytes);
      await handle.sync();
    } finally {
      await handle.close();
    }
    if (original) {
      const current = readOwnedFileSync(file);
      if (current.stat.dev !== original.stat.dev || current.stat.ino !== original.stat.ino ||
          !current.raw.equals(original.raw)) throw new Error("concurrent change");
    }
    await fsp.rename(temp, file);
  } finally {
    await fsp.unlink(temp).catch(() => {});
  }
}

async function syncPersonal() {
  let original;
  try {
    original = readOwnedFileSync(personalFile);
  } catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
  const doc = JSON.parse(original.raw.toString("utf8"));
  const providers = doc?.config?.providerConfigRules?.providerRules;
  const rules = doc?.config?.modelConfigRules;
  if (doc?.schemaVersion !== 1 || !Array.isArray(providers) ||
      !Array.isArray(rules?.providerModelRules) || !Array.isArray(rules?.manualProviderModelRules)) {
    throw new Error("unexpected personal registry format");
  }
  const matches = providers.filter(p => p?.providerName?.toLowerCase() === PROVIDER_NAME);
  if (!matches.length) {
    // A personal store exists but has no matching account. Leave it intact.
    // The legacy setup still handles older desktop configurations.
    return false;
  }
  const {providerId, config} = matches[0];
  const api = config?.api?.type;
  const base = validateSyncBaseUrl(config?.api?.baseUrl);
  if (matches.length !== 1 || typeof providerId !== "string" || !providerId || config?.group !== "standard-personal" ||
      !effortMaps.has(api) || !base || !Array.isArray(config.personalModelIds) ||
      (config.modelOrder != null && !Array.isArray(config.modelOrder))) {
    throw new Error("ambiguous or unsupported personal provider");
  }
  const mine = new Map();
  for (const row of rules.providerModelRules) {
    if (row.providerId !== providerId) continue;
    if (!object(row.config) || mine.has(row.modelId)) throw new Error("invalid personal rule");
    mine.set(row.modelId, row.config);
  }
  const manual = new Set(rules.manualProviderModelRules.filter(m => m.providerId === providerId).map(m => m.modelId));
  const scope = createHash("sha256").update(JSON.stringify([providerId, api, base.href])).digest("hex");
  let previous;
  try {
    const cache = JSON.parse(readOwnedFileSync(personalCache, MAX_CATALOG_BYTES).raw.toString("utf8"));
    if (cache.version === 1 && cache.scope === scope && Array.isArray(cache.owned)) previous = cache;
  } catch { /* Missing cache leaves every existing field user-owned. */ }
  const age = Date.now() - previous?.savedAt;
  if (!CHECK_ONLY && !FORCE && age >= 0 && age < CACHE_TTL_MS) return true;
  const old = new Map(previous?.owned ?? []);
  const rows = await fetchCatalog(base.href, config.access?.type === "api-key" ? config.access.apiKey : undefined);
  const ids = new Set(config.personalModelIds);
  const order = new Set(config.modelOrder ?? []);
  const owned = [];
  const before = JSON.stringify(doc);
  for (const row of rows) {
    const id = row.id;
    if (manual.has(id)) continue;
    if (!ids.has(id)) { config.personalModelIds.push(id); ids.add(id); }
    if (config.modelOrder && !order.has(id)) { config.modelOrder.push(id); order.add(id); }
    const fields = personalFields(row, api);
    if (!Object.keys(fields).length) continue;
    const target = mine.get(id) ?? {};
    const written = mergePersonalFields(target, fields, old.get(id));
    if (!mine.has(id)) {
      rules.providerModelRules.push({providerId, modelId:id, config:target});
      mine.set(id, target);
    }
    owned.push([id, written]);
  }
  const changed = before !== JSON.stringify(doc);
  if (changed && !CHECK_ONLY) {
    const next = Buffer.from(JSON.stringify(doc, null, 2));
    if (next.length > MAX_CONFIG_BYTES) throw new Error("personal registry too large");
    await replacePrivate(personalFile + ".bak-modelwarden", original.raw);
    await replacePrivate(personalFile, next, original);
  }
  if (!CHECK_ONLY) {
    await fsp.mkdir(cacheDir, {recursive:true, mode:0o700});
    await replacePrivate(personalCache, JSON.stringify({version:1, scope, savedAt:Date.now(), owned}));
  }
  await appendLog(new Date().toISOString() + " PERSONAL: " + rows.length + " models, " +
    (CHECK_ONLY ? "check only" : changed ? "updated" : "no change"));
  return true;
}

async function main() {
  const startedAt = new Date();
  try {
    if (await syncPersonal()) return;
  } catch {
    // Never log a parse error or response containing personal settings.
    await appendLog(startedAt.toISOString() + " PERSONAL-ABORT: unable to refresh the personal registry. Check configuration, permissions and proxy connectivity.");
    return;
  }
  const runOutcome = { action: "none", detail: "" };

  // ── Step 1: read config (parse-abort = loss prevention; R7-18 no-follow/owned/bounded) ──
  const configReal = configPath;
  let rawBuf = null;
  let configStat = null;
  try {
    const read = readOwnedFileSync(configReal, MAX_CONFIG_BYTES);
    rawBuf = read.raw.toString("utf8");
    configStat = read.stat;
  } catch (e) {
    if (e?.code === "ENOENT") {
      await appendLog(`${startedAt.toISOString()} ABSENT: no config at ${configPath}; nothing to do`);
    } else {
      await appendLog(`${startedAt.toISOString()} REFUSED: unsafe config at ${configPath} (${e.message}); no write ever`);
    }
    return;
  }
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
  const safeLogBase = sanitizeUrlForLog(base);
  const nonDefaultBase = hostPort(base) !== targetHp;
  // Run context for the log line: app version + sanitized proxy base (R7-22).
  const runTag = `app=${await appVersion()} base=${safeLogBase}`;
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
      catalog = await fetchCatalog(base, entry.options?.apiKey);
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
      // R7-19: re-read and verify original bytes/inode before replacing to avoid lost updates.
      const fresh = readOwnedFileSync(configReal, MAX_CONFIG_BYTES);
      if (
        fresh.stat.ino !== configStat.ino
        || fresh.stat.dev !== configStat.dev
        || fresh.raw.toString("utf8") !== rawBuf
      ) {
        runOutcome.action = "conflict-abort";
        runOutcome.detail = "config changed concurrently during sync; refusing stale overwrite";
        await appendLog(`${startedAt.toISOString()} CONFLICT-ABORT: config changed concurrently; refusing stale overwrite; ${runTag}`);
      } else {
        const st = fresh.stat;
        const backupPath = path.join(path.dirname(configReal), "config.json.bak-modelwarden");
        const fh = await fsp.open(tmpPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (process.platform !== "win32" ? (fs.constants.O_NOFOLLOW ?? 0) : 0), st.mode & 0o777);
        await fh.write(serialized, null, "utf8");
        await fh.sync(); // fsync before rename — power loss must not land a partial file
        await fh.close();
        await fsp.chmod(tmpPath, st.mode & 0o777); // a 0600 config must not become world-readable
        await fsp.writeFile(backupPath, rawBuf, { mode: st.mode & 0o777 });
        await fsp.chmod(backupPath, st.mode & 0o777);
        await fsp.rename(tmpPath, configReal);
        wroteConfig = true;
        runOutcome.action = bootstrap ? "bootstrap-write" : "sync-write";
        runOutcome.detail += `config written (${writtenIds.length} models, ${deletedIds.length} deleted)`;
      }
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
