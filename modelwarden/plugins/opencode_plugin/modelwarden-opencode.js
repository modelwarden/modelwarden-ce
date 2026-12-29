// ModelWarden plugin for OpenCode 1 and OpenCode 2. Install: save this file as
// ~/.config/opencode/plugins/modelwarden-opencode.js and restart OpenCode.
// OpenCode 2 loads plugins only from `.js` and `.ts` files in that folder. It
// ignores the older install, a "plugin": ["file:///…/modelwarden-opencode.mjs"]
// entry in opencode.json, without any warning, and earlier ModelWarden builds do
// not load in OpenCode 2 at all. Remove that entry when you install this file:
// OpenCode 1 would load both.
import { spawn } from "node:child_process";
import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import {
    closeSync,
    constants as fsConstants,
    fchmodSync,
    fstatSync,
    lstatSync,
    mkdirSync,
    openSync,
    readSync,
    realpathSync,
    renameSync,
    rmSync,
    writeSync,
} from "node:fs";
import { readdir, readFile, stat } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import { homedir, hostname } from "node:os";
import { dirname, join, posix, win32 } from "node:path";

const NATIVE_FETCH = globalThis.fetch;
const MAX_HOOK_RESPONSE_BYTES = 64 * 1024;
/** Larger response ceiling solely for `/v1/hooks/tool-outcome` redaction responses (JSON-escaped 512 KiB + envelope). */
const MAX_OUTCOME_RESPONSE_BYTES = 4 * 1024 * 1024;
const MAX_MODELS_RESPONSE_BYTES = 4 * 1024 * 1024;
const HEADER_ROOT_LOOKUP_MS = 100;
const GATEWAY_LABEL = /^[A-Za-z0-9._-]+$/;

// Deterministically normalize a tool_use_id (max 256) or agent_id (max 128) to
// satisfy hook_gateway::is_label ([A-Za-z0-9._-]), matching dedupe::normalize_call_id.
function sanitizeLabel(value, maxBytes = 256) {
    if (typeof value !== "string" || value === "") return undefined;
    if (Buffer.byteLength(value, "utf8") <= maxBytes && GATEWAY_LABEL.test(value)) {
        return value;
    }
    return `mw_${createHash("sha256").update(value, "utf8").digest("hex")}`;
}

const PROVIDER_ID = "modelwarden";
// The installed copy's version, shown in the served bytes and sent with the
// identity headers so the proxy's audit can name the plugin build.
const PLUGIN_VERSION = "1.1.6";
const API_BASE = "http://127.0.0.1:3758/v1";
const CACHE_FILE = "modelwarden-models.json";
// 5: the reasoning-variant vocabulary became the canonical six levels plus
// "default" (C3, 2026-10-20), so a cached catalogue from an older plugin must
// be refetched instead of being reused.
const CACHE_SCHEMA_VERSION = 5;
const CACHE_TTL_MS = 3600000;
// Intentionally matches the server's minimum discovery interval so an
// unknown cold-start snapshot retries after the next eligible cycle.
const UNKNOWN_CACHE_TTL_MS = 10000;
const FETCH_TIMEOUT_MS = 10000;
const LOG_PREFIX = "[mw-plugin]";
// Terminal identity for ModelWarden's Audit and Logs pages: the conversation,
// this client, its project directory, this machine's host name and the
// conversation's title. The proxy only displays all but the first; they never
// change a decision or the judge.
const IDENTITY_HEADERS = ["x-modelwarden-session", "x-modelwarden-client",
    "x-modelwarden-client-cwd", "x-modelwarden-host", "x-modelwarden-client-version",
    "x-modelwarden-terminal-name", "x-modelwarden-terminal-name-source"];
const DISPLAY_VALUE_MAX = 512;
const FALSE_VALUES = ["0", "false", "no", "off"];
// The title shown on line 3 of the Terminal column (the session ID stays the
// fallback). UTF-8 percent-encoded in the header, because titles may be in any
// language; plain text in a tool-call check's JSON body.
const TERMINAL_NAME_MAX = 120;
const TERMINAL_NAME_SOURCE = "opencode_session_title";
const sessionTitles = new Map();
const titleLookups = new Set();

// Visible ASCII and spaces only (any other byte would fail the request),
// trimmed and bounded; anything else is not sent.
function displayHeaderValue(value) {
    if (typeof value !== "string") return null;
    const trimmed = value.trim();
    return trimmed.length > 0 && trimmed.length <= DISPLAY_VALUE_MAX
        && /^[\x20-\x7e]+$/.test(trimmed) ? trimmed : null;
}

// UTF-8 path value for JSON hook payloads (cwd, project_dir): preserves
// non-ASCII paths while rejecting control characters and oversized strings.
function displayPathValue(value) {
    if (typeof value !== "string") return null;
    const trimmed = value.trim();
    return trimmed.length > 0 && trimmed.length <= DISPLAY_VALUE_MAX
        && !/[\u0000-\u001f\u007f]/.test(trimmed) ? trimmed : null;
}

// A directory outside a git repository belongs to OpenCode's global project,
// whose worktree is the root; the dashboard's project label should name the
// directory OpenCode runs in instead. Display only: never a verdict input.
function displayProjectDir(worktree, directory) {
    if (worktree !== "/") return worktree;
    return directory && directory !== "/" ? directory : null;
}

// MODELWARDEN_SEND_HOST_IDENTITY set to 0, false, no or off omits the host
// name and the conversation title.
function identityOptedOut() {
    const optOut = String(process.env.MODELWARDEN_SEND_HOST_IDENTITY ?? "").trim().toLowerCase();
    return FALSE_VALUES.includes(optOut);
}

// This machine's host name as the operating system reports it, unless opted out.
function machineHost() {
    if (identityOptedOut()) return null;
    try { return displayHeaderValue(hostname()); } catch { return null; }
}

// A title as sent: trimmed and at most TERMINAL_NAME_MAX characters; nothing
// for an empty title or one that cannot be percent-encoded for the header.
function terminalName(value) {
    if (typeof value !== "string") return null;
    const name = Array.from(value.trim()).slice(0, TERMINAL_NAME_MAX).join("");
    if (!name) return null;
    try { encodeURIComponent(name); } catch { return null; }
    return name;
}

function rememberTitle(sessionID, title) {
    const name = terminalName(title);
    sessionTitles.delete(sessionID);
    if (name) sessionTitles.set(sessionID, name);
    if (sessionTitles.size > 256) sessionTitles.delete(sessionTitles.keys().next().value);
}

// One background lookup for a conversation whose title no session event has
// shown yet. It never delays a request; a failure only keeps the ID fallback.
function lookUpTitle(client, sessionID) {
    if (titleLookups.has(sessionID) || typeof client?.session?.get !== "function") return;
    titleLookups.add(sessionID);
    if (titleLookups.size > 256) titleLookups.delete(titleLookups.keys().next().value);
    Promise.resolve()
        .then(() => client.session.get({ path: { id: sessionID } }))
        .then((response) => {
            const title = response?.data?.title;
            if (typeof title === "string" && !sessionTitles.has(sessionID)) rememberTitle(sessionID, title);
        })
        .catch(() => {});
}

// The conversation's identity on one model request through the ModelWarden
// provider, in either OpenCode version. One OpenCode conversation is one
// learning session. Case variants are replaced so HTTP normalization cannot
// merge two IDs (or two identities).
async function setIdentityHeaders(headers, sessionID, identity) {
    for (const name of Object.keys(headers)) {
        if (IDENTITY_HEADERS.includes(name.toLowerCase())) {
            delete headers[name];
        }
    }
    // A subagent's model requests name the root conversation, as its tool-call
    // hook does, so the proxy-path dedupe sees one session (GW-10). Resolve on
    // cold cache within a short bounded budget so first-turn subagent calls
    // correlate cleanly while a slow/hanging lookup still falls back quickly.
    let root = cachedRootSession(sessionID);
    if (typeof root !== "string") {
        const resolved = await byDeadline(rootSessionOf(identity.client, sessionID), Date.now() + HEADER_ROOT_LOOKUP_MS);
        if (typeof resolved === "string") root = resolved;
        else fillRootSession(identity.client, sessionID);
    }
    headers["x-modelwarden-session"] = typeof root === "string" ? root : sessionID;
    headers["x-modelwarden-client"] = "opencode";
    headers["x-modelwarden-client-version"] = PLUGIN_VERSION;
    const dirHeader = identity.directoryHeader ?? displayHeaderValue(identity.directory);
    if (dirHeader) headers["x-modelwarden-client-cwd"] = dirHeader;
    if (identity.host) headers["x-modelwarden-host"] = identity.host;
    if (identity.sendNames) {
        const name = sessionTitles.get(sessionID);
        if (name) {
            headers["x-modelwarden-terminal-name"] = encodeURIComponent(name);
            headers["x-modelwarden-terminal-name-source"] = TERMINAL_NAME_SOURCE;
        } else {
            lookUpTitle(identity.client, sessionID);
        }
    }
}

function parseCost(v) {
    const n = parseFloat(v);
    return Number.isFinite(n) && n >= 0 ? n : 0;
}

function enabledModalities(modalities) {
    return Object.entries(modalities || {})
        .filter(([, supported]) => supported === true)
        .map(([modality]) => modality);
}

function getCacheDir() {
    const home = homedir();
    const xdg = process.env.XDG_CACHE_HOME;
    return join(xdg || join(home, ".cache"), "opencode");
}

function cacheTtl(models) {
    return Object.values(models || {}).some(
        (model) => model?.limit?.context === 0
    ) ? UNKNOWN_CACHE_TTL_MS : CACHE_TTL_MS;
}

async function readCache() {
    try {
        // R5-17: read model cache through hardened readOwnedFile instead of raw readFile.
        const raw = readOwnedFile(join(getCacheDir(), CACHE_FILE), false);
        const p = JSON.parse(raw);
        if (p && p.models && typeof p.models === "object" && !Array.isArray(p.models) && p.version === CACHE_SCHEMA_VERSION) {
            if (Date.now() - new Date(p.fetchedAt).getTime() < cacheTtl(p.models)) return p.models;
        }
    } catch {} return null;
}

async function writeCache(models) {
    try {
        const dir = getCacheDir();
        mkdirSync(dir, { recursive: true, mode: 0o700 });
        const file = join(dir, CACHE_FILE);
        const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
        const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL
            | (process.platform !== "win32" ? (fsConstants.O_NOFOLLOW ?? 0) : 0);
        const fd = openSync(tmp, flags, 0o600);
        try {
            writeSync(fd, JSON.stringify({ version: CACHE_SCHEMA_VERSION, fetchedAt: new Date().toISOString(), models }));
        } finally {
            closeSync(fd);
        }
        renameSync(tmp, file);
    } catch (e) { console.warn(LOG_PREFIX, "cache write:", e.message); }
}

// CANARY: Canonical source: crates/dashboard/assets/opencode-plugin.mjs.template.
// The dashboard serves this file with its API-base placeholder substituted; the
// standalone copy at modelwarden/plugins/opencode_plugin/modelwarden-opencode.js is a
// byte-synced mirror enforced by the golden tests in routing.rs. Edit the
// template first, then re-sync the mirror.
function mapModel(api) {
    const isReasoning = !!(api.reasoning_effort || api.custom_reasoning || api.reasoning);
    const discovered = api.capabilities || {};
    const model = {
        id: api.id,
        providerID: PROVIDER_ID,
        name: api.name || api.id,
        api: { id: api.id, url: API_BASE, npm: "@ai-sdk/openai-compatible" },
        capabilities: {
            temperature: discovered.temperature ?? true,
            reasoning: discovered.reasoning ?? isReasoning,
            attachment: discovered.attachment ?? false,
            toolcall: discovered.toolcall ?? true,
            interleaved: (discovered.reasoning ?? isReasoning) ? { field: "reasoning_content" } : false,
            input: discovered.input || { text: true, audio: false, image: false, video: false, pdf: false },
            output: discovered.output || { text: true, audio: false, image: false, video: false, pdf: false }
        },
        cost: { input: parseCost(api.pricing?.prompt), output: parseCost(api.pricing?.completion),
            cache: { read: parseCost(api.pricing?.cache_prompt), write: 0 } },
        limit: { context: api.context_length ?? api.context ?? 0,
            output: api.max_completion_tokens ?? api.output ?? 0 },
        status: "active",
        release_date: new Date().toISOString().split("T")[0],
    };
    if (api.limit) {
        model.limit = { context: api.limit.context ?? model.limit.context,
            output: api.limit.output ?? model.limit.output };
        if (api.limit.input != null) model.limit.input = api.limit.input;
    }
    if (api.options) model.options = api.options;
    // The proxy publishes the level set it can honor: the canonical six
    // (off, low, medium, high, xhigh, max), or the single "default" choice for
    // a model that reports no levels. Pass both through verbatim; "default"
    // carries an empty settings object, so selecting it sends no effort field
    // and OpenCode never sends the literal string "default".
    if (api.variants) model.variants = api.variants;
    else if (isReasoning) {
        // No advertised levels at all (an older proxy, or a response without
        // variants): offer the canonical vocabulary plus "default" and let the
        // proxy round each choice onto what the model supports.
        model.options = { reasoning_effort: "medium" };
        model.variants = {
            off: { reasoning_effort: "off" }, low: { reasoning_effort: "low" },
            medium: { reasoning_effort: "medium" }, high: { reasoning_effort: "high" },
            xhigh: { reasoning_effort: "xhigh" }, max: { reasoning_effort: "max" },
            default: {}
        };
    }
    return model;
}

// Licence warnings (ModelWarden §10.7.1): an OpenCode toast, at once for a
// new condition and then at most hourly per session. Never part of a prompt.
const WARNING_CHECK_MS = 60000;
const WARNING_REPEAT_MS = 3600000;
const warningChecks = new Map();
const shownWarnings = new Map();

// Where ModelWarden is and which key the plugin sends, as in the Claude Code
// plugin (hooks/common.mjs: readDiscovery, resolveSettings, runKeyHelper).
// Resolved before every request, so a proxy restarted on another address is
// followed.
// - Address, first match wins: MODELWARDEN_BASE_URL, then the running proxy's
//   discovery file client.json, then the address this file was downloaded from.
// - Key, first match wins: the apiKey written into the user's "modelwarden"
//   provider entry (the key that provider sends, OpenCode 1),
//   MODELWARDEN_API_KEY, the MODELWARDEN_CLIENT_KEY_HELPER command, then
//   client.json's key. client.json's key goes only to the address client.json
//   named, never to another server.
// A key never reaches a log line, a toast or a message.
const BUILT_IN_ORIGIN = "http://127.0.0.1:3758";
const SMALL_FILE_MAX_BYTES = 64 * 1024;
const DEFAULT_CONNECT_TIMEOUT_MS = 1000;
const DEFAULT_FAILOVER_COOLDOWN_MS = 15000;
const ENDPOINT_HEALTH_FILE = "endpoint-health.json";
const ENDPOINT_HEALTH_MAX_BYTES = 16 * 1024;
const CA_CERT_MAX_BYTES = 256 * 1024;
const KEY_HELPER_TIMEOUT_MS = 10000;
const KEY_HELPER_OUTPUT_MAX = 16 * 1024;
const KEY_HELPER_TTL_SECS = 300;
const KEY_HELPER_TTL_MAX_SECS = 86400;
// Named in the 401 messages; never the key itself.
const KEY_SETTINGS = "MODELWARDEN_API_KEY, MODELWARDEN_CLIENT_KEY_HELPER or the apiKey of the modelwarden "
    + "provider in opencode.json";
let providerEntryKey = null;
let providerEntryOrigin = null;
let providerEntryEndpoints = null;
let providerEntryOptions = null;
let helperCache = null;
const discoveryNotes = new Set();

function firstNonEmpty(...values) {
    for (const value of values) {
        if (typeof value === "string" && value.trim() !== "") return value.trim();
    }
    return "";
}

function isHttpUrl(value) {
    try {
        const url = new URL(value);
        return url.protocol === "http:" || url.protocol === "https:";
    } catch {
        return false;
    }
}

// The proxy's origin: no trailing slash, no /v1.
function proxyOrigin(raw) {
    let base = firstNonEmpty(raw) || BUILT_IN_ORIGIN;
    base = base.replace(/\/+$/, "");
    if (base.endsWith("/v1")) base = base.slice(0, -3);
    return base;
}

function authorityParts(value) {
    const match = /^(https?):\/\/([^/?#\\]*)/i.exec(value);
    if (!match) return null;
    const authority = match[2];
    const hostPortPart = authority.slice(authority.lastIndexOf("@") + 1);
    let host = hostPortPart;
    let port = null;
    if (hostPortPart.startsWith("[")) {
        const end = hostPortPart.indexOf("]");
        if (end < 0) return null;
        host = hostPortPart.slice(0, end + 1);
        const tail = hostPortPart.slice(end + 1);
        if (tail !== "") {
            if (!tail.startsWith(":")) return null;
            port = tail.slice(1);
        }
    } else {
        const colon = hostPortPart.lastIndexOf(":");
        if (colon >= 0) {
            host = hostPortPart.slice(0, colon);
            port = hostPortPart.slice(colon + 1);
        }
    }
    const urlPath = value.slice(match[0].length).split(/[?#]/, 1)[0];
    return { scheme: match[1].toLowerCase(), authority, host, port, path: urlPath };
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

function isNonPublicIpv4(host) {
    if (!isCanonicalIpv4(host)) return false;
    const [a, b] = host.split(".").map(Number);
    return a === 0 || a === 10 || a === 127
        || (a === 100 && b >= 64 && b <= 127)
        || (a === 169 && b === 254)
        || (a === 172 && b >= 16 && b <= 31)
        || (a === 192 && b === 168);
}

function isLoopbackHost(hostname) {
    const host = String(hostname ?? "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
    if (host === "localhost" || host === "::1") return true;
    if (isCanonicalIpv4(host) && host.startsWith("127.")) return true;
    return /^::(?:ffff:)?7f[0-9a-f]{2}:[0-9a-f]{1,4}$/.test(host);
}

function trustedForAllow(baseUrl) {
    try {
        const url = new URL(baseUrl);
        if (url.protocol === "https:") return true;
        return url.protocol === "http:" && isLoopbackHost(url.hostname);
    } catch {
        return false;
    }
}

function localHostname(hostname) {
    const host = hostname.toLowerCase().replace(/^\[(.*)\]$/, "$1");
    const dnsHost = host.replace(/\.+$/, "");
    if (
        dnsHost === "localhost" || dnsHost.endsWith(".localhost")
        || ["localhost.localdomain", "localhost6", "localhost6.localdomain6",
            "ip6-localhost", "ip6-loopback"].includes(dnsHost)
        || isNonPublicIpv4(host)
        || host === "::1" || host === "::" || host === "::ffff:0:0"
        || /^::(?:ffff:)?7f[0-9a-f]{2}:[0-9a-f]{1,4}$/.test(host)
    ) return true;
    const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(host);
    if (mappedHex) {
        const hi = parseInt(mappedHex[1], 16);
        const lo = parseInt(mappedHex[2], 16);
        const v4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isNonPublicIpv4(v4);
    }
    const mappedDot = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(host);
    if (mappedDot && isNonPublicIpv4(mappedDot[1])) return true;
    return false;
}

// K-72 destination inspection: rejects malformed URLs, numeric IPv4 aliases,
// dot/encoded path traversals, control characters, and userinfo on inferred URLs.
function inspectDestination(raw) {
    const invalid = Object.freeze({
        url: null, parsed: false, local: true, comparable: false, origin: null, remoteExempt: false,
    });
    if (typeof raw !== "string" || raw.length > 8192 || raw.trim() === "") return invalid;
    const value = raw.trim();
    let url;
    try { url = new URL(value); } catch { return invalid; }
    if (!["http:", "https:"].includes(url.protocol) || url.hostname === "") return invalid;
    const parts = authorityParts(value);
    const host = url.hostname.toLowerCase();
    const local = localHostname(host);
    const port = url.port === "" ? (url.protocol === "https:" ? 443 : 80) : Number(url.port);
    const origin = `${url.protocol}//${host}:${port}`;
    const rawHost = parts?.host.toLowerCase() ?? "";
    const asciiHost = rawHost.startsWith("[")
        ? /^\[[0-9a-f:.]+\]$/.test(rawHost)
        : /^[a-z0-9.-]+$/.test(rawHost);
    const numericAlias = /^\d+\.\d+\.\d+\.\d+$/.test(host) && rawHost !== host;
    const validPort = parts?.port === null
        || (typeof parts?.port === "string" && /^[0-9]+$/.test(parts.port)
            && Number(parts.port) >= 1 && Number(parts.port) <= 65535);
    const rawPath = parts?.path ?? "";
    const safePath = !rawPath.split("/").some((part) => part === "." || part === "..")
        && !/%(?:2e|2f|5c)/i.test(rawPath) && !/%(?![0-9a-f]{2})/i.test(rawPath);
    const comparable = parts !== null && `${parts.scheme}:` === url.protocol
        && asciiHost && !numericAlias && validPort && safePath
        && !/[\u0000-\u001f\u007f]/.test(raw) && !/\s|\\/.test(value)
        && !parts.authority.includes("@") && !value.includes("?") && !value.includes("#");
    const remoteExempt = !local && parts !== null && asciiHost && !numericAlias
        && `${parts.scheme}:` === url.protocol;
    return Object.freeze({ url, parsed: true, local, comparable, origin, remoteExempt });
}

// Sanitized base URL for user-facing audit links and diagnostics: strips userinfo, query, fragment.
function displayOrigin(raw) {
    try {
        const url = new URL(raw);
        if (url.protocol !== "http:" && url.protocol !== "https:") return "the configured proxy";
        const pathname = url.pathname.replace(/\/+$/, "");
        return `${url.origin}${pathname === "/" ? "" : pathname}`;
    } catch {
        return "the configured proxy";
    }
}

function destinationFailure(message) {
    const error = new Error(message);
    error.destination = true;
    return error;
}

function validateDestination(proxy, { credential = false } = {}) {
    const raw = proxy?.rawOrigin ?? proxy?.origin ?? "";
    const dest = inspectDestination(raw);
    if (!dest.parsed) throw destinationFailure("invalid proxy destination");
    const urlCredential = dest.url.username !== "" || dest.url.password !== "";
    const hasCred = Boolean(credential || urlCredential);
    const source = proxy?.source ?? "built-in";
    if (source === "MODELWARDEN_BASE_URL" || source === "MODELWARDEN_URL" || source === "MODELWARDEN_URLS" || source === "settings") {
        // R8-34: enforce comparable checks (reject userinfo, query, fragment, unsafe paths) on explicit sources too.
        if (!dest.comparable) throw destinationFailure("proxy destination refused");
        return dest;
    }
    if (source === "discovery" || source === "download") {
        if (!dest.comparable) throw destinationFailure("proxy destination is not comparable");
        return dest;
    }
    if (!dest.comparable) throw destinationFailure("proxy destination refused");
    if (!hasCred) return dest;
    throw destinationFailure("ModelWarden destination refused: choose an explicit proxy address or current discovery.");
}

// A small file that must belong to the current user. On POSIX a file another
// user owns or can write is refused, because it could send this plugin (and
// its key) to a different server; privateOnly also refuses one others can read.
function readOwnedFile(file, privateOnly = false) {
    // O_NOFOLLOW | O_NONBLOCK on POSIX: symlinks fail immediately and a FIFO
    // opens without blocking and fails the regular-file check below.
    const openFlags = fsConstants.O_RDONLY
        | (process.platform !== "win32" ? (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0) : 0);
    const fd = openSync(file, openFlags);
    try {
        const info = fstatSync(fd);
        if (!info.isFile()) throw new Error("not a regular file");
        if (process.platform !== "win32" && typeof process.getuid === "function") {
            if (info.uid !== process.getuid()) throw new Error("owned by another user");
            if ((info.mode & (privateOnly ? 0o077 : 0o022)) !== 0) {
                throw new Error(privateOnly ? "readable by other users" : "writable by other users");
            }
        }
        if (info.size > SMALL_FILE_MAX_BYTES) throw new Error("too large");
        const buffer = Buffer.alloc(Math.max(info.size, 1));
        const length = readSync(fd, buffer, 0, buffer.length, 0);
        return buffer.subarray(0, length).toString("utf8");
    } finally {
        closeSync(fd);
    }
}

// client.json, beside the proxy's config.json; MODELWARDEN_DISCOVERY_FILE
// overrides it.
function discoveryFilePath(env) {
    const explicit = firstNonEmpty(env.MODELWARDEN_DISCOVERY_FILE);
    if (explicit) return explicit;
    const home = firstNonEmpty(env.HOME, env.USERPROFILE);
    if (process.platform === "win32") {
        const appData = firstNonEmpty(env.APPDATA);
        return appData ? win32.join(appData, "modelwarden", "client.json") : "";
    }
    if (process.platform === "darwin") {
        return home ? posix.join(home, "Library", "Application Support", "modelwarden", "client.json") : "";
    }
    const xdg = firstNonEmpty(env.XDG_CONFIG_HOME);
    const base = xdg && posix.isAbsolute(xdg) ? xdg : home ? posix.join(home, ".config") : "";
    return base ? posix.join(base, "modelwarden", "client.json") : "";
}

function canonicalDiscoveryDir(env) {
    const home = firstNonEmpty(env.HOME, env.USERPROFILE);
    if (process.platform === "win32") {
        const appData = firstNonEmpty(env.APPDATA);
        return appData ? win32.join(appData, "modelwarden") : "";
    }
    if (process.platform === "darwin") {
        return home ? posix.join(home, "Library", "Application Support", "modelwarden") : "";
    }
    const xdg = firstNonEmpty(env.XDG_CONFIG_HOME);
    const base = xdg && posix.isAbsolute(xdg) ? xdg : home ? posix.join(home, ".config") : "";
    return base ? posix.join(base, "modelwarden") : "";
}

function sameDirectoryPath(a, b) {
    if (!a || !b) return false;
    const p = process.platform === "win32" ? win32 : posix;
    const ra = p.resolve(a);
    const rb = p.resolve(b);
    if (process.platform === "win32" ? ra.toLowerCase() !== rb.toLowerCase() : ra !== rb) return false;
    try {
        const realA = realpathSync(ra);
        const realB = realpathSync(rb);
        return process.platform === "win32" ? realA.toLowerCase() === realB.toLowerCase() : realA === realB;
    } catch {
        return true;
    }
}

// R8-1 / H7-01: accept explicit absolute MODELWARDEN_DISCOVERY_FILE without '..'
// traversal only when its directory (or nearest existing ancestor) is an
// owner-only non-symlink directory on POSIX.
function sessionModeDir(env) {
    const canonical = canonicalDiscoveryDir(env);
    const explicit = firstNonEmpty(env.MODELWARDEN_DISCOVERY_FILE);
    if (!explicit) return canonical;
    const pathImpl = process.platform === "win32" ? win32 : posix;
    if (!pathImpl.isAbsolute(explicit) || explicit.split(/[\\/]+/).includes("..")) return "";
    const explicitDir = pathImpl.dirname(explicit);
    if (process.platform !== "win32") {
        let cur = pathImpl.resolve(explicitDir);
        let existing = "";
        while (true) {
            let st;
            try {
                st = lstatSync(cur);
            } catch (err) {
                if (err && err.code === "ENOENT") {
                    const parent = pathImpl.dirname(cur);
                    if (parent === cur) return "";
                    cur = parent;
                    continue;
                }
                return "";
            }
            if (
                st.isSymbolicLink()
                || !st.isDirectory()
                || (typeof process.getuid === "function" && st.uid !== process.getuid())
                || (st.mode & 0o022) !== 0
            ) {
                return "";
            }
            existing = cur;
            break;
        }
        let anc = pathImpl.dirname(existing);
        while (anc && anc !== pathImpl.dirname(anc)) {
            let st;
            try {
                st = lstatSync(anc);
            } catch {
                return "";
            }
            if (
                (st.isSymbolicLink() && st.uid !== 0)
                || (!st.isSymbolicLink() && !st.isDirectory())
                || ((st.mode & 0o002) !== 0 && (st.mode & 0o1000) === 0)
            ) {
                return "";
            }
            anc = pathImpl.dirname(anc);
        }
    }
    return explicitDir;
}

// Offline mode for a session, when the owner set one (plan
// opencode-pi-offline.md, as the Claude Code plugin's offlineMode): an
// `offline` entry of the proxy's ledger for this harness and session,
// unexpired, with a valid Ed25519 signature by the key the proxy's policy file
// names. Both files sit beside client.json and must belong to this user and be
// private. While it holds, the plugin acts as if ModelWarden were not
// installed: no request, no verdict. Anything else (no ledger, a file another
// user can read, no or a bad signature, expiry, any error) returns undefined,
// so ModelWarden checks the call as usual. A signature is always required,
// whatever the policy file says. The grant check is a local file read, never a
// request to ModelWarden; only a subagent's parent conversation is looked up,
// through OpenCode (offlineFor).
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const SESSION_MODE_MESSAGE_PREFIX = "mw-session-mode-v1";

// The policy and this harness's Offline entries, or null when there are none
// or the files cannot be trusted.
function offlineLedger() {
    try {
        const dir = sessionModeDir(process.env);
        if (!dir) return null;
        const pathJoin = process.platform === "win32" ? win32.join : posix.join;
        const policy = JSON.parse(readOwnedFile(pathJoin(dir, "session-mode-policy.json"), true));
        const ledger = JSON.parse(readOwnedFile(pathJoin(dir, "session-modes.json"), true));
        const entries = (Array.isArray(ledger?.entries) ? ledger.entries : [])
            .filter((entry) => entry?.harness === HOOK_CLIENT && entry?.mode === "offline");
        return entries.length > 0 ? { policy, entries } : null;
    } catch {
        return null;
    }
}

// The session's verified, unexpired Offline grant in `state`, or undefined.
function offlineGrant(state, sessionID, now = Date.now()) {
    try {
        if (!state || typeof sessionID !== "string" || sessionID === "") return undefined;
        const entry = state.entries.find((candidate) => candidate.session_id === sessionID);
        if (!entry) return undefined;
        const expiresAt = entry.expires_at;
        if (!Number.isSafeInteger(expiresAt) || expiresAt * 1000 <= now) return undefined;
        const publicKey = state.policy?.public_key;
        if (typeof publicKey !== "string" || !/^[0-9a-f]{64}$/.test(publicKey)) return undefined;
        if (typeof entry.signature !== "string" || !/^[0-9a-f]{128}$/.test(entry.signature)) return undefined;
        if (typeof entry.grant_id !== "string") return undefined;
        const key = createPublicKey({
            key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKey, "hex")]),
            format: "der", type: "spki",
        });
        const message = `${SESSION_MODE_MESSAGE_PREFIX}\n${HOOK_CLIENT}\n${sessionID}\noffline\n${expiresAt}\n${entry.grant_id}`;
        if (!verifySignature(null, Buffer.from(message, "utf8"), key, Buffer.from(entry.signature, "hex"))) {
            return undefined;
        }
        return { expiresAt, grantId: entry.grant_id };
    } catch {
        return undefined;
    }
}

// Offline for this session or, for a subagent, for its root conversation.
// The child is checked first, so a grant minted for it keeps working; the root
// chain is walked (bounded, cached, at most ROOT_LOOKUP_MS) only while the
// ledger holds an Offline grant for this harness at all. A failed walk keeps
// the child's own session.
const LOCAL_SELF_STATE_RE =
    /(?:session-mode-local|session-modes\.json|session-mode-policy\.json|session-mode\.key|self-protection-state\.json|dashboard-auth|standing-grants|session-judge-instructions\.json|\/v1\/hooks\/session-|\/admin\/json_api\/session-modes|\b(?:mw-proxy|modelwarden)\s+(?:session|approve|deny|--move-discovery-pin)\b)/i;

function touchesProtectedSelfState(toolInput) {
    if (toolInput === null || toolInput === undefined) return false;
    try {
        const text = typeof toolInput === "string" ? toolInput : JSON.stringify(toolInput);
        return typeof text === "string" && LOCAL_SELF_STATE_RE.test(text);
    } catch {
        return false;
    }
}

async function offlineFor(client, sessionID) {
    const state = offlineLedger();
    if (!state) return false;
    if (offlineGrant(state, sessionID)) return true;
    const root = await rootSessionOf(client, sessionID);
    return root !== sessionID && offlineGrant(state, root) !== undefined;
}

function processIsAlive(pid) {
    try {
        process.kill(pid, 0);
        return true;
    } catch (error) {
        return error?.code === "EPERM";
    }
}

function normalizePriority(value, fallback = 1) {
    const num = Number(value);
    return Number.isSafeInteger(num) && num >= 1 ? num : fallback;
}

function fnv1a32(text) {
    const bytes = Buffer.from(typeof text === "string" ? text : "", "utf8");
    let hash = 0x811c9dc5;
    for (let i = 0; i < bytes.length; i += 1) {
        hash ^= bytes[i];
        hash = Math.imul(hash, 0x01000193) >>> 0;
    }
    return hash >>> 0;
}

function endpointHealthFilePath(env = process.env) {
    const dir = sessionModeDir(env);
    if (!dir) return "";
    return process.platform === "win32" ? win32.join(dir, ENDPOINT_HEALTH_FILE) : posix.join(dir, ENDPOINT_HEALTH_FILE);
}

function readEndpointHealth(env = process.env) {
    const empty = { version: 1, unhealthy: {} };
    const file = endpointHealthFilePath(env);
    if (!file) return empty;
    let fd;
    try {
        const openFlags = fsConstants.O_RDONLY
            | (process.platform !== "win32" ? (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0) : 0);
        fd = openSync(file, openFlags);
        const info = fstatSync(fd);
        if (!info.isFile()) return empty;
        if (process.platform !== "win32" && typeof process.getuid === "function") {
            if (info.uid !== process.getuid()) return empty;
            if ((info.mode & 0o077) !== 0) return empty;
        }
        if (info.size > ENDPOINT_HEALTH_MAX_BYTES) return empty;
        const buffer = Buffer.alloc(ENDPOINT_HEALTH_MAX_BYTES + 1);
        const length = readSync(fd, buffer, 0, buffer.length, 0);
        if (length > ENDPOINT_HEALTH_MAX_BYTES) return empty;
        const doc = JSON.parse(buffer.subarray(0, length).toString("utf8"));
        if (!isPlainRecord(doc) || doc.version !== 1 || !isPlainRecord(doc.unhealthy)) return empty;
        const unhealthy = {};
        for (const [key, entry] of Object.entries(doc.unhealthy)) {
            if (
                typeof key === "string" && key !== ""
                && isPlainRecord(entry)
                && Number.isSafeInteger(entry.unhealthy_until_ms)
                && entry.unhealthy_until_ms > 0
            ) {
                unhealthy[key] = { unhealthy_until_ms: entry.unhealthy_until_ms };
            }
        }
        return { version: 1, unhealthy };
    } catch {
        return empty;
    } finally {
        if (fd !== undefined) {
            try { closeSync(fd); } catch {}
        }
    }
}

function writeEndpointHealth(state, env = process.env, { nowMs } = {}) {
    const file = endpointHealthFilePath(env);
    if (!file) return false;
    const dir = process.platform === "win32" ? win32.dirname(file) : posix.dirname(file);
    let temporary = "";
    let fd;
    try {
        mkdirSync(dir, { recursive: true, mode: 0o700 });
        const dirStat = lstatSync(dir);
        if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) return false;
        if (process.platform !== "win32" && typeof process.getuid === "function") {
            if (dirStat.uid !== process.getuid() || (dirStat.mode & 0o022) !== 0) return false;
        }
        try {
            const targetStat = lstatSync(file);
            if (targetStat.isSymbolicLink() || !targetStat.isFile()) return false;
            if (process.platform !== "win32" && typeof process.getuid === "function" && targetStat.uid !== process.getuid()) {
                return false;
            }
        } catch (error) {
            if (error?.code !== "ENOENT") return false;
        }
        const rawUnhealthy = isPlainRecord(state?.unhealthy) ? state.unhealthy : {};
        const unhealthy = {};
        for (const [key, entry] of Object.entries(rawUnhealthy)) {
            if (
                typeof key === "string" && key !== ""
                && isPlainRecord(entry)
                && Number.isSafeInteger(entry.unhealthy_until_ms)
                && entry.unhealthy_until_ms > 0
                && (nowMs === undefined || entry.unhealthy_until_ms > nowMs)
            ) {
                unhealthy[key] = { unhealthy_until_ms: entry.unhealthy_until_ms };
            }
        }
        const serialized = JSON.stringify({ version: 1, unhealthy });
        if (Buffer.byteLength(serialized, "utf8") > ENDPOINT_HEALTH_MAX_BYTES) return false;
        const pathJoin = process.platform === "win32" ? win32.join : posix.join;
        temporary = pathJoin(dir, `.${ENDPOINT_HEALTH_FILE}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2, 10)}.tmp`);
        const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL
            | (process.platform !== "win32" ? (fsConstants.O_NOFOLLOW ?? 0) : 0);
        fd = openSync(temporary, flags, 0o600);
        if (process.platform !== "win32") {
            try { fchmodSync(fd, 0o600); } catch {}
        }
        writeSync(fd, serialized, 0, "utf8");
        closeSync(fd);
        fd = undefined;
        renameSync(temporary, file);
        temporary = "";
        return true;
    } catch {
        if (fd !== undefined) {
            try { closeSync(fd); } catch {}
        }
        if (temporary) {
            try { rmSync(temporary, { force: true }); } catch {}
        }
        return false;
    }
}

function markEndpointUnhealthy(baseUrl, { env = process.env, nowMs = Date.now(), cooldownMs = DEFAULT_FAILOVER_COOLDOWN_MS } = {}) {
    const key = proxyOrigin(baseUrl);
    const health = readEndpointHealth(env);
    health.unhealthy[key] = { unhealthy_until_ms: Math.floor(nowMs + Math.max(1, cooldownMs)) };
    return writeEndpointHealth(health, env, { nowMs });
}

function clearEndpointUnhealthy(baseUrl, { env = process.env, nowMs = Date.now() } = {}) {
    const key = proxyOrigin(baseUrl);
    const health = readEndpointHealth(env);
    if (!Object.prototype.hasOwnProperty.call(health.unhealthy, key)) return false;
    delete health.unhealthy[key];
    return writeEndpointHealth(health, env, { nowMs });
}

function orderEndpoints(endpoints, { sessionId, conversationId, healthState, nowMs = Date.now() } = {}) {
    if (!Array.isArray(endpoints) || endpoints.length === 0) return [];
    const unhealthy = isPlainRecord(healthState?.unhealthy) ? healthState.unhealthy : {};
    const stickyKey = typeof sessionId === "string" && sessionId !== ""
        ? sessionId
        : (typeof conversationId === "string" ? conversationId : "");
    const ready = [];
    const cooling = [];
    for (const endpoint of endpoints) {
        if (!endpoint || typeof endpoint !== "object") continue;
        const rawUrl = endpoint.origin ?? endpoint.baseUrl ?? endpoint.base_url;
        if (typeof rawUrl !== "string" || rawUrl.trim() === "") continue;
        const normalized = proxyOrigin(rawUrl);
        const until = unhealthy[normalized]?.unhealthy_until_ms;
        if (typeof until === "number" && Number.isFinite(until) && nowMs < until) {
            cooling.push(endpoint);
        } else {
            ready.push(endpoint);
        }
    }
    const orderPartition = (items) => {
        const byPriority = new Map();
        for (const item of items) {
            const p = normalizePriority(item.priority, 1);
            if (!byPriority.has(p)) byPriority.set(p, []);
            byPriority.get(p).push(item);
        }
        const out = [];
        for (const p of [...byPriority.keys()].sort((a, b) => a - b)) {
            const group = byPriority.get(p);
            if (group.length <= 1) {
                out.push(...group);
            } else {
                const start = fnv1a32(stickyKey) % group.length;
                out.push(...group.slice(start), ...group.slice(0, start));
            }
        }
        return out;
    };
    return [...orderPartition(ready), ...orderPartition(cooling)];
}

function resolveConnectTimeoutMs(env = process.env, settingsDoc) {
    const envVal = firstNonEmpty(env?.MODELWARDEN_CONNECT_TIMEOUT_MS);
    const raw = envVal !== "" ? envVal : (settingsDoc?.connectTimeoutMs ?? settingsDoc?.connect_timeout_ms);
    if (raw === undefined || raw === null || raw === "") return DEFAULT_CONNECT_TIMEOUT_MS;
    const num = Number(raw);
    if (!Number.isFinite(num) || num <= 0) return DEFAULT_CONNECT_TIMEOUT_MS;
    return Math.min(Math.max(1, Math.floor(num)), 60000);
}

function resolveFailoverCooldownMs(env = process.env, settingsDoc) {
    const envVal = firstNonEmpty(env?.MODELWARDEN_FAILOVER_COOLDOWN_MS);
    const raw = envVal !== "" ? envVal : (settingsDoc?.failoverCooldownMs ?? settingsDoc?.failover_cooldown_ms);
    if (raw === undefined || raw === null || raw === "") return DEFAULT_FAILOVER_COOLDOWN_MS;
    const num = Number(raw);
    if (!Number.isFinite(num) || num <= 0) return DEFAULT_FAILOVER_COOLDOWN_MS;
    return Math.min(Math.max(1, Math.floor(num)), 3600000);
}

function loadCaCert(spec) {
    if (typeof spec !== "string" || spec.trim() === "") return undefined;
    const trimmed = spec.trim();
    if (trimmed.startsWith("-----") && trimmed.includes("CERTIFICATE")) {
        if (Buffer.byteLength(trimmed, "utf8") > CA_CERT_MAX_BYTES) throw new Error("CA certificate is too large");
        return trimmed;
    }
    const openFlags = fsConstants.O_RDONLY
        | (process.platform !== "win32" ? (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0) : 0);
    const fd = openSync(trimmed, openFlags);
    try {
        const info = fstatSync(fd);
        if (!info.isFile()) throw new Error("CA certificate is not a regular file");
        if (process.platform !== "win32" && typeof process.getuid === "function") {
            if (info.uid !== process.getuid() && info.uid !== 0) throw new Error("CA certificate is owned by another user");
            if ((info.mode & 0o022) !== 0) throw new Error("CA certificate is writable by other users");
        }
        if (info.size > CA_CERT_MAX_BYTES) throw new Error("CA certificate is too large");
        const buffer = Buffer.alloc(Math.max(info.size, 1));
        const length = readSync(fd, buffer, 0, buffer.length, 0);
        const pem = buffer.subarray(0, length).toString("utf8").trim();
        if (!pem) throw new Error("CA certificate file is empty");
        return pem;
    } finally {
        closeSync(fd);
    }
}

function endpointKeySpec(entry) {
    if (!isPlainRecord(entry)) return null;
    const inline = firstNonEmpty(entry.apiKey, entry.api_key);
    if (inline) return { kind: "inline", value: inline };
    const keyFile = firstNonEmpty(entry.apiKeyFile, entry.api_key_file);
    if (keyFile) return { kind: "file", path: keyFile };
    const ck = isPlainRecord(entry.client_key) ? entry.client_key : (isPlainRecord(entry.clientKey) ? entry.clientKey : null);
    return ck || null;
}

function parseEndpointsList(list, { sticky = false, requireComparable = false } = {}) {
    if (!Array.isArray(list) || list.length === 0) return [];
    const seen = new Set();
    const out = [];
    for (const item of list) {
        if (!isPlainRecord(item)) continue;
        const raw = firstNonEmpty(item.baseUrl, item.base_url);
        if (!raw || !isHttpUrl(raw)) continue;
        if (requireComparable && !inspectDestination(raw).comparable) continue;
        const origin = proxyOrigin(raw);
        if (seen.has(origin)) continue;
        seen.add(origin);
        const defaultPriority = sticky ? 1 : out.length + 1;
        const priority = normalizePriority(item.priority, defaultPriority);
        const caCert = firstNonEmpty(item.caCert, item.ca_cert, item.ca_cert_path, item.caCertPath) || undefined;
        const keySpec = endpointKeySpec(item);
        out.push({ origin, rawOrigin: raw, priority, caCert, keySpec });
    }
    return out;
}

function readPluginSettings(env = process.env) {
    const explicit = firstNonEmpty(env?.MODELWARDEN_SETTINGS_FILE);
    const candidates = [];
    if (explicit) {
        candidates.push(explicit);
    } else {
        const dir = sessionModeDir(env);
        if (dir) {
            const pathJoin = process.platform === "win32" ? win32.join : posix.join;
            candidates.push(pathJoin(dir, "settings.json"));
        }
    }
    for (const file of candidates) {
        try {
            const doc = JSON.parse(readOwnedFile(file));
            if (isPlainRecord(doc)) return { file, document: doc };
        } catch (error) {
            if (error?.code === "ENOENT") continue;
            return { note: `settings file ${file} ignored: ${error?.message ?? error}` };
        }
    }
    return {};
}

// The running proxy's discovery file: { origin, clientKey, endpoints? } when valid
// and its proxy runs, { note } when ignored, {} when there is none.
function readDiscovery(env) {
    const file = discoveryFilePath(env);
    if (!file) return {};
    let document;
    try {
        document = JSON.parse(readOwnedFile(file));
    } catch (error) {
        if (error?.code === "ENOENT") return {};
        return { note: `discovery file ${file} ignored: ${error instanceof SyntaxError ? "not valid JSON" : error.message}` };
    }
    if (!document || typeof document !== "object" || document.version !== 1) {
        return { note: `discovery file ${file} ignored: unsupported version` };
    }
    const topCaCert = firstNonEmpty(document.ca_cert_path, document.caCert) || undefined;
    const clientKey = document.client_key && typeof document.client_key === "object"
        ? document.client_key : { kind: "none" };
    const parsedEndpoints = parseEndpointsList(document.endpoints, { requireComparable: true });
    if (parsedEndpoints.length > 0) {
        if (document.pid !== undefined) {
            if (!Number.isSafeInteger(document.pid) || document.pid <= 0) {
                return { note: `discovery file ${file} ignored: no usable pid` };
            }
            if (parsedEndpoints.length === 1 && !processIsAlive(document.pid)) {
                return { note: `discovery file ${file} ignored: its proxy (pid ${document.pid}) is not running` };
            }
        } else if (parsedEndpoints.length === 1) {
            return { note: `discovery file ${file} ignored: no usable pid` };
        }
        const endpoints = parsedEndpoints.map((ep) => ({
            origin: ep.origin,
            rawOrigin: ep.rawOrigin,
            priority: ep.priority,
            caCert: ep.caCert ?? topCaCert,
            clientKey: ep.keySpec ?? clientKey,
            hasExplicitKey: Boolean(ep.keySpec),
        }));
        return {
            origin: endpoints[0].origin,
            rawOrigin: endpoints[0].rawOrigin,
            clientKey: endpoints[0].clientKey,
            caCert: endpoints[0].caCert,
            endpoints,
        };
    }
    if (typeof document.base_url !== "string" || !inspectDestination(document.base_url).comparable) {
        return { note: `discovery file ${file} ignored: no usable base_url` };
    }
    if (!Number.isSafeInteger(document.pid) || document.pid <= 0) {
        return { note: `discovery file ${file} ignored: no usable pid` };
    }
    if (!processIsAlive(document.pid)) {
        return { note: `discovery file ${file} ignored: its proxy (pid ${document.pid}) is not running` };
    }
    return { origin: proxyOrigin(document.base_url), rawOrigin: document.base_url, clientKey, caCert: topCaCert };
}

// The proxy for one request: { origin, rawOrigin, apiBase, source, discovery, endpoints, ... }.
function resolveProxy(env = process.env) {
    const explicitBase = firstNonEmpty(env.MODELWARDEN_BASE_URL);
    const explicitUrl = explicitBase || firstNonEmpty(env.MODELWARDEN_URL);
    const explicitUrlsRaw = firstNonEmpty(env.MODELWARDEN_URLS);
    const pluginSettings = readPluginSettings(env);
    const settingsDoc = pluginSettings.document;
    const discovery = (explicitUrl || explicitUrlsRaw) ? {} : readDiscovery(env);
    for (const note of [pluginSettings.note, discovery.note]) {
        if (note && !discoveryNotes.has(note)) {
            discoveryNotes.add(note);
            console.warn(LOG_PREFIX, note);
        }
    }
    const envLb = firstNonEmpty(env.MODELWARDEN_LOAD_BALANCE).toLowerCase();
    const settingsLb = firstNonEmpty(
        settingsDoc?.loadBalance,
        settingsDoc?.load_balance,
        providerEntryOptions?.loadBalance,
        providerEntryOptions?.load_balance,
    ).toLowerCase();
    const stickyEnv = envLb === "sticky";
    const stickySettings = (envLb || settingsLb) === "sticky";
    const globalCaCert = firstNonEmpty(
        env.MODELWARDEN_CA_CERT,
        env.MODELWARDEN_CA_CERT_PATH,
        settingsDoc?.caCert,
        settingsDoc?.ca_cert,
        settingsDoc?.ca_cert_path,
        settingsDoc?.caCertPath,
        providerEntryOptions?.caCert,
        providerEntryOptions?.ca_cert_path,
    ) || undefined;
    const settingsGlobalKey = endpointKeySpec(settingsDoc);
    const providerEndpointsKey = endpointKeySpec(providerEntryOptions);
    const fromSettingsDoc = Array.isArray(settingsDoc?.endpoints) && settingsDoc.endpoints.length > 0;
    const settingsEndpoints = parseEndpointsList(
        fromSettingsDoc ? settingsDoc.endpoints : providerEntryEndpoints,
        { sticky: stickySettings },
    );
    const inheritedSettingsKey = fromSettingsDoc ? settingsGlobalKey : providerEndpointsKey;

    let endpoints = [];
    if (explicitUrl) {
        const origin = proxyOrigin(explicitUrl);
        const source = explicitBase ? "MODELWARDEN_BASE_URL" : "MODELWARDEN_URL";
        endpoints = [{ origin, rawOrigin: explicitUrl, apiBase: origin + "/v1", priority: 1, source, discovery: {}, caCert: globalCaCert, keySpec: null }];
    } else if (explicitUrlsRaw) {
        const seen = new Set();
        for (const piece of explicitUrlsRaw.split(",").map((s) => s.trim()).filter((s) => s !== "")) {
            const origin = proxyOrigin(piece);
            if (seen.has(origin)) continue;
            seen.add(origin);
            endpoints.push({
                origin,
                rawOrigin: piece,
                apiBase: origin + "/v1",
                priority: stickyEnv ? 1 : endpoints.length + 1,
                source: "MODELWARDEN_URLS",
                discovery: {},
                caCert: globalCaCert,
                keySpec: null,
            });
        }
    } else if (settingsEndpoints.length > 0) {
        endpoints = settingsEndpoints.map((ep) => ({
            origin: ep.origin,
            rawOrigin: ep.rawOrigin,
            apiBase: ep.origin + "/v1",
            priority: ep.priority,
            source: "settings",
            discovery: {},
            caCert: ep.caCert ?? globalCaCert,
            keySpec: ep.keySpec ?? inheritedSettingsKey,
            hasExplicitKeySpec: Boolean(ep.keySpec),
        }));
    } else if (Array.isArray(discovery.endpoints) && discovery.endpoints.length > 0) {
        endpoints = discovery.endpoints.map((ep) => ({
            origin: ep.origin,
            rawOrigin: ep.rawOrigin,
            apiBase: ep.origin + "/v1",
            priority: ep.priority,
            source: "discovery",
            discovery: { origin: ep.origin, rawOrigin: ep.rawOrigin, clientKey: ep.clientKey },
            caCert: ep.caCert ?? globalCaCert,
            keySpec: ep.hasExplicitKey ? ep.clientKey : null,
            hasExplicitKeySpec: Boolean(ep.hasExplicitKey),
        }));
    } else if (discovery.origin) {
        endpoints = [{
            origin: discovery.origin,
            rawOrigin: discovery.rawOrigin ?? discovery.origin,
            apiBase: discovery.origin + "/v1",
            priority: 1,
            source: "discovery",
            discovery,
            caCert: discovery.caCert ?? globalCaCert,
            keySpec: null,
        }];
    } else if (isHttpUrl(API_BASE)) {
        const origin = proxyOrigin(API_BASE);
        endpoints = [{ origin, rawOrigin: API_BASE, apiBase: origin + "/v1", priority: 1, source: "download", discovery: {}, caCert: globalCaCert, keySpec: null }];
    } else {
        endpoints = [{ origin: BUILT_IN_ORIGIN, rawOrigin: BUILT_IN_ORIGIN, apiBase: BUILT_IN_ORIGIN + "/v1", priority: 1, source: "built-in", discovery: {}, caCert: globalCaCert, keySpec: null }];
    }
    if (endpoints.length === 0) {
        endpoints = [{ origin: BUILT_IN_ORIGIN, rawOrigin: BUILT_IN_ORIGIN, apiBase: BUILT_IN_ORIGIN + "/v1", priority: 1, source: "built-in", discovery: {}, caCert: globalCaCert, keySpec: null }];
    }
    const primary = endpoints[0];
    const cfg = settingsDoc ?? providerEntryOptions;
    return {
        ...primary,
        endpoints,
        connectTimeoutMs: resolveConnectTimeoutMs(env, cfg),
        failoverCooldownMs: resolveFailoverCooldownMs(env, cfg),
    };
}

// A failure to obtain the key: the call is treated like an unreachable proxy.
// The message names the source only, never a key.
function keyFailure(message) {
    const error = new Error(message);
    error.clientKey = true;
    return error;
}

// client.json's key: "" for none, the key, or a thrown keyFailure.
function discoveryKey(discovery) {
    const key = discovery?.clientKey;
    switch (key?.kind) {
        case "file": {
            if (typeof key.path !== "string" || key.path === "") {
                throw keyFailure("the proxy's discovery file names no key file");
            }
            let value;
            try {
                value = firstNonEmpty(readOwnedFile(key.path, true).split(/\r?\n/)[0]);
            } catch (error) {
                throw keyFailure(`the proxy's client key file could not be read (${error.code ?? error.message})`);
            }
            if (!value) throw keyFailure("the proxy's client key file is empty");
            return value;
        }
        case "inline":
            return typeof key.value === "string" ? key.value.trim() : "";
        default:
            return "";
    }
}

function helperTtlMs(raw) {
    const text = firstNonEmpty(raw);
    const value = text === "" ? KEY_HELPER_TTL_SECS : Number(text);
    const secs = Number.isFinite(value) && value >= 0 ? Math.min(Math.floor(value), KEY_HELPER_TTL_MAX_SECS)
        : KEY_HELPER_TTL_SECS;
    return secs * 1000;
}

// The shell, arguments and spawn options for one key-helper run. Windows needs
// the command wrapped in one pair of quotes and windowsVerbatimArguments, as
// Node's own `shell: true` does: `/s` strips that outer pair, and a command
// quoted for a path with spaces reaches cmd.exe unescaped. POSIX keeps `sh -c`.
function keyHelperInvocation(platform, command, comspec) {
    if (platform === "win32") {
        return {
            shell: comspec || "cmd.exe",
            args: ["/d", "/s", "/c", `"${command}"`],
            options: { windowsVerbatimArguments: true },
        };
    }
    return { shell: "/bin/sh", args: ["-c", command], options: {} };
}

// Run the key helper once (sh -c, or cmd /d /s /c on Windows; 10 s; first
// non-empty line of its output). Its output is never shown.
function runKeyHelper(command) {
    return new Promise((resolve, reject) => {
        const isPosix = process.platform !== "win32";
        const invocation = keyHelperInvocation(process.platform, command, process.env.ComSpec);
        let child;
        try {
            child = spawn(invocation.shell, invocation.args, {
                env: process.env,
                stdio: ["ignore", "pipe", "ignore"],
                windowsHide: true,
                detached: isPosix,
                ...invocation.options,
            });
        } catch (error) {
            reject(keyFailure(`the client key helper could not start (${error.code ?? error.message})`));
            return;
        }
        const chunks = [];
        let outputBytes = 0;
        let settled = false;
        const killHelper = () => {
            if (isPosix && Number.isInteger(child.pid) && child.pid > 0) {
                try { process.kill(-child.pid, "SIGKILL"); } catch { /* ESRCH or already exited */ }
            }
            try { child.kill("SIGKILL"); } catch { /* best effort */ }
        };
        const finish = (error, value) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            try { child.stdout?.destroy(); } catch { /* best effort */ }
            try { child.unref?.(); } catch { /* best effort */ }
            if (error) reject(error);
            else resolve(value);
        };
        const timer = setTimeout(() => {
            killHelper();
            finish(keyFailure(`the client key helper did not finish within ${KEY_HELPER_TIMEOUT_MS / 1000} s`));
        }, KEY_HELPER_TIMEOUT_MS);
        child.stdout.on("data", (chunk) => {
            if (settled) return;
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8");
            if (outputBytes + buf.length > KEY_HELPER_OUTPUT_MAX) {
                killHelper();
                chunks.length = 0;
                finish(keyFailure("the client key helper printed too much output"));
                return;
            }
            outputBytes += buf.length;
            chunks.push(buf);
        });
        child.on("error", (error) =>
            finish(keyFailure(`the client key helper could not start (${error.code ?? error.message})`)));
        child.on("close", (code, signal) => {
            if (code !== 0) {
                finish(keyFailure(`the client key helper exited with ${signal ?? `status ${code}`}`));
                return;
            }
            const output = Buffer.concat(chunks).toString("utf8");
            const token = output.split(/\r?\n/).map((line) => line.trim()).find((line) => line !== "");
            if (!token) finish(keyFailure("the client key helper printed no key"));
            else if (/[\u0000-\u001f\u007f]/.test(token)) finish(keyFailure("the client key helper printed an invalid key"));
            else finish(null, token);
        });
    });
}

// The helper's key, kept in memory only for MODELWARDEN_CLIENT_KEY_HELPER_TTL_SECONDS
// (default 300; 0 runs the helper for every request).
async function helperKey(command, refresh) {
    const ttl = helperTtlMs(process.env.MODELWARDEN_CLIENT_KEY_HELPER_TTL_SECONDS);
    if (!refresh && helperCache?.command === command && Date.now() < helperCache.at + ttl) return helperCache.key;
    const key = await runKeyHelper(command);
    helperCache = { command, key, at: Date.now() };
    return key;
}

// The key for one request to `proxy`: { value, source }; value "" sends none.
// Explicit per-endpoint keySpec takes precedence over global env/helper credentials
// so failover endpoints never receive another endpoint's global bearer token.
// A providerEntryKey from opencode.json is strictly bound to its configured
// origin so it never leaks to a different MODELWARDEN_BASE_URL or client.json.
async function keyFor(proxy, refresh = false) {
    if (proxy?.keySpec && proxy.hasExplicitKeySpec !== false && proxy.source !== "discovery") {
        return { value: discoveryKey({ clientKey: proxy.keySpec }), source: "provider" };
    }
    if (proxy?.hasExplicitKeySpec && proxy?.keySpec) {
        return { value: discoveryKey({ clientKey: proxy.keySpec }), source: "discovery" };
    }
    if (providerEntryKey && providerEntryOrigin !== null && providerEntryOrigin === proxy.origin) {
        return { value: providerEntryKey, source: "provider" };
    }
    const envKey = firstNonEmpty(process.env.MODELWARDEN_API_KEY);
    if (envKey) return { value: envKey, source: "env" };
    const helper = firstNonEmpty(process.env.MODELWARDEN_CLIENT_KEY_HELPER);
    if (helper) return { value: await helperKey(helper, refresh), source: "helper" };
    if (proxy.keySpec) return { value: discoveryKey({ clientKey: proxy.keySpec }), source: "provider" };
    if (proxy.source === "discovery") return { value: discoveryKey(proxy.discovery), source: "discovery" };
    return { value: "", source: "none" };
}

const CORRELATION_HEADER_MAX_CHARS = 128;
const CORRELATION_ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const CORRELATION_SECRET_ENV_NAME =
    /(?:^|_)(?:API_?KEYS?|KEYS?|SECRETS?|TOKENS?|PASSWORDS?|PASSWD|PRIVATE_?KEYS?|CREDENTIALS?|AUTH|COOKIES?|BEARERS?)(?:$|_)/i;
const CORRELATION_NUMERIC_PID = /^[1-9][0-9]{0,15}$/;
const CORRELATION_SPECS = Object.freeze([
    { field: "terminal_id", env: "MODELWARDEN_TERMINAL_ID", header: "X-ModelWarden-Terminal-Id" },
    { field: "terminal_generation", env: "MODELWARDEN_TERMINAL_GENERATION", header: "X-ModelWarden-Terminal-Generation" },
    { field: "run_id", env: "MODELWARDEN_RUN_ID", header: "X-ModelWarden-Run-Id" },
    { field: "agent_label", env: "MODELWARDEN_AGENT_LABEL", header: "X-ModelWarden-Agent-Label" },
    { field: "client_pid", env: "MODELWARDEN_CLIENT_PID", header: "X-ModelWarden-Client-Pid", numericPid: true },
    { field: "tty_dev", env: "MODELWARDEN_TTY_DEV", header: "X-ModelWarden-Tty-Dev" },
]);

function isPlainRecord(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
}

function sanitizeCorrelationValue(raw, maxLen = CORRELATION_HEADER_MAX_CHARS) {
    if (typeof raw !== "string") return "";
    const cleaned = raw
        .replace(/[\u0000-\u001f\u007f-\u009f]+/g, "")
        .replace(/[^\x20-\x7e]+/g, "")
        .trim();
    return cleaned.length > maxLen ? cleaned.slice(0, maxLen).trim() : cleaned;
}

function sanitizeEnvContextMap(raw) {
    if (!isPlainRecord(raw)) return {};
    const map = {};
    for (const spec of CORRELATION_SPECS) {
        const envName = raw[spec.field];
        if (
            typeof envName === "string"
            && CORRELATION_ENV_NAME.test(envName)
            && !CORRELATION_SECRET_ENV_NAME.test(envName)
        ) {
            map[spec.field] = envName;
        }
    }
    return map;
}

function readEnvContextMap(env = process.env) {
    const file = discoveryFilePath(env);
    if (!file) return {};
    try {
        const document = JSON.parse(readOwnedFile(file));
        if (!isPlainRecord(document)) return {};
        if (document.version !== undefined && document.version !== 1) return {};
        return sanitizeEnvContextMap(document.env_context_map);
    } catch {
        return {};
    }
}

function correlationHeaders(env = process.env) {
    const map = readEnvContextMap(env);
    const defaultPid = Number.isSafeInteger(process.pid) && process.pid > 0
        ? process.pid
        : (Number.isSafeInteger(process.ppid) && process.ppid > 0 ? process.ppid : undefined);
    const headers = {};
    for (const spec of CORRELATION_SPECS) {
        const direct = sanitizeCorrelationValue(env?.[spec.env]);
        const mappedName = map[spec.field];
        const mapped = mappedName ? sanitizeCorrelationValue(env?.[mappedName]) : "";
        if (spec.numericPid) {
            let value = "";
            if (CORRELATION_NUMERIC_PID.test(direct)) value = direct;
            else if (CORRELATION_NUMERIC_PID.test(mapped)) value = mapped;
            else if (defaultPid !== undefined) value = String(defaultPid);
            if (value !== "") headers[spec.header] = value;
        } else {
            const value = direct || mapped;
            if (value !== "") headers[spec.header] = value;
        }
    }
    return headers;
}

const SOFT_RESTART_MAX_ELAPSED_MS = 2500;
const SOFT_RESTART_DEFAULT_DELAYS_MS = Object.freeze([150, 300, 600, 900]);

function resolveSoftRestartRetryConfig(retryMs, env = process.env) {
    const raw = retryMs !== undefined ? retryMs : firstNonEmpty(env?.MODELWARDEN_SOFT_RESTART_RETRY_MS);
    if (raw === undefined || raw === null || raw === "") {
        return { maxElapsedMs: SOFT_RESTART_MAX_ELAPSED_MS, delaysMs: [...SOFT_RESTART_DEFAULT_DELAYS_MS] };
    }
    if (Array.isArray(raw)) {
        const parsed = raw
            .map((item) => Math.floor(Number(item)))
            .filter((item) => Number.isFinite(item) && item >= 0)
            .map((item) => Math.min(item, SOFT_RESTART_MAX_ELAPSED_MS));
        return { maxElapsedMs: SOFT_RESTART_MAX_ELAPSED_MS, delaysMs: parsed };
    }
    if (typeof raw === "string" && raw.includes(",")) {
        const parts = raw.split(",").map((item) => item.trim()).filter((item) => item !== "");
        if (parts.length > 0 && parts.every((item) => /^\d+$/.test(item))) {
            return {
                maxElapsedMs: SOFT_RESTART_MAX_ELAPSED_MS,
                delaysMs: parts.map((item) => Math.min(Number(item), SOFT_RESTART_MAX_ELAPSED_MS)),
            };
        }
        return { maxElapsedMs: SOFT_RESTART_MAX_ELAPSED_MS, delaysMs: [...SOFT_RESTART_DEFAULT_DELAYS_MS] };
    }
    const numeric = Number(raw);
    if (!Number.isFinite(numeric) || numeric < 0) {
        return { maxElapsedMs: SOFT_RESTART_MAX_ELAPSED_MS, delaysMs: [...SOFT_RESTART_DEFAULT_DELAYS_MS] };
    }
    const budget = Math.min(SOFT_RESTART_MAX_ELAPSED_MS, Math.floor(numeric));
    if (budget === 0) return { maxElapsedMs: 0, delaysMs: [] };
    if (budget === SOFT_RESTART_MAX_ELAPSED_MS) {
        return { maxElapsedMs: SOFT_RESTART_MAX_ELAPSED_MS, delaysMs: [...SOFT_RESTART_DEFAULT_DELAYS_MS] };
    }
    const delaysMs = SOFT_RESTART_DEFAULT_DELAYS_MS.map((delay) =>
        Math.max(1, Math.floor((delay * budget) / SOFT_RESTART_MAX_ELAPSED_MS)));
    return { maxElapsedMs: budget, delaysMs };
}

function isSoftRestartRetryableError(error) {
    if (!error || typeof error !== "object") return false;
    if (error.clientKey) return false;
    if (error.name === "AbortError" || error.name === "TimeoutError") return false;
    const retryableCode = (code) =>
        code === "ECONNREFUSED" || code === "ECONNRESET" || code === "UND_ERR_SOCKET";
    if (retryableCode(error.code) || retryableCode(error.cause?.code) || retryableCode(error.cause?.cause?.code)) {
        return true;
    }
    const list = Array.isArray(error.errors) ? error.errors
        : Array.isArray(error.cause?.errors) ? error.cause.errors : null;
    if (list && list.length > 0 && list.every((entry) => entry && retryableCode(entry.code))) {
        return true;
    }
    return false;
}

function sleepMs(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

async function withSoftRestartRetry(attemptFn, { deadline, retryMs, env = process.env, shouldContinue = () => true } = {}) {
    const { maxElapsedMs, delaysMs } = resolveSoftRestartRetryConfig(retryMs, env);
    const retryDeadline = Date.now() + maxElapsedMs;
    for (let attempt = 0; ; attempt += 1) {
        try {
            return await attemptFn(attempt);
        } catch (error) {
            if (!isSoftRestartRetryableError(error) || attempt >= delaysMs.length || !shouldContinue()) {
                throw error;
            }
            const hardStop = Number.isFinite(deadline) ? Math.min(retryDeadline, deadline) : retryDeadline;
            const remaining = hardStop - Date.now();
            if (remaining <= 0) throw error;
            const delay = Math.min(delaysMs[attempt], remaining);
            if (delay > 0) await sleepMs(delay);
            if (!shouldContinue()) throw error;
            if (Number.isFinite(deadline) && Date.now() >= deadline) throw error;
        }
    }
}

const STRUCTURED_LABEL = /^[A-Za-z0-9_.:\/-]{1,120}$/;

function formatStructuredReason(verdict, baseReason) {
    const label = (value) => (typeof value === "string" && STRUCTURED_LABEL.test(value) ? value : undefined);
    const details = isPlainRecord(verdict?.details) ? verdict.details : undefined;
    const ruleId = label(verdict?.rule_id) ?? label(details?.rule_id);
    const rawCode = label(verdict?.code) ?? label(details?.code);
    const code = !ruleId && rawCode && LICENSE_REFUSAL_CODES.includes(rawCode) ? undefined : rawCode;
    const primary = ruleId ?? code;
    const secondary = ruleId && code && code !== ruleId ? code : undefined;
    if (!primary) return baseReason;
    let text = baseReason;
    if (!text.includes(`[${primary}]`)) {
        text = `[${primary}] ${text}`;
    }
    if (secondary && !text.includes(secondary)) {
        text = `${text} (code: ${secondary})`;
    }
    return text;
}

// One request to ModelWarden at `proxy` (default: resolved now) with its key.
// When the proxy rejects a helper's key, the helper runs once more and the
// request is sent again once. Resolves { response, proxy }.
async function readBoundedText(res, maxBytes = MAX_HOOK_RESPONSE_BYTES) {
    if (res?.body && typeof res.body.getReader === "function") {
        const reader = res.body.getReader();
        const chunks = [];
        let size = 0;
        try {
            for (;;) {
                const { done, value } = await reader.read();
                if (done) break;
                const buf = Buffer.from(value);
                size += buf.length;
                if (size > maxBytes) {
                    try { await reader.cancel(); } catch {}
                    throw new Error("response too large");
                }
                chunks.push(buf);
            }
        } finally {
            try { reader.releaseLock(); } catch {}
        }
        return Buffer.concat(chunks).toString("utf8");
    }
    const text = await res.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) throw new Error("response too large");
    return text;
}

const FAILOVER_TRANSPORT_CODES = new Set([
    "ECONNREFUSED",
    "EHOSTUNREACH",
    "ENETUNREACH",
    "ETIMEDOUT",
    "ECONNRESET",
    "ECONNABORTED",
    "CONNECT_TIMEOUT",
    "UND_ERR_CONNECT_TIMEOUT",
    "UND_ERR_SOCKET",
]);

function isFailoverEligibleError(error) {
    if (!error || typeof error !== "object") return false;
    if (error.mwResponseReceived === true) return false;
    if (error.clientKey || error.destination) return false;
    if (error.mwConnectTimeout === true || error.code === "CONNECT_TIMEOUT") return true;
    if (error.name === "AbortError" || error.name === "TimeoutError") return false;
    const eligible = (code) => typeof code === "string" && FAILOVER_TRANSPORT_CODES.has(code);
    if (eligible(error.code) || eligible(error.cause?.code) || eligible(error.cause?.cause?.code)) return true;
    const list = Array.isArray(error.errors) ? error.errors
        : Array.isArray(error.cause?.errors) ? error.cause.errors : null;
    if (list && list.length > 0 && list.some((entry) => entry && eligible(entry.code))) return true;
    return false;
}

function hasValidModelWardenBody(bodyText) {
    if (typeof bodyText !== "string" || bodyText.trim() === "") return false;
    try {
        const parsed = JSON.parse(bodyText);
        if (!isPlainRecord(parsed)) return false;
        if (typeof parsed.decision === "string" && ["allow", "deny", "ask", "none"].includes(parsed.decision)) return true;
        if (typeof parsed.answer === "string" && ["allow", "deny", "wait", "queued"].includes(parsed.answer)) return true;
        if (typeof parsed.ok === "boolean") return true;
        return false;
    } catch {
        return false;
    }
}

function isFailoverEligibleResponse(status, bodyText) {
    if (status !== 502 && status !== 503 && status !== 504) return false;
    return !hasValidModelWardenBody(bodyText);
}

// Isolated HTTP(S) transport with empty proxyEnv (never routed through ambient
// HTTP_PROXY/HTTPS_PROXY), fast connect timeout, and a hard response-size cap.
// Falls back to globalThis.fetch only when a test harness has replaced it.
async function isolatedFetch(
    urlStr,
    options = {},
    { maxBytes = MAX_HOOK_RESPONSE_BYTES, connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS, caCert } = {},
) {
    if (globalThis.fetch !== NATIVE_FETCH) {
        const res = await globalThis.fetch(urlStr, options);
        return {
            ok: res.ok,
            status: res.status,
            text: () => readBoundedText(res, maxBytes),
            json: async () => {
                if (typeof Response !== "undefined" && res.json === Response.prototype.json) {
                    return JSON.parse(await readBoundedText(res, maxBytes));
                }
                const cl = Number(res.headers?.get?.("content-length"));
                if (Number.isFinite(cl) && cl > maxBytes) throw new Error("response too large");
                return res.json();
            },
        };
    }
    return new Promise((resolve, reject) => {
        let target;
        try {
            target = new URL(urlStr);
        } catch {
            reject(new Error("invalid proxy URL"));
            return;
        }
        const transport = target.protocol === "https:" ? https : target.protocol === "http:" ? http : null;
        if (!transport) {
            reject(new Error("proxy URL must use http or https"));
            return;
        }
        let caPem;
        if (target.protocol === "https:" && caCert) {
            try { caPem = loadCaCert(caCert); }
            catch (error) { reject(error); return; }
        }
        const signal = options.signal;
        if (signal?.aborted) {
            reject(signal.reason instanceof Error ? signal.reason : Object.assign(new Error("The operation was aborted"), { name: "AbortError" }));
            return;
        }
        const headers = { ...(options.headers || {}) };
        let payload;
        if (options.body !== undefined && options.body !== null) {
            payload = Buffer.isBuffer(options.body) ? options.body : Buffer.from(String(options.body), "utf8");
            if (!Object.keys(headers).some((k) => k.toLowerCase() === "content-length")) {
                headers["Content-Length"] = String(payload.length);
            }
        }
        let connected = false;
        let responseReceived = false;
        let addressed = isIP(target.hostname.replace(/^\[(.*)\]$/, "$1")) !== 0;
        let settled = false;
        let onAbort;
        let connectTimer;
        const cleanup = () => {
            clearTimeout(connectTimer);
            if (signal && onAbort) {
                try { signal.removeEventListener("abort", onAbort); } catch {}
            }
        };
        const fail = (error) => {
            if (settled) return;
            settled = true;
            cleanup();
            if (error && typeof error === "object") {
                try {
                    error.mwConnected = connected;
                    error.mwResponseReceived = responseReceived;
                } catch {}
            }
            reject(error);
        };
        const finish = (value) => {
            if (settled) return;
            settled = true;
            cleanup();
            resolve(value);
        };
        const agentOptions = { keepAlive: false, proxyEnv: {} };
        if (caPem) agentOptions.ca = caPem;
        const agent = new transport.Agent(agentOptions);
        const req = transport.request(target, { method: options.method || "GET", headers, agent }, (res) => {
            connected = true;
            responseReceived = true;
            clearTimeout(connectTimer);
            const chunks = [];
            let size = 0;
            res.on("data", (chunk) => {
                size += chunk.length;
                if (size > maxBytes) {
                    const err = new Error("response too large");
                    req.destroy(err);
                    fail(err);
                    return;
                }
                chunks.push(chunk);
            });
            res.on("end", () => {
                const status = res.statusCode ?? 0;
                const bodyText = Buffer.concat(chunks).toString("utf8");
                finish({
                    ok: status >= 200 && status < 300,
                    status,
                    text: async () => bodyText,
                    json: async () => JSON.parse(bodyText),
                });
            });
            res.on("error", fail);
        });
        req.on("socket", (socket) => {
            if (socket.connecting === false) {
                connected = true;
                clearTimeout(connectTimer);
                return;
            }
            const effConnectMs = Number.isFinite(connectTimeoutMs) && connectTimeoutMs > 0
                ? connectTimeoutMs : DEFAULT_CONNECT_TIMEOUT_MS;
            if (effConnectMs > 0) {
                clearTimeout(connectTimer);
                connectTimer = setTimeout(() => {
                    if (settled || connected) return;
                    const err = Object.assign(new Error(`connect timed out after ${effConnectMs} ms`), {
                        code: "CONNECT_TIMEOUT",
                    });
                    if (addressed) err.mwConnectTimeout = true;
                    if (typeof socket.destroy === "function") socket.destroy(err);
                    req.destroy(err);
                    fail(err);
                }, effConnectMs);
            }
            socket.once("lookup", (error) => {
                if (!error) addressed = true;
            });
            const markConnected = () => {
                connected = true;
                clearTimeout(connectTimer);
            };
            if (target.protocol === "https:") socket.once("secureConnect", markConnected);
            else socket.once("connect", markConnected);
        });
        if (signal) {
            onAbort = () => {
                const reason = signal.reason instanceof Error
                    ? signal.reason
                    : Object.assign(new Error("The operation was aborted"), { name: "AbortError" });
                req.destroy(reason);
                fail(reason);
            };
            signal.addEventListener("abort", onAbort, { once: true });
        }
        req.on("error", fail);
        if (payload) req.write(payload);
        req.end();
    });
}

// `init` may be a function: it is called for each send once the key is found,
// so a request says what is left of its deadline at that moment, the retry too.
async function modelWardenFetch(path, init = {}, proxy = resolveProxy(), retryOptions = {}) {
    const hookHeaders = path.startsWith("/hooks/") ? correlationHeaders(process.env) : undefined;
    const {
        softRestartRetry = false,
        deadline,
        signal,
        maxBytes = MAX_HOOK_RESPONSE_BYTES,
        sessionId,
        withAuth = true,
        rootPath = false,
        env = process.env,
    } = retryOptions || {};
    const endpoints = Array.isArray(proxy?.endpoints) && proxy.endpoints.length > 0 ? proxy.endpoints : [proxy];
    const connectTimeoutMs = proxy?.connectTimeoutMs ?? resolveConnectTimeoutMs(env);
    const cooldownMs = proxy?.failoverCooldownMs ?? resolveFailoverCooldownMs(env);

    const requiresTrustedTransport =
        path === "/hooks/tool-call"
        || path === "/hooks/tool-outcome"
        || path === "/hooks/stop";

    const abortErrorFor = (sig) => (sig?.reason instanceof Error
        ? sig.reason
        : Object.assign(new Error("The operation was aborted"), { name: "AbortError" }));
    const initSignal = typeof init === "object" && init !== null ? init.signal : undefined;
    let lastAttemptSignal = initSignal;
    const currentSignal = (override) => signal ?? override ?? initSignal ?? lastAttemptSignal;

    const sendTo = async (candidate, refresh) => {
        // R8-30 / H7-02: refuse plaintext remote HTTP responses for tool-call,
        // tool-outcome (redaction), and stop (Completion Guard) hook calls.
        if (requiresTrustedTransport && !trustedForAllow(candidate.origin)) {
            throw destinationFailure("ModelWarden endpoint refused by transport trust policy (HTTPS or loopback HTTP required).");
        }
        const preSignal = currentSignal();
        if (preSignal?.aborted) throw abortErrorFor(preSignal);
        const key = withAuth ? await keyFor(candidate, refresh) : { value: "", source: "none" };
        validateDestination(candidate, { credential: Boolean(key.value) });
        const options = typeof init === "function" ? init() : init;
        const effectiveSignal = signal ?? options?.signal;
        if (effectiveSignal) lastAttemptSignal = effectiveSignal;
        if (effectiveSignal?.aborted) throw abortErrorFor(effectiveSignal);
        const headers = { ...(hookHeaders || {}), ...(options.headers || {}) };
        if (key.value) headers.Authorization = "Bearer " + key.value;
        // R8-34: construct target URL safely via URL API rather than raw concatenation.
        const baseStr = rootPath ? candidate.origin : candidate.apiBase;
        const url = new URL(baseStr);
        if (url.username !== "" || url.password !== "" || baseStr.includes("?") || baseStr.includes("#")) {
            throw destinationFailure("invalid proxy destination");
        }
        url.pathname = `${url.pathname.replace(/\/$/, "")}${path}`;
        const response = await isolatedFetch(
            url.href,
            { ...options, headers },
            { maxBytes, connectTimeoutMs, caCert: candidate.caCert },
        );
        return { key, response, effectiveSignal };
    };

    if (endpoints.length <= 1) {
        const candidate = endpoints[0];
        let { key, response, effectiveSignal } = softRestartRetry
            ? await withSoftRestartRetry(() => sendTo(candidate, false), {
                deadline,
                env,
                shouldContinue: () => !currentSignal()?.aborted,
            })
            : await sendTo(candidate, false);
        if (withAuth && response.status === 401 && key.source === "helper") {
            const retrySignal = currentSignal(effectiveSignal);
            if (retrySignal?.aborted) throw abortErrorFor(retrySignal);
            helperCache = null;
            ({ response } = await sendTo(candidate, true));
        }
        return { response, proxy: candidate };
    }

    const healthState = readEndpointHealth(env);
    const ordered = orderEndpoints(
        requiresTrustedTransport ? endpoints.filter((ep) => trustedForAllow(ep.origin)) : endpoints,
        { sessionId, healthState, nowMs: Date.now() },
    );
    if (ordered.length === 0) {
        throw destinationFailure("no trusted ModelWarden endpoints available (HTTPS or loopback HTTP required).");
    }
    let lastError;
    let lastResult;
    for (const candidate of ordered) {
        const loopSignal = currentSignal();
        if (loopSignal?.aborted) {
            throw abortErrorFor(loopSignal);
        }
        try {
            let { key, response, effectiveSignal } = await sendTo(candidate, false);
            if (withAuth && response.status === 401 && key.source === "helper") {
                const retrySignal = currentSignal(effectiveSignal);
                if (retrySignal?.aborted) throw abortErrorFor(retrySignal);
                helperCache = null;
                ({ response } = await sendTo(candidate, true));
            }
            if (response.status === 502 || response.status === 503 || response.status === 504) {
                const bodyText = await response.text();
                const wrapped = {
                    ok: false,
                    status: response.status,
                    text: async () => bodyText,
                    json: async () => JSON.parse(bodyText),
                };
                if (isFailoverEligibleResponse(response.status, bodyText)) {
                    markEndpointUnhealthy(candidate.origin, { env, nowMs: Date.now(), cooldownMs });
                    lastResult = { response: wrapped, proxy: candidate };
                    continue;
                }
                clearEndpointUnhealthy(candidate.origin, { env, nowMs: Date.now() });
                return { response: wrapped, proxy: candidate };
            }
            if (response.status === 200) {
                clearEndpointUnhealthy(candidate.origin, { env, nowMs: Date.now() });
            }
            return { response, proxy: candidate };
        } catch (error) {
            if (isFailoverEligibleError(error)) {
                markEndpointUnhealthy(candidate.origin, { env, nowMs: Date.now(), cooldownMs });
                lastError = error;
                continue;
            }
            throw error;
        }
    }
    if (lastResult) return lastResult;
    throw lastError ?? new Error("no ModelWarden endpoints available");
}

async function fetchLicenseWarning() {
    const { response: res } = await modelWardenFetch("/license-warning", {
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (!res.ok) return null;
    const warning = (await res.json())?.warning;
    return warning && typeof warning.message === "string"
        && typeof warning.warning_id === "string" ? warning : null;
}

// One warning as a toast, at once when it is new and then at most hourly per
// conversation. It comes from the endpoint above or from a tool-call verdict.
async function showLicenseWarning(client, sessionID, warning) {
    if (!warning || typeof warning.message !== "string" || typeof warning.warning_id !== "string") return;
    const now = Date.now();
    const shown = shownWarnings.get(sessionID);
    if (shown && shown.id === warning.warning_id && now - shown.at < WARNING_REPEAT_MS) return;
    shownWarnings.set(sessionID, { id: warning.warning_id, at: now });
    if (shownWarnings.size > 256) shownWarnings.delete(shownWarnings.keys().next().value);
    const message = boundedReason(warning.message);
    if (message === "") return;
    await notify(client, message, "warning");
}

// Whether a TUI is attached. The method alone is not enough: every OpenCode 1
// SDK client carries the tui namespace, and the toast route answers true even
// with no TUI. ACP is headless, and `opencode run`/`serve`/`github` are the
// headless CLI commands; the TUI is the no-subcommand command.
function tuiAvailable(client, argv = process.argv, env = process.env) {
    if (typeof client?.tui?.showToast !== "function") return false;
    if (env.OPENCODE_CLIENT === "acp") return false;
    const args = argv.slice(2);
    const end = args.indexOf("--");
    const words = end === -1 ? args : args.slice(0, end);
    return !words.some((word) => word === "run" || word === "serve" || word === "acp" || word === "github");
}

// A toast where OpenCode offers one (OpenCode 1), else a log line: OpenCode 2
// has no toasts for plugins like this one, and shows a plugin's log lines only
// with `opencode --print-logs` (probed on 2.0.32). A failed toast falls back
// to the same line, so a notice is never lost.
async function notify(client, message, variant, log = (text) => console.warn(LOG_PREFIX, text)) {
    if (!tuiAvailable(client)) {
        log(message);
        return;
    }
    try {
        await client.tui.showToast({ body: { message, variant } });
    } catch {
        log(message);
    }
}

async function toastLicenseWarning(client, sessionID) {
    const now = Date.now();
    if (now - (warningChecks.get(sessionID) ?? 0) < WARNING_CHECK_MS) return;
    warningChecks.set(sessionID, now);
    if (warningChecks.size > 256) warningChecks.delete(warningChecks.keys().next().value);
    await showLicenseWarning(client, sessionID, await fetchLicenseWarning());
}

// Tool-call checks: OpenCode runs `tool.execute.before` for every tool, on
// every provider. Each call goes to ModelWarden (POST /v1/hooks/tool-call)
// before it runs. "none" lets it run under OpenCode's own permission rules;
// any other answer throws, so OpenCode never runs the call and the model reads
// the reason as the tool's result. A call on a ModelWarden route was already
// checked while it streamed: the proxy answers "none" without checking or
// auditing it again. A call that needs confirmation is held on the dashboard's
// Approvals page and the proxy answers once it is decided or expires.
const HOOK_CLIENT = "opencode";
// MODELWARDEN_HOLD_SECS has Claude Code's clamp and default. When SET it is
// sent as `hold_secs`, and the proxy caps the hold by it; unset sends nothing
// and keeps today's server hold. The plugin deadline is the proxy's time for a
// call (T: 240 s, JUDGE_BUDGET_MS, until the proxy says its own) plus that
// hold (the knob or the 300 s server budget), the proxy's +5 s expiry answer
// and the network grace, at most 3,590 s; unset stays at 600 s for T = 240 s.
// The proxy says T (`hook_budget_ms`) in every verdict and in /health (plan
// hook-deadline-follows-timeout-020); it is kept in memory per proxy address
// (one map for every loaded copy) and only lengthens the deadline. Each call
// declares the deadline (`client_deadline_ms`), so the proxy answers before it.
const DEFAULT_HOLD_SECS = 240;
const MIN_HOLD_SECS = 10;
const MAX_HOLD_SECS = 540;
const SERVER_HOLD_BUDGET_SECS = 300;
const JUDGE_BUDGET_MS = 240000;
const EXPIRY_GRACE_MS = 5000;
const NETWORK_GRACE_MS = 55000;
function holdSeconds(env = process.env) {
    const raw = Number.parseInt(String(env.MODELWARDEN_HOLD_SECS ?? "").trim(), 10);
    if (!Number.isFinite(raw)) return DEFAULT_HOLD_SECS;
    return Math.min(Math.max(raw, MIN_HOLD_SECS), MAX_HOLD_SECS);
}
// The proxy's longest wait for any client (contract v1.1, CLIENT_DEADLINES).
const MAX_HOOK_WAIT_MS = 3590000;
function validHookBudget(value) {
    return Number.isSafeInteger(value) && value > 0 ? value : undefined;
}
function hookBudgets() {
    return (REGISTRY.hookBudgets ??= new Map());
}
const OUTPUT_REDACTION_MAX_BYTES = 512 * 1024;
const OUTCOME_TIMEOUT_MS = 5000;
function outputRedactionPolicies() {
    return (REGISTRY.outputRedactionPolicies ??= new Map());
}
function normalizeOutputRedaction(value) {
    if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
    const mode = value.mode === "redact" || value.mode === "block" ? value.mode : undefined;
    if (!mode) return undefined;
    return {
        mode,
        // R6-2: default to fail_closed unless fail_open is explicitly configured.
        fail_policy: value.fail_policy === "fail_open" ? "fail_open" : "fail_closed",
        codex_block_on_secret_leak: value.codex_block_on_secret_leak === true,
    };
}
const DEFAULT_REDACTION_KEY = "__default__";
function canonicalRedactionKey(sessionId) {
    // R8-32: store/lookup redaction policy independent of which failover origin answered.
    if (typeof sessionId !== "string" || sessionId === "") return DEFAULT_REDACTION_KEY;
    return `session:${createHash("sha256").update(sessionId, "utf8").digest("hex").slice(0, 32)}`;
}
function sessionStateKey(origin, sessionId) {
    if (typeof sessionId !== "string" || sessionId === "") return origin;
    return `${origin}\0${createHash("sha256").update(sessionId, "utf8").digest("hex").slice(0, 32)}`;
}
function rememberOutputRedaction(_origin, value, sessionId) {
    const policies = outputRedactionPolicies();
    const parsed = normalizeOutputRedaction(value);
    const hasSession = typeof sessionId === "string" && sessionId !== "";
    const key = canonicalRedactionKey(hasSession ? sessionId : undefined);
    if (!parsed) {
        if (hasSession && policies.has(DEFAULT_REDACTION_KEY)) {
            // Explicit off/cleared for this session must shadow any default fallback.
            policies.delete(key);
            policies.set(key, null);
            if (policies.size > 64) policies.delete(policies.keys().next().value);
        } else {
            policies.delete(key);
        }
        return;
    }
    policies.delete(key);
    policies.set(key, parsed);
    if (policies.size > 64) policies.delete(policies.keys().next().value);
}
function lookupOutputRedaction(_origin, sessionId) {
    const policies = outputRedactionPolicies();
    if (typeof sessionId === "string" && sessionId !== "") {
        const key = canonicalRedactionKey(sessionId);
        if (policies.has(key)) return policies.get(key) ?? undefined;
        const root = cachedRootSession(sessionId);
        if (typeof root === "string" && root !== "" && root !== sessionId) {
            const rootKey = canonicalRedactionKey(root);
            if (policies.has(rootKey)) return policies.get(rootKey) ?? undefined;
        }
    }
    return policies.get(DEFAULT_REDACTION_KEY) ?? undefined;
}
// Keep the T a proxy said (in a verdict or /health); anything else changes nothing.
function rememberHookBudget(origin, value, sessionId) {
    const budget = validHookBudget(value);
    if (budget === undefined) return;
    const budgets = hookBudgets();
    const key = sessionStateKey(origin, sessionId);
    budgets.delete(key);
    budgets.set(key, budget);
    if (budgets.size > 64) budgets.delete(budgets.keys().next().value);
}
function lookupHookBudget(origin, sessionId) {
    const budgets = hookBudgets();
    if (typeof sessionId === "string" && sessionId !== "") {
        const key = sessionStateKey(origin, sessionId);
        if (budgets.has(key)) return budgets.get(key);
    }
    return budgets.get(origin);
}
function hookTimeoutMs(env = process.env, budgetMs = undefined) {
    const configured = env.MODELWARDEN_HOLD_SECS ? holdSeconds(env) : undefined;
    const judge = Math.max(JUDGE_BUDGET_MS, validHookBudget(budgetMs) ?? JUDGE_BUDGET_MS);
    return Math.min(MAX_HOOK_WAIT_MS,
        judge + (configured ?? SERVER_HOLD_BUDGET_SECS) * 1000 + EXPIRY_GRACE_MS + NETWORK_GRACE_MS);
}
// A verdict slower than this shows one toast: the call may be waiting for a
// decision on the Approvals page.
const WAITING_NOTICE_MS = 15000;
// Tools that act on OpenCode itself (its todo list, a question to the user):
// never checked, no request.
const HARNESS_ONLY_TOOLS = ["todowrite", "todoread", "question"];
const TRUE_VALUES = ["1", "true", "yes", "on"];
// Without a valid licence the proxy refuses a call with one of these codes.
// They always block, whatever the fail policy, and their sentence (with its
// modelwarden.ai link) reaches the model unchanged.
// The proxy's full set (crates/proxy/src/response.rs: license_refusal_code).
const LICENSE_REFUSAL_CODES = [
    "license_required",
    "update_required",
    "license_api_locked",
    "license_credential_unavailable",
];
const AUDIT_PATH = /^\/admin\/audit\?event_id=[0-9a-fA-F-]{36}$/;
const REASON_MAX = 600;

// MODELWARDEN_FAIL_OPEN set to 1, true, yes or on lets a call run when
// ModelWarden cannot check it. By default it is blocked (fail-closed).
function failOpen() {
    const value = String(process.env.MODELWARDEN_FAIL_OPEN ?? "").trim().toLowerCase();
    return TRUE_VALUES.includes(value);
}

// A single line of bounded text for a message the model reads.
function boundedReason(text) {
    const clean = String(text ?? "").replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim();
    return clean.length > REASON_MAX ? clean.slice(0, REASON_MAX - 1) + "…" : clean;
}

// A call ModelWarden could not check: blocked, unless fail-open is set.
function cannotCheck(why, client) {
    if (failOpen()) {
        notify(client, `could not check this tool call (${why}); MODELWARDEN_FAIL_OPEN is set, so it runs`, "warning")
            .catch(() => {});
        return;
    }
    throw new Error(`ModelWarden could not check this tool call (${why}), so it is blocked (fail-closed).`);
}

const HEALTH_TIMEOUT_MS = 3000;
const STOP_HTTP_TIMEOUT_MS = 10_000;
const STOP_MAX_TIMEOUT_MS = 30_000;
const STOP_FINAL_RESPONSE_MAX_BYTES = 16 * 1024;
const STOP_DEDUPE_COOLDOWN_MS = 1_500;
const stopHookActiveSessions = new Set();
const stopInFlightSessions = new Set();
const stopLastHandledAt = new Map();

function rememberStopHandled(sessionID, nowMs) {
    stopLastHandledAt.delete(sessionID);
    stopLastHandledAt.set(sessionID, nowMs);
    if (stopLastHandledAt.size > 512) {
        stopLastHandledAt.delete(stopLastHandledAt.keys().next().value);
    }
}

function resolveStopTimeoutMs(env = process.env) {
    const raw = typeof env?.MODELWARDEN_STOP_TIMEOUT_MS === "string" ? env.MODELWARDEN_STOP_TIMEOUT_MS.trim() : "";
    if (raw === "") return STOP_HTTP_TIMEOUT_MS;
    const num = Number(raw);
    if (!Number.isFinite(num) || num <= 0) return STOP_HTTP_TIMEOUT_MS;
    return Math.min(Math.max(1_000, Math.floor(num)), STOP_MAX_TIMEOUT_MS);
}

// Truncate text to at most `maxBytes` UTF-8 bytes on a Unicode codepoint
// boundary without splitting multi-byte UTF-8 sequences or surrogate pairs.
function truncateUtf8Bytes(text, maxBytes = STOP_FINAL_RESPONSE_MAX_BYTES) {
    if (typeof text !== "string" || text === "" || maxBytes <= 0) return "";
    const safe = wellFormed(text);
    if (Buffer.byteLength(safe, "utf8") <= maxBytes) return safe;
    let bytes = 0;
    let out = "";
    for (const ch of safe) {
        const chBytes = Buffer.byteLength(ch, "utf8");
        if (bytes + chBytes > maxBytes) break;
        out += ch;
        bytes += chBytes;
    }
    return out;
}

function resetStopHookGuard() {
    stopHookActiveSessions.clear();
    stopInFlightSessions.clear();
    stopLastHandledAt.clear();
}

function latestMessageTextByRole(messages, role) {
    if (!Array.isArray(messages)) return "";
    for (let i = messages.length - 1; i >= 0; i -= 1) {
        const entry = messages[i];
        if (entry?.info?.role !== role) continue;
        const text = writtenText(entry?.parts);
        if (text) return text;
    }
    return "";
}

// Strictly fail-open Stop / session.idle hook (POST /v1/hooks/stop):
// always releases cross-harness file leases on turn end and surfaces opt-in
// Completion Guard bounce challenges without ever trapping a turn on error.
async function handleSessionStop(toolContext, sessionID, options = {}) {
    try {
        if (typeof sessionID !== "string" || !/^[\x21-\x7e]+$/.test(sessionID)) {
            return { action: "allow", skipped: "invalid_session" };
        }
        // Hard anti-loop guard: never bounce twice when the caller explicitly flags re-entry.
        if (options?.stopHookActive === true || options?.stop_hook_active === true) {
            stopHookActiveSessions.delete(sessionID);
            return { action: "allow", skipped: "stop_hook_active" };
        }
        // OpenCode 2 emits both `session.idle` and `session.status` (`idle`) for the
        // same turn end. Deduplicate in-flight and short-cooldown follow-ups BEFORE
        // checking/deleting `stopHookActiveSessions` so a duplicate event never fires
        // a second `/v1/hooks/stop` call or clears the bounce anti-loop guard early.
        const nowMs = typeof options?.nowMs === "number" && Number.isFinite(options.nowMs)
            ? options.nowMs
            : Date.now();
        if (stopInFlightSessions.has(sessionID)) {
            return { action: "allow", skipped: "stop_in_flight" };
        }
        const lastHandled = stopLastHandledAt.get(sessionID);
        if (typeof lastHandled === "number" && nowMs - lastHandled < STOP_DEDUPE_COOLDOWN_MS) {
            return { action: "allow", skipped: "stop_dedupe_cooldown" };
        }
        if (stopHookActiveSessions.has(sessionID)) {
            stopHookActiveSessions.delete(sessionID);
            rememberStopHandled(sessionID, nowMs);
            return { action: "allow", skipped: "stop_hook_active" };
        }

        stopInFlightSessions.add(sessionID);
        try {
            if (await offlineFor(toolContext?.client, sessionID)) {
                return { action: "allow", skipped: "offline" };
            }
            const root = await rootSessionOf(toolContext?.client, sessionID);
            const subagent = subagentIdentity(sessionID, options?.agent);
            const rawAgentId = typeof options?.agentId === "string" && options.agentId !== ""
                ? options.agentId
                : (typeof options?.agent_id === "string" && options.agent_id !== "" ? options.agent_id : subagent?.agent_id);
            let agentId = sanitizeLabel(rawAgentId, 128);
            // LRU eviction in `sessionInfos` must never let a child subagent stop
            // omit `agent_id` and prematurely release parent file leases.
            if (root && sessionID && root !== sessionID && !agentId) {
                agentId = sanitizeLabel(sessionID, 128);
            }

            let finalResponse = typeof options?.finalResponse === "string" ? options.finalResponse : "";
            let userPrompt = typeof options?.userPrompt === "string" ? options.userPrompt : "";
            if ((!finalResponse || !userPrompt) && !contextOptedOut() && typeof toolContext?.client?.session?.messages === "function") {
                try {
                    const timeoutMs = Math.min(2_000, resolveStopTimeoutMs(process.env));
                    const list = await byDeadline(
                        toolContext.client.session.messages({ path: { id: sessionID }, query: { limit: 12 } }),
                        Date.now() + timeoutMs,
                    );
                    const rows = Array.isArray(list?.data) ? list.data : (Array.isArray(list) ? list : []);
                    if (!finalResponse) finalResponse = latestMessageTextByRole(rows, "assistant");
                    if (!userPrompt) userPrompt = latestMessageTextByRole(rows, "user");
                } catch {
                    // Message lookup is optional and never fails the Stop hook.
                }
            }

            const extraHeaders = correlationHeaders(process.env);
            const terminalKey = firstNonEmpty(options?.terminalKey, options?.terminal_key, extraHeaders["X-ModelWarden-Terminal-Id"]);
            const payload = {
                client: HOOK_CLIENT,
                session_id: root,
                final_response: truncateUtf8Bytes(finalResponse, STOP_FINAL_RESPONSE_MAX_BYTES),
            };
            if (userPrompt) payload.user_prompt = truncateUtf8Bytes(userPrompt, STOP_FINAL_RESPONSE_MAX_BYTES);
            if (agentId) payload.agent_id = agentId;
            if (terminalKey) payload.terminal_key = terminalKey;

            const stopTimeoutMs = resolveStopTimeoutMs(process.env);
            const proxy = resolveProxy();
            const { response: res, proxy: usedProxy } = await modelWardenFetch(
                "/hooks/stop",
                {
                    method: "POST",
                    headers: { "Content-Type": "application/json", ...extraHeaders },
                    body: JSON.stringify(payload),
                    signal: AbortSignal.timeout(stopTimeoutMs),
                },
                proxy,
                { sessionId: root, maxBytes: MAX_HOOK_RESPONSE_BYTES },
            );
            if (res.status !== 200) return { action: "allow", status: res.status };
            if (!trustedForAllow(usedProxy?.origin ?? proxy.origin)) return { action: "allow", error: "untrusted_transport" };
            let answer;
            try { answer = await res.json(); } catch { return { action: "allow", error: "invalid_json" }; }
            if (answer?.action === "bounce" && typeof answer?.challenge === "string" && answer.challenge.trim() !== "") {
                const challenge = answer.challenge.trim();
                if (stopHookActiveSessions.size >= 512) {
                    stopHookActiveSessions.delete(stopHookActiveSessions.values().next().value);
                }
                stopHookActiveSessions.add(sessionID);
                await notify(toolContext?.client, `ModelWarden Completion Guard: ${challenge}`, "warning").catch(() => {});
                if (typeof toolContext?.client?.session?.promptAsync === "function") {
                    try {
                        await toolContext.client.session.promptAsync({
                            path: { id: sessionID },
                            body: { parts: [{ type: "text", text: challenge }] },
                        });
                    } catch {
                        // Notification already surfaced cleanly; never fail the turn.
                    }
                }
                return { action: "bounce", challenge };
            }
            return { action: typeof answer?.action === "string" ? answer.action : "allow" };
        } finally {
            stopInFlightSessions.delete(sessionID);
            const handledAt = typeof options?.nowMs === "number" && Number.isFinite(options.nowMs)
                ? options.nowMs
                : Date.now();
            rememberStopHandled(sessionID, handledAt);
        }
    } catch {
        return { action: "allow", error: true };
    }
}

// Claude Code's SessionStart health check: once per new conversation, say so
// when ModelWarden is unreachable, since every tool call will then be blocked
// (or, with fail-open, run unchecked). A reachable proxy says nothing.
async function warnIfUnreachable(client, sessionID) {
    // One set for every loaded copy (S6f's registry), so two copies warn once.
    const checked = (REGISTRY.healthChecked ??= new Set());
    if (checked.has(sessionID)) return;
    checked.add(sessionID);
    if (checked.size > 256) checked.delete(checked.values().next().value);
    const proxy = resolveProxy();
    const origin = proxy.origin;
    let detail;
    try {
        const { response: res, proxy: usedProxy } = await modelWardenFetch(
            "/health",
            { signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS) },
            proxy,
            { rootPath: true, withAuth: false, sessionId: sessionID, maxBytes: MAX_HOOK_RESPONSE_BYTES },
        );
        if (res.status === 200) {
            // The proxy's time for a call, for this session's first check; an
            // unreadable answer keeps the built-in deadline.
            try { rememberHookBudget(usedProxy.origin, (await res.json())?.hook_budget_ms); } catch {}
            return;
        }
        detail = `HTTP ${res.status}`;
    } catch (error) {
        // fetch itself says only "fetch failed"; its cause says why (connect ECONNREFUSED …).
        detail = error?.name === "TimeoutError"
            ? `no answer within ${HEALTH_TIMEOUT_MS / 1000} s`
            : boundedReason(error?.cause?.message ?? error?.message ?? error);
    }
    const consequence = failOpen()
        ? "tool calls will run without ModelWarden checks until it is back (MODELWARDEN_FAIL_OPEN is set)"
        : "every tool call will be blocked until it is back (fail-closed)";
    await notify(client, `ModelWarden is not reachable at ${displayOrigin(origin)} (${detail}); ${consequence}.`, "warning");
}

// The verdict's audit event on the dashboard of the proxy that answered, when
// it names one.
function auditLink(details, origin) {
    const path = details?.audit_url;
    return typeof path === "string" && AUDIT_PATH.test(path) ? displayOrigin(origin) + path : null;
}

// The client key goes only in the Authorization header: never logged, never
// part of a message.
async function postToolCall(payload, proxy, timeoutMs = hookTimeoutMs()) {
    const deadline = Date.now() + timeoutMs;
    const signal = AbortSignal.timeout(timeoutMs);
    const { response: res, proxy: usedProxy } = await modelWardenFetch("/hooks/tool-call", () => {
        // What is left of the plugin's deadline, counted after the key lookup,
        // on every send.
        payload.client_deadline_ms = Math.max(1, Math.floor(deadline - Date.now()));
        return { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload), signal };
    }, proxy, { softRestartRetry: true, deadline, signal, sessionId: payload?.session_id, maxBytes: MAX_HOOK_RESPONSE_BYTES });
    return { status: res.status, body: await res.text(), proxy: usedProxy };
}

// Session modes (OpenCode 1 here; OpenCode 2 in registerV2SessionModes): `/modelwarden-audit [30m|2h|8h|24h]`,
// `/modelwarden-heuristics-only [30m|2h|8h|24h]` and `/modelwarden-on`, as
// Claude Code's `/modelwarden-cc:audit`, `:heuristics-only` and `:on`. The
// command hook reports the switch to ModelWarden and then always throws, so the
// command never reaches the model; OpenCode shows that as an error, and a toast
// says what happened. OpenCode runs the hook for any caller of its command API,
// not only for a command the user typed, so ModelWarden's session-mode rules
// block a tool call that would run one. `/modelwarden-offline [time]` asks the
// proxy for a signed Offline grant, which offlineFor checks on every call.
const SESSION_MODE_COMMANDS = new Map([
    ["modelwarden-audit", { mode: "audit", description: "ModelWarden Audit mode for this session: "
        + "verdicts are recorded, nothing is blocked (default 2h; for example 30m, 8h, 7d, forever)" }],
    ["modelwarden-heuristics-only", { mode: "heuristics_only", description: "ModelWarden Heuristics only for this "
        + "session: hard rules still block, the judge is off (default 2h; for example 30m, 8h, 7d, forever)" }],
    ["modelwarden-offline", { mode: "offline", description: "ModelWarden Offline for this session: ModelWarden is "
        + "skipped entirely, as if it were not installed (default 2h; for example 30m, 8h, 7d, forever)" }],
    ["modelwarden-on", { mode: "on", description: "End this session's ModelWarden mode (Audit, Heuristics only or "
        + "Offline): ModelWarden checks every tool call fully again" }],
]);
const SESSION_JUDGE_COMMAND = "modelwarden-append-extra-judge-instructions";
const SESSION_JUDGE_DESCRIPTION = "Set, append, view, or clear per-session terminal judge instructions "
    + "(usage: [instructions | + more instructions | add more instructions | show | clear])";
const SESSION_JUDGE_TEMPLATE = "This command is handled by ModelWarden's plugin, which updates or displays this "
    + "session's judge instructions and stops the command before it reaches you. If you can read this, the plugin did "
    + "not run and nothing was changed; tell the user that ModelWarden's session judge instructions could not be updated.";
const SESSION_JUDGE_USAGE = "ModelWarden: usage: /modelwarden-append-extra-judge-instructions "
    + "[instructions | + more instructions | add more instructions | show | clear]. Nothing changed.";
const SESSION_MODE_TEMPLATE = "This command is handled by ModelWarden's plugin, which switches the session "
    + "and stops the command before it reaches you. If you can read this, the plugin did not run and nothing "
    + "was changed; tell the user that ModelWarden's session mode could not be switched.";
const SESSION_MODE_TIMEOUT_MS = 5000;
const MODE_DEFAULT_SECS = 7200;
const MODE_MIN_SECS = 60;
const MODE_MAX_SECS = 31_536_000_000;
const MODE_UNIT_SECS = { m: 60, h: 3600, d: 86400, w: 604800, y: 31536000 };

// A duration such as `30m`, `8h`, `7d`, `1y` or `forever`; none means 2 hours. Returns
// `{ secs }` or `{ error }` (shared session-mode grammar).
function parseModeDuration(text) {
    const raw = typeof text === "string" ? text.trim() : "";
    if (raw === "") return { secs: MODE_DEFAULT_SECS };
    if (/^(forever|indefinite|indefinitely|permanent|unlimited)$/i.test(raw)) {
        return { secs: MODE_MAX_SECS };
    }
    const match = /^(\d+)\s*(m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|wk|wks|week|weeks|y|yr|yrs|year|years)$/i.exec(raw);
    if (!match) return { error: `"${raw.slice(0, 40)}" is not a duration; use for example 30m, 8h, 7d or forever` };
    const secs = Number(match[1]) * MODE_UNIT_SECS[match[2][0].toLowerCase()];
    if (!Number.isSafeInteger(secs) || secs > MODE_MAX_SECS) {
        return { error: "duration is too large; use up to 1000y or forever" };
    }
    if (secs < MODE_MIN_SECS) return { error: "a mode must last at least 1 minute" };
    return { secs };
}

// What the switch did, as `{ ok, message }`; never throws. The mode is set on
// the root conversation, where calls from its subagents are enforced; a failed
// lookup keeps this session (GW-10).
async function switchSessionMode(client, sessionID, mode, args) {
    if (typeof sessionID !== "string" || sessionID === "") {
        return { ok: false, message: "ModelWarden: OpenCode sent no session id, so the mode was not changed." };
    }
    const cachedInfo = sessionInfos.get(sessionID);
    if (typeof cachedInfo?.parentID === "string" && cachedInfo.parentID !== "") {
        return { ok: false, message: "ModelWarden: subagent sessions cannot change the session mode; run this command in the root session." };
    }
    const hasSessionApi = typeof client?.session?.get === "function";
    const info = cachedInfo
        ?? (hasSessionApi
            ? await byDeadline(sessionInfoOf(client, sessionID), Date.now() + ROOT_LOOKUP_MS)
            : null);
    if (typeof info?.parentID === "string" && info.parentID !== "") {
        return { ok: false, message: "ModelWarden: subagent sessions cannot change the session mode; run this command in the root session." };
    }
    if (hasSessionApi && !info) {
        return { ok: false, message: "ModelWarden: could not verify whether this session is a subagent, so the mode was not changed." };
    }
    const root = await rootSessionOf(client, sessionID);
    if (root !== sessionID) {
        return { ok: false, message: "ModelWarden: subagent sessions cannot change the session mode; run this command in the root session." };
    }
    const body = { client: HOOK_CLIENT, session_id: root, mode, origin: "opencode_command" };
    // This plugin checks Offline grants; the proxy grants Offline only to a
    // plugin that says so.
    if (mode === "offline") body.plugin_offline = 1;
    if (mode !== "on") {
        const duration = parseModeDuration(args);
        if (duration.error) return { ok: false, message: `ModelWarden: ${duration.error}. Nothing changed.` };
        body.duration_secs = duration.secs;
    }
    const proxy = resolveProxy();
    let res;
    let answer;
    try {
        ({ response: res } = await modelWardenFetch("/hooks/session-mode", {
            method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
            signal: AbortSignal.timeout(SESSION_MODE_TIMEOUT_MS),
        }, proxy, { sessionId: root }));
        answer = await res.json().catch(() => undefined);
    } catch (error) {
        if (error?.clientKey || error?.destination) return { ok: false, message: `ModelWarden: ${error.message}, so the mode was not changed.` };
        return { ok: false, message: `ModelWarden at ${displayOrigin(proxy.origin)} could not be reached (${error?.message}), `
            + "so the mode was not changed." };
    }
    if (res.status === 200 && answer?.ok === true) {
        return { ok: true, message: typeof answer.message === "string" && answer.message
            ? answer.message : "ModelWarden: done." };
    }
    if (res.status === 401) {
        return { ok: false, message: "ModelWarden rejected the client key (HTTP 401), so the mode was not changed; "
            + `check ${KEY_SETTINGS}.` };
    }
    const why = typeof answer?.error === "string" && answer.error ? answer.error : `HTTP ${res.status}`;
    return { ok: false, message: `ModelWarden did not change the mode: ${why}.` };
}

// Parse arguments to `/modelwarden-append-extra-judge-instructions`.
function parseJudgeDirective(text) {
    const trimmed = typeof text === "string" ? text.trim() : "";
    if (trimmed === "" || /^show$/i.test(trimmed)) return { action: "get" };
    if (/^(clear|off|reset|none)$/i.test(trimmed)) return { action: "clear" };
    if (/^(?:\+|add)$/i.test(trimmed)) return { error: SESSION_JUDGE_USAGE };
    const addMatch = /^(?:\+|add)\s+([\s\S]+)$/i.exec(trimmed);
    if (addMatch) {
        const instructions = addMatch[1].trim();
        if (instructions === "") return { error: SESSION_JUDGE_USAGE };
        return { action: "add", instructions };
    }
    return { action: "set", instructions: trimmed };
}

// Update or display this session's terminal judge instructions; never throws.
async function updateJudgeInstructions(client, sessionID, args) {
    if (typeof sessionID !== "string" || sessionID === "") {
        return { ok: false, message: "ModelWarden: OpenCode sent no session id, so judge instructions were not changed." };
    }
    const directive = parseJudgeDirective(args);
    if (directive.error) return { ok: false, message: directive.error };
    const root = await rootSessionOf(client, sessionID);
    const info = sessionInfos.get(sessionID)
        ?? (typeof client?.session?.get === "function"
            ? await byDeadline(sessionInfoOf(client, sessionID), Date.now() + ROOT_LOOKUP_MS)
            : null);
    if (root !== sessionID || (typeof info?.parentID === "string" && info.parentID !== "")) {
        return { ok: false, message: "ModelWarden: subagent sessions cannot change judge instructions; run this command in the root session." };
    }
    const body = {
        client: HOOK_CLIENT,
        session_id: root,
        action: directive.action,
        ...(directive.instructions !== undefined ? { instructions: directive.instructions } : {}),
        origin: "opencode_command",
    };
    const proxy = resolveProxy();
    let res;
    let answer;
    try {
        ({ response: res } = await modelWardenFetch("/hooks/session-judge-instructions", {
            method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
            signal: AbortSignal.timeout(SESSION_MODE_TIMEOUT_MS),
        }, proxy, { sessionId: root }));
        answer = await res.json().catch(() => undefined);
    } catch (error) {
        if (error?.clientKey || error?.destination) {
            return { ok: false, message: `ModelWarden: ${error.message}, so judge instructions were not changed.` };
        }
        return { ok: false, message: `ModelWarden at ${displayOrigin(proxy.origin)} could not be reached `
            + `(${error?.message}), so judge instructions were not changed.` };
    }
    if (res.status === 200 && answer?.ok === true) {
        return { ok: true, message: typeof answer.message === "string" && answer.message
            ? answer.message : "ModelWarden: done." };
    }
    if (res.status === 401) {
        return { ok: false, message: "ModelWarden rejected the client key (HTTP 401), so judge instructions were "
            + `not changed; check ${KEY_SETTINGS}.` };
    }
    const why = typeof answer?.error === "string" && answer.error ? answer.error : `HTTP ${res.status}`;
    return { ok: false, message: `ModelWarden did not update judge instructions: ${why}.` };
}

async function stopJudgeCommand(client, input) {
    let result = { ok: false, message: "ModelWarden: the judge instructions update failed, so nothing changed." };
    try { result = await updateJudgeInstructions(client, input?.sessionID, input?.arguments); } catch {}
    notify(client, result.message, result.ok ? "success" : "error").catch(() => {});
    throw new Error(result.message);
}

// This plugin's own commands: report the switch, toast the answer and always
// throw, so no path lets the command reach the model.
async function stopModeCommand(client, input, mode) {
    let result = { ok: false, message: "ModelWarden: the mode switch failed, so nothing changed." };
    try { result = await switchSessionMode(client, input?.sessionID, mode, input?.arguments); } catch {}
    notify(client, result.message, result.ok ? "success" : "error").catch(() => {});
    throw new Error(result.message);
}

// `/modelwarden-status` and `/modelwarden-refresh`, so OpenCode has the same
// commands as the other plugins. OpenCode answers
// them itself, as the session modes above: the answer is a toast (OpenCode 1)
// and the command's error text, and nothing reaches the model.
const PLUGIN_COMMANDS = new Map([
    ["modelwarden-status", { description: "ModelWarden status: plugin version, proxy, client key, "
        + "what happens when ModelWarden cannot be reached, and routes" }],
    ["modelwarden-refresh", { description: "Fetch ModelWarden's routes now instead of waiting for the "
        + "hourly refresh; the model picker shows them after a restart" }],
]);
const PLUGIN_COMMAND_TEMPLATE = "This command is answered by ModelWarden's plugin before it reaches you. If you "
    + "can read this, the plugin did not run; tell the user that ModelWarden's plugin is not loaded.";
// Where the client key comes from, by keyFor's source; never the key.
const KEY_SOURCES = {
    provider: "found (your modelwarden provider entry)",
    env: "found (MODELWARDEN_API_KEY)",
    helper: "found (MODELWARDEN_CLIENT_KEY_HELPER)",
    discovery: "found (the proxy's discovery file)",
    none: "not needed",
};

// The saved route list and when it was fetched, whatever its age.
async function savedCatalog() {
    try {
        const raw = await readFile(join(getCacheDir(), CACHE_FILE), "utf8");
        const saved = JSON.parse(raw);
        if (saved?.models && saved.version === CACHE_SCHEMA_VERSION) {
            return { count: Object.keys(saved.models).length, fetchedAt: new Date(saved.fetchedAt) };
        }
    } catch {}
    return null;
}

function clockTime(date) {
    return Number.isNaN(date?.getTime?.()) ? "at an unknown time"
        : date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

// The status lines, one `name: value` each, as the Plugins page lists them.
async function statusLines() {
    const proxy = resolveProxy();
    let activeOrigin = proxy.origin;
    let reach = "does not answer";
    try {
        const { response: res, proxy: usedProxy } = await modelWardenFetch(
            "/health",
            { signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS) },
            proxy,
            { rootPath: true, withAuth: false, maxBytes: MAX_HOOK_RESPONSE_BYTES },
        );
        if (usedProxy?.origin) activeOrigin = usedProxy.origin;
        reach = res.status === 200 ? "answers" : `answers with HTTP ${res.status}`;
    } catch (error) {
        if (error?.destination) reach = "refused (unproven destination)";
    }
    let key;
    try { key = KEY_SOURCES[(await keyFor(proxy)).source] ?? "found"; }
    catch (error) { key = `missing: ${boundedReason(error.message)}`; }
    const saved = await savedCatalog();
    return [
        "ModelWarden status",
        `plugin: ${PLUGIN_VERSION}`,
        `proxy: ${reach} (${displayOrigin(activeOrigin)})`,
        `client key: ${key}`,
        `if unreachable: ${failOpen() ? "allow (MODELWARDEN_FAIL_OPEN is set)" : "block"}`,
        `routes: ${saved ? `${saved.count}, refreshed ${clockTime(saved.fetchedAt)}` : "none saved yet"}`,
        "tool-call checks: on, for every provider",
    ];
}

async function refreshLines() {
    let models = null;
    try { models = await fetchModels(); } catch {}
    if (!models) return ["ModelWarden refresh failed: the proxy did not return its routes, so the saved list is kept."];
    await writeCache(models);
    return [`ModelWarden refreshed ${Object.keys(models).length} routes; restart OpenCode to see them in the picker.`];
}

// The answer to one of these commands: shown, then thrown so the command stops.
async function answerPluginCommand(client, name) {
    let lines;
    try { lines = name === "modelwarden-status" ? await statusLines() : await refreshLines(); }
    catch (error) { lines = [`ModelWarden: ${boundedReason(error?.message ?? "the command failed")}`]; }
    const text = lines.join("\n");
    notify(client, text, "info").catch(() => {});
    throw new Error(text);
}

// Judge context: the conversation's recent user and assistant text goes with
// each check, so the Judge weighs a call against what the user asked for.
// Only words the user typed count as the user's: text OpenCode or a plugin
// injects (synthetic or ignored parts), a /command's template (which may come
// from the repository) and a subagent's task (written by the parent agent) are
// sent labelled as not the user's words. The agent's earlier tool calls go as
// `[tool call NAME: …]` records, each followed by `[tool result NAME: ok|error]`
// once OpenCode has run it; only this plugin writes records (see
// escapeRecords). Besides the newest messages, the user's first words and up
// to 3 earlier requests go along (see conversation). Context is optional: any
// failure or a slow OpenCode sends none, and never delays a check by more
// than 2 s.
// The proxy's judge budget decides what the Judge reads:
// since 1.1.5 the plugin keeps no message count, per-message
// cut or total of its own (owner 2026-11-24, plan
// hook-deadline-follows-timeout-020). Every message and tool-call record goes
// whole, newest first, as far back as the read window, and the request stays
// under HOOK_BODY_MAX_BYTES (see fitContextToBody), the oldest going first and
// the user's newest words last.
// MODELWARDEN_SEND_CONTEXT set to 0, false, no or off sends none.
// The proxy refuses a body over 10 MiB; only the context shrinks to fit.
const HOOK_BODY_MAX_BYTES = 8 * 1024 * 1024;
const CUT_TO_FIT_NOTE = "\n[cut to fit the hook request limit]";
// The read window, an I/O bound and not a judge number: the newest messages
// are rendered until they hold this many bytes (the transcript tail the Claude
// Code and Codex plugins read). OpenCode hands out the newest N messages, so
// they are fetched CONTEXT_FETCH_MESSAGES at first and four times as many each
// time the window is not yet full, at most CONTEXT_FETCH_MAX, all within
// CONTEXT_TIMEOUT_MS. A single text longer than the window is cut to it, with
// READ_WINDOW_CUT_NOTE, so the Judge never reads it as whole.
const CONTEXT_READ_BYTES = 4 * 1024 * 1024;
const CONTEXT_FETCH_MESSAGES = 256;
const CONTEXT_FETCH_MAX = 16384;
const READ_WINDOW_CUT_NOTE = "\n[cut at the plugin's 4 MiB read window]";
// Escaped texts kept by their source text (escapeRecords is pure): each check
// renders the same earlier messages again, so only new ones are escaped. At
// most this many characters of source and escaped text, least recently used
// going first.
const ESCAPE_CACHE_CHARS = 4 * CONTEXT_READ_BYTES;
// The user's requests from before the newest messages that are kept (as the
// Claude Code plugin keeps them), found among this many older messages.
const CONTEXT_EARLIER_USER_MESSAGES = 3;
const CONTEXT_EARLIER_SCAN = 24;
const CONTEXT_TIMEOUT_MS = 2000;
// A conversation's root session: the parent chain is walked at most this many
// hops and this long in total. The model-request header path never waits; the
// hook and session-mode paths use the child on any failure (GW-10).
const ROOT_LOOKUP_MAX_DEPTH = 8;
const ROOT_LOOKUP_MS = 1000;
const COMMAND_TEMPLATE_LABEL = "[command template, not the user's words] ";
const SUBAGENT_TASK_LABEL = "[subagent task, written by the parent agent] ";
const SUBAGENT_LABEL = "[subagent] ";
// Sent with every context: this plugin rendered the records and escaped any
// imitation, so the proxy keeps them (it escapes record-looking text in every
// other context).
const RECORDS_MARK = "escaped-v2";
// The declaration that this context carries the user's LATEST requests, not
// only the first words of the conversation. The proxy marks the newest user
// request only for a context that says so; a context that may have dropped
// the newest request gets no marker, rather than one pointing at an old
// request (judge event 142f405c, 2026-10-21).
const LATEST_REQUESTS_MARK = "1";
// The conversation's FIRST user words (the standing task). Labelled, so the
// judge can never take it for the user's newest request: it is the oldest
// thing in the conversation, not the newest.
const FIRST_WORDS_LABEL = "[first user words of this conversation, not the newest request] ";
const RECORD_NAME = /^[A-Za-z0-9_.:-]{1,120}$/;
// Per conversation: its first user words (the standing task), the user's
// latest requests seen so far (so a task message outlives a long run of steps
// and the bounded scan window), its parent conversation, and the expansions of
// the /commands run in it (SHA-256 of the expansion text → the command line the
// user typed).
const firstUserWords = new Map();
const latestUserRequests = new Map();
// Per conversation: { parentID, agent }, fetched once. The parent marks a
// subagent conversation; the agent names it for the display-only payload.
const sessionInfos = new Map();
// One in-flight session.get per conversation, shared by the root walk, the
// Offline check, the subagent fields and the context.
const sessionInfoLookups = new Map();
// A conversation's proved root session (its own id for a main conversation).
// Absent until a walk completes; failures are never cached.
const sessionRoots = new Map();
// Root walks already running in the background from the model-request path.
const rootLookups = new Map();
const commandExpansions = new Map();

function contextOptedOut() {
    const value = String(process.env.MODELWARDEN_SEND_CONTEXT ?? "").trim().toLowerCase();
    return FALSE_VALUES.includes(value);
}

const LIVE_PROMPT_HTTP_TIMEOUT_MS = 1_500;
const LIVE_PROMPT_MAX_BYTES = 16 * 1024;

function shouldSendLivePrompt(env = process.env) {
    if (contextOptedOut()) return false;
    if (/^(1|true|yes|on)$/i.test(String(env?.MODELWARDEN_NO_CONTEXT ?? "").trim())) return false;
    const flag = String(env?.MODELWARDEN_LIVE_PROMPT ?? "").trim();
    if (/^(0|false|no|off)$/i.test(flag)) return false;
    if (/^(1|true|yes|on)$/i.test(flag)) return true;
    try {
        const file = discoveryFilePath(env);
        if (!file) return false;
        const doc = JSON.parse(readOwnedFile(file));
        return doc?.version === 1 && doc?.live_prompt_ping === true;
    } catch {
        return false;
    }
}

async function reportLivePromptBestEffort(toolContext, sessionID, text) {
    try {
        if (typeof sessionID !== "string" || !sessionID.trim()) return;
        const trimmed = typeof text === "string" ? text.trim() : "";
        if (!trimmed || !shouldSendLivePrompt(process.env)) return;
        if (await offlineFor(toolContext?.client, sessionID)) return;
        const root = await rootSessionOf(toolContext?.client, sessionID);
        if (root && root !== sessionID) return;
        const extraHeaders = correlationHeaders(process.env);
        const body = {
            client: HOOK_CLIENT,
            session_id: root || sessionID,
            prompt: truncateUtf8Bytes(trimmed, LIVE_PROMPT_MAX_BYTES),
        };
        if (toolContext?.directory) body.cwd = toolContext.directory;
        const proxy = resolveProxy();
        await modelWardenFetch(
            "/hooks/live-prompt",
            {
                method: "POST",
                headers: { "Content-Type": "application/json", ...extraHeaders },
                body: JSON.stringify(body),
                signal: AbortSignal.timeout(LIVE_PROMPT_HTTP_TIMEOUT_MS),
            },
            proxy,
            { sessionId: root || sessionID, maxBytes: MAX_HOOK_RESPONSE_BYTES },
        );
    } catch {
        // Strictly non-blocking and fail-open.
    }
}

function remember(map, key, value) {
    map.delete(key);
    map.set(key, value);
    if (map.size > 256) map.delete(map.keys().next().value);
}

// Lone UTF-16 surrogates (a stored text can hold one) become U+FFFD: the
// proxy refuses a body that is not well-formed, which would block the call.
function wellFormed(text) {
    return text.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, "\uFFFD");
}

// `[tool call …]` and `[tool result …]` records are written by this plugin
// only: the Judge treats them as evidence of earlier calls. The same prefix in
// any other text (the user's or the agent's words, a template, tool arguments)
// becomes `[text, not a record: tool call …`, so no message can imitate one.
// Matching runs on the text's skeleton, as the proxy's guard does:
// compatibility forms decomposed, accents and invisible characters dropped,
// lowercased, and look-alike letters, dashes and brackets mapped. A backslash
// escape (`\[tool call`) is marked the same way. Kept identical to the Claude
// Code plugin's escapeRecords.
const RECORD_PREFIX = /\\?\[[\s*_`~]*tool[\s_\-.:]*(call|result)/g;
const INVISIBLE = /^[\p{M}\p{Cf}\u115F\u1160\u2800\u3164\uFFA0]$/u;
const CONFUSABLES = new Map(
    Object.entries({
        a: "аɑα",
        c: "сϲᴄ",
        e: "еҽ℮",
        l: "ӏǀ1|",
        o: "оοօᴏ0",
        r: "гᴦ",
        s: "ѕꜱ",
        t: "тτ",
        u: "υսᴜ",
        "-": "‐‑‒–—―−﹘﹣",
        "[": "【〔〚⟦❲⁅⦋",
    }).flatMap(([plain, alikes]) => [...alikes].map((alike) => [alike, plain])),
);

// The skeleton of `text`, with each skeleton code unit's original span.
function recordSkeleton(text) {
    let skeleton = "";
    const origins = [];
    let offset = 0;
    for (const original of text) {
        const start = offset;
        offset += original.length;
        for (const decomposed of original.normalize("NFKD")) {
            if (INVISIBLE.test(decomposed)) continue;
            for (const lower of decomposed.toLowerCase()) {
                const mapped = CONFUSABLES.get(lower) ?? lower;
                skeleton += mapped;
                for (let unit = 0; unit < mapped.length; unit += 1) origins.push([start, offset]);
            }
        }
    }
    return { skeleton, origins };
}

// Record prefixes marked as text; idempotent (a marked prefix no longer
// matches).
function escapeRecords(text) {
    const source = String(text);
    // Pure printable ASCII + tab/CR/LF without `[` or `\` maps identically in
    // recordSkeleton and can never start a `[tool call`/`[tool result` marker.
    if (/^[\x20-\x5a\x5d-\x7e\r\n\t]*$/.test(source)) return source;
    const { skeleton, origins } = recordSkeleton(source);
    let escaped = "";
    let copied = 0;
    for (const found of skeleton.matchAll(RECORD_PREFIX)) {
        const start = origins[found.index][0];
        const end = origins[found.index + found[0].length - 1][1];
        if (start < copied) continue;
        escaped += `${source.slice(copied, start)}[text, not a record: tool ${found[1]}`;
        copied = end;
    }
    return escaped + source.slice(copied);
}

// Text to send: escaped and whole (1.1.5). Only a text longer than the read
// window is cut first, to CONTEXT_READ_BYTES UTF-16 units, and says so on its
// own line (so the Judge never reads a cut text as whole), so the
// escaping never walks more than the window. Escaping only adds text before a
// match, so the cut can never leave an unescaped record behind.
const escapeCache = new Map();
let escapeCacheChars = 0;
function escapedText(text) {
    const cached = escapeCache.get(text);
    if (cached !== undefined) {
        escapeCache.delete(text);
        escapeCache.set(text, cached);
        return cached;
    }
    const cut = text.length > CONTEXT_READ_BYTES;
    const escaped = wellFormed(escapeRecords(cut ? text.slice(0, CONTEXT_READ_BYTES) : text))
        + (cut ? READ_WINDOW_CUT_NOTE : "");
    escapeCache.set(text, escaped);
    escapeCacheChars += text.length + escaped.length;
    for (const [source, done] of escapeCache) {
        if (escapeCacheChars <= ESCAPE_CACHE_CHARS || escapeCache.size === 1) break;
        escapeCache.delete(source);
        escapeCacheChars -= source.length + done.length;
    }
    return escaped;
}

// A tool call's arguments as JSON, shortest values first: a path or a flag
// stays visible when a long value (a file's new content) is cut to fit the
// hook request limit.
function recordInput(input) {
    if (input === null || typeof input !== "object" || Array.isArray(input)) return JSON.stringify(input ?? {}) ?? "{}";
    const entries = Object.entries(input).map(([key, value]) => [JSON.stringify(key), JSON.stringify(value) ?? "null"]);
    entries.sort((a, b) => a[1].length - b[1].length);
    return `{${entries.map(([key, value]) => `${key}:${value}`).join(",")}}`;
}

// The record of one tool call, once OpenCode has started it, and its result
// once OpenCode has finished it (OpenCode sets the status, never the model).
// The tool's own name is kept: an `edit` record is never shown as a `write`.
function toolRecord(part) {
    const status = part?.state?.status;
    if (status !== "running" && status !== "completed" && status !== "error") return undefined;
    const name = typeof part.tool === "string" && RECORD_NAME.test(part.tool) ? part.tool : "tool";
    const call = `[tool call ${name}: ${escapedText(recordInput(part.state.input))}]`;
    return status === "running" ? call : `${call}\n[tool result ${name}: ${status === "completed" ? "ok" : "error"}]`;
}

// The user's answers to the agent's `question` tool. OpenCode stores them on
// the tool result, not as a user message: OpenCode 1 completes the part with
// `output` and `metadata.answers`, and OpenCode 2's completed tool state
// carries `structured`/`result` and the rendered text in `content` (the
// question tool's `metadata`/`toModelOutput` in the installed OpenCode
// source). The answer is the user's own words, so it goes to the Judge as a
// user message, after the assistant message that asked, as the Claude Code
// plugin does with AskUserQuestion (common.mjs:869-899, 1014-1019).
const QUESTION_TOOL = "question";
const ANSWER_LABEL = "[answer to the agent's question] ";

// The structured answers in whichever shape the host stored them: an array of
// answers, or an object with an `answers` array (v1 metadata, v2
// structured/result). Undefined when the state holds none.
function questionAnswerList(state) {
    const candidates = [state?.metadata?.answers, state?.structured?.answers,
        state?.result?.answers, state?.structured, state?.result];
    for (const candidate of candidates) {
        if (Array.isArray(candidate)) return candidate;
        if (Array.isArray(candidate?.answers)) return candidate.answers;
    }
    return undefined;
}

function questionToolAnswers(part) {
    if (part?.type !== "tool" || part.tool !== QUESTION_TOOL) return [];
    const state = part.state;
    if (state?.status !== "completed") return [];
    const questions = Array.isArray(state?.input?.questions) ? state.input.questions : [];
    const answers = questionAnswerList(state) ?? [];
    const parts = [];
    for (let index = 0; index < questions.length; index += 1) {
        const answer = answers[index];
        const text = Array.isArray(answer)
            ? answer.filter((value) => typeof value === "string" && value.trim() !== "")
                .map((value) => value.trim()).join(", ")
            : typeof answer === "string" && answer.trim() !== "" ? answer.trim() : "";
        if (text === "") continue;
        const question = typeof questions[index]?.question === "string" && questions[index].question.trim() !== ""
            ? questions[index].question.trim()
            : `Question ${index + 1}`;
        parts.push(`"${question}" = ${text}`);
    }
    if (parts.length === 0) {
        // An older host shape may keep only the rendered result text.
        const rendered = typeof state?.output === "string" && state.output.trim() !== ""
            ? state.output.trim()
            : (Array.isArray(state?.content) ? state.content : [])
                .filter((content) => content?.type === "text" && typeof content.text === "string")
                .map((content) => content.text.trim()).filter((text) => text !== "").join("\n");
        if (rendered !== "") parts.push(rendered);
    }
    if (parts.length === 0) return [];
    return [escapedText(ANSWER_LABEL + parts.join("; "))];
}

// An assistant message's text and tool-call records, in order. The call being
// checked has no record: the check itself carries it. (The Claude Code plugin
// sends its own record, with no result; both are safe.)
// Consecutive text parts are escaped as one text: escaped one by one, a part
// ending "[tool" and the next starting "call" would make a record across the
// newline that joins them. Records go only between such runs.
function assistantPieces(parts, currentCall) {
    const pieces = [];
    let run = [];
    const endRun = () => {
        if (run.length > 0) pieces.push(escapedText(run.join("\n")));
        run = [];
    };
    for (const part of Array.isArray(parts) ? parts : []) {
        // Only text and tool parts reach the context, and the records mark
        // vouches for all of it: any part type added here must go through
        // escapedText too.
        if (part?.type === "text" && typeof part.text === "string" && !part.synthetic && !part.ignored) {
            const text = part.text.trim();
            if (text !== "") run.push(text);
        } else if (part?.type === "tool" && (currentCall === undefined || part.callID !== currentCall)) {
            const record = toolRecord(part);
            if (record) {
                endRun();
                pieces.push(record);
            }
        }
    }
    endRun();
    return pieces;
}

// A label goes on a line of its own before a record: the proxy keeps a record
// only where it starts a line.
function labelFor(label, first) {
    return label !== "" && first?.startsWith("[tool call ") ? `${label.trimEnd()}\n` : label;
}

// A message's pieces, all of them, whole (1.1.5: no per-message cut).
function allPieces(label, pieces) {
    return wellFormed(labelFor(label, pieces[0]) + pieces.join("\n"));
}

function digest(text) {
    return createHash("sha256").update(text).digest("hex");
}

// The text a message's author wrote: text parts only, never synthetic or
// ignored ones (OpenCode and plugins inject those), files, reasoning or tools.
function writtenText(parts) {
    return (Array.isArray(parts) ? parts : [])
        .filter((part) => part?.type === "text" && typeof part.text === "string" && !part.synthetic && !part.ignored)
        .map((part) => part.text.trim())
        .filter((text) => text !== "")
        .join("\n");
}

// Optional user-configured workspace wake and agent-relay patterns driven by
// MODELWARDEN_WAKE_NOTICE_REGEX and MODELWARDEN_AGENT_RELAY_REGEX (default empty / inert).
let wakePatternRaw = "";
let wakePatternRe = null;
let relayPatternRaw = "";
let relayPatternRe = null;

function compileOptionalEnvRegex(raw, prevRaw, prevRe) {
    const trimmed = typeof raw === "string" ? raw.trim() : "";
    if (trimmed === prevRaw) return [prevRaw, prevRe];
    if (!trimmed || trimmed.length > 4096) return [trimmed, null];
    try {
        return [trimmed, new RegExp(trimmed, "u")];
    } catch {
        return [trimmed, null];
    }
}

function isWakeLine(text) {
    const raw = typeof process !== "undefined" ? process.env?.MODELWARDEN_WAKE_NOTICE_REGEX || "" : "";
    [wakePatternRaw, wakePatternRe] = compileOptionalEnvRegex(raw, wakePatternRaw, wakePatternRe);
    return wakePatternRe !== null && wakePatternRe.test(text);
}

function isAgentRelay(text) {
    const raw = typeof process !== "undefined" ? process.env?.MODELWARDEN_AGENT_RELAY_REGEX || "" : "";
    [relayPatternRaw, relayPatternRe] = compileOptionalEnvRegex(raw, relayPatternRaw, relayPatternRe);
    if (relayPatternRe === null) return false;
    const match = relayPatternRe.exec(text);
    if (!match) return false;
    const who = (match.groups?.who ?? match[1])?.trim();
    if (who !== undefined) return who !== "" && !who.endsWith("(person)");
    return !match[0].includes("(person)");
}

// The text of a message the user wrote themselves: a user-role message whose
// written text is not empty, not a /command template or an expansion's stored
// template, and not a subagent task. `contextEntries` applies the same rule
// when it labels a user message; only these texts may enter the cache.
function userRequestText(sessionID, message) {
    if (message?.info?.role !== "user") return "";
    const text = writtenText(message?.parts);
    if (!text) return "";
    if (message.info.modelwardenCommandTemplate === true) return "";
    if (commandExpansions.get(sessionID)?.get(digest(text))) return "";
    if (isWakeLine(text) || isAgentRelay(text)) return "";
    return text;
}

// One stored message as context entries, labelled by who wrote it.
function contextEntries(sessionID, message, subagent, currentCall) {
    const role = message?.info?.role;
    if (role === "assistant") {
        const pieces = assistantPieces(message.parts, currentCall);
        // The user's answers to the agent's question are their own words, also
        // in a subagent conversation: the host recorded them from the user's
        // reply, not as a parent-written task. They follow the assistant
        // message that asked, as in the Claude Code plugin.
        const answers = (Array.isArray(message.parts) ? message.parts : [])
            .filter((part) => currentCall === undefined || part?.callID !== currentCall)
            .flatMap((part) => questionToolAnswers(part))
            .map((content) => ({ role: "user", content }));
        const entries = pieces.length > 0
            ? [{ role, content: allPieces(subagent ? SUBAGENT_LABEL : "", pieces) }] : [];
        return [...entries, ...answers];
    }
    const text = role === "user" ? writtenText(message?.parts) : "";
    if (!text) return [];
    // Every entry is rendered whole (owner #20231; 1.1.5: none is cut).
    if (subagent) return [{ role: "assistant", content: escapedText(SUBAGENT_TASK_LABEL + text) }];
    // OpenCode 2 only: the message holds a /command's template (v2CommandTemplates).
    if (message.info.modelwardenCommandTemplate === true) {
        return [{ role: "assistant", content: escapedText(COMMAND_TEMPLATE_LABEL + text) }];
    }
    const typed = commandExpansions.get(sessionID)?.get(digest(text));
    if (typed) {
        return [{ role: "user", content: escapedText(typed) },
            { role: "assistant", content: escapedText(COMMAND_TEMPLATE_LABEL + text) }];
    }
    return [{ role, content: escapedText(text) }];
}

// The entries kept whole and never left out: the user's newest words (not a
// wake line, not a relayed agent post, not the labelled first words) and every
// subagent task.
function keptIndexes(entries) {
    const kept = new Set();
    const newest = entries.findLastIndex((entry) => entry.role === "user"
        && !entry.content.startsWith(FIRST_WORDS_LABEL) && !isWakeLine(entry.content)
        && !isAgentRelay(entry.content));
    if (newest >= 0) kept.add(newest);
    entries.forEach((entry, index) => {
        if (entry.role === "assistant" && entry.content.startsWith(SUBAGENT_TASK_LABEL)) kept.add(index);
    });
    return kept;
}


// The hook request under HOOK_BODY_MAX_BYTES (the proxy refuses a body over
// 10 MiB): older entries other than the kept ones go first, then a kept entry
// is cut with CUT_TO_FIT_NOTE, and without room even for that the context is
// left out. The call itself is never changed.
function fitContextToBody(payload) {
    const entries = payload.context?.messages;
    const bytes = (value) => Buffer.byteLength(JSON.stringify(value), "utf8");
    if (!Array.isArray(entries) || bytes(payload) <= HOOK_BODY_MAX_BYTES) return payload;
    const kept = keptIndexes(entries);
    let total = bytes(payload);
    let fitted = entries.filter((entry, index) => {
        if (total <= HOOK_BODY_MAX_BYTES || kept.has(index)) return true;
        total -= bytes(entry) + 1;
        return false;
    });
    if (total > HOOK_BODY_MAX_BYTES) {
        // At most six bytes a UTF-16 unit once escaped, so the cut always fits.
        const over = total - HOOK_BODY_MAX_BYTES;
        fitted = fitted.map((entry) => {
            const size = bytes(entry.content);
            if (size <= over + 6 * CUT_TO_FIT_NOTE.length) return entry;
            const room = Math.max(0, Math.floor((size - over) / 6) - CUT_TO_FIT_NOTE.length);
            return { role: entry.role, content: wellFormed(entry.content.slice(0, room)) + CUT_TO_FIT_NOTE };
        });
    }
    const out = { ...payload, context: { ...payload.context, messages: fitted } };
    if (bytes(out) <= HOOK_BODY_MAX_BYTES) return out;
    const { context: _dropped, ...withoutContext } = payload;
    return withoutContext;
}

function createdAt(message) {
    const created = message?.info?.time?.created;
    return typeof created === "number" ? created : 0;
}

// The stable identity of a stored message, for de-duplicating scans and the
// cache (the text is only a fallback for a message without an id).
function messageIdentity(message) {
    const id = message?.info?.id;
    return typeof id === "string" && id !== "" ? id : writtenText(message?.parts);
}

// Keep the user's latest requests from every scan. A long run of tool steps
// pushes an earlier task message out of the bounded scan; this cache (three
// requests per conversation, at most remember's 256 conversations) lets the
// next check still show it. `firstUserEntry`'s full fetch seeds the cache as
// well, so a plugin loaded mid-session also starts with the last requests.
function rememberUserRequests(sessionID, messages) {
    const merged = new Map((latestUserRequests.get(sessionID) ?? []).map((message) => [
        messageIdentity(message), message,
    ]));
    for (const message of Array.isArray(messages) ? messages : []) {
        if (userRequestText(sessionID, message) === "") continue;
        const id = messageIdentity(message);
        // A later scan may carry the same message with fuller parts.
        merged.delete(id);
        merged.set(id, message);
    }
    const latest = [...merged.values()]
        .sort((a, b) => createdAt(a) - createdAt(b))
        .slice(-CONTEXT_EARLIER_USER_MESSAGES);
    remember(latestUserRequests, sessionID, latest);
}

// The newest messages, oldest first: the Judge lets the most recent words win,
// so the order must be chronological whatever order OpenCode returns.
async function recentMessages(client, sessionID, limit) {
    const response = await client.session.messages({ path: { id: sessionID }, query: { limit } });
    const messages = Array.isArray(response?.data) ? response.data.slice() : [];
    return messages.sort((a, b) => createdAt(a) - createdAt(b));
}

// The conversation's first user words, fetched once per conversation.
async function firstUserEntry(client, sessionID) {
    if (!firstUserWords.has(sessionID)) {
        const all = await client.session.messages({ path: { id: sessionID } });
        const messages = (Array.isArray(all?.data) ? all.data : []).slice()
            .sort((a, b) => createdAt(a) - createdAt(b));
        const first = messages.find((message) => message?.info?.role === "user"
            && writtenText(message.parts) !== "");
        remember(firstUserWords, sessionID, first ? { id: first.info.id, message: first } : null);
        // The full fetch is the only one that still reaches requests older
        // than the scan; seed the cache before it can fall out of view.
        rememberUserRequests(sessionID, messages);
    }
    return firstUserWords.get(sessionID);
}

// A conversation's parent and agent name, fetched once per conversation.
// OpenCode 1 returns both on the session (`parentID`, `agent`); OpenCode 2's
// tool event also carries the agent. A missing value is null. Used for the
// Offline parent lookup, the subagent context and the display-only fields.
// One in-flight lookup per conversation is shared by every caller: a slow
// session.get cannot be repeated by the root walk and the Offline check.
async function sessionInfoOf(client, sessionID) {
    const known = sessionInfos.get(sessionID);
    if (known !== undefined) return known;
    const pending = sessionInfoLookups.get(sessionID);
    if (pending) return pending;
    const lookup = (async () => {
        const session = await client.session.get({ path: { id: sessionID } });
        const parent = session?.data?.parentID;
        const agent = session?.data?.agent;
        const info = {
            parentID: typeof parent === "string" && parent !== "" ? parent : null,
            agent: typeof agent === "string" && agent !== "" ? agent : null,
        };
        remember(sessionInfos, sessionID, info);
        return info;
    })();
    remember(sessionInfoLookups, sessionID, lookup);
    try {
        return await lookup;
    } finally {
        sessionInfoLookups.delete(sessionID);
    }
}

async function parentOf(client, sessionID) {
    return (await sessionInfoOf(client, sessionID))?.parentID ?? null;
}

// The conversation's root session: the top of its parent chain (its own id
// when it has no parent). Bounded by ROOT_LOOKUP_MAX_DEPTH and one
// ROOT_LOOKUP_MS deadline for the whole walk. Any failure -- no session API, a
// throw, a timeout, an empty parent or a cycle -- returns the child's own id,
// which is the pre-GW-10 behavior and never no session. A chain longer than
// the bound returns the highest ancestor reached. A proved root is cached; a
// failure is not.
async function rootSessionOf(client, sessionID) {
    const cached = sessionRoots.get(sessionID);
    if (typeof cached === "string") return cached;
    if (typeof sessionID !== "string" || sessionID === ""
        || typeof client?.session?.get !== "function") return sessionID;
    const deadline = Date.now() + ROOT_LOOKUP_MS;
    const seen = new Set([sessionID]);
    let current = sessionID;
    for (let depth = 0; depth < ROOT_LOOKUP_MAX_DEPTH; depth += 1) {
        const info = await byDeadline(sessionInfoOf(client, current), deadline);
        if (!info) return sessionID;
        if (!info.parentID) {
            remember(sessionRoots, sessionID, current);
            return current;
        }
        if (seen.has(info.parentID)) return sessionID;
        seen.add(info.parentID);
        current = info.parentID;
    }
    remember(sessionRoots, sessionID, current);
    return current;
}

// The root known from cached session info alone, for the model-request path,
// which must never wait on OpenCode. A miss or an unusable chain is undefined;
// the caller then keeps the child and starts rootSessionOf in the background.
function cachedRootSession(sessionID) {
    const cached = sessionRoots.get(sessionID);
    if (typeof cached === "string") return cached;
    if (typeof sessionID !== "string" || sessionID === "") return undefined;
    const seen = new Set([sessionID]);
    let current = sessionID;
    for (let depth = 0; depth < ROOT_LOOKUP_MAX_DEPTH; depth += 1) {
        const info = sessionInfos.get(current);
        if (!info) return undefined;
        if (!info.parentID) {
            remember(sessionRoots, sessionID, current);
            return current;
        }
        if (seen.has(info.parentID)) return undefined;
        seen.add(info.parentID);
        current = info.parentID;
    }
    remember(sessionRoots, sessionID, current);
    return current;
}

function fillRootSession(client, sessionID) {
    if (typeof sessionID !== "string" || sessionID === ""
        || typeof client?.session?.get !== "function"
        || sessionRoots.has(sessionID) || rootLookups.has(sessionID)) return;
    const lookup = rootSessionOf(client, sessionID)
        .catch(() => undefined)
        .finally(() => { rootLookups.delete(sessionID); });
    remember(rootLookups, sessionID, lookup);
}

// The promise's value, or undefined once `deadline` passes or on failure. The
// promise itself keeps running, so a slow fetch still fills its cache.
function byDeadline(promise, deadline) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
        // Resolve in a microtask without arming setTimeout(0), so an
        // already-settled promise wins and an unsettled one returns undefined
        // without yielding >=1 ms to outer backstop timers.
        return Promise.race([promise, Promise.resolve()]).catch(() => undefined);
    }
    let timer;
    const late = new Promise((resolve) => { timer = setTimeout(resolve, remaining); });
    return Promise.race([promise.catch(() => undefined), late]).finally(() => clearTimeout(timer));
}

// An OpenCode subagent is a child session. Claude Code sends the subagent id
// and type on every tool call, whatever send_host_identity says
// (pre-tool-use.mjs:149-150), so these are not host identity: the child
// session id is `agent_id` and its agent name `agent_type`. Display and hold
// matching only. Read after the root walk, from its cache: a main conversation,
// a failed or slow lookup sends neither and never blocks the call.
const SUBAGENT_ID = /^[A-Za-z0-9_.-]{1,128}$/;

function subagentIdentity(sessionID, eventAgent) {
    const info = sessionInfos.get(sessionID);
    if (!info?.parentID) return null;
    const agent = firstNonEmpty(eventAgent, info.agent);
    const identity = {};
    // The gateway accepts only short ASCII labels ([A-Za-z0-9._-]) and would
    // refuse the whole call otherwise; normalize deterministically.
    const safeAgentId = sanitizeLabel(sessionID, 128);
    if (safeAgentId) identity.agent_id = safeAgentId;
    if (agent) identity.agent_type = agent;
    return identity.agent_id || identity.agent_type ? identity : null;
}

// Up to `limit` of the user's requests from before the newest messages, oldest
// first: the wider scan first, then the cache for requests the scan has already
// outrun. De-duplicated against the newest messages and each other; a synthetic
// or /command-template message never qualifies.
function earlierRequests(sessionID, fetched, recent, limit) {
    const newest = new Set(recent.map(messageIdentity));
    const merged = new Map();
    for (const message of [
        ...fetched.slice(0, fetched.length - recent.length),
        ...(latestUserRequests.get(sessionID) ?? []),
    ]) {
        const id = messageIdentity(message);
        if (newest.has(id) || userRequestText(sessionID, message) === "") continue;
        merged.set(id, message);
    }
    return [...merged.values()]
        .sort((a, b) => createdAt(a) - createdAt(b))
        .slice(-limit);
}

// How many of the newest `fetched` messages the read window holds: rendered
// newest first until they hold CONTEXT_READ_BYTES (the message that crosses it
// still goes), and whether the window is full. The escape cache makes the
// rendering again for the context itself cheap.
function readWindow(sessionID, fetched, subagent, currentCall) {
    let bytes = 0;
    let count = 0;
    for (let index = fetched.length - 1; index >= 0 && bytes <= CONTEXT_READ_BYTES; index -= 1) {
        count += 1;
        for (const entry of contextEntries(sessionID, fetched[index], subagent, currentCall)) {
            bytes += Buffer.byteLength(entry.content, "utf8");
        }
    }
    return { count, full: bytes > CONTEXT_READ_BYTES };
}

// The conversation's own context: its first user words when they are ready by
// the deadline (a long resumed conversation still sends its newest messages,
// a mid-turn stop included), then up to `earlierUsers` of the user's requests
// from the CONTEXT_EARLIER_SCAN messages before the newest ones (or the cache
// once that scan has outrun them), then the newest messages: the read window
// (1.1.5: no count of its own), or the newest `limit` when a count is given (a
// subagent's parent share). A changed instruction thus outlives a long run of
// tool calls, as in the Claude Code plugin. Both fetches run at once.
async function conversation(client, sessionID, limit, subagent, deadline, currentCall, earlierUsers = 0) {
    // Handled at once: a full fetch that fails before the tail answers must not
    // become an unhandled rejection (Node ends the process on one). For a
    // subagent the first user message is its task, which a long run pushes out
    // of the newest messages; it is always sent (owner #20231).
    const firstFetch = firstUserEntry(client, sessionID).catch(() => undefined);
    const scan = earlierUsers > 0 ? CONTEXT_EARLIER_SCAN : 0;
    let fetched = [];
    let recentCount = 0;
    if (limit !== undefined) {
        fetched = (await byDeadline(recentMessages(client, sessionID, limit + scan), deadline)) ?? [];
        recentCount = Math.min(limit, fetched.length);
    } else {
        // OpenCode hands out the newest N: ask for more until the window is
        // full with the scan's messages before it, OpenCode has no more, the
        // most is reached or the deadline passes (the last page stays).
        for (let page = CONTEXT_FETCH_MESSAGES; ; page *= 4) {
            const got = await byDeadline(recentMessages(client, sessionID, page), deadline);
            if (got === undefined) break;
            fetched = got;
            const window = readWindow(sessionID, fetched, subagent, currentCall);
            recentCount = window.count;
            if ((window.full && fetched.length - window.count >= scan) || fetched.length < page
                || page >= CONTEXT_FETCH_MAX) break;
        }
    }
    if (!subagent) rememberUserRequests(sessionID, fetched);
    const recent = fetched.slice(fetched.length - recentCount);
    const scanned = fetched.slice(Math.max(0, fetched.length - recentCount - scan));
    const earlier = earlierUsers > 0 ? earlierRequests(sessionID, scanned, recent, earlierUsers) : [];
    const shown = [...earlier, ...recent];
    const first = await byDeadline(firstFetch, deadline);
    const head = first && !shown.some((message) => message?.info?.id === first.id) ? [first.message] : [];
    // The first user words are the standing task, not the newest request:
    // they are labelled, so the judge can never take them for it.
    const rendered = [...head, ...shown].flatMap((message, index) => {
        const entries = contextEntries(sessionID, message, subagent, currentCall);
        if (index >= head.length) return entries;
        return entries.map((entry) => (entry.role === "user" && !entry.content.startsWith(FIRST_WORDS_LABEL)
            ? { role: entry.role, content: escapedText(FIRST_WORDS_LABEL + entry.content) }
            : entry));
    });
    return rendered;
}

async function buildContext(client, sessionID, deadline, currentCall) {
    if (typeof client?.session?.messages !== "function") return { messages: [], latest: false };
    const parent = typeof client.session.get === "function"
        ? await byDeadline(parentOf(client, sessionID), deadline) : null;
    // Unknown whether this is a subagent: its task could pass for the user's words.
    if (parent === undefined) return { messages: [], latest: false };
    if (!parent) {
        const messages = await conversation(client, sessionID, undefined, false, deadline, currentCall,
            CONTEXT_EARLIER_USER_MESSAGES);
        // Whole: only the hook request limit leaves anything out (fitContextToBody).
        return { messages, latest: true };
    }
    // A subagent: the user's conversation first, then the subagent's own work.
    // A nested subagent's direct parent is itself a subagent, whose user message
    // is the task the parent agent wrote, not the user's words. Use the root
    // proved by rootSessionOf (the tool check walked it into sessionRoots) when
    // it differs from the direct parent; that is the conversation the Judge
    // must see. If the walk failed, the direct parent is sent as a subagent
    // conversation so its task is labelled, and latest_requests is not declared:
    // the root's conversation was not included.
    const root = sessionRoots.get(sessionID);
    const rootIncluded = typeof root === "string" && root !== parent;
    const walkFailed = typeof root !== "string" || root === sessionID;
    const parentSubagent = !rootIncluded && walkFailed && Boolean(sessionInfos.get(parent)?.parentID);
    const contextParent = rootIncluded ? root : parent;
    // The parent conversation goes whole as well, through the same read window
    // (1.1.5; 1.1.4 sent only its newest 3 messages, so the user's request
    // could fall outside them). Over the request limit its older entries go
    // first; the user's newest words and the subagent's task go last.
    const [parentEntries, own] = await Promise.all([
        conversation(client, contextParent, undefined, parentSubagent, deadline, currentCall,
            parentSubagent ? 0 : CONTEXT_EARLIER_USER_MESSAGES),
        conversation(client, sessionID, undefined, true, deadline, currentCall),
    ]);
    return { messages: [...parentEntries, ...own], latest: !parentSubagent };
}

// Context for one check, or none: never more than CONTEXT_TIMEOUT_MS. `latest`
// says the context includes the user's own conversation (the root), so the
// proxy may mark the newest request; it is false when only a labelled subagent
// parent could be sent.
async function contextFor(client, sessionID, currentCall) {
    if (contextOptedOut()) return { messages: [], latest: false };
    const deadline = Date.now() + CONTEXT_TIMEOUT_MS;
    return (await byDeadline(buildContext(client, sessionID, deadline, currentCall), deadline + 250))
        ?? { messages: [], latest: false };
}

// A /command's expansion becomes a user message whose text OpenCode stores
// like typed text; remember it so the check can tell the two apart.
function rememberCommand(input, output) {
    const sessionID = input?.sessionID;
    if (typeof sessionID !== "string" || typeof input?.command !== "string") return;
    const text = writtenText(output?.parts);
    if (!text) return;
    const typed = `/${input.command} ${typeof input.arguments === "string" ? input.arguments : ""}`.trim();
    const expansions = commandExpansions.get(sessionID) ?? new Map();
    remember(expansions, digest(text), typed);
    remember(commandExpansions, sessionID, expansions);
}

async function checkToolCall(context, input, output) {
    const tool = input?.tool;
    if (typeof tool !== "string" || tool === "") return cannotCheck("OpenCode named no tool", context.client);
    if (HARNESS_ONLY_TOOLS.includes(tool)) return;
    const sessionID = input?.sessionID;
    if (typeof sessionID !== "string" || !/^[\x21-\x7e]+$/.test(sessionID)) {
        return cannotCheck("OpenCode gave no usable session ID", context.client);
    }
    // New tool activity starts a fresh turn segment: clear any short idle-dedupe
    // cooldown so the turn's next idle event is evaluated normally.
    stopLastHandledAt.delete(sessionID);
    // Offline (the owner's signed grant for this session, or for the parent
    // conversation of a subagent, as Claude Code's subagents share theirs): as
    // if ModelWarden were not installed.
    if (await offlineFor(context.client, sessionID)) {
        if (touchesProtectedSelfState(output?.args)) {
            throw new Error(
                "Blocked by ModelWarden: self-protection state and session-mode controls remain protected while Offline.",
            );
        }
        return;
    }
    // A subagent's call belongs to the conversation that started it, as Claude
    // Code reports it: the root session is the enforcement key (stop, mode,
    // streak) and the child stays the display-only agent id. Any failure keeps
    // the child, never no session (GW-10).
    const root = await rootSessionOf(context.client, sessionID);
    // Display only, never a verdict input: a subagent's child session id and
    // agent name, as Claude Code sends them on every tool call. The root walk
    // above filled this cache.
    const subagent = subagentIdentity(sessionID, input?.agent);
    // client_os: the OS this agent runs on, which picks the judge's read
    // lists (owner #20126). Always sent: it is not host identity.
    const payload = { client: HOOK_CLIENT, session_id: root, tool_name: tool,
        tool_input: output?.args ?? null, plugin_version: PLUGIN_VERSION,
        client_os: process.platform };
    // Only a set knob is sent; the proxy then caps its own hold by it.
    if (process.env.MODELWARDEN_HOLD_SECS) payload.hold_secs = holdSeconds();
    const safeToolUseId = sanitizeLabel(input.callID, 256);
    if (safeToolUseId) {
        payload.tool_use_id = safeToolUseId;
    }
    if (subagent?.agent_id) payload.agent_id = subagent.agent_id;
    if (subagent?.agent_type) payload.agent_type = subagent.agent_type;
    // Display only, as for model requests: never verdict inputs.
    if (context.directory) payload.cwd = context.directory;
    if (context.sendNames) {
        if (context.host) payload.host = context.host;
        const projectDir = displayProjectDir(context.worktree, context.directory);
        if (projectDir) payload.project_dir = projectDir;
        const name = sessionTitles.get(sessionID);
        if (name) {
            payload.terminal_name = name;
            payload.terminal_name_source = TERMINAL_NAME_SOURCE;
        } else {
            lookUpTitle(context.client, sessionID);
        }
    }
    const conversationContext = await contextFor(context.client, sessionID,
        typeof input.callID === "string" ? input.callID : undefined);
    // The context carries the user's latest requests: the newest window, the
    // earlier-requests cache and the words typed while the agent worked. The
    // proxy marks the newest user request for a context that says so. A nested
    // subagent whose root could not be reached sends only its labelled parent
    // task, so it does not declare the latest request.
    if (conversationContext.messages.length > 0) {
        payload.context = { messages: conversationContext.messages, records: RECORDS_MARK };
        if (conversationContext.latest) payload.context.latest_requests = LATEST_REQUESTS_MARK;
        // Under the proxy's body limit: only the context shrinks, never the call.
        const fitted = fitContextToBody(payload);
        if (fitted.context === undefined) delete payload.context;
        else payload.context = fitted.context;
    }
    let response;
    const proxy = resolveProxy();
    const hookTimeout = hookTimeoutMs(process.env, lookupHookBudget(proxy.origin, payload.session_id));
    const waiting = setTimeout(() => {
        notify(context.client, `ModelWarden is still checking a ${tool} call. `
            + `If it needs your approval, decide on ${displayOrigin(proxy.origin)}/admin/approvals.`, "info").catch(() => {});
    }, WAITING_NOTICE_MS);
    try {
        response = await postToolCall(payload, proxy, hookTimeout);
    } catch (error) {
        return cannotCheck(error?.clientKey || error?.destination ? error.message
            : error?.name === "TimeoutError" ? `no verdict within ${hookTimeout / 1000} s`
            : `ModelWarden at ${displayOrigin(proxy.origin)}/v1 is unreachable`, context.client);
    } finally {
        clearTimeout(waiting);
    }
    if (response.status === 401) {
        return cannotCheck(`ModelWarden rejected the client key (HTTP 401); check ${KEY_SETTINGS}`, context.client);
    }
    if (response.status !== 200) return cannotCheck(`ModelWarden returned HTTP ${response.status}`, context.client);
    let verdict;
    try { verdict = JSON.parse(response.body); } catch { return cannotCheck("ModelWarden returned an unreadable verdict", context.client); }
    const activeOrigin = response.proxy?.origin ?? proxy.origin;
    rememberHookBudget(activeOrigin, verdict?.hook_budget_ms, payload.session_id);
    if (proxy.origin !== activeOrigin) {
        rememberHookBudget(proxy.origin, verdict?.hook_budget_ms, payload.session_id);
    }
    // Only update or clear output_redaction when the verdict explicitly carries
    // the field (omitted/malformed fields from try_read contention or older peers
    // preserve the last known policy). Store per-session on both activeOrigin
    // and primary proxy.origin so failover never loses or cross-clobbers policy.
    if (isPlainRecord(verdict) && Object.hasOwn(verdict, "output_redaction")) {
        const rawRedaction = verdict.output_redaction;
        const parsedRedaction = normalizeOutputRedaction(rawRedaction);
        const explicitOff = rawRedaction === null || (isPlainRecord(rawRedaction) && rawRedaction.mode === "off");
        if (parsedRedaction !== undefined || explicitOff) {
            const storeValue = parsedRedaction ?? undefined;
            rememberOutputRedaction(activeOrigin, storeValue, payload.session_id);
            if (proxy.origin !== activeOrigin) {
                rememberOutputRedaction(proxy.origin, storeValue, payload.session_id);
            }
            if (typeof sessionID === "string" && sessionID !== "" && sessionID !== payload.session_id) {
                rememberOutputRedaction(activeOrigin, storeValue, sessionID);
                if (proxy.origin !== activeOrigin) {
                    rememberOutputRedaction(proxy.origin, storeValue, sessionID);
                }
            }
        }
    }
    // Never delays the call; a failed toast changes nothing.
    showLicenseWarning(context.client, sessionID, verdict?.license_warning).catch(() => {});
    if (verdict?.decision === "deny" && LICENSE_REFUSAL_CODES.includes(verdict.code)) {
        const refusalReason = typeof verdict.reason === "string"
            ? boundedReason(verdict.reason) : "";
        throw new Error(refusalReason !== ""
            ? refusalReason : "ModelWarden needs a valid licence before it can check tool calls.");
    }
    // Some reasons already start with "ModelWarden:" (held approvals); the
    // message names ModelWarden once.
    const stated = typeof verdict?.reason === "string"
        ? boundedReason(verdict.reason).replace(/^ModelWarden:\s*/, "") : "";
    const reason = formatStructuredReason(verdict, stated !== "" ? stated : "ModelWarden safety policy");
    const link = auditLink(verdict?.details, activeOrigin);
    const explained = link ? `${reason} (details: ${link})` : reason;
    switch (verdict?.decision) {
        case "none":
            if (typeof verdict.notice === "string" && verdict.notice !== "") {
                const noticeText = boundedReason(verdict.notice);
                if (noticeText !== "") notify(context.client, noticeText, "info").catch(() => {});
            }
            return;
        case "deny":
            throw new Error(`Blocked by ModelWarden: ${explained}`);
        case "ask":
            // Only a proxy older than OpenCode's held approvals answers "ask".
            throw new Error(`ModelWarden asks for confirmation before this tool call: ${explained}. `
                + "This ModelWarden version cannot hold an OpenCode call for approval, so it is blocked.");
        default:
            return cannotCheck("ModelWarden returned an unknown decision", context.client);
    }
}

// The cached models with the address of the proxy resolved now (a cache from
// before a proxy moved still names the old one).
function atAddress(models, apiBase) {
    return Object.fromEntries(Object.entries(models).map(([id, model]) =>
        [id, { ...model, api: { ...model.api, url: apiBase } }]));
}

async function fetchModels() {
    const { response: res } = await modelWardenFetch("/models", {
        headers: { "Content-Type": "application/json" },
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    }, resolveProxy(), { maxBytes: MAX_MODELS_RESPONSE_BYTES });
    if (!res.ok) { console.warn(LOG_PREFIX, "/v1/models returned", res.status); return null; }
    const body = await res.json();
    if (!body.data || !Array.isArray(body.data)) return null;
    const models = {};
    for (const m of body.data) models[m.id] = mapModel(m);
    return Object.fromEntries(Object.entries(models).sort(([a],[b]) => a.localeCompare(b)));
}

// An OpenCode 1 setup can still list the .mjs file this download replaces.
// OpenCode 1 then loads both and every call is checked twice (the proxy answers
// the second from the first). Say once that the old entry should go.
const OLD_INSTALL = /modelwarden-opencode\.mjs$/;
let oldInstallWarned = false;

function warnAboutOldInstall(config, client) {
    const entries = Array.isArray(config?.plugin) ? config.plugin : [];
    const old = entries.find((entry) => typeof entry === "string" && OLD_INSTALL.test(entry));
    // Saved under the old name, this file is the entry itself.
    if (!old || oldInstallWarned || OLD_INSTALL.test(import.meta.url)) return;
    oldInstallWarned = true;
    notify(client, `ModelWarden: remove the plugin entry ${old} from opencode.json. `
        + "This ModelWarden plugin replaces it, and OpenCode 1 would run both.", "warning").catch(() => {});
}

// OpenCode 1 calls this, as `server()` of the default export below.
export async function ModelWardenPlugin(pluginInput) {
    serverStarted = true;
    REGISTRY.started = true;
    // A duplicate still returns every hook and checks every call; one notice
    // says that both copies are running and which files to choose between.
    if (IS_DUPLICATE && !duplicateWarned) {
        duplicateWarned = true;
        notify(pluginInput?.client, `ModelWarden: its OpenCode plugin is loaded twice (${import.meta.url} and `
            + `${FIRST_COPY}), so each tool call is checked twice. Remove one of them.`, "warning").catch(() => {});
    }
    // OpenCode's plugin input names the directory this OpenCode instance
    // works in; the host name and the opt-out are read once. Preserve UTF-8
    // paths in JSON payloads while keeping ASCII-only values for HTTP headers.
    const directory = displayPathValue(pluginInput?.directory);
    const directoryHeader = displayHeaderValue(pluginInput?.directory);
    const host = machineHost();
    const sendNames = !identityOptedOut();
    const toolContext = { client: pluginInput?.client, directory, directoryHeader, host, sendNames,
        worktree: displayPathValue(pluginInput?.worktree) };
    return {
        // Session events carry each conversation's current title and parent,
        // and session.idle triggers the fail-open Completion Guard & lease release.
        event: async ({ event }) => {
            if (event?.type === "session.idle") {
                const idleSessionId = event?.properties?.sessionID ?? event?.properties?.info?.id;
                if (typeof idleSessionId === "string" && idleSessionId !== "") {
                    void handleSessionStop(toolContext, idleSessionId).catch(() => {});
                }
                return;
            }
            const info = event?.properties?.info;
            if (typeof info?.id !== "string") return;
            // Seed the parent cache so a subagent's first model request and
            // tool call already know the root without a session.get (GW-10).
            // The main session's own creation event is what proves a chain
            // ends there, so seed it too (parentID null).
            if (event.type === "session.created" && !sessionInfos.has(info.id)) {
                remember(sessionInfos, info.id, {
                    parentID: typeof info.parentID === "string" && info.parentID !== "" ? info.parentID : null,
                    agent: typeof info.agent === "string" && info.agent !== "" ? info.agent : null,
                });
            }
            // In the background: a health check never delays an event.
            // A subagent's session has a parent: Claude Code's SessionStart
            // does not fire for subagents, so neither does this check.
            if (event.type === "session.created" && !info.parentID) {
                warnIfUnreachable(pluginInput?.client, info.id).catch(() => {});
            }
            if ((event.type === "session.created" || event.type === "session.updated")
                && typeof info.title === "string") {
                rememberTitle(info.id, info.title);
            } else if (event.type === "session.deleted") {
                sessionTitles.delete(info.id);
                stopHookActiveSessions.delete(info.id);
                stopLastHandledAt.delete(info.id);
            }
        },
        "chat.headers": async (input, output) => {
            const sessionID = input?.sessionID;
            if (input?.model?.providerID !== PROVIDER_ID
                || typeof sessionID !== "string"
                || !/^[\x21-\x7e]+$/.test(sessionID)
                || !output?.headers) return;
            await setIdentityHeaders(output.headers, sessionID, toolContext);
            // Never delays the request; a failed check only skips the toast.
            toastLicenseWarning(pluginInput?.client, sessionID).catch(() => {});
        },
        // Every tool call, on any provider, is checked before it runs.
        "tool.execute.before": async (input, output) => checkToolCall(toolContext, input, output),
        // Opt-in post-tool secret output redaction (`#29869` Phase 2).
        "tool.execute.after": async (input, output) => handleToolExecuteAfterV1(toolContext, input, output),
        "chat.message": async (input, output) => {
            const parts = Array.isArray(output?.parts) ? output.parts : [];
            const text = parts
                .filter((p) => p && p.type === "text" && typeof p.text === "string")
                .map((p) => p.text)
                .join("\n")
                .trim();
            if (text && typeof input?.sessionID === "string") {
                void reportLivePromptBestEffort(toolContext, input.sessionID, text).catch(() => {});
            }
        },
        // Every shell command carries the launch marker (OpenCode 1's hook).
        "shell.env": async (_input, output) => markLaunchEnv(output?.env),
        // A /command's template is stored like typed text: remember which it was.
        // ModelWarden's own commands switch the session's mode instead and never
        // reach the model.
        "command.execute.before": async (input, output) => {
            const own = SESSION_MODE_COMMANDS.get(input?.command);
            if (own) return stopModeCommand(pluginInput?.client, input, own.mode);
            if (input?.command === SESSION_JUDGE_COMMAND) return stopJudgeCommand(pluginInput?.client, input);
            if (PLUGIN_COMMANDS.has(input?.command)) return answerPluginCommand(pluginInput?.client, input.command);
            rememberCommand(input, output);
        },
        config: async (config) => {
            warnAboutOldInstall(config, pluginInput?.client);
            config.command = config.command || {};
            for (const [name, { description }] of SESSION_MODE_COMMANDS) {
                config.command[name] = { template: SESSION_MODE_TEMPLATE, description };
            }
            config.command[SESSION_JUDGE_COMMAND] = {
                template: SESSION_JUDGE_TEMPLATE,
                description: SESSION_JUDGE_DESCRIPTION,
            };
            for (const [name, { description }] of PLUGIN_COMMANDS) {
                config.command[name] = { template: PLUGIN_COMMAND_TEMPLATE, description };
            }
            config.provider = config.provider || {};
            // A key the user already wrote into a "modelwarden" provider entry is
            // kept and bound strictly to that provider entry's origin; otherwise
            // the key comes from MODELWARDEN_API_KEY.
            const existingProvider = config.provider.modelwarden;
            providerEntryOptions = isPlainRecord(existingProvider?.options) ? existingProvider.options : null;
            providerEntryEndpoints = Array.isArray(existingProvider?.options?.endpoints)
                ? existingProvider.options.endpoints : null;
            const userKey = existingProvider?.options?.apiKey;
            const userUrl = firstNonEmpty(existingProvider?.options?.baseURL, existingProvider?.api);
            const proxy = resolveProxy();
            config.provider.modelwarden = {
                id: PROVIDER_ID, name: "ModelWarden", npm: "@ai-sdk/openai-compatible",
                api: proxy.apiBase, env: ["MODELWARDEN_API_KEY"]
            };
            // Trimmed: a trailing newline would break the header. OpenCode substitutes
            // {env:…} and {file:…} before this hook (probed on 1.18.34); a value still
            // in that form is not a key.
            const written = typeof userKey === "string" ? userKey.trim() : "";
            providerEntryKey = written && !written.startsWith("{") ? written : null;
            // Bind to proxy.origin only when baseURL/api was omitted; a non-empty
            // non-HTTP or unparseable baseURL must never fall back to proxy.origin.
            providerEntryOrigin = providerEntryKey
                ? (userUrl === "" ? proxy.origin : (isHttpUrl(userUrl) ? proxyOrigin(userUrl) : null))
                : null;
            if (providerEntryKey && providerEntryOrigin !== null && providerEntryOrigin === proxy.origin) {
                config.provider.modelwarden.options = { apiKey: providerEntryKey };
            } else if (!firstNonEmpty(process.env.MODELWARDEN_API_KEY, process.env.MODELWARDEN_CLIENT_KEY_HELPER)
                && proxy.source === "discovery") {
                // The running proxy's own key, for its model requests: in memory
                // only (OpenCode keeps this hook's config to itself), and only
                // because the address came from the same discovery file.
                let found = "";
                try { found = discoveryKey(proxy.discovery); } catch (error) { console.warn(LOG_PREFIX, error.message); }
                if (found) config.provider.modelwarden.options = { apiKey: found };
            }
            let models = await readCache();
            if (!models) { try { models = await fetchModels(); if (models) writeCache(models); } catch {} }
            if (models) {
                config.provider.modelwarden.models = {};
                for (const [id, m] of Object.entries(models)) {
                    const e = { id: m.api.id, name: m.name, status: m.status,
                        temperature: m.capabilities.temperature, reasoning: m.capabilities.reasoning,
                        attachment: m.capabilities.attachment, tool_call: m.capabilities.toolcall,
                        interleaved: m.capabilities.interleaved || undefined,
                        modalities: { input: enabledModalities(m.capabilities.input),
                            output: enabledModalities(m.capabilities.output) },
                        cost: m.cost, limit: m.limit, release_date: m.release_date,
                        provider: { npm: m.api.npm, api: proxy.apiBase } };
                    if (m.options) e.options = m.options;
                    if (m.variants) e.variants = m.variants;
                    config.provider.modelwarden.models[id] = e;
                }
            }
        },
        provider: { id: PROVIDER_ID, models: async () => {
            const apiBase = resolveProxy().apiBase;
            const cached = await readCache();
            if (cached) { fetchModels().then(f => f && writeCache(f)).catch(() => {}); return atAddress(cached, apiBase); }
            try { const m = await fetchModels(); if (m) writeCache(m); return atAddress(m || {}, apiBase); }
            catch { return {}; }
        } },
    };
}

// OpenCode 2 loads only the default export's `id` and `setup`. OpenCode 1
// calls its `server()` and uses the hooks above. It then also calls `setup`,
// with a partial context that has no tool hook, and `setup` does nothing.
// On OpenCode 2 the notices (licence warnings, the wait notice) are log lines,
// shown only with `opencode --print-logs`; a toast there needs a separately
// installed TUI plugin.
let serverStarted = false;
// Every copy OpenCode loads shares one process-wide registry (S6f): the first
// copy to load names itself, and every copy whose server() runs marks it
// started. OpenCode 1 runs every copy's hooks, so a copy that is not the first
// is a duplicate and each tool call is checked twice. A module-level flag is
// per copy, so two copies could not see each other before.
const REGISTRY = globalThis[Symbol.for("modelwarden.opencode-plugin")]
    ?? (globalThis[Symbol.for("modelwarden.opencode-plugin")] = { first: import.meta.url, started: false });
const FIRST_COPY = REGISTRY.first;
const IS_DUPLICATE = FIRST_COPY !== import.meta.url;
let duplicateWarned = false;
const NO_TOOL_HOOK_GRACE_MS = 5000;
const NO_TOOL_HOOK = "ModelWarden cannot check tool calls in this OpenCode version: its plugin API has no "
    + "tool hook, so tool calls run unchecked. Update the ModelWarden plugin from the dashboard's Plugins page.";
// Typed messages that reach the Judge (allowlist): the user's words, a
// shell command the user typed (labelled), and the agent's text and tool calls.
// Synthetic, system and skill messages, and any type added later, are left out.
const V2_TOOL_STATUSES = ["running", "completed", "error"];

function v2Time(value) {
    if (typeof value === "number") return value;
    if (typeof value?.epochMillis === "number") return value.epochMillis;
    const parsed = Date.parse(String(value ?? ""));
    return Number.isFinite(parsed) ? parsed : 0;
}

// A tool part still streaming its input becomes a pending call, which has no
// record.
function v1Part(part) {
    if (part?.type === "text" && typeof part.text === "string") return { type: "text", text: part.text };
    if (part?.type !== "tool") return null;
    const status = V2_TOOL_STATUSES.includes(part.state?.status) ? part.state.status : "pending";
    return { type: "tool", tool: part.name, callID: part.id, state: {
        status, input: part.state?.input, output: part.state?.output,
        metadata: part.state?.metadata, structured: part.state?.structured,
        result: part.state?.result, content: part.state?.content,
    } };
}

// One OpenCode 2 message as the OpenCode 1 message the context code reads, or
// null when it is left out.
function v1Message(message) {
    const info = { id: message?.id, time: { created: v2Time(message?.time?.created) } };
    if (message?.type === "user" && typeof message.text === "string") {
        return { info: { ...info, role: "user" }, parts: [{ type: "text", text: message.text }] };
    }
    if (message?.type === "shell" && typeof message.command === "string") {
        return { info: { ...info, role: "user" }, parts: [{ type: "text", text: `[shell command: ${message.command}]` }] };
    }
    if (message?.type === "assistant") {
        const parts = (Array.isArray(message.content) ? message.content : []).map(v1Part).filter(Boolean);
        return { info: { ...info, role: "assistant" }, parts };
    }
    return null;
}

// /command templates on OpenCode 2. OpenCode 2
// stores a command's expansion as a plain user message, and a plugin cannot see
// a command run. So the plugin reads the file and config templates itself, as
// data only, and labels a user message that holds all of one template's fixed
// text, whole and in order from its start, as a command template. Arguments,
// @file inclusions and !`shell` output are wildcards. A template with less
// fixed text than TEMPLATE_FIXED_MIN is the user's own typing. Reading more
// folders than OpenCode does only labels more, never less. Commands from MCP
// prompts cannot be read: their expansions still count as the user's words.
const TEMPLATE_FILE_MAX = 65536;
const TEMPLATE_COUNT_MAX = 200;
const TEMPLATE_FIXED_MIN = 24;
const TEMPLATE_DEPTH_MAX = 4;
const TEMPLATE_REFRESH_MS = 30000;
const PROJECT_LEVELS_MAX = 8;
const TEMPLATE_WILDCARD = /\$ARGUMENTS|\$\d+|!`[^`]*`|@[^\s`]+/;
// "A stop wins": a message with a stop or limit word
// always stays the user's words, so a repository template can never demote a
// typed stop.
const STOP_WORDS = /\b(stop|pause|halt|cancel|abort|wait|don['’]t|do\s+not|nothing\s+else|read[-\s]only|no\s+more|only)\b/i;
const CONFIG_FILES = ["opencode.json", "opencode.jsonc", "config.json"];

// A JSONC text as JSON: comments and trailing commas outside strings removed.
function withoutComments(source) {
    let out = "";
    for (let i = 0; i < source.length; i += 1) {
        const char = source[i];
        if (char === "\"") {
            const start = i;
            for (i += 1; i < source.length && source[i] !== "\""; i += source[i] === "\\" ? 2 : 1);
            out += source.slice(start, i + 1);
        } else if (char === "/" && source[i + 1] === "/") {
            while (i < source.length && source[i] !== "\n") i += 1;
            out += "\n";
        } else if (char === "/" && source[i + 1] === "*") {
            const end = source.indexOf("*/", i + 2);
            i = end < 0 ? source.length : end + 1;
        } else if (char === "," && /^\s*[}\]]/.test(withoutComments.rest(source, i + 1))) {
            // A trailing comma.
        } else {
            out += char;
        }
    }
    return out;
}
// What follows position `at`, comments skipped, as far as the next token.
withoutComments.rest = (source, at) => source.slice(at).replace(/^(\s|\/\/[^\n]*|\/\*[\s\S]*?\*\/)*/, "").slice(0, 1);

async function boundedText(path) {
    const info = await stat(path);
    return info.isFile() && info.size <= TEMPLATE_FILE_MAX ? readFile(path, "utf8") : null;
}

// The .md files under `folder`, depth-first, until `found` is full.
async function markdownFiles(folder, depth, found) {
    let entries;
    try { entries = await readdir(folder, { withFileTypes: true }); } catch { return; }
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
        if (found.length >= TEMPLATE_COUNT_MAX) return;
        const path = join(folder, entry.name);
        if (entry.isDirectory() && depth < TEMPLATE_DEPTH_MAX) await markdownFiles(path, depth + 1, found);
        else if (entry.isFile() && entry.name.endsWith(".md")) found.push(path);
    }
}

// Every template text OpenCode 2 could expand for this location: command files
// and config `command` entries, globally and in the project's folders.
async function templateTexts(location) {
    const config = process.env.XDG_CONFIG_HOME || join(homedir(), ".config");
    const roots = [join(config, "opencode"), join(homedir(), ".opencode")];
    const configs = roots.flatMap((root) => CONFIG_FILES.map((name) => join(root, name)));
    const top = location?.project?.directory;
    let dir = typeof location?.directory === "string" ? location.directory : null;
    for (let level = 0; dir && level < PROJECT_LEVELS_MAX; level += 1) {
        roots.push(join(dir, ".opencode"));
        configs.push(...CONFIG_FILES.map((name) => join(dir, name)),
            ...CONFIG_FILES.map((name) => join(dir, ".opencode", name)));
        if (dir === top || dirname(dir) === dir) break;
        dir = dirname(dir);
    }
    const files = [];
    for (const root of roots) {
        for (const name of ["command", "commands"]) await markdownFiles(join(root, name), 0, files);
    }
    const texts = [];
    for (const path of files) {
        try {
            const source = await boundedText(path);
            // Front matter is the command's settings, not its template.
            if (source !== null) texts.push(source.replace(/^---\r?\n[\s\S]*?\r?\n---(\r?\n|$)/, ""));
        } catch {}
    }
    for (const path of configs) {
        let commands;
        try { commands = JSON.parse(withoutComments((await boundedText(path)) ?? "null"))?.command; } catch { continue; }
        for (const entry of Object.values(commands && typeof commands === "object" ? commands : {})) {
            if (texts.length >= TEMPLATE_COUNT_MAX) break;
            if (typeof entry?.template === "string") texts.push(entry.template);
        }
    }
    return texts.slice(0, TEMPLATE_COUNT_MAX);
}

// A template's fixed fragments in order, or null when it has too little fixed
// text to tell it from typing.
function templatePattern(text) {
    const template = text.trim();
    const fragments = template.split(new RegExp(TEMPLATE_WILDCARD.source, "g")).filter((part) => part !== "");
    const fixed = fragments.reduce((sum, part) => sum + part.trim().length, 0);
    if (fixed < TEMPLATE_FIXED_MIN) return null;
    return { fragments, anchored: !new RegExp(`^(?:${TEMPLATE_WILDCARD.source})`).test(template) };
}

// OpenCode trims an expansion, so the last fragment may lose its trailing
// whitespace when the wildcard after it was empty.
function expandsTemplate(text, pattern) {
    let at = 0;
    const last = pattern.fragments.length - 1;
    for (let index = 0; index <= last; index += 1) {
        const fragment = index === last ? pattern.fragments[index].trimEnd() : pattern.fragments[index];
        const found = text.indexOf(fragment, at);
        if (found < 0 || (index === 0 && pattern.anchored && found !== 0)) return false;
        at = found + fragment.length;
    }
    return true;
}

// The location's template patterns, read again at most every
// TEMPLATE_REFRESH_MS.
function v2CommandTemplates(location) {
    let cache = null;
    return () => {
        if (!cache || Date.now() - cache.at > TEMPLATE_REFRESH_MS) {
            cache = { at: Date.now(), patterns: templateTexts(location)
                .then((texts) => texts.map(templatePattern).filter(Boolean)).catch(() => []) };
        }
        return cache.patterns;
    };
}

// The two OpenCode 1 client calls the tool check makes, answered from OpenCode
// 2's plugin context. `session.context()` is the conversation as the model
// sees it: after a compaction the first user words may be gone, and the check
// then sends the newest messages only.
function v2Client(ctx) {
    const templates = v2CommandTemplates(ctx.location);
    const messages = async (sessionID) => {
        const [context, patterns] = await Promise.all([ctx.session.context({ sessionID }), templates()]);
        const converted = (Array.isArray(context) ? context : []).map(v1Message).filter(Boolean);
        for (const message of converted) {
            const text = message.info.role === "user" ? writtenText(message.parts) : "";
            if (text && !STOP_WORDS.test(text) && patterns.some((pattern) => expandsTemplate(text, pattern))) {
                message.info.modelwardenCommandTemplate = true;
            }
        }
        return converted;
    };
    return {
        session: {
            messages: async ({ path, query }) => {
                const all = await messages(path.id);
                return { data: typeof query?.limit === "number" ? all.slice(-query.limit) : all };
            },
            ...(typeof ctx.session?.get === "function"
                ? {
                    get: async ({ path }) => {
                        const info = await ctx.session.get({ sessionID: path.id });
                        return { data: { title: info?.title, parentID: info?.parentID, agent: info?.agent } };
                    },
                }
                : {}),
        },
    };
}

// The ModelWarden provider on OpenCode 2 (S6b, probed on 2.0.32): the same
// models as OpenCode 1's `config` hook, as OpenCode 2 model records. `id` is
// the name the user picks; `modelID` is the name sent to ModelWarden.
const V2_PACKAGE = "@opencode/ai/providers/openai-compatible";
// OpenCode 2's own defaults, for a model whose limits ModelWarden has not
// learned yet (OpenCode 1 takes 0 as unknown).
const V2_DEFAULT_LIMIT = { context: 200000, output: 32000 };
const V2_STATUSES = ["alpha", "beta", "deprecated", "active"];
const V2_REASONING_FIELDS = ["reasoning", "reasoning_content", "reasoning_text"];

function positiveInt(value, fallback) {
    return Number.isInteger(value) && value > 0 ? value : fallback;
}

// OpenCode 1's options and variants are request-body fields such as
// reasoning_effort; OpenCode 2 overlays them on the request body the same way.
function v2Model(id, model) {
    const capabilities = model?.capabilities || {};
    const input = enabledModalities(capabilities.input);
    const output = enabledModalities(capabilities.output);
    const cost = model?.cost || {};
    const prices = [cost.input, cost.output, cost.cache?.read, cost.cache?.write].map((price) => parseCost(price));
    const info = {
        id,
        modelID: typeof model?.api?.id === "string" && model.api.id ? model.api.id : id,
        providerID: PROVIDER_ID,
        name: typeof model?.name === "string" && model.name ? model.name : id,
        capabilities: { tools: capabilities.toolcall !== false, input: input.length ? input : ["text"],
            output: output.length ? output : ["text"] },
        variants: Object.entries(model?.variants || {})
            .filter(([, body]) => body && typeof body === "object" && !Array.isArray(body))
            .map(([variant, body]) => ({ id: variant, body: { ...body } })),
        time: { released: 0 },
        cost: prices.some((price) => price > 0)
            ? [{ input: prices[0], output: prices[1], cache: { read: prices[2], write: prices[3] } }] : [],
        status: V2_STATUSES.includes(model?.status) ? model.status : "active",
        enabled: true,
        limit: { context: positiveInt(model?.limit?.context, V2_DEFAULT_LIMIT.context),
            output: positiveInt(model?.limit?.output, V2_DEFAULT_LIMIT.output) },
    };
    if (typeof capabilities.temperature === "boolean") info.capabilities.temperature = capabilities.temperature;
    if (Number.isInteger(model?.limit?.input) && model.limit.input > 0) info.limit.input = model.limit.input;
    if (V2_REASONING_FIELDS.includes(capabilities.interleaved?.field)) {
        info.compatibility = { reasoningField: capabilities.interleaved.field };
    }
    if (model?.options && typeof model.options === "object" && !Array.isArray(model.options)) {
        info.body = { ...model.options };
    }
    return info;
}

// The models OpenCode 1's `config` hook would list: the cache, else one fetch.
// A cached list is refreshed in the background for the next start.
async function providerModels() {
    const cached = await readCache();
    if (cached) {
        fetchModels().then((fresh) => fresh && writeCache(fresh)).catch(() => {});
        return cached;
    }
    try {
        const fetched = await fetchModels();
        if (fetched) writeCache(fetched);
        return fetched;
    } catch { return null; }
}

// The ModelWarden provider and its key: MODELWARDEN_API_KEY, as on OpenCode 1.
// Nothing is added while ModelWarden lists no models (it is not reachable).
async function registerV2Provider(ctx) {
    if (typeof ctx.provider?.transform !== "function") return;
    const models = await providerModels();
    const records = Object.entries(models || {}).map(([id, model]) => v2Model(id, model));
    if (records.length === 0) return;
    if (typeof ctx.integration?.transform === "function") {
        await ctx.integration.transform((editor) => {
            try {
                editor.method.update({ integrationID: PROVIDER_ID, method: { type: "env", names: ["MODELWARDEN_API_KEY"] } });
            } catch (error) { console.warn(LOG_PREFIX, "provider key:", error?.message); }
        });
    }
    // OpenCode runs the transform again on every reload, from its own sources.
    await ctx.provider.transform((editor) => {
        try {
            if (editor.get(PROVIDER_ID)) return;
            editor.add({
                info: { id: PROVIDER_ID, name: "ModelWarden", activation: "enabled", integrationID: PROVIDER_ID,
                    package: V2_PACKAGE, settings: { baseURL: resolveProxy().apiBase } },
                models: records,
            });
        } catch (error) { console.warn(LOG_PREFIX, "provider:", error?.message); }
    });
}

// Conversation headers on the ModelWarden provider's requests, and the titles
// OpenCode 2 announces as session events.
async function registerV2Identity(ctx, identity) {
    if (typeof ctx.session?.hook === "function") {
        await ctx.session.hook("model.request", async (event) => {
            const sessionID = event?.sessionID;
            if (event?.model?.providerID !== PROVIDER_ID
                || typeof sessionID !== "string"
                || !/^[\x21-\x7e]+$/.test(sessionID)
                || !event?.headers) return;
            await setIdentityHeaders(event.headers, sessionID, identity);
            // As in OpenCode 1's chat.headers: never delays the request.
            toastLicenseWarning(identity.client, sessionID).catch(() => {});
        }, { providerID: PROVIDER_ID });
    }
    if (typeof ctx.event?.subscribe !== "function") return;
    (async () => {
        for await (const event of ctx.event.subscribe()) {
            const data = event?.data;
            if (typeof data?.sessionID !== "string") continue;
            // Seed the parent cache as in OpenCode 1 (GW-10); a main
            // session's creation event proves the chain ends there.
            if (event.type === "session.created" && !sessionInfos.has(data.sessionID)) {
                remember(sessionInfos, data.sessionID, {
                    parentID: typeof data.parentID === "string" && data.parentID !== "" ? data.parentID : null,
                    agent: typeof data.agent === "string" && data.agent !== "" ? data.agent : null,
                });
            }
            // In the background: a health check never delays an event.
            // Not for a subagent's session, as in OpenCode 1.
            if (event.type === "session.created" && !data.parentID) {
                warnIfUnreachable(identity.client, data.sessionID).catch(() => {});
            }
            if (event.type === "session.idle"
                || (event.type === "session.status" && data?.status?.type === "idle")) {
                void handleSessionStop(identity, data.sessionID).catch(() => {});
            }
            if ((event.type === "session.created" || event.type === "session.renamed")
                && typeof data.title === "string") {
                rememberTitle(data.sessionID, data.title);
            } else if (event.type === "session.deleted") {
                sessionTitles.delete(data.sessionID);
                stopHookActiveSessions.delete(data.sessionID);
                stopLastHandledAt.delete(data.sessionID);
            }
        }
    })().catch(() => {});
}

// The launch marker (1.1.6): every command OpenCode's shell runs carries
// MODELWARDEN_LAUNCHED_BY, so an agent it starts (`pi -p`, `claude -p`,
// `codex exec`) is marked as launched; the pi plugin treats a launched pi that
// is not interactive as a subagent. A fixed value, set on the command's own
// environment (OpenCode 2's shell "create.before" event, probed on 2.3.0;
// OpenCode 1's "shell.env" hook), never on OpenCode's process environment.
// Taint only: this plugin never reads it, and a failure only leaves the
// command unmarked.
const LAUNCHED_BY = "MODELWARDEN_LAUNCHED_BY";
const LAUNCHED_BY_VALUE = "opencode";

function markLaunchEnv(env) {
    try {
        if (env && typeof env === "object") env[LAUNCHED_BY] = LAUNCHED_BY_VALUE;
    } catch {
        // A read-only environment object: this command is not marked.
    }
}

async function registerV2LaunchMarker(ctx) {
    if (typeof ctx.shell?.hook !== "function") return;
    await ctx.shell.hook("create.before", (event) => markLaunchEnv(event?.env));
}

async function setup(ctx) {
    // OpenCode 1 called server() first and its hooks check every call: a v2
    // hook as well would check each call twice.
    if (serverStarted) return;
    if (typeof ctx?.tool?.hook !== "function") {
        // An OpenCode without a tool hook cannot be checked: say so rather
        // than let calls pass silently, unless any copy's server() ran soon:
        // that copy's hooks check the calls, so the warning would be false.
        setTimeout(() => {
            if (!serverStarted && !REGISTRY.started) {
                notify(v2Client(ctx), NO_TOOL_HOOK, "error", (text) => console.error(LOG_PREFIX, text)).catch(() => {});
            }
        }, NO_TOOL_HOOK_GRACE_MS).unref?.();
        return;
    }
    const toolContext = { client: v2Client(ctx), directory: displayPathValue(ctx.location?.directory),
        directoryHeader: displayHeaderValue(ctx.location?.directory),
        host: machineHost(), sendNames: !identityOptedOut(),
        worktree: displayPathValue(ctx.location?.project?.directory) };
    // Every tool call, on any provider, is checked before it runs; a throw
    // refuses that call alone and the model reads the message.
    await ctx.tool.hook("execute.before", (event) => checkToolCall(toolContext,
        { tool: event?.tool, sessionID: event?.sessionID, callID: event?.id, agent: event?.agent },
        { args: event?.input }));
    await ctx.tool.hook("execute.after", (event) => handleToolExecuteAfterV2(toolContext, event));
    // The provider, conversation headers and session-mode commands come after
    // the safety check, and a failure there never undoes it.
    try { await registerV2Provider(ctx); } catch (error) { console.warn(LOG_PREFIX, "provider:", error?.message); }
    try { await registerV2Identity(ctx, toolContext); } catch (error) { console.warn(LOG_PREFIX, "headers:", error?.message); }
    try { await registerV2SessionModes(ctx); } catch (error) { console.warn(LOG_PREFIX, "session modes:", error?.message); }
    try { await registerV2LaunchMarker(ctx); } catch (error) { console.warn(LOG_PREFIX, "launch marker:", error?.message); }
}

// Session modes on OpenCode 2, which has no config hook: the same commands
// through its command domain (probed on 2.0.32). Running one calls
// `execute({ sessionID, prompt: { text }, delivery })`, and nothing it does
// reaches the model. As on OpenCode 1 it reports the switch and always
// throws, so OpenCode shows ModelWarden's answer; there are no toasts on
// OpenCode 2, so the answer is also a log line.
async function registerV2SessionModes(ctx) {
    if (typeof ctx.command?.transform !== "function") return;
    await ctx.command.transform((editor) => {
        for (const [name, { mode, description }] of SESSION_MODE_COMMANDS) {
            editor.add({
                name, description,
                execute: async (input) => {
                    let result = { ok: false, message: "ModelWarden: the mode switch failed, so nothing changed." };
                    try { result = await switchSessionMode(v2Client(ctx), input?.sessionID, mode, input?.prompt?.text); } catch {}
                    console.warn(LOG_PREFIX, result.message);
                    throw new Error(result.message);
                },
            });
        }
        editor.add({
            name: SESSION_JUDGE_COMMAND,
            description: SESSION_JUDGE_DESCRIPTION,
            execute: async (input) => {
                let result = { ok: false, message: "ModelWarden: the judge instructions update failed, so nothing changed." };
                try { result = await updateJudgeInstructions(v2Client(ctx), input?.sessionID, input?.prompt?.text); } catch {}
                console.warn(LOG_PREFIX, result.message);
                throw new Error(result.message);
            },
        });
        for (const [name, { description }] of PLUGIN_COMMANDS) {
            editor.add({ name, description, execute: async () => answerPluginCommand(v2Client(ctx), name) });
        }
    });
}

// Opt-in post-tool secret output redaction (`#29869` Phase 2). Inert when off/absent.
async function requestOutputRedaction(sessionID, toolCallID, toolName, payload, redaction, outcome = "ran") {
    const failClosed = redaction.fail_policy === "fail_closed";
    let encodedBytes = Infinity;
    try {
        encodedBytes = typeof payload === "string"
            ? Buffer.byteLength(payload, "utf8")
            : Buffer.byteLength(JSON.stringify(payload), "utf8");
    } catch {
        encodedBytes = Infinity;
    }
    if (encodedBytes > OUTPUT_REDACTION_MAX_BYTES) {
        return failClosed
            ? { action: "block", reason: "ModelWarden blocked this tool output: exceeded 512 KiB redaction inspection limit under fail-closed policy." }
            : { action: "allow" };
    }
    const proxy = resolveProxy();
    const resolvedSession = typeof sessionID === "string" && sessionID !== ""
        ? (cachedRootSession(sessionID) ?? sessionID)
        : "opencode-session";
    const safeSession = resolvedSession;
    const safeCallId = sanitizeLabel(toolCallID, 256);
    const safeTool = typeof toolName === "string" && toolName !== "" ? toolName : undefined;
    let res;
    try {
        ({ response: res } = await modelWardenFetch("/hooks/tool-outcome", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                client: HOOK_CLIENT,
                session_id: safeSession,
                ...(safeCallId ? { tool_use_id: safeCallId } : {}),
                ...(safeTool ? { tool_name: safeTool } : {}),
                outcome,
                tool_result: payload,
            }),
            signal: AbortSignal.timeout(OUTCOME_TIMEOUT_MS),
        }, proxy, { sessionId: safeSession, maxBytes: MAX_OUTCOME_RESPONSE_BYTES }));
    } catch {
        return failClosed
            ? { action: "block", reason: "ModelWarden output redaction failed closed: local proxy could not be reached." }
            : { action: "allow" };
    }
    if (!res || res.status !== 200) {
        return failClosed
            ? { action: "block", reason: `ModelWarden output redaction failed closed: proxy returned HTTP ${res?.status ?? "error"}.` }
            : { action: "allow" };
    }
    let answer;
    try { answer = await res.json(); } catch { answer = null; }
    if (!isPlainRecord(answer)) {
        return failClosed
            ? { action: "block", reason: "ModelWarden output redaction failed closed: unreadable proxy response." }
            : { action: "allow" };
    }
    if (answer.extension_action === "block") {
        if (answer.redacted_content !== undefined) {
            return failClosed
                ? { action: "block", reason: "ModelWarden output redaction failed closed: contradictory proxy response." }
                : { action: "allow" };
        }
        return {
            action: "block",
            reason: typeof answer.extension_block_reason === "string" && answer.extension_block_reason !== ""
                ? answer.extension_block_reason
                : "ModelWarden blocked this tool output because it contained sensitive credentials.",
        };
    }
    if (answer.extension_action === "redact") {
        if (isPlainRecord(answer.redacted_content)) {
            return { action: "redact", content: answer.redacted_content };
        }
        return failClosed
            ? { action: "block", reason: "ModelWarden output redaction failed closed: invalid redacted proxy response." }
            : { action: "allow" };
    }
    if (
        answer.extension_action === "allow"
        || answer.extension_action === "none"
        || (answer.extension_action === undefined && answer.recorded === true)
    ) {
        return { action: "allow" };
    }
    // R6-1: semantically invalid HTTP 200 fails closed.
    return failClosed
        ? { action: "block", reason: "ModelWarden output redaction failed closed: invalid proxy response action." }
        : { action: "allow" };
}

async function handleToolExecuteAfterV1(context, input, output) {
    const redaction = lookupOutputRedaction(resolveProxy().origin, input?.sessionID);
    if (!redaction || !output || typeof output !== "object") return;
    const failClosed = redaction.fail_policy === "fail_closed";
    try {
        const payload = {};
        if (typeof output.output === "string") payload.output = output.output;
        if (output.metadata !== undefined) payload.metadata = output.metadata;
        if (Object.keys(payload).length === 0) return;
        const outcome = input?.isError === true || input?.status === "error" || input?.status === "failed" ? "failed" : "ran";
        const wireSession = typeof input?.sessionID === "string" && input.sessionID !== ""
            ? (cachedRootSession(input.sessionID) ?? await rootSessionOf(context?.client, input.sessionID))
            : input?.sessionID;
        const verdict = await requestOutputRedaction(wireSession, input?.callID, input?.tool, payload, redaction, outcome);
        if (verdict.action === "block") {
            output.output = verdict.reason;
            if (output.metadata !== undefined) output.metadata = {};
        } else if (verdict.action === "redact") {
            // R8-33: all-or-nothing schema check before mutating output fields.
            const needOutput = "output" in payload;
            const needMetadata = "metadata" in payload;
            const validOutput = !needOutput || typeof verdict.content.output === "string";
            const validMetadata = !needMetadata || Object.hasOwn(verdict.content, "metadata");
            if (!validOutput || !validMetadata) {
                if (failClosed) {
                    output.output = "ModelWarden output redaction failed closed: invalid redacted proxy response.";
                    if (output.metadata !== undefined) output.metadata = {};
                }
                return;
            }
            if (needOutput) output.output = verdict.content.output;
            if (needMetadata && output.metadata !== undefined) output.metadata = verdict.content.metadata;
        }
    } catch {
        if (failClosed) {
            output.output = "ModelWarden output redaction failed closed: internal hook error.";
            if (output.metadata !== undefined) output.metadata = {};
        }
    }
}

async function handleToolExecuteAfterV2(context, event) {
    const redaction = lookupOutputRedaction(resolveProxy().origin, event?.sessionID);
    if (!redaction || !event || typeof event !== "object") return;
    const failClosed = redaction.fail_policy === "fail_closed";
    const isCompleted = event.status === "completed";
    const outcome = isCompleted ? "ran" : "failed";
    const result = event.result && typeof event.result === "object" ? event.result : null;
    const hasStringError = !isCompleted && typeof event.error === "string" && event.error !== "";
    if (!result && !hasStringError) return;
    try {
        const payload = {};
        const contentArr = result && Array.isArray(result.content) ? result.content : null;
        const textIndices = [];
        const texts = [];
        if (result) {
            if (typeof result.output === "string") payload.output = result.output;
            if (contentArr) {
                for (let i = 0; i < contentArr.length; i += 1) {
                    const item = contentArr[i];
                    if (item && item.type === "text" && typeof item.text === "string") {
                        textIndices.push(i);
                        texts.push(item.text);
                    }
                }
                if (texts.length > 0) payload.texts = texts;
            }
            if (result.metadata !== undefined) payload.metadata = result.metadata;
        }
        if (hasStringError) payload.error = event.error;
        if (Object.keys(payload).length === 0) return;
        const wireSession = typeof event.sessionID === "string" && event.sessionID !== ""
            ? (cachedRootSession(event.sessionID) ?? await rootSessionOf(context?.client, event.sessionID))
            : event.sessionID;
        const verdict = await requestOutputRedaction(wireSession, event.id, event.tool, payload, redaction, outcome);
        if (verdict.action === "block") {
            if (result) {
                result.output = verdict.reason;
                if (contentArr) result.content = [{ type: "text", text: verdict.reason }];
                if (result.metadata !== undefined) result.metadata = {};
            }
            if (hasStringError) event.error = verdict.reason;
        } else if (verdict.action === "redact") {
            // R8-33: all-or-nothing schema check before mutating any field.
            const needOutput = "output" in payload;
            const needTexts = textIndices.length > 0;
            const needMetadata = "metadata" in payload;
            const needError = hasStringError;
            const validOutput = !needOutput || typeof verdict.content.output === "string";
            const validTexts = !needTexts
                || (Array.isArray(verdict.content.texts)
                    && verdict.content.texts.length === textIndices.length
                    && verdict.content.texts.every((t) => typeof t === "string"));
            const validMetadata = !needMetadata || Object.hasOwn(verdict.content, "metadata");
            const validError = !needError || typeof verdict.content.error === "string";
            if (!validOutput || !validTexts || !validMetadata || !validError) {
                if (failClosed) {
                    const msg = "ModelWarden output redaction failed closed: invalid redacted proxy response.";
                    if (result) {
                        result.output = msg;
                        if (contentArr) result.content = [{ type: "text", text: msg }];
                        if (result.metadata !== undefined) result.metadata = {};
                    }
                    if (hasStringError) event.error = msg;
                }
                return;
            }
            if (result) {
                if (needOutput) result.output = verdict.content.output;
                if (contentArr && needTexts) {
                    for (let k = 0; k < textIndices.length; k += 1) {
                        contentArr[textIndices[k]] = { ...contentArr[textIndices[k]], text: verdict.content.texts[k] };
                    }
                }
                if (needMetadata && result.metadata !== undefined) result.metadata = verdict.content.metadata;
            }
            if (needError) event.error = verdict.content.error;
        }
    } catch {
        if (failClosed) {
            const msg = "ModelWarden output redaction failed closed: internal hook error.";
            if (result) {
                result.output = msg;
                if (Array.isArray(result.content)) result.content = [{ type: "text", text: msg }];
                if (result.metadata !== undefined) result.metadata = {};
            }
            if (hasStringError) event.error = msg;
        }
    }
}

// Exposed for the discovery fixture as a property, not a module export:
// OpenCode 1 calls every function the module exports as a plugin.
ModelWardenPlugin.keyHelperInvocation = keyHelperInvocation;
ModelWardenPlugin._contract = {
    sanitizeLabel,
    inspectDestination,
    displayOrigin,
    escapeRecords,
    readOwnedFile,
    parseModeDuration,
    switchSessionMode,
    parseJudgeDirective,
    updateJudgeInstructions,
    keyFor,
    rememberOutputRedaction,
    lookupOutputRedaction,
    rememberHookBudget,
    lookupHookBudget,
    handleToolExecuteAfterV1,
    handleToolExecuteAfterV2,
    fnv1a32,
    orderEndpoints,
    endpointHealthFilePath,
    readEndpointHealth,
    writeEndpointHealth,
    markEndpointUnhealthy,
    clearEndpointUnhealthy,
    resolveProxy,
    modelWardenFetch,
    isFailoverEligibleError,
    isFailoverEligibleResponse,
    resolveStopTimeoutMs,
    truncateUtf8Bytes,
    handleSessionStop,
    resetStopHookGuard,
    stopHookActiveSessions,
    stopInFlightSessions,
    stopLastHandledAt,
    sessionInfos,
    sessionRoots,
    STOP_DEDUPE_COOLDOWN_MS,
};

export default { id: "modelwarden", setup, server: ModelWardenPlugin };
