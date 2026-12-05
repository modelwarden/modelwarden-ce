// ModelWarden plugin for OpenCode 1 and OpenCode 2. Install: save this file as
// ~/.config/opencode/plugins/modelwarden-opencode.js and restart OpenCode.
// OpenCode 2 loads plugins only from `.js` and `.ts` files in that folder. It
// ignores the older install, a "plugin": ["file:///…/modelwarden-opencode.mjs"]
// entry in opencode.json, without any warning, and earlier ModelWarden builds do
// not load in OpenCode 2 at all. Remove that entry when you install this file:
// OpenCode 1 would load both.
import { spawn } from "node:child_process";
import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import { readdir, readFile, stat } from "node:fs/promises";
import { homedir, hostname } from "node:os";
import { dirname, join, posix, win32 } from "node:path";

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

// A directory outside a git repository belongs to OpenCode's global project,
// whose worktree is the root; the audit project label should name the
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
function setIdentityHeaders(headers, sessionID, identity) {
    for (const name of Object.keys(headers)) {
        if (IDENTITY_HEADERS.includes(name.toLowerCase())) {
            delete headers[name];
        }
    }
    // A subagent's model requests name the root conversation, as its tool-call
    // hook does, so the proxy-path dedupe sees one session (GW-10). Cache-only:
    // a miss keeps the child for this request and fills the cache for the next.
    const root = cachedRootSession(sessionID);
    headers["x-modelwarden-session"] = typeof root === "string" ? root : sessionID;
    if (typeof root !== "string") fillRootSession(identity.client, sessionID);
    headers["x-modelwarden-client"] = "opencode";
    headers["x-modelwarden-client-version"] = PLUGIN_VERSION;
    if (identity.directory) headers["x-modelwarden-client-cwd"] = identity.directory;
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
    const home = require("os").homedir();
    const xdg = process.env.XDG_CACHE_HOME;
    return require("path").join(xdg || require("path").join(home, ".cache"), "opencode");
}

function cacheTtl(models) {
    return Object.values(models || {}).some(
        (model) => model?.limit?.context === 0
    ) ? UNKNOWN_CACHE_TTL_MS : CACHE_TTL_MS;
}

async function readCache() {
    try {
        const raw = await require("fs/promises").readFile(
            require("path").join(getCacheDir(), CACHE_FILE), "utf8");
        const p = JSON.parse(raw);
        if (p && p.models && p.version === CACHE_SCHEMA_VERSION) {
            if (Date.now() - new Date(p.fetchedAt).getTime() < cacheTtl(p.models)) return p.models;
        }
    } catch {} return null;
}

async function writeCache(models) {
    try {
        await require("fs/promises").mkdir(getCacheDir(), { recursive: true });
        await require("fs/promises").writeFile(
            require("path").join(getCacheDir(), CACHE_FILE),
            JSON.stringify({ version: CACHE_SCHEMA_VERSION, fetchedAt: new Date().toISOString(), models }), "utf8");
    } catch (e) { console.warn(LOG_PREFIX, "cache write:", e.message); }
}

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
const KEY_HELPER_TIMEOUT_MS = 10000;
const KEY_HELPER_OUTPUT_MAX = 16 * 1024;
const KEY_HELPER_TTL_SECS = 300;
const KEY_HELPER_TTL_MAX_SECS = 86400;
// Named in the 401 messages; never the key itself.
const KEY_SETTINGS = "MODELWARDEN_API_KEY, MODELWARDEN_CLIENT_KEY_HELPER or the apiKey of the modelwarden "
    + "provider in opencode.json";
let providerEntryKey = null;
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

// A small file that must belong to the current user. On POSIX a file another
// user owns or can write is refused, because it could send this plugin (and
// its key) to a different server; privateOnly also refuses one others can read.
function readOwnedFile(file, privateOnly = false) {
    const fd = openSync(file, "r");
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

// The folder of client.json, where the proxy also keeps its session-mode
// ledger (Offline).
function sessionModeDir(env) {
    const file = discoveryFilePath(env);
    if (!file) return "";
    return process.platform === "win32" ? win32.dirname(file) : posix.dirname(file);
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

// The running proxy's discovery file: { origin, clientKey } when it is valid
// and its proxy runs, { note } when it is ignored, {} when there is none.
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
    if (typeof document.base_url !== "string" || !isHttpUrl(document.base_url)) {
        return { note: `discovery file ${file} ignored: no usable base_url` };
    }
    if (!Number.isSafeInteger(document.pid) || document.pid <= 0) {
        return { note: `discovery file ${file} ignored: no usable pid` };
    }
    if (!processIsAlive(document.pid)) {
        return { note: `discovery file ${file} ignored: its proxy (pid ${document.pid}) is not running` };
    }
    const clientKey = document.client_key && typeof document.client_key === "object"
        ? document.client_key : { kind: "none" };
    return { origin: proxyOrigin(document.base_url), clientKey };
}

// The proxy for one request: { origin, apiBase, source, discovery }.
function resolveProxy(env = process.env) {
    const explicit = firstNonEmpty(env.MODELWARDEN_BASE_URL);
    const discovery = explicit ? {} : readDiscovery(env);
    if (discovery.note && !discoveryNotes.has(discovery.note)) {
        discoveryNotes.add(discovery.note);
        console.warn(LOG_PREFIX, discovery.note);
    }
    let origin;
    let source;
    if (explicit) [origin, source] = [proxyOrigin(explicit), "MODELWARDEN_BASE_URL"];
    else if (discovery.origin) [origin, source] = [discovery.origin, "discovery"];
    else if (isHttpUrl(API_BASE)) [origin, source] = [proxyOrigin(API_BASE), "download"];
    else [origin, source] = [BUILT_IN_ORIGIN, "built-in"];
    return { origin, apiBase: origin + "/v1", source, discovery };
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
        const invocation = keyHelperInvocation(process.platform, command, process.env.ComSpec);
        let child;
        try {
            child = spawn(invocation.shell, invocation.args,
                { env: process.env, stdio: ["ignore", "pipe", "ignore"], windowsHide: true, ...invocation.options });
        } catch (error) {
            reject(keyFailure(`the client key helper could not start (${error.code ?? error.message})`));
            return;
        }
        let output = "";
        let settled = false;
        const finish = (error, value) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            if (error) reject(error);
            else resolve(value);
        };
        const timer = setTimeout(() => {
            child.kill("SIGKILL");
            finish(keyFailure(`the client key helper did not finish within ${KEY_HELPER_TIMEOUT_MS / 1000} s`));
        }, KEY_HELPER_TIMEOUT_MS);
        child.stdout.on("data", (chunk) => {
            output += chunk;
            if (output.length > KEY_HELPER_OUTPUT_MAX) {
                child.kill("SIGKILL");
                finish(keyFailure("the client key helper printed too much output"));
            }
        });
        child.on("error", (error) =>
            finish(keyFailure(`the client key helper could not start (${error.code ?? error.message})`)));
        child.on("close", (code, signal) => {
            if (code !== 0) {
                finish(keyFailure(`the client key helper exited with ${signal ?? `status ${code}`}`));
                return;
            }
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
async function keyFor(proxy, refresh = false) {
    if (providerEntryKey) return { value: providerEntryKey, source: "provider" };
    const envKey = firstNonEmpty(process.env.MODELWARDEN_API_KEY);
    if (envKey) return { value: envKey, source: "env" };
    const helper = firstNonEmpty(process.env.MODELWARDEN_CLIENT_KEY_HELPER);
    if (helper) return { value: await helperKey(helper, refresh), source: "helper" };
    if (proxy.source === "discovery") return { value: discoveryKey(proxy.discovery), source: "discovery" };
    return { value: "", source: "none" };
}

// One request to ModelWarden at `proxy` (default: resolved now) with its key.
// When the proxy rejects a helper's key, the helper runs once more and the
// request is sent again once. Resolves { response, proxy }.
async function modelWardenFetch(path, init = {}, proxy = resolveProxy()) {
    const send = async (refresh) => {
        const key = await keyFor(proxy, refresh);
        const headers = { ...(init.headers || {}) };
        if (key.value) headers.Authorization = "Bearer " + key.value;
        return { key, response: await fetch(proxy.apiBase + path, { ...init, headers }) };
    };
    let { key, response } = await send(false);
    if (response.status === 401 && key.source === "helper") {
        helperCache = null;
        ({ response } = await send(true));
    }
    return { response, proxy };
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
    await notify(client, warning.message, "warning");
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
// auditing it again. In this Free build a call that needs confirmation
// is blocked immediately; OpenCode's own permission rules still apply otherwise.
const HOOK_CLIENT = "opencode";

const JUDGE_BUDGET_MS = 240000;

const NETWORK_GRACE_MS = 55000;

function hookTimeoutMs() { return JUDGE_BUDGET_MS + NETWORK_GRACE_MS; }
// A verdict slower than this shows one toast that evaluation is still
// in progress.
const WAITING_NOTICE_MS = 15000;
// Tools that act on OpenCode itself (its todo list, a question to the user):
// never checked, no request.
const HARNESS_ONLY_TOOLS = ["todowrite", "todoread", "question"];
const TRUE_VALUES = ["1", "true", "yes", "on"];
// Refusal codes passed through unchanged if returned by the gateway.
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
    const clean = String(text ?? "").replace(/[\u0000-\u001f\u007f]+/g, " ").trim();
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

// Claude Code's SessionStart health check: once per new conversation, say so
// when ModelWarden is unreachable, since every tool call will then be blocked
// (or, with fail-open, run unchecked). A reachable proxy says nothing.
async function warnIfUnreachable(client, sessionID) {
    // One set for every loaded copy (S6f's registry), so two copies warn once.
    const checked = (REGISTRY.healthChecked ??= new Set());
    if (checked.has(sessionID)) return;
    checked.add(sessionID);
    if (checked.size > 256) checked.delete(checked.values().next().value);
    const origin = resolveProxy().origin;
    let detail;
    try {
        const res = await fetch(origin + "/health", { signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS) });
        if (res.status === 200) return;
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
    await notify(client, `ModelWarden is not reachable at ${origin} (${detail}); ${consequence}.`, "warning");
}

// The verdict's audit event path on the proxy that answered, when
// it names one.
function auditLink(details, origin) {
    const path = details?.audit_url;
    return typeof path === "string" && AUDIT_PATH.test(path) ? origin + path : null;
}

// The client key goes only in the Authorization header: never logged, never
// part of a message.
async function postToolCall(payload, proxy, timeoutMs = hookTimeoutMs()) {
    const { response: res } = await modelWardenFetch("/hooks/tool-call", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
        signal: AbortSignal.timeout(timeoutMs),
    }, proxy);
    return { status: res.status, body: await res.text() };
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
        + "verdicts are recorded, nothing is blocked (default 2h; for example 30m, 8h, 24h)" }],
    ["modelwarden-heuristics-only", { mode: "heuristics_only", description: "ModelWarden Heuristics only for this "
        + "session: hard rules still block, the judge is off (default 2h; for example 30m, 8h, 24h)" }],
    ["modelwarden-offline", { mode: "offline", description: "ModelWarden Offline for this session: ModelWarden is "
        + "skipped entirely, as if it were not installed (default 2h; for example 30m, 8h, 24h)" }],
    ["modelwarden-on", { mode: "on", description: "End this session's ModelWarden mode (Audit, Heuristics only or "
        + "Offline): ModelWarden checks every tool call fully again" }],
]);
const SESSION_MODE_TEMPLATE = "This command is handled by ModelWarden's plugin, which switches the session "
    + "and stops the command before it reaches you. If you can read this, the plugin did not run and nothing "
    + "was changed; tell the user that ModelWarden's session mode could not be switched.";
const SESSION_MODE_TIMEOUT_MS = 5000;
const MODE_DEFAULT_SECS = 7200;
const MODE_MIN_SECS = 60;
const MODE_MAX_SECS = 86400;

// A duration such as `30m`, `2h` or `90 min`; none means 2 hours. Returns
// `{ secs }` or `{ error }` (Claude Code's grammar).
function parseModeDuration(text) {
    const raw = typeof text === "string" ? text.trim() : "";
    if (raw === "") return { secs: MODE_DEFAULT_SECS };
    const match = /^(\d{1,5})\s*(m|min|mins|minute|minutes|h|hr|hrs|hour|hours)$/i.exec(raw);
    if (!match) return { error: `"${raw.slice(0, 40)}" is not a duration; use for example 30m, 2h or 8h` };
    const secs = Number(match[1]) * (match[2].toLowerCase().startsWith("h") ? 3600 : 60);
    if (secs < MODE_MIN_SECS || secs > MODE_MAX_SECS) return { error: "a mode lasts between 1 minute and 24 hours" };
    return { secs };
}

// What the switch did, as `{ ok, message }`; never throws. The mode is set on
// the root conversation, where calls from its subagents are enforced; a failed
// lookup keeps this session (GW-10).
async function switchSessionMode(client, sessionID, mode, args) {
    if (typeof sessionID !== "string" || sessionID === "") {
        return { ok: false, message: "ModelWarden: OpenCode sent no session id, so the mode was not changed." };
    }
    const root = await rootSessionOf(client, sessionID);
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
        }, proxy));
        answer = await res.json().catch(() => undefined);
    } catch (error) {
        if (error?.clientKey) return { ok: false, message: `ModelWarden: ${error.message}, so the mode was not changed.` };
        return { ok: false, message: `ModelWarden at ${proxy.origin} could not be reached (${error?.message}), `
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

// This plugin's own commands: report the switch, toast the answer and always
// throw, so no path lets the command reach the model.
async function stopModeCommand(client, input, mode) {
    let result = { ok: false, message: "ModelWarden: the mode switch failed, so nothing changed." };
    try { result = await switchSessionMode(client, input?.sessionID, mode, input?.arguments); } catch {}
    notify(client, result.message, result.ok ? "success" : "error").catch(() => {});
    throw new Error(result.message);
}

// `/modelwarden-status` and `/modelwarden-refresh`, so OpenCode has the same
// commands as the other plugins. OpenCode answers them itself, as the session
// modes above: the answer is a toast (OpenCode 1) and the command's error text,
// and nothing reaches the model.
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
        const raw = await require("fs/promises").readFile(require("path").join(getCacheDir(), CACHE_FILE), "utf8");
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

// The status lines, one `name: value` each.
async function statusLines() {
    const proxy = resolveProxy();
    let reach = "does not answer";
    try {
        const res = await fetch(proxy.origin + "/health", { signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS) });
        reach = res.status === 200 ? "answers" : `answers with HTTP ${res.status}`;
    } catch {}
    let key;
    try { key = KEY_SOURCES[(await keyFor(proxy)).source] ?? "found"; }
    catch (error) { key = `missing: ${boundedReason(error.message)}`; }
    const saved = await savedCatalog();
    return [
        "ModelWarden status",
        `plugin: ${PLUGIN_VERSION}`,
        `proxy: ${reach} (${proxy.origin})`,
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
// MODELWARDEN_SEND_CONTEXT set to 0, false, no or off sends none.
const CONTEXT_MAX_MESSAGES = 8;
const CONTEXT_MAX_MESSAGE_CHARS = 2000;
const SUBAGENT_PARENT_MESSAGES = 3;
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
const RECORD_INPUT_CHARS = 300;
const RECORD_NAME = /^[A-Za-z0-9_.:-]{1,120}$/;
const EARLIER_OMITTED = "[earlier steps omitted]";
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

// A long text cut to twice `limit` in UTF-16 units: still more code points
// than the limit, so later steps read a bounded amount.
function bounded(text, limit) {
    return text.length > 2 * limit + 2 ? text.slice(0, 2 * limit + 2) : text;
}

// At most `limit` characters, cut between code points so no emoji is split in
// two.
function clip(text, limit = CONTEXT_MAX_MESSAGE_CHARS) {
    const chars = Array.from(wellFormed(bounded(text, limit)));
    return chars.length > limit ? chars.slice(0, limit - 1).join("") + "…" : chars.join("");
}

// The length in code points, or Infinity past the bounded length.
function codePoints(text) {
    return text.length > 2 * CONTEXT_MAX_MESSAGE_CHARS + 2 ? Infinity : Array.from(text).length;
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

// Text to send: escaped, then clipped. Escaping only adds text before a match,
// so a later cut can never leave an unescaped record behind; the bounded cut
// before escaping only shortens it.
function escapedText(text, limit = CONTEXT_MAX_MESSAGE_CHARS) {
    return clip(escapeRecords(bounded(text, limit)), limit);
}

// A tool call's arguments as JSON, shortest values first: a path or a flag
// stays visible when a long value (a file's new content) is clipped.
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
    const call = `[tool call ${name}: ${escapedText(recordInput(part.state.input), RECORD_INPUT_CHARS)}]`;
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
const QUESTION_CHARS = 200;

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
            ? clip(questions[index].question.trim(), QUESTION_CHARS)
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

// A message's pieces in at most CONTEXT_MAX_MESSAGE_CHARS. When they do not
// fit, whole pieces are dropped from the oldest end, so the newest records
// survive and none is cut in the middle.
function newestPieces(label, pieces) {
    const whole = labelFor(label, pieces[0]) + pieces.join("\n");
    if (codePoints(whole) <= CONTEXT_MAX_MESSAGE_CHARS) return wellFormed(whole);
    const kept = [];
    let used = codePoints(label) + EARLIER_OMITTED.length;
    for (let index = pieces.length - 1; index >= 0; index -= 1) {
        const size = codePoints(pieces[index]) + 1;
        if (used + size > CONTEXT_MAX_MESSAGE_CHARS) break;
        kept.unshift(pieces[index]);
        used += size;
    }
    // A newest piece too long by itself (one long text) is clipped.
    if (kept.length === 0) {
        return clip(label + (pieces.length > 1 ? `${EARLIER_OMITTED}\n` : "") + pieces[pieces.length - 1]);
    }
    return wellFormed(label + [EARLIER_OMITTED, ...kept].join("\n"));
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

// A Workspace wake line, the notice a terminal workspace types into the session
// when a shared post arrives ("[Workspace Notice] New for), is never the user's
// request: it takes no earlier-request slot. The exact shape only, the same as
// the proxy's R36 WAKE_LINE (judge_context.rs), which labels the ones the judge
// sees (Claude Code plugin 0.3.20, 2026-10-25).
const WAKE_LINE =
    /^\s*(?:\[typed while the agent was working\] |\[typed, not yet shown to the agent\] )?\[Workspace Notice\] New for [^:\n]{1,80}: [^\n]{0,600}Read them with workspace_messages[^\n]{0,80}\s*$/;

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
    if (WAKE_LINE.test(text)) return "";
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
            ? [{ role, content: newestPieces(subagent ? SUBAGENT_LABEL : "", pieces) }] : [];
        return [...entries, ...answers];
    }
    const text = role === "user" ? writtenText(message?.parts) : "";
    if (!text) return [];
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
    // The gateway accepts only short ASCII labels and would refuse the whole
    // call otherwise; an unusable id is left out, never made a verdict input.
    if (SUBAGENT_ID.test(sessionID)) identity.agent_id = sessionID;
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

// The conversation's own context: its first user words when they are ready by
// the deadline (a long resumed conversation still sends its newest messages,
// a mid-turn stop included), then up to `earlierUsers` of the user's requests
// from before the newest messages (the scan, or the cache once the scan has
// outrun them), then the newest messages. A changed instruction thus outlives a
// long run of tool calls, as in the Claude Code plugin. Both fetches run at once.
async function conversation(client, sessionID, limit, subagent, deadline, currentCall, earlierUsers = 0) {
    // Handled at once: a full fetch that fails before the tail answers must not
    // become an unhandled rejection (Node ends the process on one).
    const firstFetch = (subagent ? Promise.resolve(null) : firstUserEntry(client, sessionID)).catch(() => undefined);
    const scan = earlierUsers > 0 ? limit + CONTEXT_EARLIER_SCAN : limit;
    const fetched = (await byDeadline(recentMessages(client, sessionID, scan), deadline)) ?? [];
    if (!subagent) rememberUserRequests(sessionID, fetched);
    const recent = fetched.slice(-limit);
    const earlier = earlierUsers > 0 ? earlierRequests(sessionID, fetched, recent, earlierUsers) : [];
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
        const messages = await conversation(client, sessionID, CONTEXT_MAX_MESSAGES, false, deadline, currentCall,
            CONTEXT_EARLIER_USER_MESSAGES);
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
    const [parentEntries, own] = await Promise.all([
        conversation(client, contextParent, SUBAGENT_PARENT_MESSAGES, parentSubagent, deadline, currentCall,
            parentSubagent ? 0 : CONTEXT_EARLIER_USER_MESSAGES),
        conversation(client, sessionID, CONTEXT_MAX_MESSAGES - SUBAGENT_PARENT_MESSAGES, true, deadline, currentCall),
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
    // Offline (the owner's signed grant for this session, or for the parent
    // conversation of a subagent, as Claude Code's subagents share theirs): as
    // if ModelWarden were not installed.
    if (await offlineFor(context.client, sessionID)) return;
    // A subagent's call belongs to the conversation that started it, as Claude
    // Code reports it: the root session is the enforcement key (stop, mode,
    // streak) and the child stays the display-only agent id. Any failure keeps
    // the child, never no session (GW-10).
    const root = await rootSessionOf(context.client, sessionID);
    // Display only, never a verdict input: a subagent's child session id and
    // agent name, as Claude Code sends them on every tool call. The root walk
    // above filled this cache.
    const subagent = subagentIdentity(sessionID, input?.agent);
    const payload = { client: HOOK_CLIENT, session_id: root, tool_name: tool,
        tool_input: output?.args ?? null, plugin_version: PLUGIN_VERSION };
    
    if (typeof input.callID === "string" && /^[\x21-\x7e]{1,256}$/.test(input.callID)) {
        payload.tool_use_id = input.callID;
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
    }
    let response;
    const proxy = resolveProxy();
    const hookTimeout = hookTimeoutMs();
    const waiting = setTimeout(() => { notify(context.client, `ModelWarden is still checking a ${tool} call.`, "info").catch(() => {}); }, WAITING_NOTICE_MS);
    try {
        response = await postToolCall(payload, proxy, hookTimeout);
    } catch (error) {
        return cannotCheck(error?.clientKey ? error.message
            : error?.name === "TimeoutError" ? `no verdict within ${hookTimeout / 1000} s`
            : `ModelWarden at ${proxy.apiBase} is unreachable`, context.client);
    } finally {
        clearTimeout(waiting);
    }
    if (response.status === 401) {
        return cannotCheck(`ModelWarden rejected the client key (HTTP 401); check ${KEY_SETTINGS}`, context.client);
    }
    if (response.status !== 200) return cannotCheck(`ModelWarden returned HTTP ${response.status}`, context.client);
    let verdict;
    try { verdict = JSON.parse(response.body); } catch { return cannotCheck("ModelWarden returned an unreadable verdict", context.client); }
    // Never delays the call; a failed toast changes nothing.
    showLicenseWarning(context.client, sessionID, verdict?.license_warning).catch(() => {});
    if (verdict?.decision === "deny" && LICENSE_REFUSAL_CODES.includes(verdict.code)) {
        throw new Error(typeof verdict.reason === "string" && verdict.reason.trim() !== ""
            ? verdict.reason : "ModelWarden needs a valid licence before it can check tool calls.");
    }
    // Some reasons already start with "ModelWarden:"; the
    // message names ModelWarden once.
    const stated = typeof verdict?.reason === "string"
        ? boundedReason(verdict.reason).replace(/^ModelWarden:\s*/, "") : "";
    const reason = stated !== "" ? stated : "ModelWarden safety policy";
    const link = auditLink(verdict?.details, proxy.origin);
    const explained = link ? `${reason} (details: ${link})` : reason;
    switch (verdict?.decision) {
        case "none":
            if (typeof verdict.notice === "string" && verdict.notice !== "") {
                notify(context.client, verdict.notice, "info").catch(() => {});
            }
            return;
        case "deny":
            throw new Error(`Blocked by ModelWarden: ${explained}`);
        case "ask": throw new Error(`Blocked by ModelWarden: ${explained}`);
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
    });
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
    // works in; the host name and the opt-out are read once.
    const directory = displayHeaderValue(pluginInput?.directory);
    const host = machineHost();
    const sendNames = !identityOptedOut();
    const toolContext = { client: pluginInput?.client, directory, host, sendNames,
        worktree: displayHeaderValue(pluginInput?.worktree) };
    return {
        // Session events carry each conversation's current title and parent.
        event: async ({ event }) => {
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
            }
        },
        "chat.headers": async (input, output) => {
            const sessionID = input?.sessionID;
            if (input?.model?.providerID !== PROVIDER_ID
                || typeof sessionID !== "string"
                || !/^[\x21-\x7e]+$/.test(sessionID)
                || !output?.headers) return;
            setIdentityHeaders(output.headers, sessionID, toolContext);
            // Never delays the request; a failed check only skips the toast.
            toastLicenseWarning(pluginInput?.client, sessionID).catch(() => {});
        },
        // Every tool call, on any provider, is checked before it runs.
        "tool.execute.before": async (input, output) => checkToolCall(toolContext, input, output),
        // Every shell command carries the launch marker (OpenCode 1's hook).
        "shell.env": async (_input, output) => markLaunchEnv(output?.env),
        // A /command's template is stored like typed text: remember which it was.
        // ModelWarden's own commands switch the session's mode instead and never
        // reach the model.
        "command.execute.before": async (input, output) => {
            const own = SESSION_MODE_COMMANDS.get(input?.command);
            if (own) return stopModeCommand(pluginInput?.client, input, own.mode);
            if (PLUGIN_COMMANDS.has(input?.command)) return answerPluginCommand(pluginInput?.client, input.command);
            rememberCommand(input, output);
        },
        config: async (config) => {
            warnAboutOldInstall(config, pluginInput?.client);
            config.command = config.command || {};
            for (const [name, { description }] of SESSION_MODE_COMMANDS) {
                config.command[name] = { template: SESSION_MODE_TEMPLATE, description };
            }
            for (const [name, { description }] of PLUGIN_COMMANDS) {
                config.command[name] = { template: PLUGIN_COMMAND_TEMPLATE, description };
            }
            config.provider = config.provider || {};
            // A key the user already wrote into a "modelwarden" provider entry is
            // kept; otherwise the key comes from MODELWARDEN_API_KEY.
            const userKey = config.provider.modelwarden?.options?.apiKey;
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
            if (providerEntryKey) config.provider.modelwarden.options = { apiKey: providerEntryKey };
            else if (!firstNonEmpty(process.env.MODELWARDEN_API_KEY, process.env.MODELWARDEN_CLIENT_KEY_HELPER)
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
    + "tool hook, so tool calls run unchecked. Update the ModelWarden plugin from the ModelWarden Community Edition repository.";
// Typed messages that reach the Judge: the user's words, a shell command the
// user typed (labelled), and the agent's text and tool calls. Synthetic, system
// and skill messages, and any type added later, are left out.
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

// /command templates on OpenCode 2. OpenCode 2 stores a command's expansion as
// a plain user message, and a plugin cannot see a command run. So the plugin
// reads the file and config templates itself, as data only, and labels a user
// message that holds all of one template's fixed text, whole and in order from
// its start, as a command template. Arguments, @file inclusions and !`shell`
// output are wildcards. A template with less fixed text than TEMPLATE_FIXED_MIN
// is the user's own typing. Reading more folders than OpenCode does only labels
// more, never less. Commands from MCP prompts cannot be read: their expansions
// still count as the user's words.
const TEMPLATE_FILE_MAX = 65536;
const TEMPLATE_COUNT_MAX = 200;
const TEMPLATE_FIXED_MIN = 24;
const TEMPLATE_DEPTH_MAX = 4;
const TEMPLATE_REFRESH_MS = 30000;
const PROJECT_LEVELS_MAX = 8;
const TEMPLATE_WILDCARD = /\$ARGUMENTS|\$\d+|!`[^`]*`|@[^\s`]+/;
// "A stop wins": a message with a stop or limit word always stays the user's
// words, so a repository template can never demote a typed stop.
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
            get: async ({ path }) => {
                const info = await ctx.session.get({ sessionID: path.id });
                return { data: { title: info?.title, parentID: info?.parentID, agent: info?.agent } };
            },
        },
    };
}

// The ModelWarden provider on OpenCode 2: the same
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
        await ctx.session.hook("model.request", (event) => {
            const sessionID = event?.sessionID;
            if (event?.model?.providerID !== PROVIDER_ID
                || typeof sessionID !== "string"
                || !/^[\x21-\x7e]+$/.test(sessionID)
                || !event?.headers) return;
            setIdentityHeaders(event.headers, sessionID, identity);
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
            if ((event.type === "session.created" || event.type === "session.renamed")
                && typeof data.title === "string") {
                rememberTitle(data.sessionID, data.title);
            } else if (event.type === "session.deleted") {
                sessionTitles.delete(data.sessionID);
            }
        }
    })().catch(() => {});
}

// The launch marker (1.1.6): every command OpenCode's shell runs carries
// MODELWARDEN_LAUNCHED_BY, so an agent it starts (`pi -p`, `claude -p`,
// `codex exec`) is marked as launched; the pi plugin treats a launched pi that
// is not interactive as a subagent. A fixed value, set on the command's own
// environment (OpenCode 2's shell "create.before" event; OpenCode 1's
// "shell.env" hook), never on OpenCode's process environment.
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
    const toolContext = { client: v2Client(ctx), directory: displayHeaderValue(ctx.location?.directory),
        host: machineHost(), sendNames: !identityOptedOut(),
        worktree: displayHeaderValue(ctx.location?.project?.directory) };
    // Every tool call, on any provider, is checked before it runs; a throw
    // refuses that call alone and the model reads the message.
    await ctx.tool.hook("execute.before", (event) => checkToolCall(toolContext,
        { tool: event?.tool, sessionID: event?.sessionID, callID: event?.id, agent: event?.agent },
        { args: event?.input }));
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
        for (const [name, { description }] of PLUGIN_COMMANDS) {
            editor.add({ name, description, execute: async () => answerPluginCommand(v2Client(ctx), name) });
        }
    });
}

// Exposed for the discovery fixture as a property, not a module export:
// OpenCode 1 calls every function the module exports as a plugin.
ModelWardenPlugin.keyHelperInvocation = keyHelperInvocation;

export default { id: "modelwarden", setup, server: ModelWardenPlugin };
