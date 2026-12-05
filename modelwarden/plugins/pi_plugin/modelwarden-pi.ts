// ModelWarden plugin for pi — tool-call checks, dynamic model discovery and
// session identity.
//
// the serving listener's base URL at serve time (render_plugin_base replaces
// the complete quoted literal). The golden asset and the standalone mirror
// (modelwarden/plugins/pi_plugin/modelwarden-pi.ts) are byte-synced to the
// rendered output; golden tests enforce equality. Edit the template first.
//
// Tool-call checks, as the Claude Code and OpenCode plugins do them: every
// tool call, on any provider, goes to ModelWarden before it runs, and pi runs
// only the calls ModelWarden lets through (see checkToolCall below). Each
// check also carries the conversation's recent user and assistant text, so the
// Judge can weigh the call against what the user asked for
// (MODELWARDEN_SEND_CONTEXT=0 opts out).
//
// Two more jobs, mirroring the OpenCode and ZCode plugins:
//
// 1. Catalog discovery: register the "modelwarden" provider, fetch
//    /v1/models on startup, and expose /modelwarden-refresh. A validated,
//    pi-owned provider snapshot is the offline fallback. No hardcoded list.
//
// 2. Session identity: attach the current pi session ID as
//    `x-modelwarden-session` to every ModelWarden request. One stable,
//    nonempty ID per conversation; separate pi sessions get separate IDs.
//    This is the explicit conversation identity for safety checks
//    (same contract as the OpenCode plugin). Never invents an ID
//    and never touches other providers' requests. With it go the
//    display-only terminal headers for ModelWarden's Audit and Logs pages:
//    `x-modelwarden-client: pi`, pi's working directory, this machine's
//    host name and the session's name when the user gave it one
//    (`x-modelwarden-terminal-name`, UTF-8 percent-encoded; opt out of the
//    host and the name with MODELWARDEN_SEND_HOST_IDENTITY=0). They never
//    change a decision or what the judge reads.
//
// Address and key, as the Claude Code and OpenCode plugins find them (see
// resolveProxy and keyFor below): MODELWARDEN_BASE_URL, the running proxy's
// discovery file client.json, then the download address; MODELWARDEN_API_KEY,
// the MODELWARDEN_CLIENT_KEY_HELPER command, then client.json's key, which goes
// only to the address client.json named. Keyless local deployments (the
// default) fall back to an accepted placeholder for model requests. No secret
// is embedded in this file.

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { spawn } from "node:child_process";
import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import { hostname } from "node:os";
import { posix, win32 } from "node:path";

const PLUGIN_VERSION = "1.7.6";
const DEFAULT_BASE = "http://127.0.0.1:3758/v1";
const PROVIDER = "modelwarden";
const API_KEY_COMMAND = '!printf "%s" "${MODELWARDEN_API_KEY:-modelwarden-local}"';
const IDENTITY_HEADERS = [
	"x-modelwarden-session",
	"x-modelwarden-client",
	"x-modelwarden-client-cwd",
	"x-modelwarden-host",
	"x-modelwarden-client-version",
	"x-modelwarden-terminal-name",
	"x-modelwarden-terminal-name-source",
];
const DISPLAY_VALUE_MAX = 512;
const FALSE_VALUES = ["0", "false", "no", "off"];
// The session name shown on line 3 of the Terminal column (the session ID
// stays the fallback).
const TERMINAL_NAME_MAX = 120;
const TERMINAL_NAME_SOURCE = "pi_session_name";

// Visible ASCII and spaces only (any other byte would fail the request),
// trimmed and bounded; anything else is not sent.
function displayHeaderValue(value: unknown): string | null {
	if (typeof value !== "string") return null;
	const trimmed = value.trim();
	return trimmed.length > 0 && trimmed.length <= DISPLAY_VALUE_MAX && /^[\x20-\x7e]+$/.test(trimmed)
		? trimmed
		: null;
}

// MODELWARDEN_SEND_HOST_IDENTITY set to 0, false, no or off omits the host
// name and the session name.
function identityOptedOut(): boolean {
	const optOut = String(process.env.MODELWARDEN_SEND_HOST_IDENTITY ?? "").trim().toLowerCase();
	return FALSE_VALUES.includes(optOut);
}

// This machine's host name as the operating system reports it, unless opted out.
function machineHost(): string | null {
	if (identityOptedOut()) return null;
	try {
		return displayHeaderValue(hostname());
	} catch {
		return null;
	}
}

// A session name as its header value: trimmed, at most TERMINAL_NAME_MAX
// characters, percent-encoded; nothing for an empty or unencodable name.
function terminalNameHeader(value: unknown): string | null {
	if (typeof value !== "string") return null;
	const name = Array.from(value.trim()).slice(0, TERMINAL_NAME_MAX).join("");
	if (!name) return null;
	try {
		return encodeURIComponent(name);
	} catch {
		return null;
	}
}

interface ModelWardenModel {
	id: string;
	name?: unknown;
	context?: unknown;
	limit?: unknown;
	reasoning?: unknown;
	capabilities?: unknown;
	variants?: unknown;
}

// ModelWarden's canonical thinking vocabulary. `minimal` is not one of them
// (the proxy folds it onto `low`), and pi's own `minimal` level is hidden
// below so a pi choice can never send a level the proxy does not publish.
const THINKING_LEVELS = ["off", "low", "medium", "high", "xhigh", "max"] as const;
type ThinkingLevel = (typeof THINKING_LEVELS)[number];
// pi has no "provider default" level, so ModelWarden's `default` choice is
// deliberately not part of this vocabulary: it is left out of the map (see
// thinkingLevelMap), and a model that offers only `default` gets no map at
// all, which is how pi says "the provider decides".
type ThinkingLevelMap = Partial<Record<ThinkingLevel | "minimal", string | null>>;

function objectValue(value: unknown): Record<string, unknown> | null {
	return typeof value === "object" && value !== null && !Array.isArray(value)
		? (value as Record<string, unknown>)
		: null;
}

function positiveInteger(value: unknown, fallback: number) {
	return typeof value === "number" && Number.isSafeInteger(value) && value > 0 ? value : fallback;
}

// ModelWarden publishes the level set for each route: the canonical six, or
// the single `default` choice for a model that reports no levels. Project that
// into pi instead of letting pi assume generic support; this preserves native
// controls such as max and hides unsupported levels.
//
// `default` is never a pi level (pi's keys are its own seven), so it is
// dropped here. A model that offers only `default` therefore gets no map,
// which makes pi send no effort field and the provider apply its own default.
function thinkingLevelMap(variants: unknown): ThinkingLevelMap | undefined {
	const source = objectValue(variants);
	if (!source) return undefined;
	const mapped: ThinkingLevelMap = {};
	let supported = 0;
	for (const level of THINKING_LEVELS) {
		const settings = objectValue(source[level] ?? (level === "off" ? source.none : undefined));
		const wire = settings?.reasoning_effort ?? settings?.reasoningEffort;
		if (typeof wire === "string" && wire.trim().length > 0) {
			mapped[level] = wire.trim();
			supported += 1;
		} else {
			mapped[level] = null;
		}
	}
	// pi's `minimal` is not a ModelWarden level: hide it, exactly as before.
	mapped.minimal = null;
	return supported > 0 ? mapped : undefined;
}

function storedThinkingLevelMap(value: unknown): ThinkingLevelMap | undefined | null {
	if (value === undefined) return undefined;
	const source = objectValue(value);
	if (!source) return null;
	const mapped: ThinkingLevelMap = {};
	let supported = 0;
	for (const level of THINKING_LEVELS) {
		const wire = source[level];
		if (wire === null || wire === undefined) {
			mapped[level] = null;
			continue;
		}
		if (typeof wire !== "string" || wire.trim().length === 0) return null;
		mapped[level] = wire;
		supported += 1;
	}
	// Keep pi's `minimal` hidden across a stored-catalogue restore too.
	mapped.minimal = null;
	return supported > 0 ? mapped : null;
}

type RefreshAttempt = { catalogFailed: boolean };
let startupAttempt: RefreshAttempt | undefined;
let commandAttempt: RefreshAttempt | undefined;
let catalogFailureGeneration = 0;

function markCatalogFailure(attempt: RefreshAttempt | undefined) {
	catalogFailureGeneration += 1;
	if (attempt) attempt.catalogFailed = true;
}

function mapModel(m: ModelWardenModel) {
	const capabilities = objectValue(m.capabilities);
	const inputCapabilities = objectValue(capabilities?.input);
	const limit = objectValue(m.limit);
	const input: ("text" | "image")[] = ["text"];
	if (inputCapabilities?.image === true) input.push("image");
	const reasoning =
		typeof capabilities?.reasoning === "boolean" ? capabilities.reasoning : m.reasoning === true;
	const levels = reasoning ? thinkingLevelMap(m.variants) : undefined;
	const id = m.id.trim();
	return {
		id,
		name: typeof m.name === "string" && m.name.trim().length > 0 ? m.name.trim() : id,
		reasoning,
		...(levels ? { thinkingLevelMap: levels, compat: { supportsReasoningEffort: true } } : {}),
		input,
		contextWindow: positiveInteger(limit?.context ?? m.context, 128000),
		maxTokens: positiveInteger(limit?.output, 16384),
		cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
	};
}

// Response validation before map/publish: a non-2xx (e.g. the license-
// unavailable 503 path), a body with missing, non-array, or empty `data`, or a
// wholly malformed nonempty list retains the previous snapshot.
function mapCatalog(catalog: unknown) {
	const data = objectValue(catalog)?.data;
	if (!Array.isArray(data)) return null;
	if (data.length === 0) return null;
	const mapped = data
		.filter((m): m is ModelWardenModel => {
			const item = objectValue(m);
			return typeof item?.id === "string" && item.id.trim().length > 0;
		})
		.map(mapModel);
	// A wholly malformed nonempty catalog is not an authoritative deletion.
	return mapped.length > 0 ? mapped : null;
}

function storedModels(stored: unknown) {
	const models = objectValue(stored)?.models;
	if (!Array.isArray(models)) return null;
	if (models.length === 0) return [];
	type RestoredModel = ReturnType<typeof mapModel> & { baseUrl: string };
	const restored: RestoredModel[] = [];
	for (const model of models) {
		const item = objectValue(model);
		const input = item?.input;
		const cost = objectValue(item?.cost);
		const levels = storedThinkingLevelMap(item?.thinkingLevelMap);
		if (
			typeof item?.id !== "string" || item.id.length === 0 ||
			typeof item.name !== "string" || item.name.length === 0 ||
			item.provider !== PROVIDER || item.api !== "openai-completions" ||
			typeof item.baseUrl !== "string" || item.baseUrl.trim().length === 0 ||
			typeof item.reasoning !== "boolean" || levels === null ||
			!Array.isArray(input) || input.some((value) => value !== "text" && value !== "image") ||
			positiveInteger(item.contextWindow, 0) === 0 || positiveInteger(item.maxTokens, 0) === 0 ||
			!cost || [cost.input, cost.output, cost.cacheRead, cost.cacheWrite]
				.some((value) => typeof value !== "number" || !Number.isFinite(value))
		) return null;
		restored.push({
			id: item.id,
			name: item.name,
			reasoning: item.reasoning,
			baseUrl: item.baseUrl,
			...(levels ? { thinkingLevelMap: levels, compat: { supportsReasoningEffort: true } } : {}),
			input: input as ("text" | "image")[],
			contextWindow: item.contextWindow as number,
			maxTokens: item.maxTokens as number,
			cost: {
				input: cost.input as number,
				output: cost.output as number,
				cacheRead: cost.cacheRead as number,
				cacheWrite: cost.cacheWrite as number,
			},
		});
	}
	return restored;
}

// Licence warnings (ModelWarden §10.7.1): a pi UI notice, at once for a new
// condition and then at most hourly per session. Never a session message.
const WARNING_CHECK_MS = 60_000;
const WARNING_REPEAT_MS = 3_600_000;
const warningChecks = new Map<string, number>();
const shownWarnings = new Map<string, { id: string; at: number }>();

// Where ModelWarden is and which key the plugin sends, as in the Claude Code
// plugin (hooks/common.mjs: readDiscovery, resolveSettings, runKeyHelper) and
// the OpenCode plugin. Resolved before every request, so a proxy restarted on
// another address is followed.
// - Address, first match wins: MODELWARDEN_BASE_URL, then the running proxy's
//   discovery file client.json, then the address this file was downloaded from.
// - Key, first match wins: MODELWARDEN_API_KEY, the MODELWARDEN_CLIENT_KEY_HELPER
//   command, then client.json's key. client.json's key goes only to the address
//   client.json named, never to another server.
// A key never reaches a log line, a notice or a message.
const BUILT_IN_ORIGIN = "http://127.0.0.1:3758";
const SMALL_FILE_MAX_BYTES = 64 * 1024;
const KEY_HELPER_TIMEOUT_MS = 10_000;
const KEY_HELPER_OUTPUT_MAX = 16 * 1024;
const KEY_HELPER_TTL_SECS = 300;
const KEY_HELPER_TTL_MAX_SECS = 86_400;
// Named in the 401 messages; never the key itself.
const KEY_SETTINGS = "MODELWARDEN_API_KEY or MODELWARDEN_CLIENT_KEY_HELPER";
type Discovery = { origin?: string; clientKey?: Record<string, unknown>; note?: string };
type Proxy = { origin: string; apiBase: string; source: string; discovery: Discovery };
let helperCache: { command: string; key: string; at: number } | null = null;
const discoveryNotes = new Set<string>();

function firstNonEmpty(...values: unknown[]): string {
	for (const value of values) {
		if (typeof value === "string" && value.trim() !== "") return value.trim();
	}
	return "";
}

function isHttpUrl(value: string): boolean {
	try {
		const url = new URL(value);
		return url.protocol === "http:" || url.protocol === "https:";
	} catch {
		return false;
	}
}

// The proxy's origin: no trailing slash, no /v1.
function proxyOrigin(raw: string): string {
	let base = firstNonEmpty(raw) || BUILT_IN_ORIGIN;
	base = base.replace(/\/+$/, "");
	if (base.endsWith("/v1")) base = base.slice(0, -3);
	return base;
}

// A small file that must belong to the current user. On POSIX a file another
// user owns or can write is refused, because it could send this plugin (and
// its key) to a different server; privateOnly also refuses one others can read.
function readOwnedFile(file: string, privateOnly = false): string {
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
function discoveryFilePath(env: NodeJS.ProcessEnv): string {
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
function sessionModeDir(env: NodeJS.ProcessEnv): string {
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
// user can read, no or a bad signature, expiry, any error) means ModelWarden
// checks the call as usual. A signature is always required, whatever the
// policy file says. A local file read, never a request to ModelWarden.
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const SESSION_MODE_MESSAGE_PREFIX = "mw-session-mode-v1";
type OfflineState = { policy: Record<string, unknown> | null; entries: Record<string, unknown>[] };

// The policy and this harness's Offline entries, or null when there are none
// or the files cannot be trusted.
function offlineLedger(): OfflineState | null {
	try {
		const dir = sessionModeDir(process.env);
		if (!dir) return null;
		const pathJoin = process.platform === "win32" ? win32.join : posix.join;
		const policy = objectValue(JSON.parse(readOwnedFile(pathJoin(dir, "session-mode-policy.json"), true)));
		const ledger = objectValue(JSON.parse(readOwnedFile(pathJoin(dir, "session-modes.json"), true)));
		const entries = (Array.isArray(ledger?.entries) ? ledger.entries : [])
			.map(objectValue)
			.filter((entry): entry is Record<string, unknown> =>
				entry !== null && entry.harness === HOOK_CLIENT && entry.mode === "offline");
		return entries.length > 0 ? { policy, entries } : null;
	} catch {
		return null;
	}
}

// The session's verified, unexpired Offline grant in `state`, or undefined.
function offlineGrant(state: OfflineState | null, sessionId: string, now = Date.now()) {
	try {
		if (!state || sessionId === "") return undefined;
		const entry = state.entries.find((candidate) => candidate.session_id === sessionId);
		if (!entry) return undefined;
		const expiresAt = entry.expires_at;
		if (typeof expiresAt !== "number" || !Number.isSafeInteger(expiresAt) || expiresAt * 1000 <= now) {
			return undefined;
		}
		const publicKey = state.policy?.public_key;
		if (typeof publicKey !== "string" || !/^[0-9a-f]{64}$/.test(publicKey)) return undefined;
		if (typeof entry.signature !== "string" || !/^[0-9a-f]{128}$/.test(entry.signature)) return undefined;
		if (typeof entry.grant_id !== "string") return undefined;
		const key = createPublicKey({
			key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKey, "hex")]),
			format: "der", type: "spki",
		});
		const message = `${SESSION_MODE_MESSAGE_PREFIX}\n${HOOK_CLIENT}\n${sessionId}\noffline\n${expiresAt}\n${entry.grant_id}`;
		if (!verifySignature(null, Buffer.from(message, "utf8"), key, Buffer.from(entry.signature, "hex"))) {
			return undefined;
		}
		return { expiresAt, grantId: entry.grant_id };
	} catch {
		return undefined;
	}
}

function processIsAlive(pid: number): boolean {
	try {
		process.kill(pid, 0);
		return true;
	} catch (error) {
		return (error as NodeJS.ErrnoException)?.code === "EPERM";
	}
}

// The running proxy's discovery file: { origin, clientKey } when it is valid
// and its proxy runs, { note } when it is ignored, {} when there is none.
function readDiscovery(env: NodeJS.ProcessEnv): Discovery {
	const file = discoveryFilePath(env);
	if (!file) return {};
	let document: Record<string, unknown> | null;
	try {
		document = JSON.parse(readOwnedFile(file));
	} catch (error) {
		if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return {};
		return { note: `discovery file ${file} ignored: ${error instanceof SyntaxError ? "not valid JSON" : (error as Error).message}` };
	}
	if (!document || typeof document !== "object" || document.version !== 1) {
		return { note: `discovery file ${file} ignored: unsupported version` };
	}
	if (typeof document.base_url !== "string" || !isHttpUrl(document.base_url)) {
		return { note: `discovery file ${file} ignored: no usable base_url` };
	}
	if (!Number.isSafeInteger(document.pid) || (document.pid as number) <= 0) {
		return { note: `discovery file ${file} ignored: no usable pid` };
	}
	if (!processIsAlive(document.pid as number)) {
		return { note: `discovery file ${file} ignored: its proxy (pid ${document.pid}) is not running` };
	}
	const clientKey = document.client_key && typeof document.client_key === "object"
		? document.client_key as Record<string, unknown> : { kind: "none" };
	return { origin: proxyOrigin(document.base_url), clientKey };
}

// The proxy for one request: { origin, apiBase, source, discovery }.
function resolveProxy(env: NodeJS.ProcessEnv = process.env): Proxy {
	const explicit = firstNonEmpty(env.MODELWARDEN_BASE_URL);
	const discovery = explicit ? {} : readDiscovery(env);
	if (discovery.note && !discoveryNotes.has(discovery.note)) {
		discoveryNotes.add(discovery.note);
		console.error(`[modelwarden] ${discovery.note}`);
	}
	let origin: string;
	let source: string;
	if (explicit) [origin, source] = [proxyOrigin(explicit), "MODELWARDEN_BASE_URL"];
	else if (discovery.origin) [origin, source] = [discovery.origin, "discovery"];
	else if (isHttpUrl(DEFAULT_BASE)) [origin, source] = [proxyOrigin(DEFAULT_BASE), "download"];
	else [origin, source] = [BUILT_IN_ORIGIN, "built-in"];
	return { origin, apiBase: origin + "/v1", source, discovery };
}

// A failure to obtain the key: the call is treated like an unreachable proxy.
// The message names the source only, never a key.
function keyFailure(message: string): Error & { clientKey: true } {
	return Object.assign(new Error(message), { clientKey: true as const });
}

// client.json's key: "" for none, the key, or a thrown keyFailure.
function discoveryKey(discovery: Discovery): string {
	const key = discovery?.clientKey;
	switch (key?.kind) {
		case "file": {
			if (typeof key.path !== "string" || key.path === "") {
				throw keyFailure("the proxy's discovery file names no key file");
			}
			let value: string;
			try {
				value = firstNonEmpty(readOwnedFile(key.path, true).split(/\r?\n/)[0]);
			} catch (error) {
				throw keyFailure(`the proxy's client key file could not be read (${(error as NodeJS.ErrnoException).code ?? (error as Error).message})`);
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

function helperTtlMs(raw: string | undefined): number {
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
export function keyHelperInvocation(
	platform: string,
	command: string,
	comspec: string | undefined,
): { shell: string; args: string[]; options: { windowsVerbatimArguments?: boolean } } {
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
function runKeyHelper(command: string): Promise<string> {
	return new Promise((resolve, reject) => {
		const invocation = keyHelperInvocation(process.platform, command, process.env.ComSpec);
		let child: ReturnType<typeof spawn>;
		try {
			child = spawn(invocation.shell, invocation.args,
				{ env: process.env, stdio: ["ignore", "pipe", "ignore"], windowsHide: true, ...invocation.options });
		} catch (error) {
			reject(keyFailure(`the client key helper could not start (${(error as NodeJS.ErrnoException).code ?? (error as Error).message})`));
			return;
		}
		let output = "";
		let settled = false;
		const finish = (error: Error | null, value?: string) => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			if (error) reject(error);
			else resolve(value as string);
		};
		const timer = setTimeout(() => {
			child.kill("SIGKILL");
			finish(keyFailure(`the client key helper did not finish within ${KEY_HELPER_TIMEOUT_MS / 1000} s`));
		}, KEY_HELPER_TIMEOUT_MS);
		child.stdout?.on("data", (chunk) => {
			output += chunk;
			if (output.length > KEY_HELPER_OUTPUT_MAX) {
				child.kill("SIGKILL");
				finish(keyFailure("the client key helper printed too much output"));
			}
		});
		child.on("error", (error: NodeJS.ErrnoException) =>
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
async function helperKey(command: string, refresh: boolean): Promise<string> {
	const ttl = helperTtlMs(process.env.MODELWARDEN_CLIENT_KEY_HELPER_TTL_SECONDS);
	if (!refresh && helperCache?.command === command && Date.now() < helperCache.at + ttl) return helperCache.key;
	const key = await runKeyHelper(command);
	helperCache = { command, key, at: Date.now() };
	return key;
}

// Where the client key comes from, by keyFor's source; never the key.
const KEY_SOURCES: Record<string, string> = {
	env: "found (MODELWARDEN_API_KEY)",
	helper: "found (MODELWARDEN_CLIENT_KEY_HELPER)",
	discovery: "found (the proxy's discovery file)",
	none: "not needed",
};

// The key for one request to `proxy`: { value, source }; value "" sends none.
async function keyFor(proxy: Proxy, refresh = false): Promise<{ value: string; source: string }> {
	const envKey = firstNonEmpty(process.env.MODELWARDEN_API_KEY);
	if (envKey) return { value: envKey, source: "env" };
	const helper = firstNonEmpty(process.env.MODELWARDEN_CLIENT_KEY_HELPER);
	if (helper) return { value: await helperKey(helper, refresh), source: "helper" };
	if (proxy.source === "discovery") return { value: discoveryKey(proxy.discovery), source: "discovery" };
	return { value: "", source: "none" };
}

// One request to ModelWarden at `proxy` (default: resolved now) with its key.
// When the proxy rejects a helper's key, the helper runs once more and the
// request is sent again once.
// `init` may be a function: it is called for each send once the key is found,
// so a request says what is left of its deadline at that moment, the retry too.
async function modelWardenFetch(path: string, init: RequestInit | (() => RequestInit) = {}, proxy: Proxy = resolveProxy()) {
	const send = async (refresh: boolean) => {
		const key = await keyFor(proxy, refresh);
		const options = typeof init === "function" ? init() : init;
		const headers: Record<string, string> = { ...(options.headers as Record<string, string> | undefined) };
		if (key.value) headers.Authorization = `Bearer ${key.value}`;
		return { key, response: await fetch(proxy.apiBase + path, { ...options, headers }) };
	};
	let { key, response } = await send(false);
	if (response.status === 401 && key.source === "helper") {
		helperCache = null;
		({ response } = await send(true));
	}
	return { response, proxy };
}

// The model requests' key for pi's provider config: MODELWARDEN_API_KEY at
// request time (a command, as before), or, when only the running proxy's
// client.json offers one, that key as a literal (pi treats "$" and a leading
// "!" specially, so they are escaped), held in pi's memory only.
function providerApiKey(): string {
	if (firstNonEmpty(process.env.MODELWARDEN_API_KEY, process.env.MODELWARDEN_CLIENT_KEY_HELPER)) return API_KEY_COMMAND;
	const proxy = resolveProxy();
	if (proxy.source !== "discovery") return API_KEY_COMMAND;
	let found = "";
	try {
		found = discoveryKey(proxy.discovery);
	} catch (error) {
		console.error(`[modelwarden] ${(error as Error).message}`);
	}
	return found ? found.replace(/\$/g, "$$$$").replace(/^!/, "$!") : API_KEY_COMMAND;
}

async function fetchLicenseWarning() {
	const { response } = await modelWardenFetch("/license-warning", { signal: AbortSignal.timeout(5000) });
	if (!response.ok) return null;
	const warning = ((await response.json()) as { warning?: unknown })?.warning as
		| { message?: unknown; warning_id?: unknown }
		| null
		| undefined;
	return warning && typeof warning.message === "string" && typeof warning.warning_id === "string"
		? { message: warning.message, id: warning.warning_id }
		: null;
}

async function notifyLicenseWarning(
	sessionId: string,
	notify: (message: string, level: "warning") => void,
) {
	const now = Date.now();
	if (now - (warningChecks.get(sessionId) ?? 0) < WARNING_CHECK_MS) return;
	warningChecks.set(sessionId, now);
	const warning = await fetchLicenseWarning();
	if (!warning) return;
	const shown = shownWarnings.get(sessionId);
	if (shown && shown.id === warning.id && now - shown.at < WARNING_REPEAT_MS) return;
	shownWarnings.set(sessionId, { id: warning.id, at: now });
	for (const map of [warningChecks, shownWarnings] as Map<string, unknown>[]) {
		if (map.size > 256) map.delete(map.keys().next().value as string);
	}
	notify(warning.message, "warning");
}

// A warning a verdict carries: shown like the one above, without a fetch.
function showVerdictWarning(sessionId: string, warning: unknown, notify: Notify) {
	const item = objectValue(warning);
	if (typeof item?.message !== "string" || typeof item.warning_id !== "string") return;
	const now = Date.now();
	const shown = shownWarnings.get(sessionId);
	if (shown && shown.id === item.warning_id && now - shown.at < WARNING_REPEAT_MS) return;
	shownWarnings.set(sessionId, { id: item.warning_id, at: now });
	if (shownWarnings.size > 256) shownWarnings.delete(shownWarnings.keys().next().value as string);
	notify(item.message, "warning");
}

// Tool-call checks: pi runs every extension's `tool_call` handler before a
// tool runs, on every provider, and a handler can block the call. Each call
// goes to ModelWarden (POST /v1/hooks/tool-call) first. "none" lets it run
// under pi's own rules; any other answer blocks it, and the model reads the
// reason as the tool's result. Confirmation decisions are denied by this Free build. A call on a ModelWarden route was already checked while it
// streamed: the proxy answers "none" without checking or auditing it again.
// A call another tool makes (a codemode script) comes through here too.
const HOOK_CLIENT = "pi";

const JUDGE_BUDGET_MS = 240_000;

const NETWORK_GRACE_MS = 55_000;
// The proxy's longest wait for any client (contract v1.1, CLIENT_DEADLINES).
const MAX_HOOK_WAIT_MS = 3_590_000;
const hookBudgets = new Map<string, number>();
function validHookBudget(value: unknown): number | undefined {
	return Number.isSafeInteger(value) && (value as number) > 0 ? (value as number) : undefined;
}
// Keep the T a proxy said (in a verdict or /health); anything else changes nothing.
function rememberHookBudget(origin: string, value: unknown): void {
	const budget = validHookBudget(value);
	if (budget === undefined) return;
	hookBudgets.delete(origin);
	hookBudgets.set(origin, budget);
	if (hookBudgets.size > 16) hookBudgets.delete(hookBudgets.keys().next().value as string);
}
function hookTimeoutMs(budgetMs?: number): number {
	const judge = Math.max(JUDGE_BUDGET_MS, validHookBudget(budgetMs) ?? JUDGE_BUDGET_MS);
	return Math.min(MAX_HOOK_WAIT_MS, judge + NETWORK_GRACE_MS);
}
// A slower verdict shows one evaluation notice.
const WAITING_NOTICE_MS = 15_000;
const TRUE_VALUES = ["1", "true", "yes", "on"];
// Refusal codes passed through unchanged if returned by the gateway. The list
// mirrors `crates/proxy/src/response.rs`.
const LICENSE_REFUSAL_CODES = [
	"license_required",
	"update_required",
	"license_api_locked",
	"license_credential_unavailable",
];
const AUDIT_PATH = /^\/admin\/audit\?event_id=[0-9a-fA-F-]{36}$/;
const REASON_MAX = 600;
// The proxy's rules for a session ID and for a call ID. pi names a call that
// another tool made `<parent id>/<n>`, which is no call ID there; it goes
// without one (the proxy never streamed it, so nothing can skip its check).
const SESSION_ID = /^[\x21-\x7e]{1,256}$/;
const CALL_ID = /^[A-Za-z0-9._-]{1,256}$/;

// GW-10: an extension that runs a subagent as another pi process may name the
// conversation that started it. Both variables are optional: without a valid
// parent the plugin behaves exactly as before, with no lookup and no added
// latency. An invalid parent is ignored like an absent one.
function parentSessionId(): string | null {
	const value = String(process.env.MODELWARDEN_PARENT_SESSION ?? "").trim();
	return SESSION_ID.test(value) ? value : null;
}

function subagentAgentType(): string | null {
	const value = String(process.env.MODELWARDEN_AGENT_TYPE ?? "").trim();
	return value === "" ? null : value;
}

// A pi another process started is a subagent for the judge unless a person
// drives it. Every pi this plugin loads in sets MODELWARDEN_LAUNCHED_BY for
// the processes it starts (the stock subagent extension's children, a pi an
// agent starts through bash), and keeps whether it inherited one, read once
// per process before its own write (pi loads extensions without a module
// cache, so a reload evaluates this file again: the answer is held on
// globalThis). A pi that inherited the marker and is not interactive (pi's
// "tui" mode; print, json, rpc or no mode count as launched) labels every
// user-role message as the parent agent's and declares no latest request.
// Taint only: it changes neither the session ID, nor the wire session, nor
// Offline. A person who starts an interactive pi from a shell that inherited
// the marker is not affected.
const LAUNCHED_BY = "MODELWARDEN_LAUNCHED_BY";
const LAUNCH_STATE_KEY = Symbol.for("modelwarden.pi.launchedBy");
type LaunchState = { inherited: boolean };
const launchState: LaunchState = (() => {
	const store = globalThis as unknown as Record<symbol, LaunchState | undefined>;
	const held = store[LAUNCH_STATE_KEY];
	if (held && typeof held.inherited === "boolean") return held;
	const state = { inherited: String(process.env[LAUNCHED_BY] ?? "").trim() !== "" };
	store[LAUNCH_STATE_KEY] = state;
	return state;
})();

function markLauncher(name: string): void {
	try {
		process.env[LAUNCHED_BY] = name;
	} catch {
		// An environment that cannot be written: the processes it starts are not marked.
	}
}

function launchedNonInteractive(ctx: HookContext): boolean {
	if (!launchState.inherited) return false;
	let mode: unknown;
	try {
		mode = ctx?.mode;
	} catch {
		mode = undefined;
	}
	return mode !== "tui";
}

type Notify = (message: string, level: "info" | "warning" | "error") => void;
type Block = { block: true; reason: string };
interface ToolCallLike {
	toolName?: unknown;
	toolCallId?: unknown;
	input?: unknown;
}
interface HookContext {
	cwd?: unknown;
	hasUI?: boolean;
	mode?: unknown;
	signal?: AbortSignal;
	ui?: {
		notify?: (message: string, level?: "info" | "warning" | "error") => void;
		confirm?: (title: string, message: string, opts?: { signal?: AbortSignal; timeout?: number }) => Promise<unknown>;
	};
	sessionManager?: { getSessionId?: () => unknown; getSessionName?: () => unknown; getBranch?: () => unknown };
	hasPendingMessages?: () => boolean;
}

// MODELWARDEN_FAIL_OPEN set to 1, true, yes or on lets a call run when
// ModelWarden cannot check it. By default it is blocked (fail-closed).
function failOpen(): boolean {
	const value = String(process.env.MODELWARDEN_FAIL_OPEN ?? "").trim().toLowerCase();
	return TRUE_VALUES.includes(value);
}

// A single line of bounded text for a message the model reads.
function boundedReason(text: unknown): string {
	const clean = String(text ?? "").replace(/[\u0000-\u001f\u007f]+/g, " ").trim();
	return clean.length > REASON_MAX ? clean.slice(0, REASON_MAX - 1) + "…" : clean;
}

// A call ModelWarden could not check: blocked, unless fail-open is set.
function cannotCheck(why: string, notify: Notify): Block | undefined {
	if (failOpen()) {
		notify(`ModelWarden could not check this tool call (${why}); MODELWARDEN_FAIL_OPEN is set, so it runs.`, "warning");
		return undefined;
	}
	return { block: true, reason: `ModelWarden could not check this tool call (${why}), so it is blocked (fail-closed).` };
}

// The client key goes only in the Authorization header: never logged, never
// part of a message.
async function postToolCall(payload: Record<string, unknown>, signal: AbortSignal, proxy: Proxy, deadline?: number) {
	const { response } = await modelWardenFetch("/hooks/tool-call", () => {
		// What is left of the extension's deadline, counted after the key lookup,
		// on every send.
		if (deadline !== undefined) payload.client_deadline_ms = Math.max(1, Math.floor(deadline - Date.now()));
		return { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload), signal };
	}, proxy);
	return { status: response.status, body: await response.text() };
}

// A notice in pi's UI, or a line on standard error where pi has none (print
// mode). A failed notice changes nothing.
function notifier(ctx: HookContext): Notify {
	return (message, level) => {
		try {
			if (ctx.hasUI !== false && typeof ctx.ui?.notify === "function") ctx.ui.notify(message, level);
			else console.error(`[modelwarden] ${message}`);
		} catch {
			// Never changes the verdict.
		}
	};
}

// Judge context: the conversation's recent user and assistant text goes with
// each check, so the Judge weighs a call against what the user asked for.
// Only words the user typed count as the user's: text an extension injects and
// a prompt template or skill expansion (which may come from the repository)
// are sent labelled as not the user's words. The agent's earlier tool calls go
// as `[tool call NAME: …]` records, each followed by `[tool result NAME:
// ok|error]` once pi has run it; only this plugin writes records (see
// escapeRecords). Context is optional: any failure sends none.
// The proxy's judge budget decides what the Judge reads: since 1.7.6 the plugin
// keeps no message count, per-message cut or total of its own. Every message
// and tool-call record goes whole, newest first, as far back as the hook
// request can carry, and the request stays under HOOK_BODY_MAX_BYTES (see
// fitContextToBody), the oldest going first and the user's newest words last.
// MODELWARDEN_SEND_CONTEXT set to 0, false, no or off sends none.
// The proxy refuses a body over 10 MiB; only the context shrinks to fit.
const HOOK_BODY_MAX_BYTES = 8 * 1024 * 1024;
const CUT_TO_FIT_NOTE = "\n[cut to fit the hook request limit]";
// The read window, an I/O bound and not a judge number: messages are rendered
// newest first until they hold this many bytes (the transcript tail the Claude
// Code and Codex plugins read), so a long session costs no more than one that
// fills the window. A single text longer than this is cut to it, with
// READ_WINDOW_CUT_NOTE, so the Judge never reads it as whole.
const CONTEXT_READ_BYTES = 4 * 1024 * 1024;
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
// Typed messages pi has not delivered to the agent yet that are sent at most.
const CONTEXT_PENDING_MESSAGES = 2;
const PENDING_LABEL = "[typed, not yet shown to the agent] ";
const CONTEXT_EXPANSIONS_PER_SESSION = 64;
const RECORDS_MARK = "escaped-v2";
// The declaration that this context carries the user's LATEST requests, not
// only the first words of the conversation. The proxy marks the newest user
// request only for a context that says so; a context that may have dropped
// the newest request gets no marker, rather than one pointing at an old
// request.
const LATEST_REQUESTS_MARK = "1";
const RECORD_NAME = /^[A-Za-z0-9_.:-]{1,120}$/;
const PROMPT_TEMPLATE_LABEL = "[prompt template, not the user's words] ";
const EXTENSION_MESSAGE_LABEL = "[sent by a pi extension, not the user's words] ";
// The task a parent agent wrote for a subagent process (MODELWARDEN_PARENT_SESSION,
// or a launched pi that is not interactive: MODELWARDEN_LAUNCHED_BY).
// The same label the OpenCode and Claude Code plugins use, so the proxy treats
// it as agent-written, never as the user's words.
const SUBAGENT_TASK_LABEL = "[subagent task, written by the parent agent] ";
// The conversation's FIRST user words (the standing task). Labelled, so the
// judge can never take it for the user's newest request: it is the oldest
// thing in the conversation, not the newest.
const FIRST_WORDS_LABEL = "[first user words of this conversation, not the newest request] ";

type ContextEntry = { role: "user" | "assistant"; content: string };
type ContextExpansion = { kind: "template"; typed: string } | { kind: "extension" };
type LastInput = { text: string; source: unknown };
// Per conversation: its last input (to tell who wrote the next prompt) and the
// prompt expansions recorded in it (SHA-256 of the expanded text → who wrote it).
const lastInputs = new Map<string, LastInput>();
const contextExpansions = new Map<string, Map<string, ContextExpansion>>();
// Per conversation: what the user typed while the agent worked, oldest first.
const pendingInputs = new Map<string, string[]>();
// Per conversation: the user's latest written requests, kept across the
// bounded sendable scan so a task message outlives a long run of tool steps.
const latestUserRequests = new Map<string, Record<string, unknown>[]>();

// MODELWARDEN_SEND_CONTEXT set to 0, false, no or off sends no context.
function contextOptedOut(): boolean {
	const value = String(process.env.MODELWARDEN_SEND_CONTEXT ?? "").trim().toLowerCase();
	return FALSE_VALUES.includes(value);
}

function remember<K, V>(map: Map<K, V>, key: K, value: V, max = 256) {
	map.delete(key);
	map.set(key, value);
	if (map.size > max) map.delete(map.keys().next().value as K);
}

// Lone UTF-16 surrogates (a stored text can hold one) become U+FFFD: the
// proxy refuses a body that is not well-formed, which would block the call.
function wellFormed(text: string): string {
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
// Code and OpenCode plugins' escapeRecords.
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
	}).flatMap(([plain, alikes]) => [...alikes].map((alike) => [alike, plain] as [string, string])),
);

// The skeleton of `text`, with each skeleton code unit's original span.
function recordSkeleton(text: string): { skeleton: string; origins: [number, number][] } {
	let skeleton = "";
	const origins: [number, number][] = [];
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
function escapeRecords(text: unknown): string {
	const source = String(text);
	// Pure printable ASCII + tab/CR/LF without `[` or `\` maps identically in
	// recordSkeleton and can never start a `[tool call`/`[tool result` marker.
	if (/^[\x20-\x5a\x5d-\x7e\r\n\t]*$/.test(source)) return source;
	const { skeleton, origins } = recordSkeleton(source);
	let escaped = "";
	let copied = 0;
	for (const found of skeleton.matchAll(RECORD_PREFIX)) {
		const start = origins[found.index ?? 0][0];
		const end = origins[(found.index ?? 0) + found[0].length - 1][1];
		if (start < copied) continue;
		escaped += `${source.slice(copied, start)}[text, not a record: tool ${found[1]}`;
		copied = end;
	}
	return escaped + source.slice(copied);
}

// Text to send: escaped and whole (1.7.6). Only a text longer than the read
// window is cut first, to CONTEXT_READ_BYTES UTF-16 units, and says so on its
// own line (the Judge never reads a cut text as whole), so the escaping never
// walks more than the window. Escaping only adds text before a match, so the
// cut can never leave an unescaped record behind.
const escapeCache = new Map<string, string>();
let escapeCacheChars = 0;
function escapedText(text: string): string {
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
function recordInput(input: unknown): string {
	if (input === null || typeof input !== "object" || Array.isArray(input)) return JSON.stringify(input ?? {}) ?? "{}";
	const entries = Object.entries(input).map(([key, value]) => [JSON.stringify(key), JSON.stringify(value) ?? "null"]);
	entries.sort((a, b) => a[1].length - b[1].length);
	return `{${entries.map(([key, value]) => `${key}:${value}`).join(",")}}`;
}

// A label goes on a line of its own before a record: the proxy keeps a record
// only where it starts a line.
function labelFor(label: string, first: string | undefined): string {
	return label !== "" && first?.startsWith("[tool call ") ? `${label.trimEnd()}\n` : label;
}

// A message's pieces, all of them, whole (1.7.6: no per-message cut).
function allPieces(label: string, pieces: string[]): string {
	return wellFormed(labelFor(label, pieces[0]) + pieces.join("\n"));
}

function digest(text: string): string {
	return createHash("sha256").update(text).digest("hex");
}

// The text of a user message: text parts only, never images.
function userText(content: unknown): string {
	if (typeof content === "string") return content.trim();
	return (Array.isArray(content) ? content : [])
		.filter((part) => part?.type === "text" && typeof part.text === "string")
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

// The text of a message the user wrote themselves: user-role text that is not
// an extension's injected message or a prompt/skill template. Only these enter
// the cache; contextEntries labels the same messages the same way.
function userRequestText(sessionId: string, message: Record<string, unknown>): string {
	if (message?.role !== "user") return "";
	const text = userText(message.content);
	if (!text) return "";
	if (contextExpansions.get(sessionId)?.get(digest(text))) return "";
	if (WAKE_LINE.test(text)) return "";
	return text;
}

// Stable identity for de-duplicating the branch, the scan and the cache: the
// role, timestamp and text distinguish one stored message from another.
function messageIdentity(message: Record<string, unknown>): string {
	const role = typeof message?.role === "string" ? message.role : "";
	const timestamp = typeof message?.timestamp === "number" ? message.timestamp : "";
	return `${role}\u0000${timestamp}\u0000${userText(message?.content)}`;
}

function messageTimestamp(message: Record<string, unknown>): number {
	return typeof message?.timestamp === "number" ? message.timestamp : 0;
}

// Keep the latest user-written requests from the full branch pi already reads.
// The sendable scan stays bounded (CONTEXT_EARLIER_SCAN); this cache (three
// requests per conversation, remember's 256 conversations) carries the task
// message once that scan has moved past it.
function rememberUserRequests(sessionId: string, messages: Record<string, unknown>[]) {
	const merged = new Map<string, Record<string, unknown>>(
		(latestUserRequests.get(sessionId) ?? [])
			.filter((message) => userRequestText(sessionId, message) !== "")
			.map((message) => [messageIdentity(message), message]),
	);
	for (const message of messages) {
		if (userRequestText(sessionId, message) === "") continue;
		merged.set(messageIdentity(message), message);
	}
	const latest = [...merged.values()]
		.sort((a, b) => messageTimestamp(a) - messageTimestamp(b))
		.slice(-CONTEXT_EARLIER_USER_MESSAGES);
	remember(latestUserRequests, sessionId, latest);
}

// An assistant message's text and tool-call records, in order. The call being
// checked has no record: the check itself carries it. Consecutive text parts
// are escaped as one text: escaped one by one, a part ending "[tool" and the
// next starting "call" would make a record across the newline that joins them.
// Records go only between such runs.
function assistantPieces(content: unknown, currentCall: string | undefined, results: Map<string, boolean>): string[] {
	const pieces: string[] = [];
	let run: string[] = [];
	const endRun = () => {
		if (run.length > 0) pieces.push(escapedText(run.join("\n")));
		run = [];
	};
	for (const part of Array.isArray(content) ? content : []) {
		// Only text and tool parts reach the context, and the records mark
		// vouches for all of it: any part type added here must go through
		// escapedText too.
		if (part?.type === "text" && typeof part.text === "string") {
			const text = part.text.trim();
			if (text !== "") run.push(text);
		} else if (part?.type === "toolCall" && typeof part.id === "string"
			&& (currentCall === undefined || part.id !== currentCall)) {
			const name = typeof part.name === "string" && RECORD_NAME.test(part.name) ? part.name : "tool";
			const call = `[tool call ${name}: ${escapedText(recordInput(part.arguments))}]`;
			const failed = results.get(part.id);
			endRun();
			pieces.push(failed === undefined ? call : `${call}\n[tool result ${name}: ${failed ? "error" : "ok"}]`);
		}
	}
	endRun();
	return pieces;
}

// One stored message as context entries, labelled by who wrote it.
function contextEntries(
	sessionId: string,
	message: Record<string, unknown>,
	currentCall: string | undefined,
	results: Map<string, boolean>,
	subagent: boolean,
): ContextEntry[] {
	const role = message?.role;
	if (role === "assistant") {
		const pieces = assistantPieces(message.content, currentCall, results);
		return pieces.length > 0 ? [{ role, content: allPieces("", pieces) }] : [];
	}
	if (role !== "user") return [];
	const text = userText(message.content);
	if (!text) return [];
	// In a subagent every user-role message is the parent agent's: its task,
	// and any line its launcher sends later, a typed /template line included,
	// which would otherwise go out as a user entry.
	if (subagent) return [{ role: "assistant", content: escapedText(SUBAGENT_TASK_LABEL + text) }];
	const expansion = contextExpansions.get(sessionId)?.get(digest(text));
	if (expansion?.kind === "extension") {
		return [{ role: "assistant", content: escapedText(EXTENSION_MESSAGE_LABEL + text) }];
	}
	// Every entry is rendered whole (1.7.6: none is cut).
	if (expansion?.kind === "template") {
		return [{ role: "user", content: escapedText(expansion.typed) },
			{ role: "assistant", content: escapedText(PROMPT_TEMPLATE_LABEL + text) }];
	}
	return [{ role: "user", content: escapedText(text) }];
}

// The entries kept whole and never left out: the user's newest words (not a
// wake line, not the labelled first words, not a message pi has not shown the
// agent yet) and every subagent task.
function keptIndexes(entries: ContextEntry[]): Set<number> {
	const kept = new Set<number>();
	for (let index = entries.length - 1; index >= 0; index -= 1) {
		const entry = entries[index];
		if (entry.role === "user" && !entry.content.startsWith(FIRST_WORDS_LABEL)
			&& !entry.content.startsWith(PENDING_LABEL) && !WAKE_LINE.test(entry.content)) {
			kept.add(index);
			break;
		}
	}
	entries.forEach((entry, index) => {
		if (entry.role === "assistant" && entry.content.startsWith(SUBAGENT_TASK_LABEL)) kept.add(index);
	});
	return kept;
}

// The hook request under HOOK_BODY_MAX_BYTES (the proxy refuses a body over
// 10 MiB): older entries other than the kept ones go first, then a kept entry
// is cut with CUT_TO_FIT_NOTE, and without room even for that the context is
// left out. Changes `payload` in place; the call itself is never changed.
function fitContextToBody(payload: Record<string, unknown>): void {
	const context = payload.context as { messages?: ContextEntry[] } | undefined;
	const entries = context?.messages;
	const bytes = (value: unknown) => Buffer.byteLength(JSON.stringify(value), "utf8");
	if (!context || !Array.isArray(entries) || bytes(payload) <= HOOK_BODY_MAX_BYTES) return;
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
	context.messages = fitted;
	if (bytes(payload) > HOOK_BODY_MAX_BYTES) delete payload.context;
}

// Whether a message yields any context entry, without rendering it: a user
// message with text, or an assistant message with text or a tool call other
// than the one being checked.
function sendable(message: Record<string, unknown>, currentCall: string | undefined): boolean {
	if (message.role === "user") return userText(message.content) !== "";
	if (message.role !== "assistant" || !Array.isArray(message.content)) return false;
	return message.content.some((part) => (part?.type === "text" && typeof part.text === "string"
		&& part.text.trim() !== "") || (part?.type === "toolCall" && typeof part.id === "string"
		&& (currentCall === undefined || part.id !== currentCall)));
}

// Up to `limit` of the user's requests from before the newest messages, oldest
// first: the bounded scan first, then the cache for requests the scan has
// outrun. De-duplicated against the newest messages and each other; extension
// and template messages never qualify.
function earlierRequests(
	sessionId: string,
	messages: Record<string, unknown>[],
	scanned: number[],
	recent: number[],
	limit: number,
): number[] {
	const newest = new Set(recent.map((at) => messageIdentity(messages[at])));
	const found = new Map<string, number>();
	for (const at of scanned) {
		const id = messageIdentity(messages[at]);
		if (newest.has(id) || userRequestText(sessionId, messages[at]) === "") continue;
		found.set(id, at);
	}
	for (const message of latestUserRequests.get(sessionId) ?? []) {
		const id = messageIdentity(message);
		if (newest.has(id) || found.has(id)) continue;
		const direct = messages.indexOf(message);
		const at = direct >= 0 ? direct : messages.findIndex((candidate) => messageIdentity(candidate) === id);
		if (at >= 0) found.set(id, at);
	}
	return [...found.values()].sort((a, b) => a - b).slice(-limit);
}

// The conversation's context for one check, as the Claude Code plugin builds
// it: the branch's first user words (the standing task), up to
// CONTEXT_EARLIER_USER_MESSAGES of the user's requests from the
// CONTEXT_EARLIER_SCAN sendable messages before the newest ones, or from the
// cache once that scan has outrun them (so a changed instruction outlives a
// long run of tool calls), the newest sendable messages up to
// CONTEXT_READ_BYTES rendered (no count of its own since 1.7.6), oldest first,
// and up to CONTEXT_PENDING_MESSAGES messages the user typed that pi has not
// delivered to the agent yet. Only the messages sent are rendered, so a long
// session costs no more than a short one. When `subagent` is true
// (MODELWARDEN_PARENT_SESSION is set, or a launched pi is not interactive),
// this is a subagent's own branch: every user-role message is labelled as
// written by the parent agent, and the parent's conversation is not part of
// this context. Synchronous and never throws: any failure sends no context.
function contextFor(ctx: HookContext, currentCall: string | undefined, subagent = false): ContextEntry[] {
	if (contextOptedOut()) return [];
	try {
		const manager = ctx?.sessionManager;
		const sessionId = manager?.getSessionId?.();
		if (typeof sessionId !== "string" || sessionId === "" || typeof manager?.getBranch !== "function") return [];
		const branch = manager.getBranch();
		if (!Array.isArray(branch)) return [];
		const messages: Record<string, unknown>[] = [];
		const results = new Map<string, boolean>();
		for (const entry of branch) {
			if (entry?.type !== "message" || typeof entry.message !== "object" || entry.message === null) continue;
			const message = entry.message as Record<string, unknown>;
			if (message.role === "toolResult" && typeof message.toolCallId === "string") {
				results.set(message.toolCallId, message.isError === true);
			}
			messages.push(message);
		}
		rememberUserRequests(sessionId, messages);
		const rendered = new Map<number, ContextEntry[]>();
		const render = (at: number): ContextEntry[] => {
			let entries = rendered.get(at);
			if (entries === undefined) {
				entries = contextEntries(sessionId, messages[at], currentCall, results, subagent);
				rendered.set(at, entries);
			}
			return entries;
		};
		const recent: number[] = [];
		let recentBytes = 0;
		let index = messages.length - 1;
		for (; index >= 0 && recentBytes <= CONTEXT_READ_BYTES; index -= 1) {
			if (!sendable(messages[index], currentCall)) continue;
			recent.unshift(index);
			for (const entry of render(index)) recentBytes += Buffer.byteLength(entry.content, "utf8");
		}
		const scannedEarlier: number[] = [];
		for (let scanned = 0; index >= 0 && scanned < CONTEXT_EARLIER_SCAN
			&& scannedEarlier.length < CONTEXT_EARLIER_USER_MESSAGES; index -= 1) {
			if (!sendable(messages[index], currentCall)) continue;
			scanned += 1;
			if (messages[index].role === "user" && userRequestText(sessionId, messages[index]) !== "") {
				scannedEarlier.unshift(index);
			}
		}
		const earlier = earlierRequests(sessionId, messages, scannedEarlier, recent, CONTEXT_EARLIER_USER_MESSAGES);
		const shown = [...earlier, ...recent];
		const first = messages.findIndex((message) => message.role === "user" && userText(message.content) !== "");
		const head = first >= 0 && !shown.includes(first);
		const selected = head ? [first, ...shown] : shown;
		// The first user words, when they are pushed in front of the window,
		// are the standing task and not the newest request: they are labelled,
		// so the judge can never take them for it. A first message that is
		// already among the recent messages is an ordinary message.
		const entries = selected.flatMap((at) => {
			const entriesAt = render(at);
			if (!head || at !== first) return entriesAt;
			return entriesAt.map((entry) =>
				entry.role === "user" && !entry.content.startsWith(FIRST_WORDS_LABEL)
					? { role: entry.role, content: escapedText(FIRST_WORDS_LABEL + entry.content) }
					: entry);
		});
		// Whole: only the hook request limit leaves anything out (fitContextToBody).
		return [...entries, ...pendingEntries(ctx, sessionId, messages)];
	} catch {
		return [];
	}
}

// Messages the user typed while the agent worked that pi still holds in its
// queue (steering or follow-up): the agent has not seen them, but they are the
// user's newest words. Labelled as Claude Code labels them. Forgotten once pi's
// queue is empty or the message has reached the conversation.
function pendingEntries(ctx: HookContext, sessionId: string, messages: Record<string, unknown>[]): ContextEntry[] {
	const pending = pendingInputs.get(sessionId);
	if (!pending || pending.length === 0) return [];
	if (typeof ctx.hasPendingMessages === "function" && !ctx.hasPendingMessages()) {
		pendingInputs.delete(sessionId);
		return [];
	}
	const delivered = new Set(messages.filter((message) => message.role === "user")
		.map((message) => userText(message.content)));
	const waiting = pending.filter((text) => !delivered.has(text));
	remember(pendingInputs, sessionId, waiting);
	return waiting.slice(-CONTEXT_PENDING_MESSAGES)
		.map((text) => ({ role: "user" as const, content: escapedText(PENDING_LABEL + text) }));
}

function sessionIdOf(ctx: HookContext): string | null {
	try {
		const id = ctx.sessionManager?.getSessionId?.();
		return typeof id === "string" && id !== "" ? id : null;
	} catch {
		return null;
	}
}

// Remember the last input so a template or skill expansion can be told apart
// from what the user typed; pi fires `input` before it expands either. An
// extension's message is recorded at once: one sent while the agent works is
// queued and never passes `before_agent_start`. Words the user types while the
// agent works are kept until pi delivers them (pendingEntries); a `/` line is
// an instruction to pi, not words for the agent.
function rememberInput(
	event: { text?: unknown; source?: unknown; streamingBehavior?: unknown } | undefined,
	ctx: HookContext,
) {
	const sessionId = sessionIdOf(ctx);
	if (!sessionId) return;
	const text = typeof event?.text === "string" ? event.text.trim() : "";
	remember(lastInputs, sessionId, { text, source: event?.source });
	if (text === "") return;
	if (event?.source === "extension") {
		const records = contextExpansions.get(sessionId) ?? new Map<string, ContextExpansion>();
		remember(records, digest(text), { kind: "extension" }, CONTEXT_EXPANSIONS_PER_SESSION);
		remember(contextExpansions, sessionId, records);
	} else if (event?.streamingBehavior !== undefined && !text.startsWith("/")) {
		remember(pendingInputs, sessionId, [...(pendingInputs.get(sessionId) ?? []), text].slice(-8));
	}
}

// `before_agent_start` carries the prompt after expansion. An extension's
// message, or a prompt whose text differs from the input, is recorded so the
// check can label it instead of passing it off as the user's words.
function rememberExpansion(event: { messageType?: unknown; prompt?: unknown } | undefined, ctx: HookContext) {
	if (event?.messageType !== "user") return;
	const sessionId = sessionIdOf(ctx);
	if (!sessionId) return;
	const prompt = typeof event.prompt === "string" ? event.prompt.trim() : "";
	if (prompt === "") return;
	const last = lastInputs.get(sessionId);
	let record: ContextExpansion | null = null;
	if (last?.source === "extension") {
		record = { kind: "extension" };
	} else if (last && last.text !== "" && last.text !== prompt) {
		record = { kind: "template", typed: last.text };
	}
	if (!record) return;
	const records = contextExpansions.get(sessionId) ?? new Map<string, ContextExpansion>();
	remember(records, digest(prompt), record, CONTEXT_EXPANSIONS_PER_SESSION);
	remember(contextExpansions, sessionId, records);
}

const HEALTH_TIMEOUT_MS = 3000;
const healthCheckedSessions = new Set<string>();

// Claude Code's SessionStart health check: once per session, say so when
// ModelWarden is unreachable, since every tool call will then be blocked (or,
// with fail-open, run unchecked). A reachable proxy says nothing.
async function warnIfUnreachable(ctx: HookContext): Promise<void> {
	const id = ctx.sessionManager?.getSessionId?.();
	const key = typeof id === "string" ? id : "";
	if (healthCheckedSessions.has(key)) return;
	healthCheckedSessions.add(key);
	if (healthCheckedSessions.size > 256) healthCheckedSessions.delete(healthCheckedSessions.values().next().value as string);
	const base = resolveProxy().origin;
	let detail: string;
	try {
		const response = await fetch(`${base}/health`, { signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS) });
		if (response.status === 200) {
			// The proxy's time for a call, for this session's first check.
			try {
				rememberHookBudget(base, objectValue(await response.json())?.hook_budget_ms);
			} catch {
				// An unreadable answer keeps the built-in deadline.
			}
			return;
		}
		detail = `HTTP ${response.status}`;
	} catch (error) {
		// fetch itself says only "fetch failed"; its cause says why (connect ECONNREFUSED …).
		const failure = error as { name?: unknown; message?: unknown; cause?: { message?: unknown } } | undefined;
		detail = failure?.name === "TimeoutError"
			? `no answer within ${HEALTH_TIMEOUT_MS / 1000} s`
			: boundedReason(failure?.cause?.message ?? failure?.message ?? error);
	}
	const consequence = failOpen()
		? "tool calls will run without ModelWarden checks until it is back (MODELWARDEN_FAIL_OPEN is set)"
		: "every tool call will be blocked until it is back (fail-closed)";
	notifier(ctx)(`ModelWarden is not reachable at ${base} (${detail}); ${consequence}.`, "warning");
}

async function checkToolCall(
	event: ToolCallLike,
	ctx: HookContext,
	host: string | null,
	sendNames: boolean,
): Promise<Block | undefined> {
	const notify = notifier(ctx);
	const tool = event?.toolName;
	if (typeof tool !== "string" || tool === "") return cannotCheck("pi named no tool", notify);
	let sessionId: unknown;
	try {
		sessionId = ctx.sessionManager?.getSessionId?.();
	} catch {
		sessionId = undefined;
	}
	if (typeof sessionId !== "string" || !SESSION_ID.test(sessionId)) {
		return cannotCheck("pi gave no usable session ID", notify);
	}
	// The processes this call starts are marked as launched by this session,
	// before anything else (an Offline session's subagents are marked too).
	markLauncher(sessionId);
	// A subagent runs under the conversation that started it, as in Claude
	// Code and OpenCode: the parent is the wire session and the child stays the
	// display-only agent id.
	const parent = parentSessionId();
	// Offline (the owner's signed grant for this session): as if ModelWarden
	// were not installed. Only this session's own grant counts: a parent named
	// in the environment is not proven, so its grant never extends to this
	// process.
	const offlineState = offlineLedger();
	if (offlineGrant(offlineState, sessionId)) return undefined;
	// client_os: the OS this agent runs on, which picks the judge's read
	// lists. Always sent: it is not host identity.
	const payload: Record<string, unknown> = {
		client: HOOK_CLIENT, session_id: parent ?? sessionId, tool_name: tool, tool_input: event.input ?? null,
		plugin_version: PLUGIN_VERSION, client_os: process.platform,
	};
	if (parent) {
		payload.agent_id = sessionId;
		const agentType = subagentAgentType();
		if (agentType) payload.agent_type = agentType;
	}
	if (typeof event.toolCallId === "string" && CALL_ID.test(event.toolCallId)) payload.tool_use_id = event.toolCallId;
	
	// The judge reads files relative to this folder; the rest is display only.
	if (typeof ctx.cwd === "string" && ctx.cwd !== "") payload.cwd = ctx.cwd;
	if (host) payload.host = host;
	// The project folder, as the Claude Code plugin sends it (display only):
	// the same folder pi works in, under the same identity opt-out as the host
	// name, so the audit rows have the same shape as Claude Code's.
	if (sendNames && typeof ctx.cwd === "string" && ctx.cwd !== "") payload.project_dir = ctx.cwd;
	if (sendNames) {
		let name: unknown;
		try {
			name = ctx.sessionManager?.getSessionName?.();
		} catch {
			name = undefined;
		}
		if (typeof name === "string" && name.trim() !== "") {
			payload.terminal_name = Array.from(name.trim()).slice(0, TERMINAL_NAME_MAX).join("");
			payload.terminal_name_source = TERMINAL_NAME_SOURCE;
		}
	}
	// Context is optional: the opt-out or any failure sends none, and the check
	// carries on without it. A subagent's context (a named parent, or a launched
	// pi that is not interactive) holds only its own branch: its user-role
	// messages are labelled as agent-written, and the parent conversation (the
	// one with the user's latest request) is not in it, so that request is not
	// declared.
	const subagent = parent !== null || launchedNonInteractive(ctx);
	const messages = contextFor(ctx, typeof event.toolCallId === "string" ? event.toolCallId : undefined,
		subagent);
	if (messages.length > 0) {
		payload.context = { messages, records: RECORDS_MARK };
		if (!subagent) payload.context.latest_requests = LATEST_REQUESTS_MARK;
		// Under the proxy's body limit: only the context shrinks, never the call.
		fitContextToBody(payload);
	}
	const proxy = resolveProxy();

	const proxyOrigin = proxy.origin;
	const hookTimeout = hookTimeoutMs(hookBudgets.get(proxy.origin));
	const deadline = Date.now() + hookTimeout;
	const timeout = AbortSignal.timeout(hookTimeout);
	const signal = ctx.signal ? AbortSignal.any([timeout, ctx.signal]) : timeout;
	const waiting = setTimeout(() => { notify(`ModelWarden is still checking a ${tool} call.`, "info"); }, WAITING_NOTICE_MS);
	let response: { status: number; body: string };
	try {
		response = await postToolCall(payload, signal, proxy, deadline);
	} catch (error) {
		// The user stopped the turn: the call does not run, whatever the policy.
		if (ctx.signal?.aborted) {
			return { block: true, reason: "pi stopped this turn before ModelWarden answered, so this tool call is blocked." };
		}
		return cannotCheck((error as { clientKey?: boolean })?.clientKey ? (error as Error).message
			: timeout.aborted ? `no verdict within ${hookTimeout / 1000} s`
			: `ModelWarden at ${proxy.apiBase} is unreachable`, notify);
	} finally {
		clearTimeout(waiting);
	}
	if (response.status === 401) {
		return cannotCheck(`ModelWarden rejected the client key (HTTP 401); check ${KEY_SETTINGS}`, notify);
	}
	if (response.status !== 200) return cannotCheck(`ModelWarden returned HTTP ${response.status}`, notify);
	let verdict: Record<string, unknown> | null;
	try {
		verdict = objectValue(JSON.parse(response.body));
	} catch {
		verdict = null;
	}
	if (!verdict) return cannotCheck("ModelWarden returned an unreadable verdict", notify);
	rememberHookBudget(proxy.origin, verdict.hook_budget_ms);
	showVerdictWarning(sessionId, verdict.license_warning, notify);
	if (verdict.decision === "deny" && LICENSE_REFUSAL_CODES.includes(verdict.code as string)) {
		return { block: true, reason: typeof verdict.reason === "string" && verdict.reason.trim() !== ""
			? verdict.reason : "ModelWarden needs a valid licence before it can check tool calls." };
	}
	// Some reasons already start with "ModelWarden:"; the
	// message names ModelWarden once.
	const stated = typeof verdict.reason === "string" ? boundedReason(verdict.reason).replace(/^ModelWarden:\s*/, "") : "";
	const reason = stated !== "" ? stated : "ModelWarden safety policy";
	const auditUrl = objectValue(verdict.details)?.audit_url;
	const link = typeof auditUrl === "string" && AUDIT_PATH.test(auditUrl) ? proxyOrigin + auditUrl : null;
	const explained = link ? `${reason} (details: ${link})` : reason;
	switch (verdict.decision) {
		case "none":
			if (typeof verdict.notice === "string" && verdict.notice !== "") notify(verdict.notice, "warning");
			return undefined;
		case "deny":
			return { block: true, reason: `Blocked by ModelWarden: ${explained}` };
		case "ask": return { block: true, reason: `Blocked by ModelWarden: ${explained}` };
		default:
			return cannotCheck("ModelWarden returned an unknown decision", notify);
	}
}

// Session modes, as the Claude Code and OpenCode plugins have them:
// `/modelwarden-audit [30m|2h|8h|24h]`, `/modelwarden-heuristics-only [time]`,
// `/modelwarden-offline [time]` (a signed grant that offlineGrant checks on
// every call) and `/modelwarden-on`. pi runs a registered command itself and
// never sends it to the model; the handler reports the switch to ModelWarden
// (POST /v1/hooks/session-mode) and shows the answer. pi runs commands only for
// typed or RPC input, never for a message an extension sends, and
// ModelWarden's session-mode rules block a tool call that would start pi on
// this session to run one.
const SESSION_MODE_COMMANDS: [string, string, string][] = [
	["modelwarden-audit", "audit", "ModelWarden Audit mode for this session: verdicts are recorded, nothing is "
		+ "blocked (default 2h; for example 30m, 8h, 24h)"],
	["modelwarden-heuristics-only", "heuristics_only", "ModelWarden Heuristics only for this session: hard rules "
		+ "still block, the judge is off (default 2h; for example 30m, 8h, 24h)"],
	["modelwarden-offline", "offline", "ModelWarden Offline for this session: ModelWarden is skipped entirely, as if "
		+ "it were not installed (default 2h; for example 30m, 8h, 24h)"],
	["modelwarden-on", "on", "End this session's ModelWarden mode (Audit, Heuristics only or Offline): ModelWarden "
		+ "checks every tool call fully again"],
];
const SESSION_MODE_TIMEOUT_MS = 5000;
const MODE_DEFAULT_SECS = 7200;
const MODE_MIN_SECS = 60;
const MODE_MAX_SECS = 86400;

// A duration such as `30m`, `2h` or `90 min`; none means 2 hours. Returns
// `{ secs }` or `{ error }` (Claude Code's grammar).
function parseModeDuration(text: unknown): { secs: number; error?: undefined } | { error: string } {
	const raw = typeof text === "string" ? text.trim() : "";
	if (raw === "") return { secs: MODE_DEFAULT_SECS };
	const match = /^(\d{1,5})\s*(m|min|mins|minute|minutes|h|hr|hrs|hour|hours)$/i.exec(raw);
	if (!match) return { error: `"${raw.slice(0, 40)}" is not a duration; use for example 30m, 2h or 8h` };
	const secs = Number(match[1]) * (match[2].toLowerCase().startsWith("h") ? 3600 : 60);
	if (secs < MODE_MIN_SECS || secs > MODE_MAX_SECS) return { error: "a mode lasts between 1 minute and 24 hours" };
	return { secs };
}

// What the switch did, as `{ ok, message }`; never throws.
async function switchSessionMode(sessionId: string | null, mode: string, args: unknown) {
	if (!sessionId || !SESSION_ID.test(sessionId)) {
		return { ok: false, message: "ModelWarden: pi gave no session ID, so the mode was not changed." };
	}
	// A mode set from a subagent lands on the parent conversation, where its
	// calls are enforced (GW-10).
	const body: Record<string, unknown> = { client: HOOK_CLIENT, session_id: parentSessionId() ?? sessionId, mode, origin: "pi_command" };
	// This plugin checks Offline grants; the proxy grants Offline only to a
	// plugin that says so.
	if (mode === "offline") body.plugin_offline = 1;
	if (mode !== "on") {
		const duration = parseModeDuration(args);
		if (duration.error !== undefined) return { ok: false, message: `ModelWarden: ${duration.error}. Nothing changed.` };
		body.duration_secs = duration.secs;
	}
	const proxy = resolveProxy();
	let response: Response;
	let answer: Record<string, unknown> | null = null;
	try {
		({ response } = await modelWardenFetch("/hooks/session-mode", {
			method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
			signal: AbortSignal.timeout(SESSION_MODE_TIMEOUT_MS),
		}, proxy));
		answer = objectValue(await response.json().catch(() => null));
	} catch (error) {
		if ((error as { clientKey?: boolean })?.clientKey) {
			return { ok: false, message: `ModelWarden: ${(error as Error).message}, so the mode was not changed.` };
		}
		return { ok: false, message: `ModelWarden at ${proxy.origin} could not be reached `
			+ `(${(error as Error)?.message}), so the mode was not changed.` };
	}
	if (response.status === 200 && answer?.ok === true) {
		return { ok: true, message: typeof answer.message === "string" && answer.message !== ""
			? answer.message : "ModelWarden: done." };
	}
	if (response.status === 401) {
		return { ok: false, message: "ModelWarden rejected the client key (HTTP 401), so the mode was not changed; "
			+ `check ${KEY_SETTINGS}.` };
	}
	const why = typeof answer?.error === "string" && answer.error !== "" ? answer.error : `HTTP ${response.status}`;
	return { ok: false, message: `ModelWarden did not change the mode: ${why}.` };
}

async function fetchCatalog(signal: AbortSignal) {
	const { response } = await modelWardenFetch("/models", { signal });
	if (!response.ok) return null;
	return mapCatalog(await response.json());
}

function persistedModels(models: ReturnType<typeof mapModel>[], baseUrl: string) {
	return models.map((model) => ({
		...model,
		api: "openai-completions" as const,
		provider: PROVIDER,
		baseUrl,
	}));
}

export default async function (pi: ExtensionAPI) {
	// Processes started before the first tool check are marked as launched by a pi.
	markLauncher("pi");
	// The host name and the opt-out are read once.
	const host = machineHost();
	const sendNames = !identityOptedOut();

	// Every tool call, on any provider, is checked before it runs. Registered
	// first, so nothing later at load (the catalog fetch, the provider) can leave
	// pi without the check. pi's offline mode only stops its own network
	// activity; the checks go to the local proxy regardless.
	pi.on("tool_call", (event, ctx) => checkToolCall(event, ctx, host, sendNames));
	// Who wrote a prompt: pi stores a template or skill expansion as the user's
	// message, so remember the raw input and the expansion to label it.
	pi.on("input", (event, ctx) => rememberInput(event, ctx));
	pi.on("before_agent_start", (event, ctx) => rememberExpansion(event, ctx));
	for (const [name, mode, description] of SESSION_MODE_COMMANDS) {
		pi.registerCommand(name, {
			description,
			handler: async (args, ctx) => {
				const result = await switchSessionMode(sessionIdOf(ctx), mode, args);
				notifier(ctx)(result.message, result.ok ? "info" : "error");
			},
		});
	}

	let models: ReturnType<typeof mapModel>[] = [];
	// When this process last published a catalog, for /modelwarden-status.
	let catalogPublishedAt: number | undefined;
	let startupCatalog: ReturnType<typeof mapModel>[] | null = null;
	const offline = process.env.PI_OFFLINE !== undefined;

	// Extension-defined providers are registered after pi constructs its model
	// runtime, so populate the first session here. Respect pi's offline mode;
	// the provider refresh below owns persisted-snapshot restore and updates.
	if (!offline) {
		try {
			startupCatalog = await fetchCatalog(AbortSignal.timeout(5000));
			if (startupCatalog !== null) {
				models = startupCatalog;
			}
		} catch {
			// Proxy unreachable — retain the validated snapshot.
		}
	}

	// The discriminator for before_provider_headers: ctx.model when it
	// resolves, this tracker as fallback (model_select also fires on session
	// restore, closing the cold-start gap where a fresh session's default
	// modelwarden model fires no event).
	let trackedIsModelwarden = false;
	pi.on("model_select", (event) => {
		trackedIsModelwarden = event.model?.provider === PROVIDER;
	});

	pi.registerProvider(PROVIDER, {
		baseUrl: resolveProxy().apiBase,
		apiKey: providerApiKey(),
		api: "openai-completions",
		models,
		async refreshModels(context) {
			const stored = storedModels(context.stored);
			const attempt = context.force ? commandAttempt : startupAttempt;
			if (stored !== null && models.length === 0) models = stored;
			if (!context.allowNetwork) {
				if (startupCatalog !== null) models = startupCatalog;
				else if (stored !== null) models = stored;
				return models;
			}
			try {
				const mapped = startupCatalog ?? await fetchCatalog(context.signal);
				startupCatalog = null;
				if (mapped === null) {
					markCatalogFailure(attempt);
					return models;
				}
				// Pi owns this provider-scoped snapshot. Publication is
				// generation-checked, so a concurrent refresh cannot overwrite a
				// newer catalog with this one.
				const published = await context.publish({
					persist: { models: persistedModels(mapped, resolveProxy().apiBase), checkedAt: Date.now() },
				});
				if (!published) return models;
				models = mapped;
				catalogPublishedAt = Date.now();
				return mapped;
			} catch {
				markCatalogFailure(attempt);
				return models;
			}
		},
	});

	// Loose extensions are composed after pi's process-level catalog refresh.
	// Publish the startup catalog (or fetch once if startup was offline) as soon
	// as a session context exposes the model registry.
	let startupRefreshStarted = false;
	pi.on("session_start", async (_event, ctx) => {
		if (startupRefreshStarted || offline) return;
		startupRefreshStarted = true;
		const attempt: RefreshAttempt = { catalogFailed: false };
		startupAttempt = attempt;
		try {
			const result = await ctx.modelRegistry.refresh({
				providers: [PROVIDER],
				allowNetwork: true,
				signal: AbortSignal.timeout(15_000),
			});
			if (
				attempt.catalogFailed ||
				result.aborted ||
				result.errors.has(PROVIDER)
			) {
				startupRefreshStarted = false;
			}
		} catch {
			startupRefreshStarted = false;
		} finally {
			if (startupAttempt === attempt) startupAttempt = undefined;
		}
	});

	// Separate from the catalog refresh above, and also in pi's offline mode:
	// tool calls are still checked by the local proxy then. Never delays the
	// session.
	pi.on("session_start", (_event, ctx) => {
		void warnIfUnreachable(ctx).catch(() => {});
	});

	pi.registerCommand("modelwarden-refresh", {
		description: "Refresh ModelWarden models and update the offline snapshot",
		handler: async (_args, ctx) => {
			if (offline) {
				ctx.ui.notify("ModelWarden refresh is disabled while pi is offline.", "warning");
				return;
			}
			const attempt: RefreshAttempt = { catalogFailed: false };
			const failureGeneration = catalogFailureGeneration;
			commandAttempt = attempt;
			try {
				const result = await ctx.modelRegistry.refresh({
					providers: [PROVIDER],
					allowNetwork: true,
					force: true,
					signal: AbortSignal.timeout(15_000),
				});
				if (result.aborted) {
					ctx.ui.notify("ModelWarden refresh was cancelled.", "warning");
					return;
				}
				const error = result.errors.get(PROVIDER);
				if (error) {
					ctx.ui.notify(`ModelWarden refresh failed: ${error.message}`, "error");
					return;
				}
				if (attempt.catalogFailed || catalogFailureGeneration > failureGeneration) {
					ctx.ui.notify(
						"ModelWarden refresh failed; retained the last validated snapshot.",
						"error",
					);
					return;
				}
				ctx.ui.notify(`ModelWarden catalog refreshed (${models.length} models).`, "info");
			} finally {
				if (commandAttempt === attempt) commandAttempt = undefined;
			}
		},
	});

	// The same status command as the other plugins: one `name: value` line each;
	// never a key.
	pi.registerCommand("modelwarden-status", {
		description: "ModelWarden status: extension version, proxy, client key, what happens when ModelWarden cannot be reached, and routes",
		handler: async (_args, ctx) => {
			const proxy = resolveProxy();
			let reach = "does not answer";
			try {
				const response = await fetch(`${proxy.origin}/health`, { signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS) });
				reach = response.status === 200 ? "answers" : `answers with HTTP ${response.status}`;
			} catch {
				// Unreachable: said as such.
			}
			let key: string;
			try {
				key = KEY_SOURCES[(await keyFor(proxy)).source] ?? "found";
			} catch (error) {
				key = `missing: ${boundedReason((error as Error)?.message ?? error)}`;
			}
			const refreshed = catalogPublishedAt === undefined
				? (offline ? "from Pi's offline snapshot" : "not refreshed yet")
				: `refreshed ${new Date(catalogPublishedAt).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}`;
			ctx.ui.notify([
				"ModelWarden status",
				`plugin: ${PLUGIN_VERSION}`,
				`proxy: ${reach} (${proxy.origin})`,
				`client key: ${key}`,
				`if unreachable: ${failOpen() ? "allow (MODELWARDEN_FAIL_OPEN is set)" : "block"}`,
				`routes: ${models.length}, ${refreshed}`,
				"tool-call checks: on, for every provider",
			].join("\n"), reach === "answers" ? "info" : "warning");
		},
	});

	// Conversation identity — modelwarden requests only —
	// plus the display-only terminal headers.
	pi.on("before_provider_headers", (event, ctx) => {
		const isModelwarden = ctx.model
			? ctx.model.provider === PROVIDER
			: trackedIsModelwarden;
		if (!isModelwarden) return;
		const sessionId = ctx.sessionManager.getSessionId();
		if (!sessionId) return;
		// A subagent's model requests name the root conversation too, so the
		// proxy path and the tool hook share one session (GW-10).
		const wireSession = parentSessionId() ?? sessionId;
		// One valid conversation ID replaces any differently cased copies,
		// matching the OpenCode plugin's merge-avoidance contract; the
		// identity headers are replaced the same way.
		for (const key of Object.keys(event.headers)) {
			if (IDENTITY_HEADERS.includes(key.toLowerCase())) {
				event.headers[key] = null;
			}
		}
		event.headers["x-modelwarden-session"] = wireSession;
		event.headers["x-modelwarden-client"] = "pi";
		event.headers["x-modelwarden-client-version"] = PLUGIN_VERSION;
		const cwd = displayHeaderValue(ctx.cwd);
		if (cwd) event.headers["x-modelwarden-client-cwd"] = cwd;
		if (host) event.headers["x-modelwarden-host"] = host;
		if (sendNames) {
			// Only a name the user gave the session; pi has none otherwise.
			let name: string | null = null;
			try {
				name = terminalNameHeader(ctx.sessionManager.getSessionName?.());
			} catch {
				name = null;
			}
			if (name) {
				event.headers["x-modelwarden-terminal-name"] = name;
				event.headers["x-modelwarden-terminal-name-source"] = TERMINAL_NAME_SOURCE;
			}
		}
		// Never delays the request; a failed check only skips the notice.
		if (!offline) {
			void notifyLicenseWarning(sessionId, (message, level) =>
				ctx.ui.notify(message, level),
			).catch(() => {});
		}
	});
}
