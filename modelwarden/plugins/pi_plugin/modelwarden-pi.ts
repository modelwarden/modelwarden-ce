// ModelWarden plugin for pi — tool-call checks, dynamic model discovery and
// session identity.
//
// Canonical source: modelwarden/crates/dashboard/assets/pi-plugin.ts.template.
// The base-URL placeholder on the DEFAULT_BASE line below is substituted with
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
//    This is the explicit conversation identity Smart Judge learning
//    requires (same contract as the OpenCode plugin). Never invents an ID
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
import { closeSync, constants as fsConstants, fchmodSync, fstatSync, lstatSync, mkdirSync, openSync, readSync, realpathSync, renameSync, rmSync, writeSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import { hostname } from "node:os";
import { posix, win32 } from "node:path";

const NATIVE_FETCH = globalThis.fetch;
const MAX_HOOK_RESPONSE_BYTES = 64 * 1024;
/** Larger response ceiling solely for `/v1/hooks/tool-outcome` redaction responses (JSON-escaped 512 KiB + envelope). */
const MAX_OUTCOME_RESPONSE_BYTES = 4 * 1024 * 1024;
const MAX_MODELS_RESPONSE_BYTES = 4 * 1024 * 1024;
const GATEWAY_LABEL = /^[A-Za-z0-9._-]+$/;

// Deterministically normalize a tool_use_id (max 256) or agent_id (max 128) to
// satisfy hook_gateway::is_label ([A-Za-z0-9._-]), matching dedupe::normalize_call_id.
function sanitizeLabel(value: unknown, maxBytes = 256): string | undefined {
	if (typeof value !== "string" || value === "") return undefined;
	if (Buffer.byteLength(value, "utf8") <= maxBytes && GATEWAY_LABEL.test(value)) {
		return value;
	}
	return `mw_${createHash("sha256").update(value, "utf8").digest("hex")}`;
}

// Combine multiple AbortSignals safely, falling back cleanly on Node <20.3
// where AbortSignal.any is unavailable, and always returning a cleanup hook.
function combineAbortSignals(signals: AbortSignal[]): { signal: AbortSignal; cleanup: () => void } {
	const active = signals.filter(Boolean);
	if (active.length === 1) return { signal: active[0], cleanup: () => {} };
	if (typeof AbortSignal !== "undefined" && typeof (AbortSignal as { any?: (s: AbortSignal[]) => AbortSignal }).any === "function") {
		return { signal: AbortSignal.any(active), cleanup: () => {} };
	}
	const controller = new AbortController();
	const listeners: Array<[AbortSignal, () => void]> = [];
	const cleanup = () => {
		for (const [sig, fn] of listeners) {
			try { sig.removeEventListener("abort", fn); } catch {}
		}
		listeners.length = 0;
	};
	for (const sig of active) {
		if (sig.aborted) {
			controller.abort(sig.reason);
			cleanup();
			return { signal: controller.signal, cleanup: () => {} };
		}
		const onAbort = () => {
			controller.abort(sig.reason);
			cleanup();
		};
		listeners.push([sig, onAbort]);
		sig.addEventListener("abort", onAbort, { once: true });
	}
	return { signal: controller.signal, cleanup };
}

const PLUGIN_VERSION = "1.7.8";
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
	options?: unknown;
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

// pi-ai's opt-in preserves Google's opaque tool-call signature in the
// assistant message itself. ModelWarden routes need no name-based guessing:
// routes that never receive Google's extra_content emit nothing new, and older
// pi versions ignore this unknown compat field.
function modelCompat(levels: ThinkingLevelMap | undefined) {
	return {
		supportsGoogleThoughtSignatures: true,
		...(levels ? { supportsReasoningEffort: true } : {}),
	};
}

function mapModel(m: ModelWardenModel) {
	const capabilities = objectValue(m.capabilities);
	const inputCapabilities = objectValue(capabilities?.input);
	const limit = objectValue(m.limit);
	const input: ("text" | "image")[] = ["text"];
	if (inputCapabilities?.image === true) input.push("image");
	// Route-wide reasoning already accounts for the enabled bindings. A
	// capability hint attached to the primary model can be older.
	const reasoning =
		typeof m.reasoning === "boolean" ? m.reasoning : capabilities?.reasoning === true;
	const levels = reasoning ? thinkingLevelMap(m.variants) : undefined;
	const id = m.id.trim();
	return {
		id,
		name: typeof m.name === "string" && m.name.trim().length > 0 ? m.name.trim() : id,
		reasoning,
		...(levels ? { thinkingLevelMap: levels } : {}),
		compat: modelCompat(levels),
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
	const rows = data
		.filter((m): m is ModelWardenModel => {
			const item = objectValue(m);
			return typeof item?.id === "string" && item.id.trim().length > 0;
		});
	// A wholly malformed nonempty catalog is not an authoritative deletion.
	if (rows.length === 0) return null;
	const companion = objectValue(catalog)?.models;
	const advertised = new Map<string, unknown>();
	if (Array.isArray(companion)) {
		for (const item of companion) {
			const model = objectValue(item);
			if (typeof model?.slug === "string") advertised.set(model.slug, model.default_reasoning_level);
		}
	}
	const defaults = new Map<string, ThinkingLevel>();
	const models = rows.map((row) => {
		const model = mapModel(row);
		const options = objectValue(row.options);
		const value = options?.reasoning_effort ?? options?.reasoningEffort ?? advertised.get(model.id);
		const level = THINKING_LEVELS.find((candidate) => candidate === value);
		if (level && model.thinkingLevelMap?.[level]) defaults.set(model.id, level);
		return model;
	});
	return { models, defaults };
}

type ActiveModel = Parameters<ExtensionAPI["setModel"]>[0];
type CatalogDefaults = ReadonlyMap<string, ThinkingLevel>;

// Pi clamps non-reasoning models to off and carries that value across
// switches. A forced value is not a user preference. Leave explicit choices,
// active reasoning levels, and restored sessions alone.
function applyRouteDefault(
	pi: ExtensionAPI, model: ActiveModel, previous: ActiveModel | undefined,
	source: string, defaults: CatalogDefaults,
) {
	if (source === "restore" || model?.provider !== PROVIDER || !model.reasoning ||
		!previous || previous.reasoning || typeof pi.getThinkingLevel !== "function" ||
		typeof pi.setThinkingLevel !== "function" || typeof pi.getSettings !== "function" ||
		pi.getThinkingLevel() !== "off") return;
	const level = defaults.get(model.id);
	if (!level || !model.thinkingLevelMap?.[level]) return;
	const settings = pi.getSettings();
	if (settings.defaultThinkingLevel !== undefined ||
		settings.modelThinkingLevels?.[PROVIDER + "/" + model.id] !== undefined) return;
	pi.setThinkingLevel(level);
}

function modelSettings(model: ActiveModel) {
	return JSON.stringify([
		model.reasoning, ...THINKING_LEVELS.map((level) => model.thinkingLevelMap?.[level]),
		model.contextWindow, model.maxTokens, model.input,
	]);
}

// Pi replaces registry objects on refresh. The active session keeps its old
// object until setModel is called. Update only the same route at the same
// origin, without persisting a selection or resetting a valid session level.
async function rebindSelectedModel(
	pi: ExtensionAPI, ctx: import("@earendil-works/pi-coding-agent").ExtensionContext, defaults: CatalogDefaults,
) {
	const old = ctx.model;
	if (!old || old.provider !== PROVIDER || typeof ctx.modelRegistry?.find !== "function" ||
		typeof pi.setModel !== "function" || typeof pi.getThinkingLevel !== "function" ||
		typeof pi.setThinkingLevel !== "function" || (ctx.isIdle && !ctx.isIdle())) return;
	const next = ctx.modelRegistry.find(PROVIDER, old.id);
	if (!next || next.provider !== PROVIDER || next.id !== old.id || next.baseUrl !== old.baseUrl ||
		next.api !== old.api || modelSettings(old) === modelSettings(next)) return;
	const before = pi.getThinkingLevel();
	if (!await pi.setModel(next)) return;
	if (ctx.model?.provider !== PROVIDER || ctx.model.id !== next.id) return;
	if (old.reasoning && next.reasoning && next.thinkingLevelMap?.[before] !== null) {
		if (pi.getThinkingLevel() !== before) pi.setThinkingLevel(before);
	} else {
		applyRouteDefault(pi, next, old, "refresh", defaults);
	}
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
			...(levels ? { thinkingLevelMap: levels } : {}),
			compat: modelCompat(levels),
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
const DEFAULT_CONNECT_TIMEOUT_MS = 1000;
const DEFAULT_FAILOVER_COOLDOWN_MS = 15_000;
const ENDPOINT_HEALTH_FILE = "endpoint-health.json";
const ENDPOINT_HEALTH_MAX_BYTES = 16 * 1024;
const CA_CERT_MAX_BYTES = 256 * 1024;
const SMALL_FILE_MAX_BYTES = 64 * 1024;
const KEY_HELPER_TIMEOUT_MS = 10_000;
const KEY_HELPER_OUTPUT_MAX = 16 * 1024;
const KEY_HELPER_TTL_SECS = 300;
const KEY_HELPER_TTL_MAX_SECS = 86_400;
// Named in the 401 messages; never the key itself.
const KEY_SETTINGS = "MODELWARDEN_API_KEY or MODELWARDEN_CLIENT_KEY_HELPER";
type DiscoveryEndpoint = {
	origin: string;
	rawOrigin: string;
	priority: number;
	caCert?: string;
	clientKey?: Record<string, unknown>;
	hasExplicitKey?: boolean;
};
type Discovery = {
	origin?: string;
	rawOrigin?: string;
	clientKey?: Record<string, unknown>;
	caCert?: string;
	endpoints?: DiscoveryEndpoint[];
	note?: string;
};
type ProxyEndpoint = {
	origin: string;
	rawOrigin: string;
	apiBase: string;
	priority: number;
	source: string;
	discovery: Discovery;
	caCert?: string;
	keySpec?: Record<string, unknown> | null;
	hasExplicitKeySpec?: boolean;
};
type Proxy = {
	origin: string;
	rawOrigin: string;
	apiBase: string;
	source: string;
	discovery: Discovery;
	caCert?: string;
	keySpec?: Record<string, unknown> | null;
	hasExplicitKeySpec?: boolean;
	priority?: number;
	endpoints?: ProxyEndpoint[];
	connectTimeoutMs?: number;
	failoverCooldownMs?: number;
};
type HealthState = { version: 1; unhealthy: Record<string, { unhealthy_until_ms: number }> };
type BoundedResponse = { ok: boolean; status: number; text: () => Promise<string>; json: () => Promise<unknown> };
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

function authorityParts(value: string) {
	const match = /^(https?):\/\/([^/?#\\]*)/i.exec(value);
	if (!match) return null;
	const authority = match[2];
	const hostPortPart = authority.slice(authority.lastIndexOf("@") + 1);
	let host = hostPortPart;
	let port: string | null = null;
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

function isCanonicalIpv4(host: string): boolean {
	const parts = host.split(".");
	if (parts.length !== 4) return false;
	for (const part of parts) {
		if (!/^(?:0|[1-9][0-9]{0,2})$/.test(part)) return false;
		const n = Number(part);
		if (n < 0 || n > 255) return false;
	}
	return true;
}

function isNonPublicIpv4(host: string): boolean {
	if (!isCanonicalIpv4(host)) return false;
	const [a, b] = host.split(".").map(Number);
	return a === 0 || a === 10 || a === 127
		|| (a === 100 && b >= 64 && b <= 127)
		|| (a === 169 && b === 254)
		|| (a === 172 && b >= 16 && b <= 31)
		|| (a === 192 && b === 168);
}

function isLoopbackHost(hostname: string): boolean {
	const raw = String(hostname ?? "").toLowerCase().replace(/^\[|\]$/g, "");
	const dnsHost = raw.replace(/\.+$/, "");
	if (dnsHost === "localhost" || raw === "::1") return true;
	if (isCanonicalIpv4(raw) && raw.startsWith("127.")) return true;
	return /^::(?:ffff:)?7f[0-9a-f]{2}:[0-9a-f]{1,4}$/.test(raw);
}

function localHostname(hostname: string): boolean {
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
function inspectDestination(raw: unknown) {
	const invalid = Object.freeze({
		url: null as URL | null, parsed: false, local: true, comparable: false, origin: null as string | null, remoteExempt: false,
	});
	if (typeof raw !== "string" || raw.length > 8192 || raw.trim() === "") return invalid;
	const value = raw.trim();
	let url: URL;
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
function displayOrigin(raw: string): string {
	try {
		const url = new URL(raw);
		if (url.protocol !== "http:" && url.protocol !== "https:") return "the configured proxy";
		const pathname = url.pathname.replace(/\/+$/, "");
		return `${url.origin}${pathname === "/" ? "" : pathname}`;
	} catch {
		return "the configured proxy";
	}
}

function destinationFailure(message: string): Error & { destination: true } {
	return Object.assign(new Error(message), { destination: true as const });
}

function validateDestination(proxy: Proxy, { credential = false } = {}) {
	const raw = proxy.rawOrigin ?? proxy.origin ?? "";
	const dest = inspectDestination(raw);
	if (!dest.parsed || !dest.url) throw destinationFailure("invalid proxy destination");
	if (dest.url.protocol === "http:" && !isLoopbackHost(dest.url.hostname)) {
		throw destinationFailure("non-loopback ModelWarden proxy addresses must use https://");
	}
	const urlCredential = dest.url.username !== "" || dest.url.password !== "";
	const hasCred = Boolean(credential || urlCredential);
	const source = proxy.source ?? "built-in";
	if (source === "MODELWARDEN_BASE_URL" || source === "MODELWARDEN_URL" || source === "MODELWARDEN_URLS" || source === "settings") {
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
function readOwnedFile(file: string, privateOnly = false): string {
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

function canonicalDiscoveryDir(env: NodeJS.ProcessEnv): string {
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

function sameDirectoryPath(a: string, b: string): boolean {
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
function sessionModeDir(env: NodeJS.ProcessEnv): string {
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
				if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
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
const LOCAL_SELF_STATE_RE =
	/(?:session-mode-local|session-modes\.json|session-mode-policy\.json|session-mode\.key|self-protection-state\.json|dashboard-auth|standing-grants|session-judge-instructions\.json|\/v1\/hooks\/session-|\/admin\/json_api\/session-modes|\b(?:mw-proxy|modelwarden)\s+(?:session|approve|deny|--move-discovery-pin)\b)/i;

function touchesProtectedSelfState(toolInput: unknown): boolean {
	if (toolInput === null || toolInput === undefined) return false;
	try {
		const text = typeof toolInput === "string" ? toolInput : JSON.stringify(toolInput);
		return typeof text === "string" && LOCAL_SELF_STATE_RE.test(text);
	} catch {
		return false;
	}
}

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

function normalizePriority(value: unknown, fallback = 1): number {
	const num = Number(value);
	return Number.isSafeInteger(num) && num >= 1 ? num : fallback;
}

function fnv1a32(text: unknown): number {
	const bytes = Buffer.from(typeof text === "string" ? text : "", "utf8");
	let hash = 0x811c9dc5;
	for (let i = 0; i < bytes.length; i += 1) {
		hash ^= bytes[i];
		hash = Math.imul(hash, 0x01000193) >>> 0;
	}
	return hash >>> 0;
}

function endpointHealthFilePath(env: NodeJS.ProcessEnv = process.env): string {
	const dir = sessionModeDir(env);
	if (!dir) return "";
	return process.platform === "win32" ? win32.join(dir, ENDPOINT_HEALTH_FILE) : posix.join(dir, ENDPOINT_HEALTH_FILE);
}

function readEndpointHealth(env: NodeJS.ProcessEnv = process.env): HealthState {
	const empty: HealthState = { version: 1, unhealthy: {} };
	const file = endpointHealthFilePath(env);
	if (!file) return empty;
	let fd: number | undefined;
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
		const doc: unknown = JSON.parse(buffer.subarray(0, length).toString("utf8"));
		if (!isPlainRecord(doc) || doc.version !== 1 || !isPlainRecord(doc.unhealthy)) return empty;
		const unhealthy: Record<string, { unhealthy_until_ms: number }> = {};
		for (const [key, entry] of Object.entries(doc.unhealthy)) {
			if (
				typeof key === "string" && key !== ""
				&& isPlainRecord(entry)
				&& typeof entry.unhealthy_until_ms === "number"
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

function writeEndpointHealth(
	state: Partial<HealthState> | null | undefined,
	env: NodeJS.ProcessEnv = process.env,
	{ nowMs }: { nowMs?: number } = {},
): boolean {
	const file = endpointHealthFilePath(env);
	if (!file) return false;
	const dir = process.platform === "win32" ? win32.dirname(file) : posix.dirname(file);
	let temporary = "";
	let fd: number | undefined;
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
			if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") return false;
		}
		const rawUnhealthy = isPlainRecord(state?.unhealthy) ? state.unhealthy : {};
		const unhealthy: Record<string, { unhealthy_until_ms: number }> = {};
		for (const [key, entry] of Object.entries(rawUnhealthy)) {
			if (
				typeof key === "string" && key !== ""
				&& isPlainRecord(entry)
				&& typeof entry.unhealthy_until_ms === "number"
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

function markEndpointUnhealthy(
	baseUrl: string,
	{ env = process.env, nowMs = Date.now(), cooldownMs = DEFAULT_FAILOVER_COOLDOWN_MS }: {
		env?: NodeJS.ProcessEnv;
		nowMs?: number;
		cooldownMs?: number;
	} = {},
): boolean {
	const key = proxyOrigin(baseUrl);
	const health = readEndpointHealth(env);
	health.unhealthy[key] = { unhealthy_until_ms: Math.floor(nowMs + Math.max(1, cooldownMs)) };
	return writeEndpointHealth(health, env, { nowMs });
}

function clearEndpointUnhealthy(
	baseUrl: string,
	{ env = process.env, nowMs = Date.now() }: { env?: NodeJS.ProcessEnv; nowMs?: number } = {},
): boolean {
	const key = proxyOrigin(baseUrl);
	const health = readEndpointHealth(env);
	if (!Object.prototype.hasOwnProperty.call(health.unhealthy, key)) return false;
	delete health.unhealthy[key];
	return writeEndpointHealth(health, env, { nowMs });
}

function orderEndpoints<T extends { origin?: string; baseUrl?: string; base_url?: string; priority?: number }>(
	endpoints: T[],
	{ sessionId, conversationId, healthState, nowMs = Date.now() }: {
		sessionId?: string;
		conversationId?: string;
		healthState?: Partial<HealthState> | null;
		nowMs?: number;
	} = {},
): T[] {
	if (!Array.isArray(endpoints) || endpoints.length === 0) return [];
	const unhealthy = isPlainRecord(healthState?.unhealthy)
		? healthState.unhealthy as Record<string, { unhealthy_until_ms?: number }>
		: {};
	const stickyKey = typeof sessionId === "string" && sessionId !== ""
		? sessionId
		: (typeof conversationId === "string" ? conversationId : "");
	const ready: T[] = [];
	const cooling: T[] = [];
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
	const orderPartition = (items: T[]): T[] => {
		const byPriority = new Map<number, T[]>();
		for (const item of items) {
			const p = normalizePriority(item.priority, 1);
			const bucket = byPriority.get(p);
			if (bucket) bucket.push(item);
			else byPriority.set(p, [item]);
		}
		const out: T[] = [];
		for (const p of [...byPriority.keys()].sort((a, b) => a - b)) {
			const group = byPriority.get(p)!;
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

function resolveConnectTimeoutMs(env: NodeJS.ProcessEnv = process.env, settingsDoc?: Record<string, unknown> | null): number {
	const envVal = firstNonEmpty(env?.MODELWARDEN_CONNECT_TIMEOUT_MS);
	const raw = envVal !== "" ? envVal : (settingsDoc?.connectTimeoutMs ?? settingsDoc?.connect_timeout_ms);
	if (raw === undefined || raw === null || raw === "") return DEFAULT_CONNECT_TIMEOUT_MS;
	const num = Number(raw);
	if (!Number.isFinite(num) || num <= 0) return DEFAULT_CONNECT_TIMEOUT_MS;
	return Math.min(Math.max(1, Math.floor(num)), 60_000);
}

function resolveFailoverCooldownMs(env: NodeJS.ProcessEnv = process.env, settingsDoc?: Record<string, unknown> | null): number {
	const envVal = firstNonEmpty(env?.MODELWARDEN_FAILOVER_COOLDOWN_MS);
	const raw = envVal !== "" ? envVal : (settingsDoc?.failoverCooldownMs ?? settingsDoc?.failover_cooldown_ms);
	if (raw === undefined || raw === null || raw === "") return DEFAULT_FAILOVER_COOLDOWN_MS;
	const num = Number(raw);
	if (!Number.isFinite(num) || num <= 0) return DEFAULT_FAILOVER_COOLDOWN_MS;
	return Math.min(Math.max(1, Math.floor(num)), 3_600_000);
}

function loadCaCert(spec: unknown): string | undefined {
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

function endpointKeySpec(entry: unknown): Record<string, unknown> | null {
	if (!isPlainRecord(entry)) return null;
	const inline = firstNonEmpty(entry.apiKey, entry.api_key);
	if (inline) return { kind: "inline", value: inline };
	const keyFile = firstNonEmpty(entry.apiKeyFile, entry.api_key_file);
	if (keyFile) return { kind: "file", path: keyFile };
	const ck = isPlainRecord(entry.client_key) ? entry.client_key : (isPlainRecord(entry.clientKey) ? entry.clientKey : null);
	return ck || null;
}

function parseEndpointsList(
	list: unknown,
	{ sticky = false, requireComparable = false }: { sticky?: boolean; requireComparable?: boolean } = {},
): Array<{ origin: string; rawOrigin: string; priority: number; caCert?: string; keySpec: Record<string, unknown> | null }> {
	if (!Array.isArray(list) || list.length === 0) return [];
	const seen = new Set<string>();
	const out: Array<{ origin: string; rawOrigin: string; priority: number; caCert?: string; keySpec: Record<string, unknown> | null }> = [];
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

function readPluginSettings(env: NodeJS.ProcessEnv = process.env): { file?: string; document?: Record<string, unknown>; note?: string } {
	const explicit = firstNonEmpty(env?.MODELWARDEN_SETTINGS_FILE);
	const candidates: string[] = [];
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
			const doc: unknown = JSON.parse(readOwnedFile(file));
			if (isPlainRecord(doc)) return { file, document: doc };
		} catch (error) {
			if ((error as NodeJS.ErrnoException)?.code === "ENOENT") continue;
			return { note: `settings file ${file} ignored: ${(error as Error)?.message ?? error}` };
		}
	}
	return {};
}

// The running proxy's discovery file: { origin, clientKey, endpoints? } when it
// is valid and its proxy runs, { note } when it is ignored, {} when there is none.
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
	const topCaCert = firstNonEmpty(document.ca_cert_path, document.caCert) || undefined;
	const clientKey = document.client_key && typeof document.client_key === "object"
		? document.client_key as Record<string, unknown> : { kind: "none" };
	const parsedEndpoints = parseEndpointsList(document.endpoints, { requireComparable: true });
	if (parsedEndpoints.length > 0) {
		if (document.pid !== undefined) {
			if (!Number.isSafeInteger(document.pid) || (document.pid as number) <= 0) {
				return { note: `discovery file ${file} ignored: no usable pid` };
			}
			if (parsedEndpoints.length === 1 && !processIsAlive(document.pid as number)) {
				return { note: `discovery file ${file} ignored: its proxy (pid ${document.pid}) is not running` };
			}
		} else if (parsedEndpoints.length === 1) {
			return { note: `discovery file ${file} ignored: no usable pid` };
		}
		const endpoints: DiscoveryEndpoint[] = parsedEndpoints.map((ep) => ({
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
	if (!Number.isSafeInteger(document.pid) || (document.pid as number) <= 0) {
		return { note: `discovery file ${file} ignored: no usable pid` };
	}
	if (!processIsAlive(document.pid as number)) {
		return { note: `discovery file ${file} ignored: its proxy (pid ${document.pid}) is not running` };
	}
	return { origin: proxyOrigin(document.base_url), rawOrigin: document.base_url, clientKey, caCert: topCaCert };
}

// The proxy for one request: { origin, rawOrigin, apiBase, source, discovery, endpoints, ... }.
function resolveProxy(env: NodeJS.ProcessEnv = process.env): Proxy {
	const explicitBase = firstNonEmpty(env.MODELWARDEN_BASE_URL);
	const explicitUrl = explicitBase || firstNonEmpty(env.MODELWARDEN_URL);
	const explicitUrlsRaw = firstNonEmpty(env.MODELWARDEN_URLS);
	const pluginSettings = readPluginSettings(env);
	const settingsDoc = pluginSettings.document;
	const discovery = (explicitUrl || explicitUrlsRaw) ? {} : readDiscovery(env);
	for (const note of [pluginSettings.note, discovery.note]) {
		if (note && !discoveryNotes.has(note)) {
			discoveryNotes.add(note);
			console.error(`[modelwarden] ${note}`);
		}
	}
	const envLb = firstNonEmpty(env.MODELWARDEN_LOAD_BALANCE).toLowerCase();
	const settingsLb = firstNonEmpty(settingsDoc?.loadBalance, settingsDoc?.load_balance).toLowerCase();
	const stickyEnv = envLb === "sticky";
	const stickySettings = (envLb || settingsLb) === "sticky";
	const globalCaCert = firstNonEmpty(
		env.MODELWARDEN_CA_CERT,
		env.MODELWARDEN_CA_CERT_PATH,
		settingsDoc?.caCert,
		settingsDoc?.ca_cert,
		settingsDoc?.ca_cert_path,
		settingsDoc?.caCertPath,
	) || undefined;
	const settingsGlobalKey = endpointKeySpec(settingsDoc);
	const settingsEndpoints = parseEndpointsList(settingsDoc?.endpoints, { sticky: stickySettings });

	let endpoints: ProxyEndpoint[] = [];
	if (explicitUrl) {
		const origin = proxyOrigin(explicitUrl);
		const source = explicitBase ? "MODELWARDEN_BASE_URL" : "MODELWARDEN_URL";
		endpoints = [{ origin, rawOrigin: explicitUrl, apiBase: origin + "/v1", priority: 1, source, discovery: {}, caCert: globalCaCert, keySpec: null }];
	} else if (explicitUrlsRaw) {
		const seen = new Set<string>();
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
			keySpec: ep.keySpec ?? settingsGlobalKey,
			hasExplicitKeySpec: Boolean(ep.keySpec),
		}));
	} else if (Array.isArray(discovery.endpoints) && discovery.endpoints.length > 0) {
		endpoints = discovery.endpoints.map((ep) => ({
			origin: ep.origin,
			rawOrigin: ep.rawOrigin,
			apiBase: ep.origin + "/v1",
			priority: ep.priority,
			source: "discovery",
			discovery: { origin: ep.origin, rawOrigin: ep.rawOrigin, clientKey: ep.clientKey, caCert: ep.caCert },
			caCert: ep.caCert ?? globalCaCert,
			keySpec: ep.clientKey ?? null,
			hasExplicitKeySpec: Boolean(ep.hasExplicitKey),
		}));
	} else if (discovery.origin) {
		const rawOrigin = discovery.rawOrigin ?? discovery.origin;
		endpoints = [{
			origin: discovery.origin,
			rawOrigin,
			apiBase: discovery.origin + "/v1",
			priority: 1,
			source: "discovery",
			discovery,
			caCert: discovery.caCert ?? globalCaCert,
			keySpec: discovery.clientKey ?? null,
		}];
	} else if (isHttpUrl(DEFAULT_BASE)) {
		const origin = proxyOrigin(DEFAULT_BASE);
		endpoints = [{ origin, rawOrigin: DEFAULT_BASE, apiBase: origin + "/v1", priority: 1, source: "download", discovery: {}, caCert: globalCaCert, keySpec: null }];
	} else {
		endpoints = [{ origin: BUILT_IN_ORIGIN, rawOrigin: BUILT_IN_ORIGIN, apiBase: BUILT_IN_ORIGIN + "/v1", priority: 1, source: "built-in", discovery: {}, caCert: globalCaCert, keySpec: null }];
	}
	if (endpoints.length === 0) {
		endpoints = [{ origin: BUILT_IN_ORIGIN, rawOrigin: BUILT_IN_ORIGIN, apiBase: BUILT_IN_ORIGIN + "/v1", priority: 1, source: "built-in", discovery: {}, caCert: globalCaCert, keySpec: null }];
	}
	const primary = endpoints[0];
	return {
		origin: primary.origin,
		rawOrigin: primary.rawOrigin,
		apiBase: primary.apiBase,
		source: primary.source,
		discovery: primary.discovery,
		caCert: primary.caCert,
		keySpec: primary.keySpec,
		hasExplicitKeySpec: primary.hasExplicitKeySpec,
		priority: primary.priority,
		endpoints,
		connectTimeoutMs: resolveConnectTimeoutMs(env, settingsDoc),
		failoverCooldownMs: resolveFailoverCooldownMs(env, settingsDoc),
	};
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
		const isPosix = process.platform !== "win32";
		const invocation = keyHelperInvocation(process.platform, command, process.env.ComSpec);
		let child: ReturnType<typeof spawn>;
		try {
			child = spawn(invocation.shell, invocation.args, {
				env: process.env,
				stdio: ["ignore", "pipe", "ignore"],
				windowsHide: true,
				detached: isPosix,
				...invocation.options,
			});
		} catch (error) {
			reject(keyFailure(`the client key helper could not start (${(error as NodeJS.ErrnoException).code ?? (error as Error).message})`));
			return;
		}
		const chunks: Buffer[] = [];
		let outputBytes = 0;
		let settled = false;
		const killHelper = () => {
			if (isPosix && typeof child.pid === "number" && Number.isInteger(child.pid) && child.pid > 0) {
				try { process.kill(-child.pid, "SIGKILL"); } catch { /* ESRCH or already exited */ }
			}
			try { child.kill("SIGKILL"); } catch { /* best effort */ }
		};
		const finish = (error: Error | null, value?: string) => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			try { child.stdout?.destroy(); } catch { /* best effort */ }
			try { child.unref?.(); } catch { /* best effort */ }
			if (error) reject(error);
			else resolve(value as string);
		};
		const timer = setTimeout(() => {
			killHelper();
			finish(keyFailure(`the client key helper did not finish within ${KEY_HELPER_TIMEOUT_MS / 1000} s`));
		}, KEY_HELPER_TIMEOUT_MS);
		child.stdout?.on("data", (chunk) => {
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
		child.on("error", (error: NodeJS.ErrnoException) =>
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
	settings: "found (settings file)",
	discovery: "found (the proxy's discovery file)",
	none: "not needed",
};

// The key for one request to `proxy`: { value, source }; value "" sends none.
// Explicit per-endpoint keySpec takes precedence over global env/helper credentials.
async function keyFor(proxy: Proxy, refresh = false): Promise<{ value: string; source: string }> {
	if (proxy.keySpec && proxy.hasExplicitKeySpec !== false && proxy.source !== "discovery") {
		const val = discoveryKey({ clientKey: proxy.keySpec });
		if (val) return { value: val, source: "settings" };
	}
	if (proxy.hasExplicitKeySpec && proxy.keySpec) {
		const val = discoveryKey({ clientKey: proxy.keySpec });
		if (val) return { value: val, source: "discovery" };
	}
	const envKey = firstNonEmpty(process.env.MODELWARDEN_API_KEY);
	if (envKey) return { value: envKey, source: "env" };
	const helper = firstNonEmpty(process.env.MODELWARDEN_CLIENT_KEY_HELPER);
	if (helper) return { value: await helperKey(helper, refresh), source: "helper" };
	if (proxy.source === "discovery") {
		const disc = proxy.keySpec ? { clientKey: proxy.keySpec } : proxy.discovery;
		return { value: discoveryKey(disc), source: "discovery" };
	}
	if (proxy.keySpec) {
		const val = discoveryKey({ clientKey: proxy.keySpec });
		if (val) return { value: val, source: "settings" };
	}
	return { value: "", source: "none" };
}

const CORRELATION_HEADER_MAX_CHARS = 128;
const CORRELATION_ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const CORRELATION_SECRET_ENV_NAME =
	/(?:^|_)(?:API_?KEYS?|KEYS?|SECRETS?|TOKENS?|PASSWORDS?|PASSWD|PRIVATE_?KEYS?|CREDENTIALS?|AUTH|COOKIES?|BEARERS?)(?:$|_)/i;
const CORRELATION_NUMERIC_PID = /^[1-9][0-9]{0,15}$/;
type CorrelationSpec = { field: string; env: string; header: string; numericPid?: boolean };
const CORRELATION_SPECS: readonly CorrelationSpec[] = Object.freeze([
	{ field: "terminal_id", env: "MODELWARDEN_TERMINAL_ID", header: "X-ModelWarden-Terminal-Id" },
	{ field: "terminal_generation", env: "MODELWARDEN_TERMINAL_GENERATION", header: "X-ModelWarden-Terminal-Generation" },
	{ field: "run_id", env: "MODELWARDEN_RUN_ID", header: "X-ModelWarden-Run-Id" },
	{ field: "agent_label", env: "MODELWARDEN_AGENT_LABEL", header: "X-ModelWarden-Agent-Label" },
	{ field: "client_pid", env: "MODELWARDEN_CLIENT_PID", header: "X-ModelWarden-Client-Pid", numericPid: true },
	{ field: "tty_dev", env: "MODELWARDEN_TTY_DEV", header: "X-ModelWarden-Tty-Dev" },
]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
	return value !== null && typeof value === "object" && !Array.isArray(value);
}

function sanitizeCorrelationValue(raw: unknown, maxLen = CORRELATION_HEADER_MAX_CHARS): string {
	if (typeof raw !== "string") return "";
	const cleaned = raw
		.replace(/[\u0000-\u001f\u007f-\u009f]+/g, "")
		.replace(/[^\x20-\x7e]+/g, "")
		.trim();
	return cleaned.length > maxLen ? cleaned.slice(0, maxLen).trim() : cleaned;
}

function sanitizeEnvContextMap(raw: unknown): Record<string, string> {
	if (!isPlainRecord(raw)) return {};
	const map: Record<string, string> = {};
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

function readEnvContextMap(env: NodeJS.ProcessEnv = process.env): Record<string, string> {
	const file = discoveryFilePath(env);
	if (!file) return {};
	try {
		const document: unknown = JSON.parse(readOwnedFile(file));
		if (!isPlainRecord(document)) return {};
		if (document.version !== undefined && document.version !== 1) return {};
		return sanitizeEnvContextMap(document.env_context_map);
	} catch {
		return {};
	}
}

function correlationHeaders(env: NodeJS.ProcessEnv = process.env): Record<string, string> {
	const map = readEnvContextMap(env);
	const defaultPid = Number.isSafeInteger(process.pid) && process.pid > 0
		? process.pid
		: (Number.isSafeInteger(process.ppid) && process.ppid > 0 ? process.ppid : undefined);
	const headers: Record<string, string> = {};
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
const SOFT_RESTART_DEFAULT_DELAYS_MS: readonly number[] = Object.freeze([150, 300, 600, 900]);

function resolveSoftRestartRetryConfig(retryMs: unknown, env: NodeJS.ProcessEnv = process.env): { maxElapsedMs: number; delaysMs: number[] } {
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

function isSoftRestartRetryableError(error: unknown): boolean {
	if (!error || typeof error !== "object") return false;
	const err = error as {
		clientKey?: boolean;
		name?: string;
		code?: string;
		errors?: { code?: string }[];
		cause?: { code?: string; errors?: { code?: string }[]; cause?: { code?: string } };
	};
	if (err.clientKey) return false;
	if (err.name === "AbortError" || err.name === "TimeoutError") return false;
	const retryableCode = (code: string | undefined) =>
		code === "ECONNREFUSED" || code === "ECONNRESET" || code === "UND_ERR_SOCKET";
	if (retryableCode(err.code) || retryableCode(err.cause?.code) || retryableCode(err.cause?.cause?.code)) {
		return true;
	}
	const list = Array.isArray(err.errors) ? err.errors
		: Array.isArray(err.cause?.errors) ? err.cause.errors : null;
	if (list && list.length > 0 && list.every((entry) => entry && retryableCode(entry.code))) {
		return true;
	}
	return false;
}

function sleepMs(ms: number): Promise<void> {
	return new Promise((resolve) => setTimeout(resolve, ms));
}

async function withSoftRestartRetry<T>(
	attemptFn: (attempt: number) => Promise<T>,
	options: { deadline?: number; retryMs?: unknown; env?: NodeJS.ProcessEnv; shouldContinue?: () => boolean } = {},
): Promise<T> {
	const { deadline, retryMs, env = process.env, shouldContinue = () => true } = options;
	const { maxElapsedMs, delaysMs } = resolveSoftRestartRetryConfig(retryMs, env);
	const retryDeadline = Date.now() + maxElapsedMs;
	for (let attempt = 0; ; attempt += 1) {
		try {
			return await attemptFn(attempt);
		} catch (error) {
			if (!isSoftRestartRetryableError(error) || attempt >= delaysMs.length || !shouldContinue()) {
				throw error;
			}
			const hardStop = typeof deadline === "number" && Number.isFinite(deadline)
				? Math.min(retryDeadline, deadline) : retryDeadline;
			const remaining = hardStop - Date.now();
			if (remaining <= 0) throw error;
			const delay = Math.min(delaysMs[attempt], remaining);
			if (delay > 0) await sleepMs(delay);
			if (!shouldContinue()) throw error;
			if (typeof deadline === "number" && Number.isFinite(deadline) && Date.now() >= deadline) throw error;
		}
	}
}

const STRUCTURED_LABEL = /^[A-Za-z0-9_.:\/-]{1,120}$/;

function formatStructuredReason(verdict: Record<string, unknown>, baseReason: string): string {
	const label = (value: unknown) => (typeof value === "string" && STRUCTURED_LABEL.test(value) ? value : undefined);
	const details = isPlainRecord(verdict.details) ? verdict.details : undefined;
	const ruleId = label(verdict.rule_id) ?? label(details?.rule_id);
	const rawCode = label(verdict.code) ?? label(details?.code);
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

async function readBoundedText(res: Response, maxBytes = MAX_HOOK_RESPONSE_BYTES): Promise<string> {
	if (res?.body && typeof res.body.getReader === "function") {
		const reader = res.body.getReader();
		const chunks: Buffer[] = [];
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

function isFailoverEligibleError(error: unknown): boolean {
	if (!error || typeof error !== "object") return false;
	const err = error as {
		mwResponseReceived?: boolean;
		mwConnectTimeout?: boolean;
		clientKey?: boolean;
		destination?: boolean;
		name?: string;
		code?: string;
		errors?: { code?: string }[];
		cause?: { code?: string; errors?: { code?: string }[]; cause?: { code?: string } };
	};
	if (err.mwResponseReceived === true) return false;
	if (err.clientKey || err.destination) return false;
	if (err.mwConnectTimeout === true || err.code === "CONNECT_TIMEOUT") return true;
	if (err.name === "AbortError" || err.name === "TimeoutError") return false;
	const eligible = (code: string | undefined) => typeof code === "string" && FAILOVER_TRANSPORT_CODES.has(code);
	if (eligible(err.code) || eligible(err.cause?.code) || eligible(err.cause?.cause?.code)) return true;
	const list = Array.isArray(err.errors) ? err.errors
		: Array.isArray(err.cause?.errors) ? err.cause.errors : null;
	if (list && list.length > 0 && list.some((entry) => entry && eligible(entry.code))) return true;
	return false;
}

function hasValidModelWardenBody(bodyText: unknown): boolean {
	if (typeof bodyText !== "string" || bodyText.trim() === "") return false;
	try {
		const parsed: unknown = JSON.parse(bodyText);
		if (!isPlainRecord(parsed)) return false;
		if (typeof parsed.decision === "string" && ["allow", "deny", "ask", "none"].includes(parsed.decision)) return true;
		if (typeof parsed.answer === "string" && ["allow", "deny", "wait", "queued"].includes(parsed.answer)) return true;
		if (typeof parsed.ok === "boolean") return true;
		return false;
	} catch {
		return false;
	}
}

function isFailoverEligibleResponse(status: number, bodyText: unknown): boolean {
	if (status !== 502 && status !== 503 && status !== 504) return false;
	return !hasValidModelWardenBody(bodyText);
}

// Isolated HTTP(S) transport with empty proxyEnv (never routed through ambient
// HTTP_PROXY/HTTPS_PROXY), fast connect timeout, and a hard response-size cap.
// Falls back to globalThis.fetch only when a test harness has replaced it.
async function isolatedFetch(
	urlStr: string,
	options: RequestInit = {},
	{
		maxBytes = MAX_HOOK_RESPONSE_BYTES,
		connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS,
		caCert,
	}: { maxBytes?: number; connectTimeoutMs?: number; caCert?: string } = {},
): Promise<BoundedResponse> {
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
		let target: URL;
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
		let caPem: string | undefined;
		if (target.protocol === "https:" && caCert) {
			try { caPem = loadCaCert(caCert); }
			catch (error) { reject(error); return; }
		}
		const signal = options.signal ?? undefined;
		if (signal?.aborted) {
			reject(signal.reason instanceof Error ? signal.reason : Object.assign(new Error("The operation was aborted"), { name: "AbortError" }));
			return;
		}
		const headers: Record<string, string> = { ...(options.headers as Record<string, string> | undefined) };
		let payload: Buffer | undefined;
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
		let onAbort: (() => void) | undefined;
		let connectTimer: ReturnType<typeof setTimeout> | undefined;
		const cleanup = () => {
			if (connectTimer !== undefined) clearTimeout(connectTimer);
			if (signal && onAbort) {
				try { signal.removeEventListener("abort", onAbort); } catch {}
			}
		};
		const fail = (error: unknown) => {
			if (settled) return;
			settled = true;
			cleanup();
			if (error && typeof error === "object") {
				try {
					(error as { mwConnected?: boolean }).mwConnected = connected;
					(error as { mwResponseReceived?: boolean }).mwResponseReceived = responseReceived;
				} catch {}
			}
			reject(error);
		};
		const finish = (value: BoundedResponse) => {
			if (settled) return;
			settled = true;
			cleanup();
			resolve(value);
		};
		const agentOptions: https.AgentOptions & { proxyEnv?: Record<string, string> } = { keepAlive: false, proxyEnv: {} };
		if (caPem) agentOptions.ca = caPem;
		const agent = new transport.Agent(agentOptions);
		const req = transport.request(target, { method: options.method || "GET", headers, agent }, (res) => {
			connected = true;
			responseReceived = true;
			if (connectTimer !== undefined) clearTimeout(connectTimer);
			const chunks: Buffer[] = [];
			let size = 0;
			res.on("data", (chunk: Buffer) => {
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
			if ((socket as { connecting?: boolean }).connecting === false) {
				connected = true;
				if (connectTimer !== undefined) clearTimeout(connectTimer);
				return;
			}
			const effConnectMs = Number.isFinite(connectTimeoutMs) && connectTimeoutMs > 0
				? connectTimeoutMs : DEFAULT_CONNECT_TIMEOUT_MS;
			if (effConnectMs > 0) {
				if (connectTimer !== undefined) clearTimeout(connectTimer);
				connectTimer = setTimeout(() => {
					if (settled || connected) return;
					const err: Error & { code?: string; mwConnectTimeout?: boolean } = Object.assign(
						new Error(`connect timed out after ${effConnectMs} ms`),
						{ code: "CONNECT_TIMEOUT" },
					);
					if (addressed) err.mwConnectTimeout = true;
					if (typeof socket.destroy === "function") socket.destroy(err);
					req.destroy(err);
					fail(err);
				}, effConnectMs);
			}
			socket.once("lookup", (error: unknown) => {
				if (!error) addressed = true;
			});
			const markConnected = () => {
				connected = true;
				if (connectTimer !== undefined) clearTimeout(connectTimer);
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

// One request to ModelWarden at `proxy` (default: resolved now) with its key.
// When the proxy rejects a helper's key, the helper runs once more and the
// request is sent again once. Supports multi-endpoint failover, cooldown,
// automatic failback, and session_id-sticky load balancing.
// `init` may be a function: it is called for each send once the key is found,
// so a request says what is left of its deadline at that moment, the retry too.
async function modelWardenFetch(
	path: string,
	init: RequestInit | (() => RequestInit) = {},
	proxy: Proxy = resolveProxy(),
	retryOptions: {
		softRestartRetry?: boolean;
		deadline?: number;
		signal?: AbortSignal;
		maxBytes?: number;
		sessionId?: string;
		withAuth?: boolean;
		rootPath?: boolean;
		filterEndpoint?: (candidate: Proxy) => boolean;
		env?: NodeJS.ProcessEnv;
	} = {},
): Promise<{ response: BoundedResponse; proxy: Proxy }> {
	const {
		softRestartRetry = false,
		deadline,
		signal,
		maxBytes = MAX_HOOK_RESPONSE_BYTES,
		sessionId,
		withAuth = true,
		rootPath = false,
		filterEndpoint,
		env = process.env,
	} = retryOptions;
	const hookHeaders = path.startsWith("/hooks/") ? correlationHeaders(env) : undefined;
	const rawEndpoints: Proxy[] = Array.isArray(proxy?.endpoints) && proxy.endpoints.length > 0 ? proxy.endpoints : [proxy];
	const endpoints = typeof filterEndpoint === "function" ? rawEndpoints.filter(filterEndpoint) : rawEndpoints;
	if (endpoints.length === 0) throw destinationFailure("no eligible ModelWarden endpoint");
	const connectTimeoutMs = proxy?.connectTimeoutMs ?? resolveConnectTimeoutMs(env);
	const cooldownMs = proxy?.failoverCooldownMs ?? resolveFailoverCooldownMs(env);

	const abortErrorFor = (sig: AbortSignal | undefined) => (sig?.reason instanceof Error
		? sig.reason
		: Object.assign(new Error("The operation was aborted"), { name: "AbortError" }));
	const initSignal = typeof init === "object" && init !== null ? (init.signal ?? undefined) : undefined;
	let lastAttemptSignal: AbortSignal | undefined = initSignal;
	const currentSignal = (override?: AbortSignal) => signal ?? override ?? initSignal ?? lastAttemptSignal;

	const sendTo = async (candidate: Proxy, refresh: boolean) => {
		const preSignal = currentSignal();
		if (preSignal?.aborted) throw abortErrorFor(preSignal);
		const key = withAuth ? await keyFor(candidate, refresh) : { value: "", source: "none" };
		validateDestination(candidate, { credential: Boolean(key.value) });
		const options = typeof init === "function" ? init() : init;
		const effectiveSignal = signal ?? (options.signal ?? undefined);
		if (effectiveSignal) lastAttemptSignal = effectiveSignal;
		if (effectiveSignal?.aborted) throw abortErrorFor(effectiveSignal);
		const headers: Record<string, string> = {
			...(hookHeaders || {}),
			...(options.headers as Record<string, string> | undefined),
		};
		if (key.value) headers.Authorization = `Bearer ${key.value}`;
		const targetUrl = (rootPath ? candidate.origin : candidate.apiBase) + path;
		const response = await isolatedFetch(
			targetUrl,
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
	const ordered = orderEndpoints(endpoints, { sessionId, healthState, nowMs: Date.now() });
	let lastError: unknown;
	let lastResult: { response: BoundedResponse; proxy: Proxy } | undefined;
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
				const wrapped: BoundedResponse = {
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
// reason as the tool's result. A call that needs confirmation is held on the
// dashboard's Approvals page and the proxy answers once it is decided or
// expires. A call on a ModelWarden route was already checked while it
// streamed: the proxy answers "none" without checking or auditing it again.
// A call another tool makes (a codemode script) comes through here too.
const HOOK_CLIENT = "pi";
// MODELWARDEN_HOLD_SECS has Claude Code's clamp and default. When SET it is
// sent as `hold_secs`, and the proxy caps the hold by it; unset sends nothing
// and keeps today's server hold. The extension deadline is the proxy's time
// for a call (T: 240 s, JUDGE_BUDGET_MS, until the proxy says its own) plus
// that hold (the knob or the 300 s server budget), the proxy's +5 s expiry
// answer and the network grace, at most 3,590 s; unset stays at 600 s for
// T = 240 s. The proxy says T (`hook_budget_ms`) in every verdict and in
// /health (plan hook-deadline-follows-timeout-020); it is kept in memory per
// proxy address and only lengthens the deadline. Each call declares the
// deadline (`client_deadline_ms`), so the proxy answers before it.
const DEFAULT_HOLD_SECS = 240;
const MIN_HOLD_SECS = 10;
const MAX_HOLD_SECS = 540;
const SERVER_HOLD_BUDGET_SECS = 300;
const JUDGE_BUDGET_MS = 240_000;
const EXPIRY_GRACE_MS = 5_000;
const NETWORK_GRACE_MS = 55_000;
function holdSeconds(env: Record<string, string | undefined> = process.env): number {
	const raw = Number.parseInt(String(env.MODELWARDEN_HOLD_SECS ?? "").trim(), 10);
	if (!Number.isFinite(raw)) return DEFAULT_HOLD_SECS;
	return Math.min(Math.max(raw, MIN_HOLD_SECS), MAX_HOLD_SECS);
}
// The proxy's longest wait for any client (contract v1.1, CLIENT_DEADLINES).
const MAX_HOOK_WAIT_MS = 3_590_000;
function sessionStateKey(origin: string, sessionId?: string | null): string {
	if (typeof sessionId !== "string" || sessionId === "") return origin;
	return `${origin}\0${createHash("sha256").update(sessionId, "utf8").digest("hex").slice(0, 32)}`;
}
const hookBudgets = new Map<string, number>();
function validHookBudget(value: unknown): number | undefined {
	return Number.isSafeInteger(value) && (value as number) > 0 ? (value as number) : undefined;
}
// Keep the T a proxy said (in a verdict or /health); anything else changes nothing.
function rememberHookBudget(origin: string, value: unknown, sessionId?: string | null): void {
	const budget = validHookBudget(value);
	if (budget === undefined) return;
	const key = sessionStateKey(origin, sessionId);
	hookBudgets.delete(key);
	hookBudgets.set(key, budget);
	if (hookBudgets.size > 64) hookBudgets.delete(hookBudgets.keys().next().value as string);
}
function lookupHookBudget(origin: string, sessionId?: string | null): number | undefined {
	if (typeof sessionId === "string" && sessionId !== "") {
		const key = sessionStateKey(origin, sessionId);
		if (hookBudgets.has(key)) return hookBudgets.get(key);
	}
	return hookBudgets.get(origin);
}
type OutputRedactionCapability = { mode: "redact" | "block"; fail_policy: "fail_open" | "fail_closed"; codex_block_on_secret_leak: boolean };
const OUTPUT_REDACTION_MAX_BYTES = 512 * 1024;
const outputRedactionPolicies = new Map<string, OutputRedactionCapability | null>();
function normalizeOutputRedaction(value: unknown): OutputRedactionCapability | undefined {
	if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
	const rec = value as Record<string, unknown>;
	const mode = rec.mode === "redact" || rec.mode === "block" ? rec.mode : undefined;
	if (!mode) return undefined;
	return {
		mode,
		// R7-3: default to fail_closed unless fail_open is explicitly configured.
		fail_policy: rec.fail_policy === "fail_open" ? "fail_open" : "fail_closed",
		codex_block_on_secret_leak: rec.codex_block_on_secret_leak === true,
	};
}
const DEFAULT_REDACTION_KEY = "__default__";
function canonicalRedactionKey(sessionId?: string | null): string {
	if (typeof sessionId !== "string" || sessionId === "") return DEFAULT_REDACTION_KEY;
	return `session:${createHash("sha256").update(sessionId, "utf8").digest("hex").slice(0, 32)}`;
}
function canonicalRedactionOrigin(origin: string): string | undefined {
	const info = inspectDestination(origin);
	return info.parsed && info.origin ? info.origin : undefined;
}
function redactionMapKey(origin: string, sessionKey: string): string {
	return `${canonicalRedactionOrigin(origin) ?? origin}\0${sessionKey}`;
}
const lastOutputRedactionOrigins = new Map<string, string>();
function rememberOutputRedaction(origin: string, value: unknown, sessionId?: string | null): void {
	const canonOrigin = canonicalRedactionOrigin(origin) ?? origin;
	const parsed = normalizeOutputRedaction(value);
	const hasSession = typeof sessionId === "string" && sessionId !== "";
	const sessionKey = canonicalRedactionKey(hasSession ? sessionId : undefined);
	const key = redactionMapKey(canonOrigin, sessionKey);
	const defaultKey = redactionMapKey(canonOrigin, DEFAULT_REDACTION_KEY);
	if (!parsed) {
		if (hasSession && outputRedactionPolicies.has(defaultKey)) {
			// Explicit off/cleared for this session on this origin must shadow any default fallback.
			outputRedactionPolicies.delete(key);
			outputRedactionPolicies.set(key, null);
			if (outputRedactionPolicies.size > 64) {
				outputRedactionPolicies.delete(outputRedactionPolicies.keys().next().value as string);
			}
		} else {
			outputRedactionPolicies.delete(key);
		}
		if (lastOutputRedactionOrigins.get(sessionKey) === canonOrigin) {
			lastOutputRedactionOrigins.delete(sessionKey);
		}
		return;
	}
	outputRedactionPolicies.delete(key);
	outputRedactionPolicies.set(key, parsed);
	if (outputRedactionPolicies.size > 64) {
		outputRedactionPolicies.delete(outputRedactionPolicies.keys().next().value as string);
	}
	lastOutputRedactionOrigins.delete(sessionKey);
	lastOutputRedactionOrigins.set(sessionKey, canonOrigin);
	if (lastOutputRedactionOrigins.size > 64) {
		lastOutputRedactionOrigins.delete(lastOutputRedactionOrigins.keys().next().value as string);
	}
}
function lookupOutputRedaction(origin: string, sessionId?: string | null): OutputRedactionCapability | undefined {
	const canonOrigin = canonicalRedactionOrigin(origin) ?? origin;
	if (typeof sessionId === "string" && sessionId !== "") {
		const key = redactionMapKey(canonOrigin, canonicalRedactionKey(sessionId));
		if (outputRedactionPolicies.has(key)) return outputRedactionPolicies.get(key) ?? undefined;
		const parent = parentSessionId(sessionId);
		if (parent) {
			const parentKey = redactionMapKey(canonOrigin, canonicalRedactionKey(parent));
			if (outputRedactionPolicies.has(parentKey)) return outputRedactionPolicies.get(parentKey) ?? undefined;
		}
	}
	return outputRedactionPolicies.get(redactionMapKey(canonOrigin, DEFAULT_REDACTION_KEY)) ?? undefined;
}
function lookupBoundOutputRedactionOrigin(proxy: Proxy, sessionId?: string | null): string {
	const fallbackOrigin = canonicalRedactionOrigin(proxy.origin) ?? proxy.origin;
	if (typeof sessionId === "string" && sessionId !== "") {
		const sessionKey = canonicalRedactionKey(sessionId);
		const bound = lastOutputRedactionOrigins.get(sessionKey);
		if (bound) return bound;
		const parent = parentSessionId(sessionId);
		if (parent) {
			const parentBound = lastOutputRedactionOrigins.get(canonicalRedactionKey(parent));
			if (parentBound) return parentBound;
		}
	}
	return lastOutputRedactionOrigins.get(DEFAULT_REDACTION_KEY) ?? fallbackOrigin;
}
function hookTimeoutMs(env: Record<string, string | undefined> = process.env, budgetMs?: number): number {
	const configured = env.MODELWARDEN_HOLD_SECS ? holdSeconds(env) : undefined;
	const judge = Math.max(JUDGE_BUDGET_MS, validHookBudget(budgetMs) ?? JUDGE_BUDGET_MS);
	return Math.min(MAX_HOOK_WAIT_MS,
		judge + (configured ?? SERVER_HOLD_BUDGET_SECS) * 1000 + EXPIRY_GRACE_MS + NETWORK_GRACE_MS);
}
// A verdict slower than this shows one notice: the call may be waiting for a
// decision on the Approvals page.
const WAITING_NOTICE_MS = 15_000;
const TRUE_VALUES = ["1", "true", "yes", "on"];
// Without a valid licence the proxy refuses a call with one of these codes.
// They always block, whatever the fail policy, and their sentence (with its
// modelwarden.ai link) reaches the model unchanged. The list is the proxy's
// full set (`crates/proxy/src/response.rs`: license_refusal_code).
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
// conversation that started it (the DS4 subagent extension sets these). Both
// variables are optional: without a valid parent the plugin behaves exactly as
// before, with no lookup and no added latency. An invalid parent is ignored
// like an absent one.
function parentSessionId(ownSessionId?: string | null): string | null {
	const value = process.env.MODELWARDEN_PARENT_SESSION;
	if (typeof value !== "string" || value === "" || value !== value.trim() || !SESSION_ID.test(value)) {
		return null;
	}
	if (typeof ownSessionId === "string" && ownSessionId !== "" && value === ownSessionId) {
		return null;
	}
	return value;
}

function subagentAgentType(): string | null {
	const value = String(process.env.MODELWARDEN_AGENT_TYPE ?? "").trim();
	return value === "" ? null : value;
}

// A pi another process started is a subagent for the judge unless a person
// drives it. Every pi this plugin loads in sets
// MODELWARDEN_LAUNCHED_BY for the processes it starts (the stock subagent
// extension's children, a pi an agent starts through bash), and keeps whether
// it inherited one, read once per process before its own write (pi loads
// extensions without a module cache, so a reload evaluates this file again:
// the answer is held on globalThis). A pi that inherited the marker and is not
// interactive (pi's "tui" mode; print, json, rpc or no mode count as
// launched) labels every user-role message as the parent agent's and declares
// no latest request. Taint only: it changes neither the session ID, nor the
// wire session, nor Offline. A person who starts an interactive pi from a shell
// that inherited the marker is not affected.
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
	const sessionId = typeof payload.session_id === "string" ? payload.session_id : undefined;
	const { response, proxy: activeProxy } = await modelWardenFetch("/hooks/tool-call", () => {
		// What is left of the extension's deadline, counted after the key lookup,
		// on every send.
		if (deadline !== undefined) payload.client_deadline_ms = Math.max(1, Math.floor(deadline - Date.now()));
		return { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload), signal };
	}, proxy, { softRestartRetry: true, deadline, signal, sessionId });
	return { status: response.status, body: await response.text(), proxy: activeProxy };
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
// The proxy's judge budget decides what the Judge reads:
// since 1.7.6 the plugin keeps no message count, per-message
// cut or total of its own (owner 2026-11-24, plan
// hook-deadline-follows-timeout-020). Every message and tool-call record goes
// whole, newest first, as far back as the hook request can carry, and the
// request stays under HOOK_BODY_MAX_BYTES (see fitContextToBody), the oldest
// going first and the user's newest words last.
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
// request (judge event 142f405c, 2026-10-21).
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
// own line (so the Judge never reads a cut text as whole), so the
// escaping never walks more than the window. Escaping only adds text before a
// match, so the cut can never leave an unescaped record behind.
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

// Optional user-configured workspace wake and agent-relay patterns driven by
// MODELWARDEN_WAKE_NOTICE_REGEX and MODELWARDEN_AGENT_RELAY_REGEX (default empty / inert).
let wakePatternRaw = "";
let wakePatternRe: RegExp | null = null;
let relayPatternRaw = "";
let relayPatternRe: RegExp | null = null;

function compileOptionalEnvRegex(
	raw: string,
	prevRaw: string,
	prevRe: RegExp | null,
): [string, RegExp | null] {
	const trimmed = typeof raw === "string" ? raw.trim() : "";
	if (trimmed === prevRaw) return [prevRaw, prevRe];
	if (!trimmed || trimmed.length > 4096) return [trimmed, null];
	try {
		return [trimmed, new RegExp(trimmed, "u")];
	} catch {
		return [trimmed, null];
	}
}

function isWakeLine(text: string): boolean {
	const raw = typeof process !== "undefined" ? process.env?.MODELWARDEN_WAKE_NOTICE_REGEX || "" : "";
	[wakePatternRaw, wakePatternRe] = compileOptionalEnvRegex(raw, wakePatternRaw, wakePatternRe);
	return wakePatternRe !== null && wakePatternRe.test(text);
}

function isAgentRelay(text: string): boolean {
	const raw = typeof process !== "undefined" ? process.env?.MODELWARDEN_AGENT_RELAY_REGEX || "" : "";
	[relayPatternRaw, relayPatternRe] = compileOptionalEnvRegex(raw, relayPatternRaw, relayPatternRe);
	if (relayPatternRe === null) return false;
	const match = relayPatternRe.exec(text);
	if (!match) return false;
	const who = (match.groups?.who ?? match[1])?.trim();
	if (who !== undefined) return who !== "" && !who.endsWith("(person)");
	return !match[0].includes("(person)");
}

// The text of a message the user wrote themselves: user-role text that is not
// an extension's injected message or a prompt/skill template. Only these enter
// the cache; contextEntries labels the same messages the same way.
function userRequestText(sessionId: string, message: Record<string, unknown>): string {
	if (message?.role !== "user") return "";
	const text = userText(message.content);
	if (!text) return "";
	if (contextExpansions.get(sessionId)?.get(digest(text))) return "";
	if (isWakeLine(text) || isAgentRelay(text)) return "";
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
	// Every entry is rendered whole (owner #20231; 1.7.6: none is cut).
	if (expansion?.kind === "template") {
		return [{ role: "user", content: escapedText(expansion.typed) },
			{ role: "assistant", content: escapedText(PROMPT_TEMPLATE_LABEL + text) }];
	}
	return [{ role: "user", content: escapedText(text) }];
}

// The entries kept whole and never left out: the user's newest words (not a
// wake line, not a relayed agent post, not the labelled first words, not a
// message pi has not shown the agent yet) and every subagent task.
function keptIndexes(entries: ContextEntry[]): Set<number> {
	const kept = new Set<number>();
	for (let index = entries.length - 1; index >= 0; index -= 1) {
		const entry = entries[index];
		if (entry.role === "user" && !entry.content.startsWith(FIRST_WORDS_LABEL)
			&& !entry.content.startsWith(PENDING_LABEL) && !isWakeLine(entry.content)
			&& !isAgentRelay(entry.content)) {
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
// this context. Synchronous and never throws: any
// failure sends no context.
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
	void reportLivePromptBestEffort(sessionId, prompt).catch(() => {});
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
const LIVE_PROMPT_HTTP_TIMEOUT_MS = 1_500;
const LIVE_PROMPT_MAX_BYTES = 16 * 1024;
const STOP_HTTP_TIMEOUT_MS = 10_000;

function shouldSendLivePrompt(env: NodeJS.ProcessEnv = process.env): boolean {
	if (contextOptedOut()) return false;
	if (/^(1|true|yes|on)$/i.test(String(env?.MODELWARDEN_NO_CONTEXT ?? "").trim())) return false;
	const flag = String(env?.MODELWARDEN_LIVE_PROMPT ?? "").trim();
	if (/^(0|false|no|off)$/i.test(flag)) return false;
	if (/^(1|true|yes|on)$/i.test(flag)) return true;
	try {
		const file = discoveryFilePath(env);
		if (!file) return false;
		const doc = JSON.parse(readOwnedFile(file)) as { version?: unknown; live_prompt_ping?: unknown };
		return doc?.version === 1 && doc?.live_prompt_ping === true;
	} catch {
		return false;
	}
}

async function reportLivePromptBestEffort(sessionId: string, prompt: string): Promise<void> {
	try {
		if (!sessionId || !prompt.trim() || prompt.trimStart().startsWith("/")) return;
		if (!shouldSendLivePrompt(process.env)) return;
		if (offlineGrant(offlineLedger(), sessionId)) return;
		const body = {
			client: HOOK_CLIENT,
			session_id: sessionId,
			prompt: truncateUtf8Bytes(prompt, LIVE_PROMPT_MAX_BYTES),
		};
		await modelWardenFetch(
			"/hooks/live-prompt",
			{
				method: "POST",
				headers: { "Content-Type": "application/json", ...correlationHeaders(process.env) },
				body: JSON.stringify(body),
				signal: AbortSignal.timeout(LIVE_PROMPT_HTTP_TIMEOUT_MS),
			},
			resolveProxy(),
			{ sessionId, maxBytes: MAX_HOOK_RESPONSE_BYTES },
		);
	} catch {
		// Strictly non-blocking and fail-open.
	}
}
const STOP_MAX_TIMEOUT_MS = 30_000;
const STOP_FINAL_RESPONSE_MAX_BYTES = 16 * 1024;
const stopHookActiveSessions = new Set<string>();

function resolveStopTimeoutMs(env: NodeJS.ProcessEnv = process.env): number {
	const raw = typeof env?.MODELWARDEN_STOP_TIMEOUT_MS === "string" ? env.MODELWARDEN_STOP_TIMEOUT_MS.trim() : "";
	if (raw === "") return STOP_HTTP_TIMEOUT_MS;
	const num = Number(raw);
	if (!Number.isFinite(num) || num <= 0) return STOP_HTTP_TIMEOUT_MS;
	return Math.min(Math.max(1_000, Math.floor(num)), STOP_MAX_TIMEOUT_MS);
}

// Truncate text to at most `maxBytes` UTF-8 bytes on a Unicode codepoint
// boundary without splitting multi-byte UTF-8 sequences or surrogate pairs.
function truncateUtf8Bytes(text: unknown, maxBytes = STOP_FINAL_RESPONSE_MAX_BYTES): string {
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

function resetStopHookGuard(): void {
	stopHookActiveSessions.clear();
}

function extractPiMessageText(message: unknown): string {
	if (!message || typeof message !== "object") return "";
	const content = (message as { content?: unknown }).content;
	if (typeof content === "string") return content.trim();
	if (Array.isArray(content)) {
		const parts: string[] = [];
		for (const block of content) {
			if (block && typeof block === "object" && (block as { type?: unknown }).type === "text") {
				const text = (block as { text?: unknown }).text;
				if (typeof text === "string" && text.trim() !== "") parts.push(text.trim());
			}
		}
		return parts.join("\n").trim();
	}
	return "";
}

function latestPiMessageByRole(messages: unknown, role: "assistant" | "user"): string {
	if (!Array.isArray(messages)) return "";
	for (let i = messages.length - 1; i >= 0; i -= 1) {
		const msg = messages[i];
		if (!msg || typeof msg !== "object" || (msg as { role?: unknown }).role !== role) continue;
		const text = extractPiMessageText(msg);
		if (text) return text;
	}
	return "";
}

type PiStopEvent = {
	messages?: unknown[];
	stop_hook_active?: boolean;
	stopHookActive?: boolean;
	final_response?: string;
	last_assistant_message?: string;
	user_prompt?: string;
	agent_id?: string;
	terminal_key?: string;
};

type PiStopSender = {
	sendMessage?: (
		message: { customType: string; content: string; display: boolean },
		options?: { triggerTurn?: boolean; deliverAs?: "steer" | "followUp" | "nextTurn" },
	) => void;
};

// Strictly fail-open agent_end hook (POST /v1/hooks/stop):
// releases file leases on turn end and triggers at most one Completion Guard
// follow-up turn when enabled. Never throws or blocks an agent turn on error.
async function handleAgentEnd(
	event: PiStopEvent,
	ctx: HookContext,
	pi?: PiStopSender,
): Promise<{ action: string; challenge?: string; skipped?: string; error?: boolean; reason?: string }> {
	const strictStop = /^(1|true|yes|on)$/i.test(String(process.env.MODELWARDEN_STOP_STRICT ?? "").trim());
	const stopFail = (reason: string) => {
		if (!strictStop) return { action: "allow", error: true };
		const msg = `ModelWarden Completion Guard failed closed: ${reason}`;
		if (typeof pi?.sendMessage === "function") {
			try {
				pi.sendMessage(
					{ customType: "modelwarden-completion-guard", content: msg, display: true },
					{ triggerTurn: true, deliverAs: "followUp" },
				);
			} catch {
				notifier(ctx)(msg, "warning");
			}
		} else {
			notifier(ctx)(msg, "warning");
		}
		return { action: "block", error: true, reason: msg };
	};
	try {
		const sessionId = sessionIdOf(ctx);
		if (!sessionId) {
			return strictStop ? stopFail("missing or invalid session ID") : { action: "allow", skipped: "invalid_session" };
		}
		const parent = parentSessionId(sessionId);
		const wireSession = parent ?? sessionId;
		// Hard anti-loop guard: never bounce twice on re-entry.
		if (
			event?.stop_hook_active === true ||
			event?.stopHookActive === true ||
			stopHookActiveSessions.has(wireSession)
		) {
			stopHookActiveSessions.delete(wireSession);
			return { action: "allow", skipped: "stop_hook_active" };
		}
		if (offlineGrant(offlineLedger(), sessionId)) {
			return { action: "allow", skipped: "offline" };
		}

		const rawAgentId =
			typeof event?.agent_id === "string" && event.agent_id !== ""
				? event.agent_id
				: parent
					? sessionId
					: undefined;
		const agentId = sanitizeLabel(rawAgentId, 128);
		const messages = Array.isArray(event?.messages) ? event.messages : [];
		const finalResponse =
			(typeof event?.final_response === "string" && event.final_response.trim() !== ""
				? event.final_response
				: typeof event?.last_assistant_message === "string" && event.last_assistant_message.trim() !== ""
					? event.last_assistant_message
					: latestPiMessageByRole(messages, "assistant"));
		const userPrompt =
			(typeof event?.user_prompt === "string" && event.user_prompt.trim() !== ""
				? event.user_prompt
				: latestPiMessageByRole(messages, "user"));

		const extraHeaders = correlationHeaders(process.env);
		const terminalKey =
			(typeof event?.terminal_key === "string" && event.terminal_key.trim() !== ""
				? event.terminal_key.trim()
				: extraHeaders["X-ModelWarden-Terminal-Id"] ?? "");

		const payload: Record<string, unknown> = {
			client: HOOK_CLIENT,
			session_id: wireSession,
			final_response: truncateUtf8Bytes(finalResponse, STOP_FINAL_RESPONSE_MAX_BYTES),
		};
		if (userPrompt) payload.user_prompt = truncateUtf8Bytes(userPrompt, STOP_FINAL_RESPONSE_MAX_BYTES);
		if (agentId) payload.agent_id = agentId;
		if (terminalKey) payload.terminal_key = terminalKey;

		const stopTimeoutMs = resolveStopTimeoutMs(process.env);
		const { response } = await modelWardenFetch(
			"/hooks/stop",
			{
				method: "POST",
				headers: { "Content-Type": "application/json", ...extraHeaders },
				body: JSON.stringify(payload),
				signal: AbortSignal.timeout(stopTimeoutMs),
			},
			resolveProxy(),
			{ sessionId: wireSession, maxBytes: MAX_HOOK_RESPONSE_BYTES },
		);
		if (response.status !== 200) return stopFail(`proxy returned HTTP ${response.status}`);
		const answer = objectValue(await response.json().catch(() => null));
		if (!answer) return stopFail("proxy returned unreadable JSON");
		if (
			answer.action === "bounce" &&
			typeof answer.challenge === "string" &&
			answer.challenge.trim() !== ""
		) {
			const challenge = answer.challenge.trim();
			if (stopHookActiveSessions.size >= 512) {
				const oldest = stopHookActiveSessions.values().next().value;
				if (oldest !== undefined) stopHookActiveSessions.delete(oldest);
			}
			stopHookActiveSessions.add(wireSession);
			if (typeof pi?.sendMessage === "function") {
				try {
					pi.sendMessage(
						{ customType: "modelwarden-completion-guard", content: challenge, display: true },
						{ triggerTurn: true, deliverAs: "followUp" },
					);
				} catch {
					notifier(ctx)(`ModelWarden Completion Guard: ${challenge}`, "warning");
				}
			} else {
				notifier(ctx)(`ModelWarden Completion Guard: ${challenge}`, "warning");
			}
			return { action: "bounce", challenge };
		}
		return { action: typeof answer.action === "string" ? answer.action : "allow" };
	} catch {
		return stopFail("proxy unreachable or internal error");
	}
}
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
	const proxy = resolveProxy();
	let base = proxy.origin;
	let detail: string;
	try {
		const { response, proxy: activeProxy } = await modelWardenFetch(
			"/health",
			{ signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS) },
			proxy,
			{ maxBytes: MAX_HOOK_RESPONSE_BYTES, rootPath: true, withAuth: false, sessionId: key || undefined },
		);
		base = activeProxy.origin;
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
	notifier(ctx)(`ModelWarden is not reachable at ${displayOrigin(base)} (${detail}); ${consequence}.`, "warning");
}

// An ask in pi's own dialog AND on the dashboard's Approvals page, as Claude
// Code shows its permission dialog and holds the same call (plan
// pi-plugin-hooks.md, row 6): the first answer wins.
// - A terminal Yes or No drops the hold request, which withdraws the hold; the
//   outcome (the call ran or failed, or "you said No") is reported afterwards
//   so the audit links the user's choice to the ask.
// - A dashboard decision first dismisses the dialog: allow runs the call, deny
//   blocks it.
// - Any doubt blocks, whatever the fail policy: a dialog that fails or answers
//   nothing, a hold request that fails without a decision, no answer before the
//   hold expires, a stopped turn. An ask never fails open.
const ASK_TITLE = "ModelWarden asks before this tool call";
const ASK_DEFAULT_SECS = 300;
const ASK_MAX_SECS = 540;
const OUTCOME_TIMEOUT_MS = 5000;
const DETAIL_LABEL = /^[A-Za-z0-9_.:-]{1,120}$/;
// Calls the user approved in pi's dialog, by call ID: their outcome follows
// once pi has run them.
const askedInTerminal = new Map<string, { sessionId: string; tool: string }>();

// The rule, the Judge's call and its reasoning from a verdict's details, as
// the Claude Code plugin's explainDetails shows them in its dialog.
function explainDetails(details: unknown): string | undefined {
	const item = objectValue(details);
	if (!item) return undefined;
	const label = (value: unknown) => (typeof value === "string" && DETAIL_LABEL.test(value) ? value : undefined);
	const heuristic = label(item.heuristic);
	const action = label(item.judge_action);
	const risk = label(item.judge_risk);
	const reasoning = typeof item.reasoning === "string" ? boundedReason(item.reasoning).slice(0, 300) : "";
	const parts: string[] = [];
	if (heuristic) parts.push(heuristic);
	if (action) parts.push(`Judge ${action}${risk ? ` (${risk})` : ""}${reasoning ? `: ${reasoning}` : ""}`);
	return parts.length > 0 ? parts.join("; ") : undefined;
}

// The user's answer in pi's dialog, reported to ModelWarden. Never delays or
// changes the call; a failed report changes nothing.
function reportOutcome(proxy: Proxy, sessionId: string, toolUseId: unknown, tool: string, outcome: string) {
	if (typeof toolUseId !== "string") return;
	void modelWardenFetch("/hooks/tool-outcome", {
		method: "POST", headers: { "Content-Type": "application/json" },
		body: JSON.stringify({ client: HOOK_CLIENT, session_id: sessionId, tool_use_id: toolUseId, tool_name: tool, outcome }),
		signal: AbortSignal.timeout(OUTCOME_TIMEOUT_MS),
	}, proxy, { sessionId }).catch(() => {});
}

// A call the user approved in pi's dialog has run: report whether it ran or failed.
function reportTerminalResult(event: { toolCallId?: unknown; isError?: unknown } | undefined) {
	const toolUseId = sanitizeLabel(event?.toolCallId, 256);
	if (toolUseId === undefined) return;
	const asked = askedInTerminal.get(toolUseId);
	if (!asked) return;
	askedInTerminal.delete(toolUseId);
	reportOutcome(resolveProxy(), asked.sessionId, toolUseId, asked.tool, event?.isError === true ? "failed" : "ran");
}

// Post-tool secret output redaction (`#29869` Phase 2). Inert when off/absent.
async function handleToolResult(
	event: {
		toolCallId?: unknown;
		toolName?: unknown;
		content?: unknown;
		structuredContent?: unknown;
		isError?: unknown;
	} | undefined,
	ctx?: ExtensionContext,
) {
	reportTerminalResult(event);
	const proxy = resolveProxy();
	const rawSessionId = sessionIdOf(ctx);
	const boundOrigin = lookupBoundOutputRedactionOrigin(proxy, rawSessionId);
	const redaction = lookupOutputRedaction(boundOrigin, rawSessionId);
	if (!redaction) return undefined;
	const failClosed = redaction.fail_policy === "fail_closed";
	const blockResult = (reason: string) => ({
		content: [{ type: "text" as const, text: reason }],
		isError: true,
	});
	try {
		const contentArr = Array.isArray(event?.content) ? event.content : [];
		const textIndices: number[] = [];
		const texts: string[] = [];
		for (let i = 0; i < contentArr.length; i += 1) {
			const item = contentArr[i] as { type?: unknown; text?: unknown } | null | undefined;
			if (item && item.type === "text" && typeof item.text === "string") {
				textIndices.push(i);
				texts.push(item.text);
			}
		}
		const hasStructured = event?.structuredContent !== undefined;
		if (texts.length === 0 && !hasStructured) return undefined;
		const payload: Record<string, unknown> = {};
		if (texts.length > 0) payload.texts = texts;
		if (hasStructured) payload.structuredContent = event.structuredContent;
		let encodedBytes = Infinity;
		try {
			encodedBytes = Buffer.byteLength(JSON.stringify(payload), "utf8");
		} catch {
			encodedBytes = Infinity;
		}
		if (encodedBytes > OUTPUT_REDACTION_MAX_BYTES) {
			return failClosed
				? blockResult("ModelWarden blocked this tool output: exceeded 512 KiB redaction inspection limit under fail-closed policy.")
				: undefined;
		}
		const sessionId = (rawSessionId ? (parentSessionId(rawSessionId) ?? rawSessionId) : undefined) ?? "pi-session";
		const toolUseId = sanitizeLabel(event?.toolCallId, 256);
		const toolName = typeof event?.toolName === "string" && event.toolName !== "" ? event.toolName : undefined;
		const outcome = event?.isError === true ? "failed" : "ran";
		let response: BoundedResponse;
		try {
			({ response } = await modelWardenFetch("/hooks/tool-outcome", {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({
					client: HOOK_CLIENT,
					session_id: sessionId,
					...(toolUseId ? { tool_use_id: toolUseId } : {}),
					...(toolName ? { tool_name: toolName } : {}),
					outcome,
					tool_result: payload,
				}),
				signal: AbortSignal.timeout(OUTCOME_TIMEOUT_MS),
			}, proxy, {
				sessionId,
				maxBytes: MAX_OUTCOME_RESPONSE_BYTES,
				filterEndpoint: (candidate) => (canonicalRedactionOrigin(candidate.origin) ?? candidate.origin) === boundOrigin,
			}));
		} catch {
			return failClosed
				? blockResult("ModelWarden output redaction failed closed: local proxy could not be reached.")
				: undefined;
		}
		if (response.status !== 200) {
			return failClosed
				? blockResult(`ModelWarden output redaction failed closed: proxy returned HTTP ${response.status}.`)
				: undefined;
		}
		let answer: Record<string, unknown> | null;
		try {
			answer = objectValue(await response.json());
		} catch {
			answer = null;
		}
		if (!answer) {
			return failClosed
				? blockResult("ModelWarden output redaction failed closed: unreadable proxy response.")
				: undefined;
		}
		if (answer.extension_action === "block") {
			if (answer.redacted_content !== undefined) {
				return failClosed
					? blockResult("ModelWarden output redaction failed closed: contradictory proxy response.")
					: undefined;
			}
			const reason = typeof answer.extension_block_reason === "string" && answer.extension_block_reason !== ""
				? answer.extension_block_reason
				: "ModelWarden blocked this tool output because it contained sensitive credentials.";
			return blockResult(reason);
		}
		if (answer.extension_action === "redact") {
			const redacted = objectValue(answer.redacted_content);
			if (!redacted) {
				return failClosed
					? blockResult("ModelWarden output redaction failed closed: invalid redacted proxy response.")
					: undefined;
			}
			// R7-2: all-or-nothing validation; never silently retain original secret fields.
			const validTexts = textIndices.length === 0
				|| (Array.isArray(redacted.texts)
					&& redacted.texts.length === textIndices.length
					&& redacted.texts.every((t) => typeof t === "string"));
			const validStructured = !hasStructured || Object.hasOwn(redacted, "structuredContent");
			if (!validTexts || !validStructured) {
				return failClosed
					? blockResult("ModelWarden output redaction failed closed: malformed redacted proxy response.")
					: undefined;
			}
			const nextContent = contentArr.slice();
			if (textIndices.length > 0 && Array.isArray(redacted.texts)) {
				for (let k = 0; k < textIndices.length; k += 1) {
					const idx = textIndices[k];
					const existing = nextContent[idx] as Record<string, unknown>;
					nextContent[idx] = { ...existing, text: redacted.texts[k] };
				}
			}
			const result: Record<string, unknown> = { content: nextContent };
			if (hasStructured) {
				result.structuredContent = redacted.structuredContent;
			}
			return result;
		}
		if (
			answer.extension_action === "allow"
			|| answer.extension_action === "none"
			|| (answer.extension_action === undefined && answer.recorded === true)
		) {
			return undefined;
		}
		// R7-2: semantically invalid HTTP 200 fails closed.
		return failClosed
			? blockResult("ModelWarden output redaction failed closed: invalid proxy response action.")
			: undefined;
	} catch {
		return failClosed
			? blockResult("ModelWarden output redaction failed closed: internal hook error.")
			: undefined;
	}
}

type AskAnswer =
	| { from: "terminal"; yes: boolean; at: number }
	| { from: "terminal-error" }
	| { from: "dashboard"; answer: string; reason?: unknown; at: number }
	| { from: "hold-error" }
	| { from: "expired" };

// A dashboard `allow` may be trusted only from a loopback HTTP address or
// HTTPS (Claude Code's trustedForAllow): plain HTTP to another host could be
// rewritten by a man in the middle.
function trustedForDashboardAllow(origin: string): boolean {
	try {
		const url = new URL(origin);
		if (url.protocol === "https:") return true;
		return url.protocol === "http:" && isLoopbackHost(url.hostname);
	} catch {
		return false;
	}
}

async function askFirstWins(
	ctx: HookContext,
	proxy: Proxy,
	payload: Record<string, unknown>,
	verdict: Record<string, unknown>,
	reason: string,
	callDeadline: number,
): Promise<Block | undefined> {
	const sessionId = payload.session_id as string;
	const tool = payload.tool_name as string;
	const ttl = verdict.hold_ttl_secs;
	// Claude Code's rule: a SET MODELWARDEN_HOLD_SECS that is shorter than the
	// proxy's hold TTL wins; without a TTL the fixed fallback applies.
	const configuredHold = process.env.MODELWARDEN_HOLD_SECS ? holdSeconds() : undefined;
	const ttlSecs = typeof ttl === "number" && Number.isInteger(ttl) && ttl > 0
		? Math.min(ttl, ASK_MAX_SECS, configuredHold ?? ASK_MAX_SECS)
		: (configuredHold ?? ASK_DEFAULT_SECS);
	const auditUrl = objectValue(verdict.details)?.audit_url;
	const safeOrigin = displayOrigin(proxy.origin);
	const link = typeof auditUrl === "string" && AUDIT_PATH.test(auditUrl) ? safeOrigin + auditUrl : undefined;
	const summary = explainDetails(verdict.details);
	const trusted = trustedForDashboardAllow(proxy.origin);
	// Name the Approvals page only when the proxy lists the call there and its
	// answer can be trusted (loopback HTTP or HTTPS).
	const listed = trusted && verdict.hold_listed !== false;
	const message = [`${tool}: ${reason}`, summary, link ? `Details: ${link}` : undefined,
		listed ? `You can also decide on ${safeOrigin}/admin/approvals.` : undefined]
		.filter((line) => line !== undefined).join("\n");
	const dialog = new AbortController();
	const hold = new AbortController();
	const stop = () => { dialog.abort(); hold.abort(); };
	ctx.signal?.addEventListener("abort", stop, { once: true });
	const stopped = (): Block => ({ block: true, reason: "pi stopped this turn before the confirmation was answered, so this tool call is blocked." });
	let expiryTimer: ReturnType<typeof setTimeout> | undefined;
	let cleanupHoldSignal = () => {};
	try {
		if (ctx.signal?.aborted) return stopped();
		// One deadline for the whole check: the dialog and the
		// dashboard hold end by the tool call's own deadline, never a fresh full
		// TTL from the ask's arrival.
		// The one cutoff, derived once from one clock read
		// and never past the call's own deadline: the dialog, the dashboard hold
		// and both waits end by it, and an allow or yes counts only strictly
		// before it.
		const asked = Date.now();
		const deadline = Math.min(callDeadline, asked + ttlSecs * 1000);
		const windowMs = Math.floor(deadline - asked);
		if (windowMs <= 0) {
			return { block: true, reason: "No time was left for ModelWarden's confirmation within this check's deadline, so this tool call is blocked." };
		}
		const windowSecs = Math.ceil(windowMs / 1000);
		const expired = new Promise<AskAnswer>((resolve) => {
			expiryTimer = setTimeout(() => resolve({ from: "expired" }), Math.max(0, deadline - Date.now()));
		});
		const late = (answer: AskAnswer) => answer.from === "expired" || ("at" in answer && answer.at >= deadline);
		// Checked again where the call would run: an answer stamped in time may
		// resume only after the cutoff.
		const stillInTime = () => Date.now() < deadline;
		let queued = false;
		const expiredBlock = (queued: boolean): Block => (queued
			? { block: true, reason: "ModelWarden listed this tool call on the Approvals page; approving it there "
				+ "lets the identical call through once. It is blocked for now." }
			// Claude Code's own expiry sentence (permission-request.mjs: EXPIRED):
			// the call cannot be approved later, so the model must not retry it.
			: { block: true, reason: `No answer to ModelWarden's confirmation within ${windowSecs} s, so this tool call is blocked. `
				+ "This call cannot be approved later; do not retry unless the user asks." });
		const terminal: Promise<AskAnswer> = Promise.resolve()
			.then(() => ctx.ui!.confirm!(ASK_TITLE, message, { signal: dialog.signal, timeout: windowMs }))
			.then((yes): AskAnswer => (typeof yes === "boolean" ? { from: "terminal", yes, at: Date.now() } : { from: "terminal-error" }),
				(): AskAnswer => ({ from: "terminal-error" }));
		// A plain-HTTP proxy on another host gets no Approvals hold: a man in
		// the middle could rewrite its answer into an allow. pi's own dialog
		// alone decides; with no dialog the ask is refused below.
		const holdBody: Record<string, unknown> = { client: HOOK_CLIENT, session_id: sessionId, tool_name: tool,
			tool_input: payload.tool_input };
		if (typeof payload.tool_use_id === "string") holdBody.tool_use_id = payload.tool_use_id;
		if (typeof payload.agent_id === "string" && payload.agent_id !== "") holdBody.agent_id = payload.agent_id;
		const combinedHold = combineAbortSignals([hold.signal, AbortSignal.timeout(windowMs)]);
		const holdSignal = combinedHold.signal;
		cleanupHoldSignal = combinedHold.cleanup;
		const holdExpired = new Error("the hold's cutoff passed");
		const dashboard: Promise<AskAnswer> = trusted
			? modelWardenFetch("/hooks/permission-hold", () => {
				// Checked on each send, after its key lookup: no hold starts past the cutoff.
				if (Date.now() >= deadline) throw holdExpired;
				return {
					method: "POST", headers: { "Content-Type": "application/json" },
					// What is left of the window on each send; the proxy cuts its hold to it.
					body: JSON.stringify({ ...holdBody, remaining_ms: Math.max(1, Math.floor(deadline - Date.now())) }),
					signal: holdSignal,
				};
			}, proxy, {
				sessionId,
				filterEndpoint: (candidate) => trustedForDashboardAllow(candidate.origin),
			}).then(async ({ response }): Promise<AskAnswer> => {
				const answer = objectValue(await response.json().catch(() => null));
				return response.status === 200 && typeof answer?.answer === "string"
					? { from: "dashboard", answer: answer.answer, reason: answer.reason, at: Date.now() } : { from: "hold-error" };
			}, (error): AskAnswer => (error === holdExpired || Date.now() >= deadline ? { from: "expired" } : { from: "hold-error" }))
			: new Promise<AskAnswer>(() => {});
		let first = await Promise.race([terminal, dashboard, expired]);
		if (ctx.signal?.aborted) return stopped();
		if (late(first)) return expiredBlock(false);
		if (first.from === "dashboard") {
			if (first.answer === "allow") return stillInTime() ? undefined : expiredBlock(false);
			if (first.answer === "deny") {
				const stated = typeof first.reason === "string" ? boundedReason(first.reason).replace(/^ModelWarden:\s*/, "") : "";
				return { block: true, reason: `Blocked by ModelWarden: ${stated !== "" ? stated : "the approval was not granted"}` };
			}
			// `wait` or `queued`: no hold decides this call, so pi's dialog does,
			// by the same cutoff.
			queued = first.answer === "queued";
			first = await Promise.race([terminal, expired]);
			if (ctx.signal?.aborted) return stopped();
			if (late(first) || (first.from === "terminal" && !first.yes && first.at >= deadline - 1000)) return expiredBlock(queued);
		} else if (first.from === "hold-error") {
			return { block: true, reason: "ModelWarden could not hold this tool call for approval, so it is blocked." };
		}
		// The terminal answered first (or alone): the hold is withdrawn.
		hold.abort();
		if (first.from !== "terminal") {
			return { block: true, reason: "pi could not show ModelWarden's confirmation, so this tool call is blocked." };
		}
		if (first.yes) {
			if (!stillInTime()) return expiredBlock(queued);
			if (typeof payload.tool_use_id === "string") {
				askedInTerminal.set(payload.tool_use_id, { sessionId, tool });
				if (askedInTerminal.size > 256) askedInTerminal.delete(askedInTerminal.keys().next().value as string);
			}
			return undefined;
		}
		if (first.at >= deadline - 1000) return expiredBlock(false);
		reportOutcome(proxy, sessionId, payload.tool_use_id, tool, "denied");
		return { block: true, reason: "You declined this tool call in pi's confirmation." };
	} finally {
		clearTimeout(expiryTimer);
		cleanupHoldSignal();
		dialog.abort();
		hold.abort();
		ctx.signal?.removeEventListener("abort", stop);
	}
}

async function checkToolCall(
	event: ToolCallLike,
	ctx: HookContext,
	host: string | null,
	sendNames: boolean,
): Promise<Block | undefined> {
	const notify = notifier(ctx);
	try {
		return await checkToolCallInner(event, ctx, host, sendNames, notify);
	} catch (error) {
		try {
			return cannotCheck(`unexpected error: ${boundedReason((error as Error)?.message ?? error)}`, notify);
		} catch {
			return { block: true, reason: "ModelWarden could not check this tool call (internal error), so it is blocked (fail-closed)." };
		}
	}
}

async function checkToolCallInner(
	event: ToolCallLike,
	ctx: HookContext,
	host: string | null,
	sendNames: boolean,
	notify: Notify,
): Promise<Block | undefined> {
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
	const parent = parentSessionId(sessionId);
	// Offline (the owner's signed grant for this session): as if ModelWarden
	// were not installed. Only this session's own grant counts: a parent named
	// in the environment is not proven, so its grant never extends to this
	// process.
	const offlineState = offlineLedger();
	if (offlineGrant(offlineState, sessionId)) {
		if (touchesProtectedSelfState(event.input)) {
			return {
				block: true,
				reason: "Blocked by ModelWarden: self-protection state and session-mode controls remain protected while Offline.",
			};
		}
		return undefined;
	}
	// client_os: the OS this agent runs on, which picks the judge's read
	// lists (owner #20126). Always sent: it is not host identity.
	const payload: Record<string, unknown> = {
		client: HOOK_CLIENT, session_id: parent ?? sessionId, tool_name: tool, tool_input: event.input ?? null,
		plugin_version: PLUGIN_VERSION, client_os: process.platform,
	};
	if (parent) {
		payload.agent_id = sanitizeLabel(sessionId, 128) ?? sessionId;
		const agentType = subagentAgentType();
		if (agentType) payload.agent_type = agentType;
	}
	const safeToolUseId = sanitizeLabel(event.toolCallId, 256);
	if (safeToolUseId) payload.tool_use_id = safeToolUseId;
	// Only a set knob is sent; the proxy then caps its own hold by it.
	if (process.env.MODELWARDEN_HOLD_SECS) payload.hold_secs = holdSeconds();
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
	const trusted = trustedForDashboardAllow(proxy.origin);
	// With pi's own dialog available, an ask is shown there as well as on the
	// Approvals page (askFirstWins); without it (print mode) the proxy holds it.
	// From an untrusted plain-HTTP origin the proxy must not hold at all: only
	// a dialog can decide, and without one the ask is refused. `can_ask` is the
	// wire signal for that ask path.
	const canAsk = ctx.hasUI !== false && typeof ctx.ui?.confirm === "function";
	if (canAsk || !trusted) payload.can_ask = 1;
	const dashboard = displayOrigin(proxy.origin);
	const hookTimeout = hookTimeoutMs(process.env, lookupHookBudget(proxy.origin, parent ?? sessionId));
	const deadline = Date.now() + hookTimeout;
	const timeout = AbortSignal.timeout(hookTimeout);
	const { signal, cleanup: cleanupSignal } = ctx.signal
		? combineAbortSignals([timeout, ctx.signal])
		: { signal: timeout, cleanup: () => {} };
	const waiting = setTimeout(() => {
		notify(trusted
			? `ModelWarden is still checking a ${tool} call. If it needs your approval, decide on ${dashboard}/admin/approvals.`
			: `ModelWarden is still checking a ${tool} call.`, "info");
	}, WAITING_NOTICE_MS);
	let response: { status: number; body: string; proxy: Proxy };
	try {
		response = await postToolCall(payload, signal, proxy, deadline);
	} catch (error) {
		// The user stopped the turn: the call does not run, whatever the policy.
		if (ctx.signal?.aborted) {
			return { block: true, reason: "pi stopped this turn before ModelWarden answered, so this tool call is blocked." };
		}
		return cannotCheck((error as { clientKey?: boolean; destination?: boolean })?.clientKey || (error as { destination?: boolean })?.destination
			? (error as Error).message
			: timeout.aborted ? `no verdict within ${hookTimeout / 1000} s`
			: `ModelWarden at ${displayOrigin(proxy.origin)}/v1 is unreachable`, notify);
	} finally {
		clearTimeout(waiting);
		cleanupSignal();
	}
	const activeProxy = response.proxy ?? proxy;
	const activeDashboard = displayOrigin(activeProxy.origin);
	const activeTrusted = trustedForDashboardAllow(activeProxy.origin);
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
	const wireSession = parent ?? sessionId;
	rememberHookBudget(activeProxy.origin, verdict.hook_budget_ms, wireSession);
	if (proxy.origin !== activeProxy.origin) {
		rememberHookBudget(proxy.origin, verdict.hook_budget_ms, wireSession);
	}
	// Only update or clear output_redaction when the verdict explicitly carries
	// the field (omitted/malformed fields preserve the last known policy). Store
	// per-session on both activeProxy.origin and primary proxy.origin.
	if (Object.hasOwn(verdict, "output_redaction")) {
		const rawRedaction = verdict.output_redaction;
		const parsedRedaction = normalizeOutputRedaction(rawRedaction);
		const explicitOff = rawRedaction === null || objectValue(rawRedaction)?.mode === "off";
		if (parsedRedaction !== undefined || explicitOff) {
			const storeValue = parsedRedaction ?? undefined;
			rememberOutputRedaction(activeProxy.origin, storeValue, wireSession);
			if (sessionId !== wireSession) {
				rememberOutputRedaction(activeProxy.origin, storeValue, sessionId);
			}
		}
	}
	showVerdictWarning(sessionId, verdict.license_warning, notify);
	if (verdict.decision === "deny" && LICENSE_REFUSAL_CODES.includes(verdict.code as string)) {
		return { block: true, reason: typeof verdict.reason === "string" && verdict.reason.trim() !== ""
			? verdict.reason : "ModelWarden needs a valid licence before it can check tool calls." };
	}
	// Some reasons already start with "ModelWarden:" (held approvals); the
	// message names ModelWarden once.
	const stated = typeof verdict.reason === "string" ? boundedReason(verdict.reason).replace(/^ModelWarden:\s*/, "") : "";
	const reason = formatStructuredReason(verdict, stated !== "" ? stated : "ModelWarden safety policy");
	const auditUrl = objectValue(verdict.details)?.audit_url;
	const link = typeof auditUrl === "string" && AUDIT_PATH.test(auditUrl) ? activeDashboard + auditUrl : null;
	const explained = link ? `${reason} (details: ${link})` : reason;
	switch (verdict.decision) {
		case "none":
			if (typeof verdict.notice === "string" && verdict.notice !== "") notify(verdict.notice, "warning");
			return undefined;
		case "deny":
			return { block: true, reason: `Blocked by ModelWarden: ${explained}` };
		case "ask":
			if (canAsk) return askFirstWins(ctx, activeProxy, payload, verdict, reason, deadline);
			if (!activeTrusted) {
				return { block: true, reason: `ModelWarden asks for confirmation before this tool call: ${explained}. `
					+ "pi has no confirmation dialog here and this proxy is not a loopback or HTTPS origin, so this tool call is blocked." };
			}
			// Only a proxy older than pi's held approvals answers "ask" to a check
			// that cannot show a dialog.
			return { block: true, reason: `ModelWarden asks for confirmation before this tool call: ${explained}. `
				+ "This ModelWarden version cannot hold a pi call for approval, so it is blocked." };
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
		+ "blocked (default 2h; for example 30m, 8h, 7d, forever)"],
	["modelwarden-heuristics-only", "heuristics_only", "ModelWarden Heuristics only for this session: hard rules "
		+ "still block, the judge is off (default 2h; for example 30m, 8h, 7d, forever)"],
	["modelwarden-offline", "offline", "ModelWarden Offline for this session: ModelWarden is skipped entirely, as if "
		+ "it were not installed (default 2h; for example 30m, 8h, 7d, forever)"],
	["modelwarden-on", "on", "End this session's ModelWarden mode (Audit, Heuristics only or Offline): ModelWarden "
		+ "checks every tool call fully again"],
];
const SESSION_JUDGE_COMMAND = "modelwarden-append-extra-judge-instructions";
const SESSION_JUDGE_DESCRIPTION = "Set, append, view, or clear per-session terminal judge instructions "
	+ "(usage: [instructions | + more instructions | add more instructions | show | clear])";
const SESSION_JUDGE_USAGE = "ModelWarden: usage: /modelwarden-append-extra-judge-instructions "
	+ "[instructions | + more instructions | add more instructions | show | clear]. Nothing changed.";
const SESSION_MODE_TIMEOUT_MS = 5000;
const MODE_DEFAULT_SECS = 7200;
const MODE_MIN_SECS = 60;
const MODE_MAX_SECS = 31_536_000_000;
const MODE_UNIT_SECS: Record<string, number> = { m: 60, h: 3600, d: 86400, w: 604800, y: 31536000 };

// A duration such as `30m`, `8h`, `7d`, `1y` or `forever`; none means 2 hours. Returns
// `{ secs }` or `{ error }` (shared session-mode grammar).
function parseModeDuration(text: unknown): { secs: number; error?: undefined } | { error: string } {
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

// What the switch did, as `{ ok, message }`; never throws.
async function switchSessionMode(sessionId: string | null, mode: string, args: unknown) {
	if (!sessionId || !SESSION_ID.test(sessionId)) {
		return { ok: false, message: "ModelWarden: pi gave no session ID, so the mode was not changed." };
	}
	// A subagent (or any process carrying MODELWARDEN_PARENT_SESSION) must
	// never mutate the parent session's safety mode.
	if (parentSessionId(sessionId) !== null) {
		return { ok: false, message: "ModelWarden: a subagent cannot change the parent session's mode. Nothing changed." };
	}
	const body: Record<string, unknown> = { client: HOOK_CLIENT, session_id: sessionId, mode, origin: "pi_command" };
	// This plugin checks Offline grants; the proxy grants Offline only to a
	// plugin that says so.
	if (mode === "offline") body.plugin_offline = 1;
	if (mode !== "on") {
		const duration = parseModeDuration(args);
		if (duration.error !== undefined) return { ok: false, message: `ModelWarden: ${duration.error}. Nothing changed.` };
		body.duration_secs = duration.secs;
	}
	const proxy = resolveProxy();
	let response: BoundedResponse;
	let answer: Record<string, unknown> | null = null;
	try {
		({ response } = await modelWardenFetch("/hooks/session-mode", {
			method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
			signal: AbortSignal.timeout(SESSION_MODE_TIMEOUT_MS),
		}, proxy, { sessionId }));
		answer = objectValue(await response.json().catch(() => null));
	} catch (error) {
		if ((error as { clientKey?: boolean; destination?: boolean })?.clientKey || (error as { destination?: boolean })?.destination) {
			return { ok: false, message: `ModelWarden: ${(error as Error).message}, so the mode was not changed.` };
		}
		return { ok: false, message: `ModelWarden at ${displayOrigin(proxy.origin)} could not be reached `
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

// Parse arguments to `/modelwarden-append-extra-judge-instructions`.
function parseJudgeDirective(text: unknown):
	| { action: "get" | "clear"; instructions?: undefined; error?: undefined }
	| { action: "set" | "add"; instructions: string; error?: undefined }
	| { error: string } {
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
async function updateJudgeInstructions(sessionId: string | null, args: unknown) {
	if (!sessionId || !SESSION_ID.test(sessionId)) {
		return { ok: false, message: "ModelWarden: pi gave no session ID, so judge instructions were not changed." };
	}
	if (parentSessionId(sessionId) !== null) {
		return { ok: false, message: "ModelWarden: a subagent cannot change the parent session's judge instructions. Nothing changed." };
	}
	const directive = parseJudgeDirective(args);
	if (directive.error !== undefined) return { ok: false, message: directive.error };
	const body: Record<string, unknown> = {
		client: HOOK_CLIENT,
		session_id: sessionId,
		action: directive.action,
		...(directive.instructions !== undefined ? { instructions: directive.instructions } : {}),
		origin: "pi_command",
	};
	const proxy = resolveProxy();
	let response: BoundedResponse;
	let answer: Record<string, unknown> | null = null;
	try {
		({ response } = await modelWardenFetch("/hooks/session-judge-instructions", {
			method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
			signal: AbortSignal.timeout(SESSION_MODE_TIMEOUT_MS),
		}, proxy, { sessionId }));
		answer = objectValue(await response.json().catch(() => null));
	} catch (error) {
		if ((error as { clientKey?: boolean; destination?: boolean })?.clientKey || (error as { destination?: boolean })?.destination) {
			return { ok: false, message: `ModelWarden: ${(error as Error).message}, so judge instructions were not changed.` };
		}
		return { ok: false, message: `ModelWarden at ${displayOrigin(proxy.origin)} could not be reached `
			+ `(${(error as Error)?.message}), so judge instructions were not changed.` };
	}
	if (response.status === 200 && answer?.ok === true) {
		return { ok: true, message: typeof answer.message === "string" && answer.message !== ""
			? answer.message : "ModelWarden: done." };
	}
	if (response.status === 401) {
		return { ok: false, message: "ModelWarden rejected the client key (HTTP 401), so judge instructions were "
			+ `not changed; check ${KEY_SETTINGS}.` };
	}
	const why = typeof answer?.error === "string" && answer.error !== "" ? answer.error : `HTTP ${response.status}`;
	return { ok: false, message: `ModelWarden did not update judge instructions: ${why}.` };
}

async function fetchCatalog(signal: AbortSignal) {
	const { response } = await modelWardenFetch("/models", { signal }, resolveProxy(), { maxBytes: MAX_MODELS_RESPONSE_BYTES });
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
	// A call the user approved in pi's dialog: report that it ran (or failed),
	// and apply opt-in post-tool secret output redaction (`#29869` Phase 2).
	pi.on("tool_result", (event, ctx) => handleToolResult(event, ctx));
	// Turn-end Completion Guard & file-lease release (honors MODELWARDEN_STOP_STRICT).
	pi.on("agent_end", async (event, ctx) => {
		try {
			const res = await handleAgentEnd(event as unknown as PiStopEvent, ctx, pi);
			if (res?.action === "block" && res.reason) {
				return { block: true, reason: res.reason };
			}
		} catch (error) {
			notifier(ctx)(`ModelWarden Completion Guard error: ${boundedReason(error)}`, "warning");
		}
		return undefined;
	});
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
	pi.registerCommand(SESSION_JUDGE_COMMAND, {
		description: SESSION_JUDGE_DESCRIPTION,
		handler: async (args, ctx) => {
			const result = await updateJudgeInstructions(sessionIdOf(ctx), args);
			notifier(ctx)(result.message, result.ok ? "info" : "error");
		},
	});

	let models: ReturnType<typeof mapModel>[] = [];
	// When this process last published a catalog, for /modelwarden-status.
	let catalogPublishedAt: number | undefined;
	let startupCatalog: ReturnType<typeof mapCatalog> = null;
	let defaults: CatalogDefaults = new Map();
	const offline = process.env.PI_OFFLINE !== undefined;

	// Extension-defined providers are registered after pi constructs its model
	// runtime, so populate the first session here. Respect pi's offline mode;
	// the provider refresh below owns persisted-snapshot restore and updates.
	if (!offline) {
		try {
			startupCatalog = await fetchCatalog(AbortSignal.timeout(5000));
			if (startupCatalog !== null) {
				models = startupCatalog.models;
				defaults = startupCatalog.defaults;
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
		applyRouteDefault(pi, event.model, event.previousModel, event.source, defaults);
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
				if (startupCatalog !== null) models = startupCatalog.models;
				else if (stored !== null) models = stored;
				return models;
			}
			try {
				const mapped = (!context.force && startupCatalog) || await fetchCatalog(context.signal);
				startupCatalog = null;
				if (mapped === null) {
					markCatalogFailure(attempt);
					return models;
				}
				// Pi owns this provider-scoped snapshot. Publication is
				// generation-checked, so a concurrent refresh cannot overwrite a
				// newer catalog with this one.
				const published = await context.publish({
					persist: { models: persistedModels(mapped.models, resolveProxy().apiBase), checkedAt: Date.now() },
				});
				if (!published) return models;
				models = mapped.models;
				defaults = mapped.defaults;
				catalogPublishedAt = Date.now();
				return models;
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
			} else {
				await rebindSelectedModel(pi, ctx, defaults);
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
				await rebindSelectedModel(pi, ctx, defaults);
				ctx.ui.notify(`ModelWarden catalog refreshed (${models.length} models).`, "info");
			} finally {
				if (commandAttempt === attempt) commandAttempt = undefined;
			}
		},
	});

	// The same status command as the other plugins:
	// one `name: value` line each, as the Plugins page lists them; never a key.
	pi.registerCommand("modelwarden-status", {
		description: "ModelWarden status: extension version, proxy, client key, what happens when ModelWarden cannot be reached, and routes",
		handler: async (_args, ctx) => {
			const proxy = resolveProxy();
			let activeProxy = proxy;
			let reach = "does not answer";
			try {
				const result = await modelWardenFetch(
					"/health",
					{ signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS) },
					proxy,
					{ maxBytes: MAX_HOOK_RESPONSE_BYTES, rootPath: true, withAuth: false },
				);
				activeProxy = result.proxy;
				reach = result.response.status === 200 ? "answers" : `answers with HTTP ${result.response.status}`;
			} catch {
				// Unreachable: said as such.
			}
			let key: string;
			try {
				key = KEY_SOURCES[(await keyFor(activeProxy)).source] ?? "found";
			} catch (error) {
				key = `missing: ${boundedReason((error as Error)?.message ?? error)}`;
			}
			const refreshed = catalogPublishedAt === undefined
				? (offline ? "from Pi's offline snapshot" : "not refreshed yet")
				: `refreshed ${new Date(catalogPublishedAt).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}`;
			ctx.ui.notify([
				"ModelWarden status",
				`plugin: ${PLUGIN_VERSION}`,
				`proxy: ${reach} (${displayOrigin(activeProxy.origin)})`,
				`client key: ${key}`,
				`if unreachable: ${failOpen() ? "allow (MODELWARDEN_FAIL_OPEN is set)" : "block"}`,
				`routes: ${models.length}, ${refreshed}`,
				"tool-call checks: on, for every provider",
			].join("\n"), reach === "answers" ? "info" : "warning");
		},
	});

	// Session identity for Smart Judge learning — modelwarden requests only —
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
		const wireSession = parentSessionId(sessionId) ?? sessionId;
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

export const _contract = {
	sanitizeLabel,
	inspectDestination,
	displayOrigin,
	escapeRecords,
	mapModel,
	mapCatalog,
	applyRouteDefault,
	rebindSelectedModel,
	storedModels,
	readOwnedFile,
	parseModeDuration,
	parseJudgeDirective,
	updateJudgeInstructions,
	rememberOutputRedaction,
	lookupOutputRedaction,
	rememberHookBudget,
	lookupHookBudget,
	parentSessionId,
	handleToolResult,
	fnv1a32,
	orderEndpoints,
	endpointHealthFilePath,
	readEndpointHealth,
	writeEndpointHealth,
	markEndpointUnhealthy,
	clearEndpointUnhealthy,
	resolveConnectTimeoutMs,
	resolveStopTimeoutMs,
	truncateUtf8Bytes,
	handleAgentEnd,
	resetStopHookGuard,
	resolveFailoverCooldownMs,
	loadCaCert,
	readDiscovery,
	resolveProxy,
	keyFor,
	isolatedFetch,
	modelWardenFetch,
	isFailoverEligibleError,
	isFailoverEligibleResponse,
};
