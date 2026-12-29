// K-72 URL comparison and policy. No filesystem, DNS, credentials or transport.
// Explicit URL admission stays separate from narrower legacy inference.
//
// CANARY: Canonical source is crates/dashboard/assets/agy-plugin/.

function authorityParts(value) {
  const match = /^(https?):\/\/([^/?#\\]*)/i.exec(value);
  if (!match) return null;
  const authority = match[2];
  const hostPort = authority.slice(authority.lastIndexOf("@") + 1);
  let host = hostPort;
  let port = null;
  if (hostPort.startsWith("[")) {
    const end = hostPort.indexOf("]");
    if (end < 0) return null;
    host = hostPort.slice(0, end + 1);
    const tail = hostPort.slice(end + 1);
    if (tail !== "") {
      if (!tail.startsWith(":")) return null;
      port = tail.slice(1);
    }
  } else {
    const colon = hostPort.lastIndexOf(":");
    if (colon >= 0) {
      host = hostPort.slice(0, colon);
      port = hostPort.slice(colon + 1);
    }
  }
  const path = value.slice(match[0].length).split(/[?#]/, 1)[0];
  return { scheme: match[1].toLowerCase(), authority, host, port, path };
}

const MAX_DESTINATION_LENGTH = 8192;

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

export function isLoopbackHost(hostname) {
  const host = String(hostname ?? "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (host === "localhost" || host === "::1") return true;
  if (isCanonicalIpv4(host) && host.startsWith("127.")) return true;
  return /^::(?:ffff:)?7f[0-9a-f]{2}:[0-9a-f]{1,4}$/.test(host);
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

function normalizedBasePath(value) {
  return value.replace(/\/+$/, "").replace(/\/v1$/, "");
}

function invalidDestination() {
  return Object.freeze({ url: null, parsed: false, local: true, comparable: false,
    origin: null, basePath: "", remoteExempt: false });
}

/** Inspect an admitted destination, retaining the raw text for inference.
 * A caller preparing a send supplies its already-parsed FINAL URL object;
 * that exact object remains the transport target. No URL is re-parsed here.
 */
export function inspectDestination(raw, parsedUrl) {
  if (typeof raw !== "string" || raw.length > MAX_DESTINATION_LENGTH || raw.trim() === "") return invalidDestination();
  const value = raw.trim();
  let url = parsedUrl;
  try { url ??= new URL(value); } catch { return invalidDestination(); }
  if (!(url instanceof URL) || !["http:", "https:"].includes(url.protocol) || url.hostname === "") {
    return invalidDestination();
  }
  const parts = authorityParts(value);
  const host = url.hostname.toLowerCase();
  const local = localHostname(host);
  const port = url.port === "" ? (url.protocol === "https:" ? 443 : 80) : Number(url.port);
  const origin = `${url.protocol}//${host}:${port}`;
  const rawHost = parts?.host.toLowerCase() ?? "";
  const asciiHost = rawHost.startsWith("[")
    ? /^\[[0-9a-f:.]+\]$/.test(rawHost)
    : /^[a-z0-9.-]+$/.test(rawHost);
  // WHATWG canonicalizes integer, shortened, hex and octal IPv4. The parsed
  // host decides locality; those raw spellings never gain inference authority.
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
  return Object.freeze({ url, parsed: true, local, comparable, origin,
    basePath: normalizedBasePath(rawPath), remoteExempt });
}

function inspected(value) {
  return typeof value === "string" ? inspectDestination(value) : value;
}

/** Pure comparison contract: discovery root may authorize a saved prefix;
 * a different nonempty discovery prefix may not. Never rewrite either URL.
 */
export function sameLegacyDestination(savedValue, discoveryValue) {
  const saved = inspected(savedValue);
  const discovery = inspected(discoveryValue);
  return saved?.comparable === true && discovery?.comparable === true
    && saved.origin === discovery.origin
    && (discovery.basePath === "" || discovery.basePath === saved.basePath);
}

/** Pure policy; runtime callers supply source/freshness from trusted settings,
 * never from a hook event or model arguments. No credential value is needed.
 */
export function destinationPolicy({ raw, destination, source, credential,
  discovery = null, discoveryCurrent = false, control = false }) {
  const target = destination ?? inspectDestination(raw);
  if (!target.parsed) return Object.freeze({ allow: false, reason: "invalid_destination" });
  if (source === "explicit") {
    // R8-34: reject unsafe URL components even on explicit sources.
    if (!target.comparable) return Object.freeze({ allow: false, reason: "invalid_destination" });
    return Object.freeze({ allow: true, reason: "explicit" });
  }
  const current = discoveryCurrent && typeof discovery === "string"
    && (source === "discovery" && discovery === raw || sameLegacyDestination(target, discovery));
  if (control) {
    return Object.freeze(source === "discovery" && current
      ? { allow: true, reason: "current_discovery" }
      : { allow: false, reason: "control_needs_chosen_address" });
  }
  if (source === "discovery") {
    return Object.freeze(current
      ? { allow: true, reason: "current_discovery" }
      : { allow: false, reason: "discovery_changed" });
  }
  if (current) return Object.freeze({ allow: true, reason: "current_discovery" });
  // R8-31: never grant remote_default_U1 redirect when a credential is attached.
  if (!credential) return Object.freeze({ allow: true, reason: "ordinary_keyless_residual" });
  return Object.freeze({ allow: false, reason: "unproven_local_destination" });
}
