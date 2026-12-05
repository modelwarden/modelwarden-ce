// URL comparison and destination policy. No filesystem, DNS, credentials or transport.
// Explicit URL admission stays separate from narrower legacy inference.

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

function localHostname(hostname) {
  const host = hostname.toLowerCase().replace(/^\[(.*)\]$/, "$1");
  const dnsHost = host.replace(/\.+$/, "");
  return dnsHost === "localhost" || dnsHost.endsWith(".localhost")
    || ["localhost.localdomain", "localhost6", "localhost6.localdomain6",
      "ip6-localhost", "ip6-loopback"].includes(dnsHost)
    || /^127\.\d+\.\d+\.\d+$/.test(host) || host === "0.0.0.0"
    || host === "::1" || host === "::" || host === "::ffff:0:0"
    || /^::(?:ffff:)?7f[0-9a-f]{2}:[0-9a-f]{1,4}$/.test(host);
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
  if (typeof raw !== "string" || raw.trim() === "") return invalidDestination();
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
  // Remote-identity residual is not discovery authority. Unadmitted
  // Unicode/encoded hosts and numeric aliases do not receive that exemption.
  const remoteExempt = !local && parts !== null && asciiHost && !numericAlias
    && `${parts.scheme}:` === url.protocol;
  return Object.freeze({ url, parsed: true, local, comparable, origin,
    basePath: normalizedBasePath(rawPath), remoteExempt });
}

function inspected(value) {
  return typeof value === "string" ? inspectDestination(value) : value;
}

/** Pure comparison contract (Claude's resolver does not retain legacy saved
 * sources): discovery root may authorize a saved prefix;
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
  if (source === "explicit") return Object.freeze({ allow: true, reason: "explicit" });
  // Claude supplies discovery only when discovery selected the address.
  // Legacy matching is a pure policy contract, not a runtime resolver path.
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
  if (target.remoteExempt) return Object.freeze({ allow: true, reason: "remote_default_U1" });
  if (!credential) return Object.freeze({ allow: true, reason: "ordinary_keyless_residual" });
  return Object.freeze({ allow: false, reason: "unproven_local_destination" });
}
