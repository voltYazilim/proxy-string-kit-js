import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const ALLOWED_SCHEMES = Object.freeze(["http", "https", "socks4", "socks5", "socks5h"]);
const ALLOWED_SET = new Set(ALLOWED_SCHEMES);
const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

export class ProxyParseError extends Error {
  constructor(message) {
    super(message);
    this.name = "ProxyParseError";
  }
}

function shellQuote(value) {
  if (/^[a-zA-Z0-9_@%+=:,./-]+$/.test(value)) return value;
  return `'${String(value).replace(/'/g, "'\"'\"'")}'`;
}

export class ProxyEndpoint {
  constructor({ scheme = "http", host, port, username = null, password = null }) {
    const cleanScheme = String(scheme).toLowerCase().trim();
    if (!ALLOWED_SET.has(cleanScheme)) {
      throw new ProxyParseError(`Unsupported proxy scheme: ${scheme}`);
    }
    const cleanHost = String(host ?? "").trim();
    if (!cleanHost || /\s/.test(cleanHost)) {
      throw new ProxyParseError(`Invalid proxy host: ${host}`);
    }
    const numPort = Number(port);
    if (!Number.isInteger(numPort) || numPort < 1 || numPort > 65535) {
      throw new ProxyParseError(`Proxy port must be an integer between 1 and 65535, got ${port}`);
    }
    this.scheme = cleanScheme;
    this.host = cleanHost;
    this.port = numPort;
    this.username = username ?? null;
    this.password = password ?? null;
    Object.freeze(this);
  }

  get hasAuth() {
    return this.username !== null;
  }

  get hostPort() {
    if (this.host.includes(":") && !this.host.startsWith("[")) {
      return `[${this.host}]:${this.port}`;
    }
    return `${this.host}:${this.port}`;
  }

  serverUrl() {
    return `${this.scheme}://${this.hostPort}`;
  }

  toUrl({ urlEncode = false } = {}) {
    if (this.username === null) return this.serverUrl();
    const user = urlEncode ? encodeURIComponent(this.username) : this.username;
    if (this.password === null) return `${this.scheme}://${user}@${this.hostPort}`;
    const pwd = urlEncode ? encodeURIComponent(this.password) : this.password;
    return `${this.scheme}://${user}:${pwd}@${this.hostPort}`;
  }

  toMaskedUrl() {
    if (this.username === null) return this.serverUrl();
    if (this.password === null) return `${this.scheme}://${this.username}@${this.hostPort}`;
    return `${this.scheme}://${this.username}:****@${this.hostPort}`;
  }

  toPlaywright() {
    const pwScheme = this.scheme === "socks5h" ? "socks5" : this.scheme;
    const cfg = { server: `${pwScheme}://${this.hostPort}` };
    if (this.username !== null) cfg.username = this.username;
    if (this.password !== null) cfg.password = this.password;
    return cfg;
  }

  toPuppeteer() {
    const pScheme = this.scheme === "socks5h" ? "socks5" : this.scheme;
    const out = {
      arg: `--proxy-server=${pScheme}://${this.hostPort}`,
      server: `${pScheme}://${this.hostPort}`,
    };
    if (this.username !== null) {
      out.authenticate = { username: this.username, password: this.password ?? "" };
    }
    return out;
  }

  toAxios() {
    const cfg = {
      protocol: this.scheme === "socks5h" ? "socks5" : this.scheme,
      host: this.host,
      port: this.port,
    };
    if (this.username !== null) {
      cfg.auth = { username: this.username, password: this.password ?? "" };
    }
    return cfg;
  }

  toUndici() {
    const out = { uri: this.serverUrl() };
    if (this.username !== null) {
      const token = Buffer.from(`${this.username}:${this.password ?? ""}`).toString("base64");
      out.token = `Basic ${token}`;
    }
    return out;
  }

  toAntidetect({ includeScheme = false } = {}) {
    const prefix = includeScheme ? `${this.scheme}://` : "";
    if (this.username === null) return `${prefix}${this.hostPort}`;
    return `${prefix}${this.hostPort}:${this.username}:${this.password ?? ""}`;
  }

  toCurl(targetUrl = "https://api.ipify.org?format=json") {
    const parts = ["curl", "-x", this.serverUrl()];
    if (this.username !== null) {
      parts.push("-U", `${this.username}:${this.password ?? ""}`);
    }
    parts.push(targetUrl);
    return parts.map(shellQuote).join(" ");
  }

  toJSON({ maskPassword = false } = {}) {
    return {
      scheme: this.scheme,
      host: this.host,
      port: this.port,
      username: this.username,
      password: maskPassword && this.password !== null ? "****" : this.password,
    };
  }
}

function parseHostPort(raw) {
  const s = raw.trim();
  if (s.startsWith("[")) {
    const end = s.indexOf("]");
    if (end === -1 || s[end + 1] !== ":") {
      throw new ProxyParseError(`Malformed IPv6 host:port: ${raw}`);
    }
    const host = s.slice(1, end);
    const portStr = s.slice(end + 2);
    if (!/^\d+$/.test(portStr)) throw new ProxyParseError(`Invalid port: ${portStr}`);
    return { host, port: Number(portStr) };
  }
  const idx = s.lastIndexOf(":");
  if (idx === -1) throw new ProxyParseError(`Missing port in proxy endpoint: ${raw}`);
  const host = s.slice(0, idx);
  const portStr = s.slice(idx + 1);
  if (!/^\d+$/.test(portStr)) throw new ProxyParseError(`Invalid port: ${portStr}`);
  return { host, port: Number(portStr) };
}

function splitCreds(creds, unquoteValues) {
  const idx = creds.indexOf(":");
  if (idx === -1) {
    return { username: unquoteValues ? decodeURIComponent(creds) : creds, password: null };
  }
  const user = creds.slice(0, idx);
  const pwd = creds.slice(idx + 1);
  return {
    username: unquoteValues ? decodeURIComponent(user) : user,
    password: unquoteValues ? decodeURIComponent(pwd) : pwd,
  };
}

export function parseProxy(raw, { defaultScheme = "http" } = {}) {
  if (typeof raw !== "string") throw new ProxyParseError("Proxy input must be a string");
  const text = raw.trim();
  if (!text) throw new ProxyParseError("Empty proxy string");

  let scheme = String(defaultScheme).toLowerCase().trim();
  let rest = text;
  const hasExplicitScheme = text.includes("://");
  if (hasExplicitScheme) {
    const [schemePart, after] = text.split("://", 2);
    scheme = schemePart.toLowerCase().trim();
    rest = (after ?? "").split("/", 1)[0].trim();
  } else {
    rest = text.split("/", 1)[0].trim();
  }

  if (!rest) throw new ProxyParseError(`Missing host/port in ${raw}`);

  // Case 1: user:pass@host:port (uses lastIndexOf '@' so '@' in passwords works)
  const atIdx = rest.lastIndexOf("@");
  if (atIdx !== -1) {
    const creds = rest.slice(0, atIdx);
    const hostPort = rest.slice(atIdx + 1);
    if (hostPort.includes(":")) {
      try {
        const { host, port } = parseHostPort(hostPort);
        const { username, password } = splitCreds(creds, hasExplicitScheme);
        return new ProxyEndpoint({ scheme, host, port, username, password });
      } catch {
        // Fall through for host:port:user:p@ssword syntax
      }
    }
  }

  // Case 2: [ipv6]:port[:user:pass]
  if (rest.startsWith("[")) {
    const end = rest.indexOf("]");
    if (end === -1 || rest[end + 1] !== ":") {
      throw new ProxyParseError(`Malformed IPv6 proxy: ${raw}`);
    }
    const host = rest.slice(1, end);
    const tail = rest.slice(end + 2);
    const firstColon = tail.indexOf(":");
    if (firstColon === -1) {
      if (!/^\d+$/.test(tail)) throw new ProxyParseError(`Invalid port: ${tail}`);
      return new ProxyEndpoint({ scheme, host, port: Number(tail) });
    }
    const portStr = tail.slice(0, firstColon);
    const credTail = tail.slice(firstColon + 1);
    const secondColon = credTail.indexOf(":");
    if (!/^\d+$/.test(portStr) || secondColon === -1) {
      throw new ProxyParseError(`Malformed IPv6 auth proxy: ${raw}`);
    }
    return new ProxyEndpoint({
      scheme,
      host,
      port: Number(portStr),
      username: credTail.slice(0, secondColon),
      password: credTail.slice(secondColon + 1),
    });
  }

  // Case 3: host:port OR host:port:user:pass (preserves ':' inside password)
  const c1 = rest.indexOf(":");
  if (c1 === -1) throw new ProxyParseError(`Unrecognized proxy format: ${raw}`);
  const host = rest.slice(0, c1);
  const afterHost = rest.slice(c1 + 1);
  const c2 = afterHost.indexOf(":");
  if (c2 === -1) {
    if (!/^\d+$/.test(afterHost)) throw new ProxyParseError(`Invalid port: ${afterHost}`);
    return new ProxyEndpoint({ scheme, host, port: Number(afterHost) });
  }
  const portStr = afterHost.slice(0, c2);
  const afterPort = afterHost.slice(c2 + 1);
  const c3 = afterPort.indexOf(":");
  if (!/^\d+$/.test(portStr) || c3 === -1) {
    throw new ProxyParseError(`Unrecognized proxy format: ${raw}`);
  }
  return new ProxyEndpoint({
    scheme,
    host,
    port: Number(portStr),
    username: afterPort.slice(0, c3),
    password: afterPort.slice(c3 + 1),
  });
}

export function parseProxyList(input, { defaultScheme = "http", dedupe = true, strict = false } = {}) {
  const lines = typeof input === "string" ? input.split(/\r?\n/) : Array.from(input);
  const endpoints = [];
  const seen = new Set();

  for (const rawLine of lines) {
    let line = String(rawLine).trim();
    if (!line || line.startsWith("#")) continue;
    const commentIdx = line.indexOf(" #");
    if (commentIdx !== -1) line = line.slice(0, commentIdx).trim();

    try {
      const ep = parseProxy(line, { defaultScheme });
      const key = ep.toUrl();
      if (dedupe) {
        if (seen.has(key)) continue;
        seen.add(key);
      }
      endpoints.push(ep);
    } catch (err) {
      if (strict) throw err;
    }
  }
  return endpoints;
}

export function maskProxy(raw, opts = {}) {
  return parseProxy(raw, opts).toMaskedUrl();
}

export function generateSessionId(length = 10) {
  if (!Number.isInteger(length) || length < 4 || length > 64) {
    throw new RangeError("Session ID length must be an integer between 4 and 64");
  }
  const bytes = crypto.randomBytes(length);
  let out = "";
  for (let i = 0; i < length; i++) {
    out += ALNUM[bytes[i] % ALNUM.length];
  }
  return out;
}

function cleanSlug(value) {
  const s = String(value).toLowerCase().trim().replace(/[^a-z0-9]+/g, "");
  if (!s) throw new RangeError(`Invalid targeting parameter: ${value}`);
  return s;
}

export function buildGeoProxy({
  username,
  password,
  host = null,
  port = null,
  scheme = "http",
  preset = "dash",
  country = null,
  state = null,
  city = null,
  asn = null,
  session = null,
  stickyMinutes = null,
  mode = null,
}) {
  const presetKey = String(preset).toLowerCase().trim();
  const schemeClean = String(scheme).toLowerCase().trim();
  const isSocks = schemeClean.startsWith("socks");
  const resolvedSession = stickyMinutes !== null && !session ? generateSessionId(10) : session;
  const isSticky = Boolean(resolvedSession || stickyMinutes !== null);

  if (presetKey === "hasproxy-residential") {
    const gwHost = host || "p1.hasproxy.com";
    const gwPort =
      port !== null
        ? Number(port)
        : isSocks
          ? isSticky
            ? 12000
            : 11000
          : isSticky
            ? 10000
            : 9000;
    const parts = [String(username).trim()];
    if (!parts[0].includes("-type-residential")) parts.push("type-residential");
    if (country) parts.push(`country-${cleanSlug(country)}`);
    if (state) parts.push(`state-${cleanSlug(state)}`);
    if (city) parts.push(`city-${cleanSlug(city)}`);
    if (asn) parts.push(`asn-${cleanSlug(String(asn).replace(/^as/i, ""))}`);
    if (stickyMinutes !== null) parts.push(`lifetime-${Math.trunc(Number(stickyMinutes))}`);
    if (resolvedSession) parts.push(`session-${resolvedSession}`);
    return new ProxyEndpoint({
      scheme: schemeClean,
      host: gwHost,
      port: gwPort,
      username: parts.join("-"),
      password,
    });
  }

  if (presetKey === "hasproxy-premium") {
    const gwHost = host || "rs.hasproxy.com";
    const gwPort = port !== null ? Number(port) : isSocks ? 1082 : 8082;
    const parts = [String(username).trim()];
    if (country) parts.push(`country=${cleanSlug(country)}`);
    if (state) parts.push(`state=${cleanSlug(state)}`);
    if (city) parts.push(`city=${cleanSlug(city)}`);
    if (asn) parts.push(`asn=${cleanSlug(String(asn).replace(/^as/i, ""))}`);
    parts.push(`mode=${cleanSlug(mode || "normal")}`);
    if (resolvedSession) parts.push(`session=${resolvedSession}`);
    if (stickyMinutes !== null) parts.push(`time=${Math.trunc(Number(stickyMinutes))}`);
    return new ProxyEndpoint({
      scheme: schemeClean,
      host: gwHost,
      port: gwPort,
      username: parts.join("+"),
      password,
    });
  }

  if (!host || port === null) {
    throw new ProxyParseError(`host and port are required for preset ${preset}`);
  }

  let builtUser;
  if (presetKey === "dash") {
    const parts = [String(username).trim()];
    if (country) parts.push(`country-${cleanSlug(country)}`);
    if (state) parts.push(`state-${cleanSlug(state)}`);
    if (city) parts.push(`city-${cleanSlug(city)}`);
    if (asn) parts.push(`asn-${cleanSlug(asn)}`);
    if (resolvedSession) parts.push(`session-${resolvedSession}`);
    if (stickyMinutes !== null) parts.push(`time-${Math.trunc(Number(stickyMinutes))}`);
    builtUser = parts.join("-");
  } else if (presetKey === "plus") {
    const parts = [String(username).trim()];
    if (country) parts.push(`country=${cleanSlug(country)}`);
    if (state) parts.push(`state=${cleanSlug(state)}`);
    if (city) parts.push(`city=${cleanSlug(city)}`);
    if (asn) parts.push(`asn=${cleanSlug(asn)}`);
    if (mode) parts.push(`mode=${cleanSlug(mode)}`);
    if (resolvedSession) parts.push(`session=${resolvedSession}`);
    if (stickyMinutes !== null) parts.push(`time=${Math.trunc(Number(stickyMinutes))}`);
    builtUser = parts.join("+");
  } else if (presetKey === "underscore") {
    const parts = [String(username).trim()];
    if (country) parts.push(`country-${cleanSlug(country)}`);
    if (state) parts.push(`state-${cleanSlug(state)}`);
    if (city) parts.push(`city-${cleanSlug(city)}`);
    if (resolvedSession) parts.push(`session-${resolvedSession}`);
    if (stickyMinutes !== null) parts.push(`time-${Math.trunc(Number(stickyMinutes))}`);
    builtUser = parts.join("_");
  } else {
    throw new RangeError(`Unknown preset: ${preset}`);
  }

  return new ProxyEndpoint({
    scheme: schemeClean,
    host,
    port: Number(port),
    username: builtUser,
    password,
  });
}

export function buildChromiumAuthExtension(
  proxy,
  outputDir,
  {
    bypassList = ["localhost", "127.0.0.1", "<local>"],
    extensionName = "Proxy Auth Helper",
  } = {},
) {
  const ep = proxy instanceof ProxyEndpoint ? proxy : parseProxy(proxy);
  const chromeScheme = ep.scheme === "socks5h" ? "socks5" : ep.scheme;

  const manifest = {
    manifest_version: 3,
    name: extensionName,
    version: "1.0.0",
    description: "Authenticated proxy configuration generated by proxy-string-kit.",
    permissions: ["proxy", "webRequest", "webRequestAuthProvider"],
    host_permissions: ["<all_urls>"],
    background: { service_worker: "background.js" },
  };

  const config = {
    mode: "fixed_servers",
    rules: {
      singleProxy: { scheme: chromeScheme, host: ep.host, port: ep.port },
      bypassList: Array.from(bypassList),
    },
  };
  const creds = { username: ep.username ?? "", password: ep.password ?? "" };

  const backgroundJs =
    `const PROXY_CONFIG = ${JSON.stringify(config, null, 2)};\n` +
    `const PROXY_AUTH = ${JSON.stringify(creds)};\n\n` +
    `function applyProxy() {\n` +
    `  chrome.proxy.settings.set({ value: PROXY_CONFIG, scope: "regular" }, () => {});\n` +
    `}\n\n` +
    `chrome.runtime.onInstalled.addListener(applyProxy);\n` +
    `chrome.runtime.onStartup.addListener(applyProxy);\n` +
    `applyProxy();\n\n` +
    `if (PROXY_AUTH.username) {\n` +
    `  chrome.webRequest.onAuthRequired.addListener(\n` +
    `    (details) => (details.isProxy ? { authCredentials: PROXY_AUTH } : {}),\n` +
    `    { urls: ["<all_urls>"] },\n` +
    `    ["blocking"]\n` +
    `  );\n` +
    `}\n`;

  const resolved = path.resolve(outputDir);
  fs.mkdirSync(resolved, { recursive: true });
  fs.writeFileSync(path.join(resolved, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n", "utf8");
  fs.writeFileSync(path.join(resolved, "background.js"), backgroundJs, "utf8");
  return resolved;
}
