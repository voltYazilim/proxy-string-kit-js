#!/usr/bin/env node
import fs from "node:fs";
import {
  buildChromiumAuthExtension,
  buildGeoProxy,
  parseProxy,
  parseProxyList,
} from "../src/index.mjs";

const args = process.argv.slice(2);
const cmd = args[0];

function getFlag(name, fallback = null) {
  const idx = args.indexOf(`--${name}`);
  return idx !== -1 && args[idx + 1] !== undefined ? args[idx + 1] : fallback;
}

function hasFlag(name) {
  return args.includes(`--${name}`);
}

function formatEndpoint(ep, fmt) {
  switch (fmt) {
    case "url":
      return ep.toUrl();
    case "url-encoded":
      return ep.toUrl({ urlEncode: true });
    case "masked":
      return ep.toMaskedUrl();
    case "antidetect":
      return ep.toAntidetect();
    case "curl":
      return ep.toCurl();
    case "playwright":
      return JSON.stringify(ep.toPlaywright());
    case "puppeteer":
      return JSON.stringify(ep.toPuppeteer());
    case "axios":
      return JSON.stringify(ep.toAxios());
    case "undici":
      return JSON.stringify(ep.toUndici());
    case "json":
      return JSON.stringify(ep.toJSON());
    default:
      throw new Error(`Unsupported format: ${fmt}`);
  }
}

try {
  if (!cmd || cmd === "-h" || cmd === "--help") {
    console.log(
      [
        "Usage: proxy-kit <command> [options]",
        "",
        "Commands:",
        "  parse <proxy>       Parse and convert a proxy string (--format url|masked|playwright|puppeteer|axios|undici|antidetect|curl|json)",
        "  convert <file>      Normalize and deduplicate a proxy list file (--format ... --out ... --no-dedupe)",
        "  geo                 Build a geo-targeted/sticky proxy (--preset dash|plus|underscore|hasproxy-residential|hasproxy-premium)",
        "  chromium-ext <p>    Generate a Manifest V3 Chromium proxy auth extension (--out <dir>)",
      ].join("\n"),
    );
    process.exit(0);
  }

  if (cmd === "parse") {
    const raw = args[1];
    if (!raw) throw new Error("Missing proxy argument");
    const ep = parseProxy(raw, { defaultScheme: getFlag("scheme", "http") });
    console.log(formatEndpoint(ep, getFlag("format", "url")));
  } else if (cmd === "convert") {
    const file = args[1];
    if (!file) throw new Error("Missing file path");
    const raw = file === "-" ? fs.readFileSync(0, "utf8") : fs.readFileSync(file, "utf8");
    const list = parseProxyList(raw, {
      defaultScheme: getFlag("scheme", "http"),
      dedupe: !hasFlag("no-dedupe"),
    });
    const fmt = getFlag("format", "url");
    const rendered = list.map((ep) => formatEndpoint(ep, fmt)).join("\n") + (list.length ? "\n" : "");
    const out = getFlag("out");
    if (out) fs.writeFileSync(out, rendered, "utf8");
    else process.stdout.write(rendered);
  } else if (cmd === "geo") {
    const ep = buildGeoProxy({
      username: getFlag("user", ""),
      password: getFlag("password", ""),
      host: getFlag("host"),
      port: getFlag("port") ? Number(getFlag("port")) : null,
      scheme: getFlag("scheme", "http"),
      preset: getFlag("preset", "dash"),
      country: getFlag("country"),
      state: getFlag("state"),
      city: getFlag("city"),
      asn: getFlag("asn"),
      session: getFlag("session"),
      stickyMinutes: getFlag("sticky") ? Number(getFlag("sticky")) : null,
      mode: getFlag("mode"),
    });
    console.log(formatEndpoint(ep, getFlag("format", "url")));
  } else if (cmd === "chromium-ext") {
    const raw = args[1];
    const out = getFlag("out");
    if (!raw || !out) throw new Error("Usage: proxy-kit chromium-ext <proxy> --out <dir>");
    const ep = parseProxy(raw, { defaultScheme: getFlag("scheme", "http") });
    console.log(buildChromiumAuthExtension(ep, out));
  } else {
    throw new Error(`Unknown command: ${cmd}`);
  }
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(1);
}
