# proxy-string-kit

[![CI](https://github.com/voltYazilim/proxy-string-kit-js/actions/workflows/ci.yml/badge.svg)](https://github.com/voltYazilim/proxy-string-kit-js/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/proxy-string-kit.svg)](https://www.npmjs.com/package/proxy-string-kit)
[![Node.js 18+](https://img.shields.io/badge/node-18%2B-green.svg)](https://nodejs.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/voltYazilim/proxy-string-kit-js/blob/main/LICENSE)

**Zero-dependency Node.js & TypeScript library and CLI for parsing messy HTTP(S)/SOCKS5 proxy strings, converting directly to Playwright, Puppeteer, Axios, undici, and antidetect formats, building geo-targeted/sticky sessions, and generating Manifest V3 Chromium proxy auth extensions.**

---

## Install

```bash
npm install proxy-string-kit
```

---

## JavaScript / TypeScript API

### 1. Parse any proxy format & convert for any HTTP or browser client

```ts
import { parseProxy, parseProxyList } from "proxy-string-kit";

const ep = parseProxy("p1.hasproxy.com:11000:USER-type-residential-country-us:PASS", {
  defaultScheme: "socks5",
});

ep.toUrl();         // socks5://USER-type-residential-country-us:PASS@p1.hasproxy.com:11000
ep.toMaskedUrl();   // socks5://USER-type-residential-country-us:****@p1.hasproxy.com:11000
ep.toPlaywright();  // { server: "socks5://p1.hasproxy.com:11000", username: "...", password: "..." }
ep.toPuppeteer();   // { arg: "--proxy-server=socks5://p1.hasproxy.com:11000", server: "...", authenticate: { ... } }
ep.toAxios();       // { protocol: "socks5", host: "p1.hasproxy.com", port: 11000, auth: { ... } }
ep.toUndici();      // { uri: "socks5://p1.hasproxy.com:11000", token: "Basic ..." }
ep.toAntidetect();  // "p1.hasproxy.com:11000:USER-type-residential-country-us:PASS"
ep.toCurl();        // curl -x socks5://p1.hasproxy.com:11000 -U ... https://api.ipify.org?format=json
```

Deduplicate & normalize mixed proxy files (automatically skips blank lines and `#` comments):

```ts
const endpoints = parseProxyList(rawText, { defaultScheme: "http", dedupe: true });
```

### 2. Build geo-targeted & sticky-session endpoints

Supports generic `dash`, `plus`, and `underscore` syntaxes plus built-in presets for [HasProxy Residential](https://hasproxy.com/en/products/residential) (`p1.hasproxy.com`, full SOCKS5 TCP+UDP, `$1/GB` never-expiring) and [HasProxy Premium Residential](https://hasproxy.com/en/products/premium-residential) (`rs.hasproxy.com`, up to 7-day sticky):

```ts
import { buildGeoProxy } from "proxy-string-kit";

const sticky = buildGeoProxy({
  username: "YOUR_USER",
  password: "YOUR_PASSWORD",
  scheme: "socks5",
  preset: "hasproxy-residential",
  country: "us",
  state: "ny",
  city: "newyorkcity",
  stickyMinutes: 30,
});

// Pass straight into Playwright
// await chromium.launch({ proxy: sticky.toPlaywright() });
```

### 3. Generate a Manifest V3 Chromium proxy auth extension

Chromium does not accept `user:pass` inside `--proxy-server=...`. Generate a clean MV3 extension directory ready for `--load-extension=./proxy_ext`:

```ts
import { buildChromiumAuthExtension } from "proxy-string-kit";

buildChromiumAuthExtension("p1.hasproxy.com:9000:USER-type-residential-country-de:PASS", "./proxy_ext");
```

---

## CLI Usage (`npx proxy-kit`)

```bash
# Convert to Playwright proxy config JSON
npx proxy-kit parse "p1.hasproxy.com:9000:user:pass" --format playwright

# Mask password safely for logs
npx proxy-kit parse "socks5://user:secret@p1.hasproxy.com:11000" --format masked

# Normalize and deduplicate a list
npx proxy-kit convert proxies.txt --format url --out clean.txt

# Generate a city-targeted sticky proxy URI
npx proxy-kit geo --preset hasproxy-residential --user USER --password PASS --country us --state ca --city losangeles --sticky 30
```

---

## Related Tools & Documentation

- Browser tools (no signup): [Online Proxy Checker](https://hasproxy.com/en/tools/proxy-checker) · [Rotation Tester](https://hasproxy.com/en/tools/rotation-test) · [IP Lookup](https://hasproxy.com/en/tools/ip-lookup)
- Setup guides: [Playwright Proxy Setup](https://hasproxy.com/en/integrations/playwright) · [Puppeteer Proxy Setup](https://hasproxy.com/en/integrations/puppeteer) · [Geo-Targeting Country/City/ASN](https://hasproxy.com/en/blog/geo-targeting-country-city-asn-proxies) · [Protocols & SOCKS5 UDP Ports](https://hasproxy.com/en/protocols)
- Looking for the Python version? `pip install proxy-string-kit` ([PyPI](https://pypi.org/project/proxy-string-kit/)) · Need bulk antidetect browser profile generation? `npm install antidetect-proxy-manager`

Maintained by [Volt Yazilim](https://github.com/voltYazilim) / [HasProxy](https://hasproxy.com/en/docs).
