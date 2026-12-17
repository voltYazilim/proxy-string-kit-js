import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  ProxyEndpoint,
  ProxyParseError,
  buildChromiumAuthExtension,
  buildGeoProxy,
  generateSessionId,
  maskProxy,
  parseProxy,
  parseProxyList,
} from "../src/index.mjs";

test("parses common HTTP, SOCKS5, IPv6, and special-char password formats", () => {
  const ep1 = parseProxy("1.2.3.4:8080");
  assert.equal(ep1.scheme, "http");
  assert.equal(ep1.host, "1.2.3.4");
  assert.equal(ep1.port, 8080);
  assert.equal(ep1.hasAuth, false);

  const ep2 = parseProxy("p1.hasproxy.com:9000:user1:pass1");
  assert.equal(ep2.username, "user1");
  assert.equal(ep2.password, "pass1");

  const ep3 = parseProxy("socks5h://alice:p@ss@word@p1.hasproxy.com:11000/");
  assert.equal(ep3.scheme, "socks5h");
  assert.equal(ep3.username, "alice");
  assert.equal(ep3.password, "p@ss@word");

  const ep4 = parseProxy("socks5://rs.hasproxy.com:1082:u+country=us:secret:with:colon");
  assert.equal(ep4.username, "u+country=us");
  assert.equal(ep4.password, "secret:with:colon");

  const ep5 = parseProxy("socks5://[2001:db8::1]:1080:u:p");
  assert.equal(ep5.host, "2001:db8::1");
  assert.equal(ep5.toUrl(), "socks5://u:p@[2001:db8::1]:1080");
});

test("converts cleanly for Playwright, Puppeteer, Axios, undici, antidetect, and cURL", () => {
  const ep = parseProxy("socks5h://alice:s3cr@t@p1.hasproxy.com:11000");
  assert.equal(ep.toMaskedUrl(), "socks5h://alice:****@p1.hasproxy.com:11000");
  assert.equal(maskProxy("p1.hasproxy.com:9000:bob:topsecret"), "http://bob:****@p1.hasproxy.com:9000");
  assert.deepEqual(ep.toPlaywright(), {
    server: "socks5://p1.hasproxy.com:11000",
    username: "alice",
    password: "s3cr@t",
  });
  assert.deepEqual(ep.toPuppeteer(), {
    arg: "--proxy-server=socks5://p1.hasproxy.com:11000",
    server: "socks5://p1.hasproxy.com:11000",
    authenticate: { username: "alice", password: "s3cr@t" },
  });
  assert.deepEqual(ep.toAxios(), {
    protocol: "socks5",
    host: "p1.hasproxy.com",
    port: 11000,
    auth: { username: "alice", password: "s3cr@t" },
  });
  assert.equal(ep.toUndici().uri, "socks5h://p1.hasproxy.com:11000");
  assert.match(ep.toUndici().token, /^Basic /);
  assert.equal(ep.toAntidetect(), "p1.hasproxy.com:11000:alice:s3cr@t");
  assert.match(ep.toCurl(), /-x .* -U /);
});

test("parses bulk lists with comments and deduplication", () => {
  const raw = [
    "# header comment",
    "p1.hasproxy.com:9000:u:p",
    "http://u:p@p1.hasproxy.com:9000 # duplicate",
    "invalid-line",
    "rs.hasproxy.com:8082:u2:p2",
  ].join("\n");
  const list = parseProxyList(raw, { dedupe: true });
  assert.equal(list.length, 2);
  assert.equal(list[0].host, "p1.hasproxy.com");
  assert.equal(list[1].host, "rs.hasproxy.com");
  assert.throws(() => parseProxyList(raw, { strict: true }), ProxyParseError);
});

test("builds geo-targeted and sticky sessions for generic and HasProxy presets", () => {
  const res = buildGeoProxy({
    username: "abc",
    password: "pw",
    scheme: "socks5",
    preset: "hasproxy-residential",
    country: "US",
    state: "NY",
    city: "New York City",
    stickyMinutes: 30,
    session: "sess01",
  });
  assert.equal(res.host, "p1.hasproxy.com");
  assert.equal(res.port, 12000);
  assert.equal(res.username, "abc-type-residential-country-us-state-ny-city-newyorkcity-lifetime-30-session-sess01");

  const prem = buildGeoProxy({
    username: "u1",
    password: "pw",
    scheme: "socks5",
    preset: "hasproxy-premium",
    country: "DE",
    city: "Berlin",
    stickyMinutes: 1440,
    session: "S1",
  });
  assert.equal(prem.host, "rs.hasproxy.com");
  assert.equal(prem.port, 1082);
  assert.equal(prem.username, "u1+country=de+city=berlin+mode=normal+session=S1+time=1440");

  const gen = buildGeoProxy({
    username: "u",
    password: "p",
    host: "gw.example.com",
    port: 8000,
    preset: "dash",
    country: "gb",
    city: "london",
  });
  assert.equal(gen.toUrl(), "http://u-country-gb-city-london:p@gw.example.com:8000");
  assert.equal(generateSessionId(12).length, 12);
});

test("generates Chromium Manifest V3 proxy auth extension files", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "proxy-kit-ext-"));
  try {
    const out = buildChromiumAuthExtension("p1.hasproxy.com:9000:u1:p1", tmpDir);
    const manifest = JSON.parse(fs.readFileSync(path.join(out, "manifest.json"), "utf8"));
    const bg = fs.readFileSync(path.join(out, "background.js"), "utf8");
    assert.equal(manifest.manifest_version, 3);
    assert.ok(manifest.permissions.includes("webRequestAuthProvider"));
    assert.match(bg, /p1\.hasproxy\.com/);
    assert.match(bg, /"username":"u1"/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("rejects malformed inputs", () => {
  for (const bad of ["", "ftp://a:80", "host:99999", "host:0", "no-port"]) {
    assert.throws(() => parseProxy(bad), ProxyParseError);
  }
  assert.throws(() => new ProxyEndpoint({ host: "", port: 8080 }), ProxyParseError);
});
