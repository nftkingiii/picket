import assert from "node:assert/strict";
import { test } from "node:test";
import { createApp } from "../src/app.ts";
import type { Ctx } from "../src/core.ts";

type Route = [RegExp, (url: string) => Response | Promise<Response>];
const json = (o: unknown, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json" } });
const text = (s: string) => new Response(s, { status: 200 });
const dns = (Status: number, Answer?: { type: number; data: string }[]) => json({ Status, Answer: Answer?.map((a) => ({ name: "x", TTL: 60, ...a })) });
const NOW = Date.parse("2026-12-23T12:00:00Z");

const FEEDS: Route[] = [
  [/greensnow|feeds\.dshield|emerging-Block-IPs/, () => new Response("")],
  [/openphish/, () => text("https://evil-login.example-phish.com/a\n")],
  [/phish\.co\.za/, () => text("bad-domain.test\n")],
  [/malware-filter/, () => text("urlhaus-bad.test\n")],
  [/hole\.cert\.pl/, () => text("certpl-bad.test\n")],
  [/feodotracker/, () => text("203.0.113.50\n")],
  [/spamhaus\.org\/drop/, () => text('{"cidr":"198.51.100.0/24"}\n')],
  [/emergingthreats/, () => text("192.0.2.10\n")],
  [/cinsscore/, () => text("192.0.2.11\n")],
  [/check\.torproject\.org/, () => text("ExitNode AAAA\nPublished 2026-12-23 09:00:00\nExitAddress 192.0.2.99 2026-12-23 10:00:00\n")],
  [/firehol/, () => text("# level1\n100.64.0.0/10\n45.0.0.0/16\n")],
  [/blocklist\.de/, () => text("192.0.2.55\n")],
  [/stamparm\/ipsum/, () => text("185.220.101.4\t3\n")],
  [/known_exploited_vulnerabilities/, () => json({ vulnerabilities: [{ cveID: "CVE-2021-44228" }] })],
];
function mkApp(routes: Route[], resolve?: (h: string) => Promise<string[]>) {
  const all = [...routes, ...FEEDS];
  const ctx: Ctx = { now: () => NOW, timeoutMs: 1000, fetch: async (url) => { for (const [re, f] of all) if (re.test(url)) return f(url); throw new Error(`unrouted ${url}`); } };
  return createApp(ctx, undefined, { resolve });
}
const q = (s: string) => new URLSearchParams(s);
const GEO: Route[] = [
  [/ip-api\.com/, () => json({ status: "success", country: "Australia", countryCode: "AU", regionName: "Queensland", city: "South Brisbane", lat: -27.4766, lon: 153.0166, isp: "Cloudflare", as: "AS13335" })],
  [/ipinfo\.io/, () => json({ country: "AU", city: "Brisbane", region: "Queensland", loc: "-27.4679,153.0281", org: "AS13335 Cloudflare" })],
  [/ipwho\.is/, () => json({ success: true, country: "Australia", country_code: "AU", city: "Brisbane", region: "Queensland", latitude: -27.4679371, longitude: 153.0280882 })],
];

// ---- IP_GEOLOCATION

test("geo: private, loopback, documentation and multicast addresses get a normal 200 saying there is no location, with no coordinates invented", async () => {
  const app = mkApp([]);
  for (const ip of ["10.1.2.3", "127.0.0.1", "192.168.0.1", "169.254.169.254", "203.0.113.9", "224.0.0.1", "fd00::1", "::1"]) {
    const r = await app("/ip-geolocation", q(`ip=${ip}`));
    assert.equal(r.status, 200, ip);
    assert.equal(r.body.is_public, false);
    assert.equal(r.body.latitude, null);
    assert.equal(r.body.longitude, null);
    assert.equal(r.body.city, null);
    assert.match(String(r.body.answer), /private or reserved.*no geographic location/);
    assert.ok(!/undefined|NaN/.test(JSON.stringify(r.body)));
  }
});

test("geo: the reading closest to the other databases wins, so one outlier does not set the answer", async () => {
  const app = mkApp(GEO);
  const r = await app("/ip-geolocation", q("ip=1.1.1.1"));
  assert.equal(r.body.latitude, -27.467937, "ipwho.is and ipinfo.io agree on Brisbane; ip-api's South Brisbane is not used");
  assert.equal(r.body.source, "ipwho.is");
  assert.equal(r.body.city, "Brisbane");
  const outlier = mkApp([
    [/ip-api\.com/, () => json({ status: "success", country: "United States", countryCode: "US", regionName: "Virginia", city: "Ashburn", lat: 39.03, lon: -77.5, isp: "Google" })],
    [/ipinfo\.io/, () => json({ country: "US", city: "Mountain View", region: "California", loc: "38.0088,-122.1175", org: "AS15169 Google" })],
    [/ipwho\.is/, () => json({ success: true, country: "United States", country_code: "US", city: "San Jose", region: "California", latitude: 37.3393939, longitude: -121.8949553 })],
  ]);
  const o = await outlier("/ip-geolocation", q("ip=8.8.8.8"));
  assert.ok(Math.abs((o.body.longitude as number) + 121.9) < 1.5, "the two California readings beat Ashburn");
});

test("geo: ports, CIDR /32, brackets, URLs and host names are understood; a host that does not resolve is refused", async () => {
  const app = mkApp(GEO, async (h) => (h === "one.one.one.one" ? ["1.1.1.1"] : []));
  for (const s of ["1.1.1.1:443", "1.1.1.1/32", " 1.1.1.1 ", "https://1.1.1.1/dns-query"]) assert.equal((await app("/ip-geolocation", q(`ip=${encodeURIComponent(s)}`))).body.ip, "1.1.1.1", s);
  const h = await app("/ip-geolocation", q("ip=one.one.one.one"));
  assert.equal(h.body.ip, "1.1.1.1");
  assert.equal(h.body.resolved_from, "one.one.one.one");
  assert.match(String(h.body.answer), /one\.one\.one\.one resolves to 1\.1\.1\.1/);
  assert.equal((await app("/ip-geolocation", q("ip=nope.example.org"))).body.error, "does_not_resolve");
  assert.equal((await app("/ip-geolocation", q("ip=not%20an%20ip"))).body.error, "invalid_ip");
});

// ---- EMAIL_SECURITY

test("email: a record type it did not know (MTA-STS, BIMI, TLS-RPT, SOA-like names) is looked up, not refused", async () => {
  const calls: string[] = [];
  const ctx: Ctx = { now: () => NOW, timeoutMs: 1000, fetch: async (u) => { calls.push(u); return dns(0, [{ type: 16, data: '"v=STSv1; id=1"' }]); } };
  const app = createApp(ctx);
  const a = await app("/email-security", q("domain=example.com&record_type=mta-sts"));
  assert.equal(a.status, 200);
  assert.equal(a.body.query_name, "_mta-sts.example.com");
  assert.equal(a.body.lookup_ok, true);
  assert.ok(calls.some((c) => c.includes("_mta-sts.example.com")));
  assert.equal((await app("/email-security", q("domain=example.com&record_type=BIMI"))).body.query_name, "default._bimi.example.com");
  assert.equal((await app("/email-security", q("domain=example.com&record_type=TLS-RPT"))).body.query_name, "_smtp._tls.example.com");
  const odd = await app("/email-security", q("domain=example.com&record_type=HINFO"));
  assert.equal(odd.status, 200);
  assert.equal(odd.body.record_type, "HINFO");
  assert.equal((await app("/email-security", q("domain=example.com&record_type=%24%24"))).body.error, "unsupported_record_type");
});

test("email: DKIM with no selector probes the common selectors and reports which has a key; none found is lookup_ok false, said plainly", async () => {
  const withKey = mkApp([[/dns\.google/, (u) => (u.includes("selector1._domainkey") ? dns(0, [{ type: 16, data: '"v=DKIM1; k=rsa; p=MIIB"' }]) : dns(3))], [/cloudflare-dns/, () => dns(0)]]);
  const r = await withKey("/email-security", q("domain=kuehne-nagel.com&record_type=DKIM"));
  assert.equal(r.status, 200);
  assert.equal(r.body.lookup_ok, true);
  assert.equal(r.body.dkim_selectors_found, "selector1");
  assert.match(String(r.body.answer), /^Yes.*selector\(s\) selector1/);
  const none = mkApp([[/dns\.google|cloudflare-dns/, () => dns(3)]]);
  const n = await none("/email-security", q("domain=example.com&record_type=DKIM"));
  assert.equal(n.status, 200);
  assert.equal(n.body.lookup_ok, false);
  assert.match(String(n.body.answer), /No DKIM key found.*may use a selector that was not tried/);
  assert.ok((n.body.confidence as number) < 0.6, "absence of a key at guessed selectors is weak evidence");
  // a selector given in the name is looked up as given, no probing
  const given = mkApp([[/dns\.google|cloudflare-dns/, () => dns(0, [{ type: 16, data: '"v=DKIM1; p=abc"' }])]]);
  const g = await given("/email-security", q("domain=google._domainkey.example.com&record_type=DKIM"));
  assert.equal(g.body.dkim_selectors_checked, null);
  assert.equal(g.body.lookup_ok, true);
});

// ---- URL_SAFE

test("url-safe: the Phishing.Database and URLhaus mirrors are live sources; a clean host's answer says no listing is not proof of safety", async () => {
  const CLEAN: Route[] = [
    [/multi\.surbl\.org/, () => dns(3)],
    [/security\.cloudflare-dns\.com/, () => dns(0, [{ type: 1, data: "93.184.215.14" }])],
    [/cloudflare-dns\.com\/dns-query/, () => dns(0, [{ type: 1, data: "93.184.215.14" }])],
  ];
  const app = mkApp(CLEAN);
  const clean = await app("/url-safe", q("url=https://thepihut.com/products/raspberry-pi-5"));
  assert.equal(clean.body.detections, 0);
  assert.equal(clean.body.verdict, "Safe");
  assert.match(String(clean.body.sources_checked), /Phishing\.Database/);
  assert.match(String(clean.body.sources_checked), /URLhaus/);
  assert.match(String(clean.body.answer), /does not prove/);
  assert.doesNotMatch(String(clean.body.answer), /^Safe:/);
  assert.ok((clean.body.confidence as number) <= 0.75);
  const bad = await app("/url-safe", q("url=http://urlhaus-bad.test/x.exe"));
  assert.ok((bad.body.detections as number) >= 1);
  assert.match(String(bad.body.flagged_by), /URLhaus/);
  const ph = await app("/url-safe", q("url=bad-domain.test"));
  assert.match(String(ph.body.flagged_by), /Phishing\.Database/);
});

// ---- THREAT_INTELLIGENCE_INDICATOR

test("threat: a CVE in CISA's exploited catalogue is malicious; one that is not says only that it is not listed", async () => {
  const app = mkApp([]);
  const log4j = await app("/threat", q("indicator=cve-2021-44228"));
  assert.equal(log4j.status, 200);
  assert.equal(log4j.body.indicator_type, "cve");
  assert.equal(log4j.body.malicious, true);
  assert.match(String(log4j.body.answer), /Known Exploited Vulnerabilities/);
  const other = await app("/threat", q("indicator=CVE-2020-0001"));
  assert.equal(other.body.malicious, false);
  assert.match(String(other.body.answer), /not that it is harmless/);
  const down = createApp({ now: () => NOW, timeoutMs: 1000, fetch: async () => { throw new Error("offline"); } });
  assert.equal((await down("/threat", q("indicator=CVE-2021-44228"))).status, 502);
});

test("threat: Tor exit relays, FireHOL and blocklist.de are IP sources; IPv6 and private addresses get a 200 that says they could not be checked", async () => {
  const app = mkApp([]);
  for (const [ip, src] of [["192.0.2.99", "Tor exit list"], ["45.0.7.7", "FireHOL level 1"], ["192.0.2.55", "blocklist.de"]] as const) {
    const r = await app("/threat", q(`indicator=${ip}`));
    assert.equal(r.body.malicious, true, ip);
    assert.match(String(r.body.flagged_by), new RegExp(src));
  }
  assert.equal((await app("/threat", q("indicator=8.8.8.8"))).body.sources_count, 8);
  const v6 = await app("/threat", q("indicator=2606:4700::1111"));
  assert.equal(v6.status, 200);
  assert.equal(v6.body.malicious, false);
  assert.match(String(v6.body.answer), /not proof it is safe/);
  assert.ok((v6.body.confidence as number) <= 0.3);
  const priv = await app("/threat", q("indicator=10.1.2.3"));
  assert.equal(priv.status, 200);
  assert.match(String(priv.body.answer), /private or reserved/);
  const clean = await app("/threat", q("indicator=8.8.8.8"));
  assert.match(String(clean.body.answer), /^No listing found/);
  assert.match(String(clean.body.answer), /not proof it is safe/);
});
