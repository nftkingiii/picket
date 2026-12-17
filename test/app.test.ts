import assert from "node:assert/strict";
import { test } from "node:test";
import { createApp } from "../src/app.ts";
import type { Ctx } from "../src/core.ts";

type Route = [RegExp, (url: string) => Response | Promise<Response>];
const json = (o: unknown, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json" } });
const text = (s: string) => new Response(s, { status: 200 });
const dns = (Status: number, Answer?: { type: number; data: string }[]) => json({ Status, Answer: Answer?.map((a) => ({ name: "x", TTL: 60, ...a })) });

const EICAR256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
const EICARMD5 = "44d88612fea8a8f36de82e1278abb02f";

const FEEDS: Route[] = [
  [/openphish/, () => text("https://evil-login.example-phish.com/a\nhttps://docs.google.com/forms/d/BADFORM/viewform\n")],
  [/Phishing\.Database/, () => text("bad-domain.test\nsub.listed-parent.test\n")],
  [/hole\.cert\.pl/, () => text("certpl-bad.test\n")],
];

function mkApp(routes: Route[], calls: string[] = []) {
  const all = [...routes, ...FEEDS];
  const ctx: Ctx = {
    now: () => Date.parse("2026-12-17T12:00:00Z"),
    timeoutMs: 1000,
    fetch: async (url) => {
      calls.push(url);
      for (const [re, f] of all) if (re.test(url)) return f(url);
      throw new Error(`unrouted ${url}`);
    },
  };
  return createApp(ctx);
}

const q = (s: string) => new URLSearchParams(s);

/** DNS answers for clean hosts: SURBL NXDOMAIN, Cloudflare security and plain both resolve. */
const CLEAN_DNS: Route[] = [
  [/multi\.surbl\.org/, () => dns(3)],
  [/security\.cloudflare-dns\.com/, () => dns(0, [{ type: 1, data: "93.184.215.14" }])],
  [/cloudflare-dns\.com\/dns-query/, () => dns(0, [{ type: 1, data: "93.184.215.14" }])],
];

test("a known malware SHA-256 is flagged by CIRCL and, through its MD5, by Team Cymru", async () => {
  const calls: string[] = [];
  const app = mkApp(
    [
      [/hashlookup\.circl\.lu\/lookup\/sha256/, () => json({ MD5: EICARMD5.toUpperCase(), "SHA-1": "3395856CE81F2B7382DEE72602F798B642F14140", FileName: "eicar.com", KnownMalicious: "malshare.com" })],
      [/hash\.cymru\.com/, () => dns(0, [{ type: 16, data: '"1797450293 100"' }])],
    ],
    calls,
  );
  const r = await app("/malware", q(`indicator=${EICAR256}`));
  assert.equal(r.status, 200);
  assert.equal(r.body.malicious, true);
  assert.equal(r.body.detections, 2);
  assert.equal(r.body.av_detection_pct, 100);
  assert.ok(calls.some((c) => c.includes(`${EICARMD5}.hash.cymru.com`)), "Cymru is asked with the MD5");
});

test("an unknown SHA-256 is not flagged, with low confidence, and Cymru is not asked without an MD5", async () => {
  const calls: string[] = [];
  const app = mkApp([[/hashlookup\.circl\.lu/, () => json({ message: "Non existing SHA-256" }, 404)]], calls);
  const r = await app("/malware", q("indicator=" + "ab".repeat(32)));
  assert.equal(r.status, 200);
  assert.equal(r.body.malicious, false);
  assert.equal(r.body.verdict, "not_found");
  assert.ok((r.body.confidence as number) < 0.6);
  assert.ok(!calls.some((c) => c.includes("cymru")));
});

test("an MD5 still gets an answer from Cymru when CIRCL is down; both down is refused", async () => {
  const one = mkApp([
    [/hashlookup\.circl\.lu/, () => json({}, 503)],
    [/hash\.cymru\.com/, () => dns(3)],
  ]);
  const r = await one("/malware", q(`hash=${EICARMD5}`));
  assert.equal(r.status, 200);
  assert.equal(r.body.malicious, false);
  assert.equal(r.body.sources_count, 1);
  const none = mkApp([
    [/hashlookup\.circl\.lu/, () => json({}, 503)],
    [/hash\.cymru\.com/, () => json({}, 500)],
    [/cloudflare-dns/, () => json({}, 500)],
  ]);
  assert.equal((await none("/malware", q(`hash=${EICARMD5}`))).status, 502);
});

test("a domain given to the hash check is refused", async () => {
  const r = await mkApp([])("/malware", q("indicator=example.com"));
  assert.equal(r.status, 400);
  assert.equal(r.body.error, "not_a_file_hash");
});

test("url-safe counts every source that lists the host and calls two or more Malicious", async () => {
  const app = mkApp([
    [/multi\.surbl\.org/, () => dns(0, [{ type: 1, data: "127.0.0.8" }])],
    [/security\.cloudflare-dns\.com/, () => dns(0, [{ type: 1, data: "0.0.0.0" }])],
    [/cloudflare-dns\.com\/dns-query/, () => dns(0, [{ type: 1, data: "1.2.3.4" }])],
  ]);
  const r = await app("/url-safe", q("url=https://www.bad-domain.test/login"));
  assert.equal(r.status, 200);
  assert.equal(r.body.detections, 3, String(r.body.flagged_by));
  assert.equal(r.body.verdict, "Malicious");
  assert.match(String(r.body.flagged_by), /Phishing\.Database/);
  assert.match(String(r.body.flagged_by), /phishing list/);
});

test("url-safe: a clean host is Safe; SURBL's 127.0.0.1 'blocked query' reply is not a listing", async () => {
  const app = mkApp([
    [/multi\.surbl\.org/, () => dns(0, [{ type: 1, data: "127.0.0.1" }])],
    ...CLEAN_DNS.slice(1),
  ]);
  const r = await app("/url-safe", q("url=example.org"));
  assert.equal(r.status, 200);
  assert.equal(r.body.detections, 0);
  assert.equal(r.body.verdict, "Safe");
  assert.doesNotMatch(String(r.body.sources_checked), /SURBL/);
});

test("on a shared host only the exact phishing URL is flagged, not every page", async () => {
  const app = mkApp(CLEAN_DNS);
  const exact = await app("/url-safe", q("url=https://docs.google.com/forms/d/BADFORM/viewform"));
  const other = await app("/url-safe", q("url=https://docs.google.com/document/d/fine"));
  assert.equal(exact.body.detections, 1);
  assert.equal(other.body.detections, 0);
});

test("url-scan never connects to a private address", async () => {
  const calls: string[] = [];
  const app = mkApp(CLEAN_DNS, calls);
  const r = await app("/url-scan", q("url=http://169.254.169.254/latest/meta-data"));
  assert.equal(r.status, 200);
  assert.equal(r.body.safe, false);
  assert.equal(r.body.fetch_error, "private_address");
  assert.ok(!calls.some((c) => c.includes("169.254.169.254")));
  assert.equal((await app("/url-scan", q("url=http://localhost:8080/"))).status, 400);
});

test("email-security: NOERROR with no records is a successful lookup; NXDOMAIN is not", async () => {
  const empty = mkApp([[/dns\.google|cloudflare-dns/, () => dns(0)]]);
  const r = await empty("/email-security", q("domain=example.net&record_type=MX"));
  assert.equal(r.body.lookup_ok, true);
  assert.equal(r.body.record_count, 0);
  const nx = mkApp([[/dns\.google|cloudflare-dns/, () => dns(3)]]);
  const n = await nx("/email-security", q("domain=nope.example&record_type=MX"));
  assert.equal(n.body.lookup_ok, false);
  assert.equal(n.body.dns_status, "NXDOMAIN");
});

test("email-security: a SERVFAIL on one resolver yields to the other; a real disagreement is refused", async () => {
  const flaky = mkApp([
    [/dns\.google/, () => dns(2)],
    [/cloudflare-dns/, () => dns(0, [{ type: 15, data: "10 mx.example.com." }])],
  ]);
  const r = await flaky("/email-security", q("domain=example.com&record_type=MX"));
  assert.equal(r.body.lookup_ok, true);
  assert.equal(r.body.resolvers_agree, false);
  const split = mkApp([
    [/dns\.google/, () => dns(3)],
    [/cloudflare-dns/, () => dns(0)],
  ]);
  assert.equal((await split("/email-security", q("domain=example.com&record_type=A"))).status, 502);
});

test("email-security: DMARC is the TXT record at _dmarc.<domain>; an unknown type is refused", async () => {
  const calls: string[] = [];
  const app = mkApp([[/dns\.google|cloudflare-dns/, (u) => (u.includes("_dmarc") ? dns(0, [{ type: 16, data: '"v=DMARC1; p=reject"' }]) : dns(0))]], calls);
  const r = await app("/email-security", q("domain=user@Example.com&record_type=dmarc"));
  assert.equal(r.body.query_name, "_dmarc.example.com");
  assert.equal(r.body.dmarc_policy, "reject");
  assert.equal(r.body.records, "v=DMARC1; p=reject");
  assert.equal((await app("/email-security", q("domain=example.com&record_type=BOGUS"))).status, 400);
});

test("ip-geolocation reads ip-api.com first and falls back when it is down", async () => {
  const ipinfo: Route = [/ipinfo\.io/, () => json({ country: "GB", city: "London", region: "England", loc: "51.5085,-0.1257", org: "AS20712 Andrews & Arnold Ltd" })];
  const ipwho: Route = [/ipwho\.is/, () => json({ success: true, country: "United Kingdom", country_code: "GB", city: "London", region: "England", latitude: 51.5, longitude: -0.12 })];
  const both = mkApp([[/ip-api\.com/, () => json({ status: "success", country: "United Kingdom", countryCode: "GB", regionName: "England", city: "London", lat: 51.5074, lon: -0.1278, isp: "AAISP", as: "AS20712" })], ipinfo, ipwho]);
  const r = await both("/ip-geolocation", q("ip=81.2.69.142"));
  assert.equal(r.body.latitude, 51.5074);
  assert.equal(r.body.source, "ip-api.com");
  assert.equal(r.body.sources_agree_city, 3);
  const down = mkApp([[/ip-api\.com/, () => json({}, 429)], ipinfo, ipwho]);
  const d = await down("/ip-geolocation", q("ip=81.2.69.142"));
  assert.equal(d.body.source, "ipinfo.io");
  assert.equal(d.body.latitude, 51.5085);
});

test("ip-geolocation refuses private and malformed addresses", async () => {
  const app = mkApp([]);
  assert.equal((await app("/ip-geolocation", q("ip=10.1.2.3"))).body.error, "not_a_public_ip");
  assert.equal((await app("/ip-geolocation", q("ip=fd00::1"))).body.error, "not_a_public_ip");
  assert.equal((await app("/ip-geolocation", q("ip=999.1.1.1"))).body.error, "invalid_ip");
});

test("every 200 reply carries answer, confidence and reason with nothing undefined", async () => {
  const app = mkApp([
    ...CLEAN_DNS,
    [/dns\.google/, () => dns(0, [{ type: 15, data: "10 mx.example.com." }])],
    [/hashlookup\.circl\.lu/, () => json({}, 404)],
    [/ip-api\.com/, () => json({ status: "success", country: "Ireland", countryCode: "IE", city: "Dublin", lat: 53.3, lon: -6.2, isp: "Meta" })],
    [/ipinfo\.io|ipwho\.is/, () => json({}, 500)],
  ]);
  for (const [path, qs] of [
    ["/malware", `indicator=${"cd".repeat(32)}`],
    ["/url-safe", "url=example.org"],
    ["/email-security", "domain=example.com&record_type=MX"],
    ["/ip-geolocation", "ip=31.13.64.35"],
  ] as const) {
    const r = await app(path, q(qs));
    assert.equal(r.status, 200, `${path} ${JSON.stringify(r.body)}`);
    const { answer, confidence, reason } = r.body as { answer: string; confidence: number; reason: string };
    assert.ok(answer && !/undefined|NaN/.test(answer), `${path} answer: ${answer}`);
    assert.ok(reason && !/undefined|NaN/.test(reason), `${path} reason: ${reason}`);
    assert.ok(confidence > 0 && confidence <= 1);
  }
});
