import assert from "node:assert/strict";
import http from "node:http";
import { test } from "node:test";
import { createApp } from "../src/app.ts";
import type { Ctx } from "../src/core.ts";
import { blockedAddress, checkTarget, guardedRequest, type Fetched } from "../src/guard.ts";
import type { Requester } from "../src/live.ts";

type Route = [RegExp, (url: string) => Response | Promise<Response>];
const json = (o: unknown, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json" } });
const text = (s: string) => new Response(s, { status: 200 });
const NOW = Date.parse("2026-12-31T12:00:00Z");
const q = (s: string) => new URLSearchParams(s);

const FEEDS: Route[] = [
  [/greensnow|feeds\.dshield|emerging-Block-IPs/, () => new Response("")],
  [/feodotracker/, () => text("5.5.5.50\n")],
  [/spamhaus\.org\/drop/, () => text('{"cidr":"6.6.6.0/24"}\n')],
  [/emergingthreats/, () => text("7.7.7.10\n")],
  [/cinsscore/, () => text("7.7.7.11\n")],
  [/check\.torproject\.org/, () => text("ExitAddress 7.7.7.99 2026-12-31 10:00:00\n")],
  [/firehol/, () => text("45.0.0.0/16\n")],
  [/blocklist\.de/, () => text("7.7.7.55\n")],
  [/stamparm\/ipsum/, () => text("185.220.101.4\t3\n")],
  [/onionoo\.torproject\.org.*search=7\.7\.7\.99/, () => json({ relays: [{ nickname: "TestExit", flags: ["Exit", "Running"], running: true, last_seen: "2026-12-31 11:00:00", exit_addresses: ["7.7.7.99"] }] })],
  [/onionoo\.torproject\.org/, () => json({ relays: [] })],
  [/known_exploited_vulnerabilities/, () => json({ vulnerabilities: [{ cveID: "CVE-2024-3094", dateAdded: "2024-04-01", knownRansomwareCampaignUse: "Unknown" }, { cveID: "CVE-2021-44228", dateAdded: "2021-12-10", knownRansomwareCampaignUse: "Known" }] })],
];
const nvdItem = (id: string, score: number | null, sev = "HIGH") => ({
  vulnerabilities: [{ cve: { id, vulnStatus: "Analyzed", published: "2024-01-01T00:00:00", descriptions: [{ lang: "en", value: `Description of ${id}` }],
    metrics: score === null ? {} : { cvssMetricV31: [{ type: "Secondary", cvssData: { version: "3.1", baseScore: 1, baseSeverity: "LOW" } }, { type: "Primary", cvssData: { version: "3.1", baseScore: score, baseSeverity: sev, vectorString: "CVSS:3.1/AV:N" } }] } } }],
});
function mkApp(routes: Route[], request?: Requester) {
  const all = [...routes, ...FEEDS];
  const ctx: Ctx = { now: () => NOW, timeoutMs: 1000, fetch: async (url) => { for (const [re, f] of all) if (re.test(url)) return f(url); throw new Error(`unrouted ${url}`); } };
  return createApp(ctx, undefined, { request });
}
const VULN: Route[] = [
  [/cveId=CVE-2024-3094/, () => json(nvdItem("CVE-2024-3094", 10, "CRITICAL"))],
  [/cveId=CVE-2021-44228/, () => json(nvdItem("CVE-2021-44228", 10, "CRITICAL"))],
  [/cveId=CVE-2023-0001/, () => json(nvdItem("CVE-2023-0001", 5.3, "MEDIUM"))],
  [/cveId=CVE-2023-0002/, () => json(nvdItem("CVE-2023-0002", 7.5))],
  [/cveId=CVE-2025-0003/, () => json(nvdItem("CVE-2025-0003", null))],
  [/cveId=CVE-2099-9999/, () => json({ vulnerabilities: [] })],
  [/api\.first\.org/, () => json({ data: [{ cve: "CVE-2024-3094", epss: "0.909", percentile: "0.998" }, { cve: "CVE-2021-44228", epss: "0.99999", percentile: "1" }, { cve: "CVE-2023-0001", epss: "0.002", percentile: "0.4" }, { cve: "CVE-2023-0002", epss: "0.2", percentile: "0.9" }] })],
];

// ---- address guard

test("guard: every private, loopback, link-local, reserved and IPv4-in-IPv6 form is blocked; public addresses are not", () => {
  for (const ip of ["127.0.0.1", "10.0.0.1", "172.16.5.5", "172.31.255.255", "192.168.1.1", "169.254.169.254", "168.63.129.16", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.18.0.1", "192.0.2.1", "::1", "::", "fd00::1", "fe80::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:a9fe:a9fe", "2001:db8::1", "[::1]", "not-an-ip"])
    assert.equal(blockedAddress(ip), true, ip);
  for (const ip of ["8.8.8.8", "1.1.1.1", "93.184.215.14", "172.32.0.1", "100.63.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"]) assert.equal(blockedAddress(ip), false, ip);
});

test("guard: only web schemes on ports 80 and 443, no credentials, no localhost-style names", () => {
  for (const u of ["ftp://example.com/", "https://example.com:8080/", "https://user:pw@example.com/", "http://localhost/", "http://a.localhost/", "http://router.local/", "http://127.0.0.1/", "http://[::1]/", "http://169.254.169.254/latest/meta-data", "http://2130706433/"])
    assert.throws(() => checkTarget(new URL(u)), (e: { status?: number }) => e.status === 400, u);
  assert.doesNotThrow(() => checkTarget(new URL("https://example.com:443/x")));
  assert.doesNotThrow(() => checkTarget(new URL("http://example.com/")));
});

test("guard: a real server on loopback is never contacted, by address, by name, or by a name that rebinds to it", async () => {
  let hits = 0;
  const srv = http.createServer((_q, r) => { hits++; r.end("secret"); });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const port = (srv.address() as { port: number }).port;
  try {
    await assert.rejects(guardedRequest(new URL(`http://127.0.0.1:${port}/`), { timeoutMs: 1000, maxBytes: 100 }));
    await assert.rejects(guardedRequest(new URL(`http://localhost:${port}/`), { timeoutMs: 1000, maxBytes: 100 }));
    // a public-looking name whose DNS answer at connect time is loopback, or mixes public with private
    await assert.rejects(guardedRequest(new URL("http://rebind.example.com/"), { timeoutMs: 1000, maxBytes: 100, lookup: async () => ["127.0.0.1"] }), (e: { code?: string }) => e.code === "EBLOCKED");
    await assert.rejects(guardedRequest(new URL("http://mixed.example.com/"), { timeoutMs: 1000, maxBytes: 100, lookup: async () => ["93.184.215.14", "127.0.0.1"] }), (e: { code?: string }) => e.code === "EBLOCKED");
    await assert.rejects(guardedRequest(new URL("http://meta.example.com/"), { timeoutMs: 1000, maxBytes: 100, lookup: async () => ["::ffff:169.254.169.254"] }), (e: { code?: string }) => e.code === "EBLOCKED");
    assert.equal(hits, 0, "the loopback server saw no connection");
  } finally {
    srv.close();
  }
});

// ---- uptime and API health

const fetched = (status: number, body = "", headers: Record<string, string> = {}, ms = 120): Fetched => ({
  status, headers, body, bodyBytes: body.length, truncated: false, address: "93.184.215.14",
  timings: { dns_ms: 10, connect_ms: 20, tls_ms: 30, ttfb_ms: ms - 10, total_ms: ms }, tls: { valid_to: "2027-03-01T00:00:00Z", issuer: "Let's Encrypt" },
});

test("uptime: an answer below 500 is up, with timing and certificate days; 5xx is down; a refusal (403) is up but refusing", async () => {
  const seen: string[] = [];
  const app = mkApp([], async (u) => (seen.push(u.href), u.hostname === "down.example.com" ? fetched(503) : u.hostname === "blocked.example.com" ? fetched(403) : fetched(200, "<html>", { server: "nginx" })));
  const up = await app("/uptime", q("url=example.com"));
  assert.equal(up.status, 200);
  assert.equal(up.body.is_up, true);
  assert.equal(up.body.http_status, 200);
  assert.equal(up.body.latency_ms, 120);
  assert.equal(up.body.cert_days_left, 59);
  assert.equal(up.body.history, "none held");
  assert.match(String(up.body.answer), /One probe from this server.*no uptime history/);
  assert.equal(seen[0], "https://example.com/", "a bare host is probed over https");
  const down = await app("/uptime", q("url=https://down.example.com/"));
  assert.equal(down.body.is_up, false);
  assert.equal(down.body.state, "server_error");
  assert.match(String(down.body.answer), /DOWN/);
  const ref = await app("/uptime", q("url=blocked.example.com"));
  assert.equal(ref.body.is_up, true);
  assert.equal(ref.body.state, "up_but_refusing");
});

test("uptime: unreachable hosts, timeouts and bad certificates are down with the reason; nothing is invented", async () => {
  const err = (code: string) => async () => { throw Object.assign(new Error(code), { code }); };
  assert.equal((await mkApp([], err("ENOTFOUND"))("/uptime", q("url=nope.example.com"))).body.state, "does_not_resolve");
  const t = (await mkApp([], err("ETIMEDOUT"))("/uptime", q("url=slow.example.com"))).body;
  assert.equal(t.is_up, false);
  assert.equal(t.error, "ETIMEDOUT");
  assert.equal(t.http_status, null);
  const c = (await mkApp([], err("CERT_HAS_EXPIRED"))("/uptime", q("url=expired.example.com"))).body;
  assert.equal(c.state, "tls_error");
  assert.equal(c.is_up, false);
});

test("uptime and api-health: private targets are refused before any request, including a redirect into the private range", async () => {
  let calls = 0;
  const app = mkApp([], async (u) => {
    calls++;
    if (u.hostname === "start.example.com") return fetched(302, "", { location: "http://169.254.169.254/latest/meta-data/" });
    if (u.hostname === "hop.example.com") return fetched(301, "", { location: "http://localhost/admin" });
    return fetched(200);
  });
  for (const path of ["/uptime", "/api-health"]) {
    for (const t of ["http://127.0.0.1/", "http://localhost:80/", "http://10.0.0.5/health", "http://[::1]/", "http://[::ffff:127.0.0.1]/", "http://192.168.1.1/", "http://169.254.169.254/", "ftp://example.com/", "https://example.com:8443/", "http://2130706433/"]) {
      const r = await app(path, q(`url=${encodeURIComponent(t)}`));
      assert.equal(r.status, 400, `${path} ${t}`);
    }
  }
  assert.equal(calls, 0, "no request was made for any of them");
  for (const path of ["/uptime", "/api-health"]) {
    const r = await app(path, q("url=https://start.example.com/"));
    assert.equal(r.status, 400, "a redirect to the metadata address is refused");
    assert.equal(r.body.error, "private_address");
    assert.equal((await app(path, q("url=https://hop.example.com/"))).body.error, "private_address");
  }
  assert.equal(calls, 4, "only the two public starting hops were requested; the private hop never was");
});

test("api-health: 2xx with valid JSON is healthy; invalid JSON, a failing status field, 4xx and 5xx are not", async () => {
  const pages: Record<string, Fetched> = {
    "ok.example.com": fetched(200, '{"status":"ok","version":"1"}', { "content-type": "application/json" }),
    "plain.example.com": fetched(200, "pong", { "content-type": "text/plain" }),
    "broken.example.com": fetched(200, '{"status": "ok",', { "content-type": "application/json" }),
    "down.example.com": fetched(200, '{"status":"degraded"}', { "content-type": "application/json" }),
    "missing.example.com": fetched(404, '{"error":"not found"}', { "content-type": "application/json" }),
    "boom.example.com": fetched(502, "bad gateway", { "content-type": "text/html" }),
    "arr.example.com": fetched(200, "[1,2,3]", { "content-type": "application/json" }),
  };
  const app = mkApp([], async (u) => pages[u.hostname]!);
  const get = async (h: string) => (await app("/api-health", q(`url=https://${h}/health`))).body;
  const ok = await get("ok.example.com");
  assert.equal(ok.healthy, true);
  assert.equal(ok.valid_json, true);
  assert.equal(ok.reported_status, "ok");
  assert.match(String(ok.answer), /healthy: HTTP 200, valid JSON/);
  assert.equal((await get("plain.example.com")).healthy, true);
  assert.equal((await get("plain.example.com")).valid_json, null);
  const broken = await get("broken.example.com");
  assert.equal(broken.healthy, false);
  assert.equal(broken.valid_json, false);
  assert.match(String(broken.problems), /not valid JSON/);
  const deg = await get("down.example.com");
  assert.equal(deg.healthy, false);
  assert.match(String(deg.problems), /degraded/);
  assert.equal((await get("missing.example.com")).healthy, false);
  assert.equal((await get("missing.example.com")).is_up, true);
  const boom = await get("boom.example.com");
  assert.equal(boom.healthy, false);
  assert.equal(boom.is_up, false);
  assert.equal((await get("arr.example.com")).healthy, true);
  const nothing = await app("/api-health", q(""));
  assert.equal(nothing.status, 200);
  assert.equal(nothing.body.health_verdict, null);
  assert.match(String(nothing.body.answer), /No API address/);
});

// ---- vulnerability triage

test("vuln-triage: one CVE gives the NVD primary CVSS v3.1 score (not the secondary), EPSS and KEV", async () => {
  const app = mkApp(VULN);
  const r = await app("/vuln-triage", q("cve_id=cve-2024-3094"));
  assert.equal(r.status, 200);
  assert.equal(r.body.cve_id, "CVE-2024-3094");
  assert.equal(r.body.cvss_base_score, 10);
  assert.equal(r.body.cvss_version, "3.1");
  assert.equal(r.body.epss_probability, 0.909);
  assert.equal(r.body.in_cisa_kev, true);
  assert.equal(r.body.kev_date_added, "2024-04-01");
  assert.equal(r.body.priority, "P1");
  assert.match(String(r.body.answer), /CVSS 3\.1 base score 10 \(CRITICAL\).*90\.9%.*in the CISA Known Exploited/);
  const mid = await app("/vuln-triage", q("cve_id=CVE-2023-0001"));
  assert.equal(mid.body.cvss_base_score, 5.3, "the primary score 5.3, not the secondary 1");
  assert.equal(mid.body.priority, "P3");
  assert.equal(mid.body.in_cisa_kev, false);
});

test("vuln-triage: a list is ranked KEV first, then EPSS and CVSS, and exposure moves the order and priority", async () => {
  const app = mkApp(VULN);
  const r = await app("/vuln-triage", q("cve_ids=CVE-2023-0001, CVE-2023-0002 CVE-2021-44228,CVE-2024-3094"));
  assert.equal(r.body.count, 4);
  assert.match(String(r.body.ranking), /^#1 CVE-2021-44228 .*> #2 CVE-2024-3094 .*> #3 CVE-2023-0002 .*> #4 CVE-2023-0001/, "ransomware-linked KEV, then KEV, then CVSS 7.5, then 5.3");
  assert.equal(r.body.cve_id, "CVE-2021-44228");
  const a = await app("/vuln-triage", q("cve_ids=CVE-2023-0001,CVE-2023-0002&exposure=internal%20only"));
  assert.equal(a.body.exposure, "internal");
  assert.equal((await app("/vuln-triage", q("cve_ids=CVE-2023-0001&exposure=internet-facing"))).body.exposure, "internet-facing");
  assert.equal((await app("/vuln-triage", q("cve_id=CVE-2023-0002"))).body.priority, "P2");
});

test("vuln-triage: an unscored CVE has a null score and is named, an unknown CVE is a 404, and bad input is refused", async () => {
  const app = mkApp(VULN);
  const u = await app("/vuln-triage", q("cve_id=CVE-2025-0003"));
  assert.equal(u.status, 200);
  assert.equal(u.body.cvss_base_score, null);
  assert.equal(u.body.unscored, "CVE-2025-0003");
  assert.match(String(u.body.answer), /no CVSS v3 score/);
  assert.equal((await app("/vuln-triage", q("cve_id=CVE-2099-9999"))).status, 404);
  assert.equal((await app("/vuln-triage", q("cve_id=not-a-cve"))).body.error, "invalid_cve_id");
  assert.equal((await app("/vuln-triage", q(""))).body.error, "missing_cve_id");
  assert.equal((await app("/vuln-triage", q("cve_ids=" + Array.from({ length: 11 }, (_, i) => `CVE-2023-${1000 + i}`).join(",")))).body.error, "too_many_cves");
  const noEpss = mkApp([...VULN.filter((r) => !/first/.test(String(r[0]))), [/api\.first\.org/, () => json({}, 503)]]);
  const n = await noEpss("/vuln-triage", q("cve_id=CVE-2024-3094"));
  assert.equal(n.body.epss_probability, null);
  assert.equal(n.body.epss_available, false);
  assert.ok((n.body.confidence as number) < 0.7);
});

// ---- IP reputation

test("threat-ip: a listed IP is malicious with its sources and a listing-count score; a clean one is 'no listing found', not safe", async () => {
  const app = mkApp([]);
  const bad = await app("/threat-ip", q("ip=5.5.5.50"));
  assert.equal(bad.status, 200);
  assert.equal(bad.body.malicious, true);
  assert.equal(bad.body.reputation, "listed");
  assert.equal(bad.body.risk_score, 25);
  assert.match(String(bad.body.flagged_by), /Feodo Tracker/);
  const tor = await app("/threat-ip", q("ip=7.7.7.99"));
  assert.match(String(tor.body.flagged_by), /Tor exit/);
  const clean = await app("/threat-ip", q("ip=8.8.8.8"));
  assert.equal(clean.body.malicious, false);
  assert.equal(clean.body.reputation, "no_listing_found");
  assert.equal(clean.body.risk_score, 0);
  assert.match(String(clean.body.answer), /No listing found.*not proof of safety/);
  assert.equal(clean.body.sources_count, 9);
  assert.match(String(clean.body.answer), /Google Public DNS, operated by Google/);
  assert.match(String(clean.body.answer), /not a Tor relay/);
  assert.match(String(clean.body.feed_freshness), /\d+ lists fetched live, the oldest copy \d+ min old/);
});

test("threat-ip: private and IPv6 addresses get an honest 200; garbage is a 400; no feeds is a 502", async () => {
  const app = mkApp([]);
  const priv = await app("/threat-ip", q("ip=10.1.2.3"));
  assert.equal(priv.status, 200);
  assert.equal(priv.body.reputation, "not_public");
  assert.equal(priv.body.risk_score, null);
  const v6 = await app("/threat-ip", q("ip=2606:4700:4700::1111"));
  assert.equal(v6.body.reputation, "not_checked");
  assert.match(String(v6.body.answer), /not proof it is safe/);
  const bad = await app("/threat-ip", q("ip=999.1.1.1"));
  assert.equal(bad.status, 200);
  assert.equal(bad.body.reputation, null);
  assert.match(String(bad.body.answer), /not a valid IP/);
  const none = await app("/threat-ip", q(""));
  assert.equal(none.status, 200);
  assert.equal(none.body.reputation, null);
  assert.match(String(none.body.answer), /No IP address was found/);
  const sentence = await app("/threat-ip", q("ip=" + encodeURIComponent("Is 10.1.2.3 a risky address?")));
  assert.equal(sentence.body.reputation, "not_public");
  const down = createApp({ now: () => NOW, timeoutMs: 1000, fetch: async () => { throw new Error("offline"); } });
  assert.equal((await down("/threat-ip", q("ip=5.5.5.50"))).status, 502);
});

test("every new 200 reply carries answer, confidence and reason with nothing undefined", async () => {
  const app = mkApp(VULN, async () => fetched(200, '{"ok":true}', { "content-type": "application/json" }));
  for (const [p, s] of [["/threat-ip", "ip=8.8.8.8"], ["/vuln-triage", "cve_id=CVE-2023-0002"], ["/uptime", "url=example.com"], ["/api-health", "url=example.com/health"]] as const) {
    const r = await app(p, q(s));
    assert.equal(r.status, 200, p);
    assert.ok(typeof r.body.answer === "string" && r.body.answer.length > 20, p);
    assert.ok(typeof r.body.reason === "string" && r.body.reason.length > 20, p);
    assert.ok((r.body.confidence as number) > 0 && (r.body.confidence as number) <= 1, p);
    assert.ok(!/undefined|NaN/.test(JSON.stringify(r.body)), p);
  }
});

test("vuln-triage: a missing source never lowers a priority or an order", async () => {
  const down = (re: RegExp): Route => [re, () => new Response("", { status: 500 })];
  const noKev = mkApp([down(/known_exploited/), ...VULN]);
  assert.equal((await noKev("/vuln-triage", q("cve_id=CVE-2023-0002"))).status, 503, "P2 could be P1 if it is in KEV");
  const sure = await noKev("/vuln-triage", q("cve_id=CVE-2021-44228"));
  assert.equal(sure.body.priority, "P1", "EPSS alone already makes it P1");
  assert.equal(sure.body.in_cisa_kev, null);
  const list = await noKev("/vuln-triage", q("cve_ids=CVE-2021-44228,CVE-2023-0002"));
  assert.equal(list.status, 503);
  assert.equal(list.body.missing, "CISA KEV");
  assert.equal((await mkApp([down(/api\.first\.org/), ...VULN])("/vuln-triage", q("cve_id=CVE-2023-0002"))).status, 503);
  const noScore = await mkApp([down(/cveId=CVE-2023-0002/), ...VULN])("/vuln-triage", q("cve_ids=CVE-2024-3094,CVE-2023-0002"));
  assert.match(String(noScore.body.ranking), /CVE-2023-0002 unrated/);
});

test("threat-ip: a Tor feed that did not load is covered by the relay directory; if both fail the answer names what was not checked", async () => {
  const r = await mkApp([[/check\.torproject\.org/, () => new Response("", { status: 500 })]])("/threat-ip", q("ip=8.8.8.8"));
  assert.equal(r.body.sources_count, 8);
  assert.match(String(r.body.answer), /not a Tor relay/);
  const both = await mkApp([[/check\.torproject\.org/, () => new Response("", { status: 500 })], [/onionoo/, () => new Response("", { status: 500 })]])("/threat-ip", q("ip=9.9.9.9"));
  assert.match(String(both.body.answer), /Not checked because they did not load: .*Tor exit list/);
  assert.equal(both.body.confidence, 0.5);
  assert.match(String(both.body.answer), /not proof of safety/);
});

test("threat-ip: a Tor exit is named from the relay directory even when the bulk list is missing", async () => {
  const r = await mkApp([[/check\.torproject\.org/, () => new Response("", { status: 500 })]])("/threat-ip", q("ip=7.7.7.99"));
  assert.equal(r.body.malicious, true);
  assert.match(String(r.body.flagged_by), /Onionoo/);
  assert.match(String(r.body.answer), /running Tor exit relay named TestExit/);
  const both = await mkApp([])("/threat-ip", q("ip=7.7.7.99"));
  assert.equal(both.body.detections, 1);
});

test("threat-ip: private, loopback and test addresses are explained by kind, never as safe", async () => {
  const app = mkApp([]);
  for (const [ip, cls] of [["192.168.1.1", "private"], ["127.0.0.2", "loopback"], ["127.0.0.1", "loopback"], ["169.254.1.1", "link-local"], ["100.64.1.1", "shared (carrier-grade NAT)"], ["192.0.2.5", "documentation"], ["224.0.0.5", "multicast"], ["::1", "loopback"], ["fe80::1", "link-local"]] as const) {
    const r = await app("/threat-ip", q("ip=" + ip));
    assert.equal(r.body.address_class, cls, ip);
    assert.equal(r.body.sources_count, 0);
    assert.match(String(r.body.answer), /neither a safe nor a malicious verdict/);
  }
  assert.match(String((await app("/threat-ip", q("ip=127.0.0.2"))).body.answer), /conventional test address for DNS blocklists/);
});

test("threat-ip: well-known resolvers are named with their operator and still carry the lists checked and not-proof wording", async () => {
  const app = mkApp([]);
  for (const [ip, who] of [["8.8.8.8", "Google"], ["9.9.9.9", "Quad9"], ["1.1.1.1", "Cloudflare"], ["208.67.222.222", "Cisco OpenDNS"]] as const) {
    const r = await app("/threat-ip", q("ip=" + ip));
    assert.equal(r.body.operator && String(r.body.operator).includes(who), true, ip);
    assert.match(String(r.body.answer), /Feodo Tracker/);
    assert.match(String(r.body.answer), /not proof of safety/);
  }
});

// ---- API health: causes, proven or inferred

const codeErr = (code: string) => Object.assign(new Error(code), { code });
test("api-health: each outcome gets a verdict and a cause marked proven or inferred", async () => {
  const dnsRoute: Route = [/dns\.google\/resolve/, () => json({ Status: 3 })];
  const app = mkApp([dnsRoute], async (u) => {
    const h = u.hostname;
    if (h === "ok.example.com") return fetched(200, '{"status":"ok"}', { "content-type": "application/json" });
    if (h === "slow.example.com") return fetched(200, '{"ok":true}', { "content-type": "application/json" }, 3100);
    if (h === "key.example.com") return fetched(401, '{"error":"missing key"}', { "content-type": "application/json", "www-authenticate": "Bearer" });
    if (h === "forbidden.example.com") return fetched(403, "", {});
    if (h === "limit.example.com") return fetched(429, "", {});
    if (h === "gone.example.com") return fetched(404, "", {});
    if (h === "bad.example.com") return fetched(400, "", {});
    if (h === "err.example.com") return fetched(500, "oops", {});
    if (h === "gw.example.com") return fetched(503, "", {});
    if (h === "nxdomain.example.com") throw codeErr("ENOTFOUND");
    if (h === "refused.example.com") throw codeErr("ECONNREFUSED");
    if (h === "hang.example.com") throw codeErr("ETIMEDOUT");
    if (h === "expired.example.com") throw codeErr("CERT_HAS_EXPIRED");
    if (h === "self.example.com") throw codeErr("DEPTH_ZERO_SELF_SIGNED_CERT");
    if (h === "html.example.com") return fetched(200, "<html></html>", { "content-type": "text/html" });
    return fetched(200);
  });
  const get = async (h: string) => (await app("/api-health", q(`url=https://${h}/v1/health`))).body as Record<string, any>;
  const want: [string, string, string, string][] = [
    ["ok.example.com", "healthy", "proven", "is healthy"],
    ["slow.example.com", "degraded", "inferred", "up but degraded"],
    ["key.example.com", "reachable_unauthorised", "proven", "reachable \\(not down\\)"],
    ["forbidden.example.com", "reachable_unauthorised", "proven", "not down"],
    ["limit.example.com", "reachable_rate_limited", "proven", "not down"],
    ["gone.example.com", "unhealthy", "proven", "nothing is served at this path"],
    ["bad.example.com", "unhealthy", "proven", "rejected the request with HTTP 400"],
    ["err.example.com", "unhealthy", "proven", "HTTP 500"],
    ["gw.example.com", "unhealthy", "proven", "proxy or load balancer .*\\(inferred\\)"],
    ["nxdomain.example.com", "unreachable", "proven", "does not exist: Google Public DNS also answers NXDOMAIN"],
    ["refused.example.com", "unreachable", "proven", "nothing is listening"],
    ["hang.example.com", "unreachable", "inferred", "cannot tell which"],
    ["expired.example.com", "unhealthy", "proven", "certificate has expired.*not the same as the server being down"],
    ["self.example.com", "unhealthy", "proven", "self-signed"],
    ["html.example.com", "healthy", "proven", "not a JSON response"],
  ];
  for (const [h, verdict, basis, re] of want) {
    const b = await get(h);
    assert.equal(b.health_verdict, verdict, h);
    assert.equal(b.cause_basis, basis, h);
    assert.match(String(b.answer), new RegExp(re), h);
    assert.match(String(b.answer), /Cause: .*\((proven|inferred)\)/, h);
  }
  assert.equal((await get("key.example.com")).is_up, true);
  assert.equal((await get("key.example.com")).reachable, true);
  assert.equal((await get("slow.example.com")).slow, true);
  assert.equal((await get("expired.example.com")).healthy, false);
});

test("api-health: an unknown host without a second DNS opinion is inferred, not proven", async () => {
  const app = mkApp([], async () => { throw codeErr("ENOTFOUND"); });
  const b = (await app("/api-health", q("url=https://nope.example.com/"))).body as Record<string, any>;
  assert.equal(b.cause_basis, "inferred");
  assert.match(String(b.answer), /temporary DNS failure/);
});

test("api-health: the URL is found in a sentence and under other parameter names; refusals say why", async () => {
  const app = mkApp([], async (u) => (u.hostname === "api.example.com" ? fetched(200, '{"ok":true}', { "content-type": "application/json" }) : fetched(404)));
  for (const qs of ["url=https%3A%2F%2Fapi.example.com%2Fhealth", "endpoint=api.example.com%2Fhealth", "question=Is%20the%20API%20at%20https%3A%2F%2Fapi.example.com%2Fv1%2Fstatus%20healthy%3F", "target=api.example.com", "question=Check%20api.example.com%20please."]) {
    const r = await app("/api-health", q(qs));
    assert.equal(r.status, 200, qs);
    assert.equal((r.body as any).health_verdict, "healthy", qs);
  }
  const port = await app("/api-health", q("url=https%3A%2F%2Fapi.example.com%3A8443%2Fhealth"));
  assert.equal(port.status, 400);
  assert.equal((port.body as any).error, "port_not_allowed");
  assert.match(String((port.body as any).hint), /80 and 443/);
});
