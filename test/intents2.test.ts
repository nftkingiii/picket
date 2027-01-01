import assert from "node:assert/strict";
import { test } from "node:test";
import { createApp } from "../src/app.ts";
import type { Ctx } from "../src/core.ts";
import type { CertProbe, Probe, Resolve } from "../src/ssl.ts";

type Route = [RegExp, (url: string) => Response | Promise<Response>];
const json = (o: unknown, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json" } });
const text = (s: string) => new Response(s, { status: 200 });
const dns = (Status: number, Answer?: { type: number; data: string; TTL?: number }[]) => json({ Status, Answer: Answer?.map((a) => ({ name: "x", TTL: 60, ...a })) });
const NOW = Date.parse("2026-12-17T12:00:00Z");

const FEEDS: Route[] = [
  [/greensnow|feeds\.dshield|emerging-Block-IPs/, () => new Response("")],
  [/openphish/, () => text("https://evil-login.example-phish.com/a\n")],
  [/phish\.co\.za/, () => text("bad-domain.test\n")],
  [/hole\.cert\.pl/, () => text("certpl-bad.test\n")],
  [/feodotracker/, () => text("# Feodo\n203.0.113.50\n")],
  [/spamhaus\.org\/drop/, () => text('{"cidr":"198.51.100.0/24","sblid":"SBL1","rir":"arin"}\n{"type":"metadata","timestamp":1}\n')],
  [/emergingthreats/, () => text("192.0.2.10\n")],
  [/cinsscore/, () => text("192.0.2.11\n")],
  [/stamparm\/ipsum/, () => text("# ipsum\n185.220.101.4\t3\n192.0.2.77\t2\n192.0.2.78\t5\n")],
];

function mkApp(routes: Route[], deps: { resolve?: Resolve; probe?: Probe } = {}, calls: string[] = []) {
  const all = [...routes, ...FEEDS];
  const ctx: Ctx = {
    now: () => NOW,
    timeoutMs: 1000,
    fetch: async (url) => {
      calls.push(url);
      for (const [re, f] of all) if (re.test(url)) return f(url);
      throw new Error(`unrouted ${url}`);
    },
  };
  return createApp(ctx, undefined, deps);
}
const q = (s: string) => new URLSearchParams(s);

// ---- DNS_RECORD_LOOKUP_GENERAL

test("dns: a name with A records has_record true, from both resolvers", async () => {
  const app = mkApp([[/dns\.google|cloudflare-dns\.com/, () => dns(0, [{ type: 1, data: "93.184.215.14", TTL: 245 }, { type: 1, data: "93.184.215.15", TTL: 245 }])]]);
  const r = await app("/dns", q("name=example.com&record_type=A"));
  assert.equal(r.status, 200);
  assert.equal(r.body.has_record, true);
  assert.equal(r.body.record_count, 2);
  assert.equal(r.body.resolvers, 2);
  assert.equal(r.body.resolvers_agree, true);
  assert.equal(r.body.ttl, 245);
  assert.match(String(r.body.answer), /^Yes/);
});

test("dns: NXDOMAIN, and NOERROR without a record of that type, are has_record false", async () => {
  const nx = mkApp([[/dns\.google|cloudflare-dns\.com/, () => dns(3)]]);
  const a = await nx("/dns", q("name=no-such-name.example.com&record_type=A"));
  assert.equal(a.body.has_record, false);
  assert.equal(a.body.dns_status, "NXDOMAIN");
  // a CNAME in the answer section does not count as an A record
  const cn = mkApp([[/dns\.google|cloudflare-dns\.com/, () => dns(0, [{ type: 5, data: "target.example.net." }])]]);
  const b = await cn("/dns", q("name=www.example.com&record_type=A"));
  assert.equal(b.body.has_record, false);
  assert.equal(b.body.dns_status, "NOERROR");
  const c = await cn("/dns", q("name=www.example.com&record_type=CNAME"));
  assert.equal(c.body.has_record, true);
});

test("dns: a resolver that returns records wins over one that fails or disagrees; both down is a 502", async () => {
  const mixed = mkApp([
    [/dns\.google/, () => dns(2)],
    [/cloudflare-dns\.com/, () => dns(0, [{ type: 15, data: "10 mx.example.com." }])],
  ]);
  const r = await mixed("/dns", q("name=example.com&record_type=MX"));
  assert.equal(r.body.has_record, true);
  assert.equal(r.body.resolvers_agree, false);
  assert.ok((r.body.confidence as number) < 0.9);
  const down = mkApp([[/dns\.google|cloudflare-dns\.com/, () => json({}, 503)]]);
  assert.equal((await down("/dns", q("name=example.com&record_type=A"))).status, 502);
});

test("dns: PTR for an IP asks the reverse name; bad type, bad name and an IP for A are refused", async () => {
  const calls: string[] = [];
  const app = mkApp([[/dns\.google|cloudflare-dns\.com/, () => dns(0, [{ type: 12, data: "dns.google." }])]], {}, calls);
  const r = await app("/dns", q("name=8.8.8.8&record_type=PTR"));
  assert.equal(r.body.has_record, true);
  assert.ok(calls.some((c) => c.includes("name=8.8.8.8.in-addr.arpa")), "reversed name");
  assert.equal(r.body.name, "8.8.8.8.in-addr.arpa");
  assert.equal((await app("/dns", q("name=example.com&record_type=NOTATYPE"))).body.error, "unsupported_record_type");
  assert.equal((await app("/dns", q("name=bad%20name&record_type=A"))).body.error, "invalid_name");
  assert.equal((await app("/dns", q("name=8.8.8.8&record_type=A"))).body.error, "ip_needs_ptr");
  assert.equal((await app("/dns", q("record_type=A"))).body.error, "missing_name");
});

// ---- SSL_VERIFICATION_CERT

const cert = (over: Partial<CertProbe> & { from?: string; to?: string; san?: string } = {}): CertProbe => {
  const raw = {
    subject: { CN: "example.com" }, issuer: { CN: "R11", O: "Let's Encrypt" }, subjectaltname: over.san ?? "DNS:example.com, DNS:www.example.com",
    valid_from: over.from ?? "Nov 1 00:00:00 2026 GMT", valid_to: over.to ?? "Feb 1 00:00:00 2027 GMT",
  } as unknown as CertProbe["raw"];
  return { authorized: over.authorized ?? true, authorizationError: over.authorizationError ?? null, protocol: "TLSv1.3", cert: raw as CertProbe["cert"], raw };
};
const publicResolve: Resolve = async () => ["93.184.215.14"];

test("ssl: a trusted, in-date certificate that matches the host is valid, with issuer and days left", async () => {
  let seen = "";
  const app = mkApp([], { resolve: publicResolve, probe: async (_h, addr) => ((seen = addr), cert()) });
  const r = await app("/ssl", q("host=https://www.example.com/path"));
  assert.equal(r.status, 200);
  assert.equal(r.body.host, "www.example.com");
  assert.equal(r.body.certificate_valid, true);
  assert.equal(r.body.verdict, "valid");
  assert.equal(r.body.hostname_match, true);
  assert.equal(r.body.issuer, "Let's Encrypt");
  assert.equal(r.body.days_left, 45);
  assert.equal(r.body.valid_to, "2027-02-01T00:00:00Z");
  assert.equal(seen, "93.184.215.14", "the handshake goes to the address that was checked");
});

test("ssl: expired, not yet valid, wrong host and untrusted chain are each invalid with their own verdict", async () => {
  const run = async (c: CertProbe, host = "example.com") => (await mkApp([], { resolve: publicResolve, probe: async () => c })("/ssl", q(`host=${host}`))).body;
  const expired = await run(cert({ from: "Jan 1 00:00:00 2026 GMT", to: "Mar 1 00:00:00 2026 GMT" }));
  assert.equal(expired.certificate_valid, false);
  assert.equal(expired.verdict, "expired");
  assert.ok((expired.days_left as number) < 0);
  assert.equal((await run(cert({ from: "Jan 1 00:00:00 2027 GMT", to: "Mar 1 00:00:00 2027 GMT" }))).verdict, "not_yet_valid");
  const wrong = await run(cert(), "other.example.org");
  assert.equal(wrong.verdict, "hostname_mismatch");
  assert.equal(wrong.hostname_match, false);
  const self = await run(cert({ authorized: false, authorizationError: "DEPTH_ZERO_SELF_SIGNED_CERT" }));
  assert.equal(self.certificate_valid, false);
  assert.equal(self.verdict, "untrusted_chain");
  assert.equal(self.chain_error, "DEPTH_ZERO_SELF_SIGNED_CERT");
});

test("ssl: private, loopback and link-local hosts are refused and never contacted", async () => {
  let probed = 0;
  const probe: Probe = async () => (probed++, cert());
  const priv = mkApp([], { resolve: async () => ["10.0.0.5"], probe });
  assert.equal((await priv("/ssl", q("host=internal.example.com"))).body.error, "private_address");
  assert.equal((await priv("/ssl", q("host=169.254.169.254"))).body.error, "private_address");
  assert.equal((await priv("/ssl", q("host=127.0.0.1"))).status, 400);
  // one private address among public ones is still a refusal
  const mixed = mkApp([], { resolve: async () => ["93.184.215.14", "192.168.1.1"], probe });
  assert.equal((await mixed("/ssl", q("host=rebind.example.com"))).status, 400);
  assert.equal(probed, 0);
});

test("ssl: an unresolvable or unreachable host is certificate_valid false; a malformed host is a 400", async () => {
  const none = mkApp([], { resolve: async () => { throw new Error("ENOTFOUND"); }, probe: async () => cert() });
  const a = await none("/ssl", q("host=nope.example.com"));
  assert.equal(a.status, 200);
  assert.equal(a.body.certificate_valid, false);
  assert.equal(a.body.error, "does_not_resolve");
  assert.match(String(a.body.answer), /^No/);
  const refused = mkApp([], { resolve: publicResolve, probe: async () => { throw Object.assign(new Error("x"), { code: "ECONNREFUSED" }); } });
  const b = await refused("/ssl", q("host=example.com"));
  assert.equal(b.body.certificate_valid, false);
  assert.equal(b.body.error, "ECONNREFUSED");
  assert.equal((await none("/ssl", q("host=not%20a%20host"))).body.error, "invalid_host");
  assert.equal((await none("/ssl", q(""))).body.error, "missing_host");
});

// ---- THREAT_INTELLIGENCE_INDICATOR

test("threat: an IP on the Feodo list and in a Spamhaus DROP netblock is malicious with both sources named", async () => {
  const app = mkApp([]);
  const feodo = await app("/threat", q("indicator=203.0.113.50"));
  assert.equal(feodo.status, 200);
  assert.equal(feodo.body.indicator_type, "ipv4");
  assert.equal(feodo.body.malicious, true);
  assert.equal(feodo.body.detections, 1);
  assert.match(String(feodo.body.flagged_by), /Feodo Tracker/);
  const drop = await app("/threat", q("indicator=198.51.100.99"));
  assert.equal(drop.body.malicious, true);
  assert.match(String(drop.body.flagged_by), /Spamhaus DROP/);
  assert.equal(drop.body.sources_count, 5);
});

test("threat: a clean IP is not malicious; IPsum only counts addresses on three or more blocklists", async () => {
  const app = mkApp([]);
  const clean = await app("/threat", q("indicator=8.8.8.8"));
  assert.equal(clean.body.malicious, false);
  assert.equal(clean.body.flagged_by, "none");
  assert.match(String(clean.body.answer), /^No/);
  assert.equal((await app("/threat", q("indicator=185.220.101.4"))).body.malicious, true);
  assert.equal((await app("/threat", q("indicator=192.0.2.77"))).body.malicious, false, "only 2 blocklists");
  assert.equal((await app("/threat", q("indicator=192.0.2.78"))).body.malicious, true, "5 blocklists");
});

test("threat: actor names and nonsense are refused; no feeds at all is a 502", async () => {
  const app = mkApp([]);
  const actor = await app("/threat", q("indicator=APT29"));
  assert.equal(actor.status, 200);
  assert.equal(actor.body.malicious, null); // never a clean verdict for something that was not checked
  assert.match(String(actor.body.answer), /^Not assessed/);
  assert.equal((await app("/threat", q(""))).body.error, "missing_indicator");
  const ctx: Ctx = { now: () => NOW, timeoutMs: 1000, fetch: async () => { throw new Error("offline"); } };
  assert.equal((await createApp(ctx)("/threat", q("indicator=203.0.113.50"))).body.error, "sources_unavailable");
});

test("threat: a domain goes through the URL reputation sources, a file hash through the malware sources", async () => {
  const CLEAN: Route[] = [
    [/multi\.surbl\.org/, () => dns(3)],
    [/security\.cloudflare-dns\.com/, () => dns(0, [{ type: 1, data: "93.184.215.14" }])],
    [/cloudflare-dns\.com\/dns-query/, () => dns(0, [{ type: 1, data: "93.184.215.14" }])],
  ];
  const app = mkApp([
    [/security\.cloudflare-dns\.com.*bad-domain\.test/, () => dns(0, [{ type: 1, data: "0.0.0.0" }])],
    ...CLEAN,
    [/hashlookup\.circl\.lu/, () => json({ KnownMalicious: "malshare.com", FileName: "eicar.com" })],
    [/hash\.cymru\.com/, () => dns(3)],
  ]);
  const bad = await app("/threat", q("indicator=bad-domain.test"));
  assert.equal(bad.body.indicator_type, "domain");
  assert.equal(bad.body.malicious, true);
  assert.ok((bad.body.detections as number) >= 2, "Phishing.Database and Cloudflare");
  const good = await app("/threat", q("indicator=www.example.org"));
  assert.equal(good.body.malicious, false);
  const url = await app("/threat", q("indicator=https://evil-login.example-phish.com/a"));
  assert.equal(url.body.indicator_type, "url");
  assert.equal(url.body.malicious, true);
  const h = await app("/threat", q("indicator=" + "ab".repeat(32)));
  assert.equal(h.body.indicator_type, "file_hash");
  assert.equal(h.body.malicious, true);
});

test("every new 200 reply carries answer, confidence and reason with nothing undefined", async () => {
  const app = mkApp([[/dns\.google|cloudflare-dns\.com/, () => dns(0, [{ type: 1, data: "1.2.3.4" }])]], { resolve: publicResolve, probe: async () => cert() });
  for (const [p, s] of [["/dns", "name=example.com&record_type=A"], ["/ssl", "host=example.com"], ["/threat", "indicator=8.8.8.8"]] as const) {
    const r = await app(p, q(s));
    assert.equal(r.status, 200, p);
    assert.ok(typeof r.body.answer === "string" && r.body.answer.length > 10, p);
    assert.ok(typeof r.body.reason === "string" && r.body.reason.length > 10, p);
    assert.ok((r.body.confidence as number) > 0 && (r.body.confidence as number) <= 1, p);
    assert.ok(!JSON.stringify(r.body).includes("undefined"), p);
  }
});

test("dns: SPF and DMARC are read from the TXT records they are published as, and only the matching record counts", async () => {
  const calls: string[] = [];
  const app = mkApp([[/dns\.google|cloudflare-dns\.com/, () => dns(0, [{ type: 16, data: '"v=spf1 -all"' }, { type: 16, data: '"site-verification=abc"' }])]], {}, calls);
  const spf = await app("/dns", q("name=example.com&record_type=SPF"));
  assert.equal(spf.status, 200);
  assert.equal(spf.body.has_record, true);
  assert.equal(spf.body.record_count, 1);
  assert.equal(spf.body.records, "v=spf1 -all");
  const dmarc = await app("/dns", q("name=example.com&record_type=dmarc"));
  assert.equal(dmarc.body.name, "_dmarc.example.com");
  assert.equal(dmarc.body.has_record, false);
  assert.ok(calls.some((c) => c.includes("name=_dmarc.example.com")));
});
