import { isIP } from "node:net";
import { HttpError, iso, TtlCache, type Ctx } from "./core.ts";
import { doh, RCODE, type DohAnswer } from "./doh.ts";

export const DNS_TYPES: Record<string, number> = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33, NAPTR: 35, DS: 43, SSHFP: 44, DNSKEY: 48, TLSA: 52, SVCB: 64, HTTPS: 65, CAA: 257 };

/** Records people ask for by purpose. They are published as TXT records, at a fixed name and with a fixed opening. */
const TXT_POLICIES: Record<string, { prefix: string; starts: string }> = {
  SPF: { prefix: "", starts: "v=spf1" },
  DMARC: { prefix: "_dmarc.", starts: "v=dmarc1" },
  "MTA-STS": { prefix: "_mta-sts.", starts: "v=stsv1" },
  "TLS-RPT": { prefix: "_smtp._tls.", starts: "v=tlsrptv1" },
  BIMI: { prefix: "default._bimi.", starts: "v=bimi1" },
};

/** A name to look up. An IP address is turned into its reverse (in-addr.arpa / ip6.arpa) name for PTR. */
export function dnsName(raw: string, type: string): string {
  let n = raw.trim().toLowerCase().replace(/\.$/, "");
  if (!n) throw new HttpError(400, "missing_name");
  n = n.replace(/^[a-z]+:\/\//, "").replace(/[/?#].*$/, "");
  if (isIP(n)) {
    if (type !== "PTR") throw new HttpError(400, "ip_needs_ptr", { hint: "an IP address can only be looked up as PTR" });
    if (n.includes(":")) {
      const [head = "", tail] = n.split("::");
      const h = head ? head.split(":") : [];
      const t = tail ? tail.split(":") : [];
      const groups = tail === undefined ? h : [...h, ...Array(8 - h.length - t.length).fill("0"), ...t];
      if (groups.length !== 8) throw new HttpError(400, "invalid_name");
      return `${groups.map((g) => g.padStart(4, "0")).join("").split("").reverse().join(".")}.ip6.arpa`;
    }
    return `${n.split(".").reverse().join(".")}.in-addr.arpa`;
  }
  if (n.length > 253 || !/^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/.test(n) || n.split(".").some((l) => l.length > 63)) throw new HttpError(400, "invalid_name");
  return n;
}

const unq = (s: string) => s.replace(/^"|"$/g, "").replace(/"\s*"/g, "");

/** DNS_RECORD_LOOKUP_GENERAL: does a DNS lookup of this type for this name return at least one record. */
export function createDns(ctx: Ctx) {
  const cache = new TtlCache<Record<string, unknown>>(60_000, ctx.now);
  return async function lookup(rawName: string, rawType: string): Promise<Record<string, unknown>> {
    const asked = (rawType.trim() || "A").toUpperCase().replace(/\s+RECORDS?$/, "").replace(/^(MTA|TLS)[_\s]?(STS|RPT)$/, "$1-$2").replace(/^IPV4$/, "A").replace(/^IPV6$/, "AAAA");
    const policy = TXT_POLICIES[asked];
    const type = policy ? "TXT" : asked;
    if (!(type in DNS_TYPES)) throw new HttpError(400, "unsupported_record_type", { supported: Object.keys(DNS_TYPES).join(",") });
    const plain = dnsName(rawName, type);
    const name = policy && !plain.startsWith(policy.prefix) ? policy.prefix + plain : plain;
    const key = `${name}|${asked}`;
    const hit = cache.get(key);
    if (hit) return hit;
    const [g, c] = await Promise.allSettled([doh(ctx, "google", name, type), doh(ctx, "cloudflare", name, type)]);
    const views = [
      { resolver: "Google", r: g },
      { resolver: "Cloudflare", r: c },
    ].flatMap((x) => (x.r.status === "fulfilled" ? [{ resolver: x.resolver, a: x.r.value as DohAnswer }] : []));
    if (views.length === 0) throw new HttpError(502, "sources_unavailable");
    const want = DNS_TYPES[type];
    const recs = (a: DohAnswer) => (a.Answer ?? []).filter((x) => x.type === want && (!policy || unq(x.data).toLowerCase().startsWith(policy.starts)));
    // a resolver with records settles the question; otherwise prefer a definite NOERROR/NXDOMAIN over SERVFAIL and the like
    const withRecords = views.filter((v) => v.a.Status === 0 && recs(v.a).length > 0);
    const definite = views.filter((v) => v.a.Status === 0 || v.a.Status === 3);
    const chosen = withRecords[0] ?? definite[0] ?? views[0]!;
    const records = recs(chosen.a).map((x) => unq(x.data));
    const statuses = new Set(views.map((v) => `${v.a.Status}:${recs(v.a).length > 0}`));
    const body: Record<string, unknown> = {
      name,
      record_type: asked,
      has_record: records.length > 0,
      record_count: records.length,
      records: records.join(" | "),
      ttl: recs(chosen.a)[0]?.TTL ?? null,
      dns_status: RCODE[chosen.a.Status] ?? String(chosen.a.Status),
      resolvers: views.length,
      resolvers_agree: statuses.size === 1,
      resolver_names: views.map((v) => v.resolver).join(", "),
      checked_at: iso(ctx.now()),
    };
    cache.set(key, body);
    return body;
  };
}
