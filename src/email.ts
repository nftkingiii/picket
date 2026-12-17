import { HttpError, iso, TtlCache, type Ctx } from "./core.ts";
import { doh, RCODE, type DohAnswer } from "./doh.ts";

const TYPES = new Set(["A", "AAAA", "MX", "TXT", "CNAME", "NS", "SOA", "CAA", "SRV", "PTR", "DS", "DNSKEY", "TLSA", "HTTPS", "SVCB"]);

export function normDomain(raw: string): string {
  let d = raw.trim().toLowerCase().replace(/\.$/, "");
  if (d.includes("@")) d = d.slice(d.lastIndexOf("@") + 1);
  d = d.replace(/^[a-z]+:\/\//, "").replace(/[/?#].*$/, "");
  if (!/^[a-z0-9_-]+(\.[a-z0-9_-]+)*\.[a-z0-9-]{2,}$/.test(d) || d.length > 253) throw new HttpError(400, "invalid_domain");
  return d;
}

/** SPF and DMARC are TXT records; DMARC lives at _dmarc.<domain>. */
function plan(domain: string, rawType: string): { name: string; type: string; asked: string } {
  const asked = (rawType.trim() || "MX").toUpperCase();
  if (asked === "SPF") return { name: domain, type: "TXT", asked };
  if (asked === "DMARC") return { name: domain.startsWith("_dmarc.") ? domain : `_dmarc.${domain}`, type: "TXT", asked };
  if (asked === "DKIM") {
    if (!domain.includes("._domainkey.")) throw new HttpError(400, "dkim_needs_selector", { hint: "give selector._domainkey.example.com" });
    return { name: domain, type: "TXT", asked };
  }
  if (!TYPES.has(asked)) throw new HttpError(400, "unsupported_record_type", { supported: [...TYPES, "SPF", "DMARC", "DKIM"].join(",") });
  return { name: domain, type: asked, asked };
}

const typeNum: Record<string, number> = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33, DS: 43, DNSKEY: 48, TLSA: 52, SVCB: 64, HTTPS: 65, CAA: 257 };
const unq = (s: string) => s.replace(/^"|"$/g, "").replace(/"\s*"/g, "");

export function createEmail(ctx: Ctx) {
  const cache = new TtlCache<Record<string, unknown>>(60_000, ctx.now);
  return async function lookup(rawDomain: string, rawType: string): Promise<Record<string, unknown>> {
    const domain = normDomain(rawDomain);
    const p = plan(domain, rawType);
    const key = `${p.name}|${p.type}|${p.asked}`;
    const hit = cache.get(key);
    if (hit) return hit;
    const base = domain.replace(/^_dmarc\./, "");
    const [g, c, mx, txt, dmarc] = await Promise.allSettled([
      doh(ctx, "google", p.name, p.type),
      doh(ctx, "cloudflare", p.name, p.type),
      doh(ctx, "google", base, "MX"),
      doh(ctx, "google", base, "TXT"),
      doh(ctx, "google", `_dmarc.${base}`, "TXT"),
    ]);
    const views = [g, c].filter((x): x is PromiseFulfilledResult<DohAnswer> => x.status === "fulfilled").map((x) => x.value);
    if (views.length === 0) throw new HttpError(502, "sources_unavailable");
    const statuses = [...new Set(views.map((v) => v.Status))];
    // a transient SERVFAIL on one resolver yields to a definite answer on the other
    const definite = views.filter((v) => v.Status === 0 || v.Status === 3);
    if (definite.length === 2 && definite[0]!.Status !== definite[1]!.Status) {
      throw new HttpError(502, "resolvers_disagree", { google: RCODE[views[0]!.Status], cloudflare: RCODE[views[1]!.Status] });
    }
    const chosen = definite[0] ?? views[0]!;
    const rcode = chosen.Status;
    const want = typeNum[p.type];
    const recs = (chosen.Answer ?? []).filter((a) => a.type === want).map((a) => unq(a.data));
    const filtered = p.asked === "SPF" ? recs.filter((r) => r.toLowerCase().startsWith("v=spf1")) : p.asked === "DMARC" ? recs.filter((r) => r.toLowerCase().startsWith("v=dmarc1")) : recs;

    const ans = (x: PromiseSettledResult<DohAnswer>, t: number) => (x.status === "fulfilled" ? (x.value.Answer ?? []).filter((a) => a.type === t).map((a) => unq(a.data)) : null);
    const mxRecs = ans(mx, 15);
    const spf = ans(txt, 16)?.find((r) => r.toLowerCase().startsWith("v=spf1")) ?? null;
    const dmarcRec = ans(dmarc, 16)?.find((r) => r.toLowerCase().startsWith("v=dmarc1")) ?? null;
    const policy = dmarcRec?.match(/;\s*p=([a-z]+)/i)?.[1]?.toLowerCase() ?? null;

    const body: Record<string, unknown> = {
      domain: base,
      record_type: p.asked,
      query_name: p.name,
      query_type: p.type,
      lookup_ok: rcode === 0,
      dns_status: RCODE[rcode] ?? String(rcode),
      rcode,
      records: filtered.join(" | "),
      record_count: filtered.length,
      resolvers: views.length,
      resolvers_agree: statuses.length === 1,
      mx: mxRecs ? mxRecs.join(" | ") : null,
      spf,
      spf_all: spf?.match(/([~?+-]?)all\b/i)?.[0] ?? null,
      dmarc: dmarcRec,
      dmarc_policy: policy,
      checked_at: iso(ctx.now()),
    };
    cache.set(key, body);
    return body;
  };
}
