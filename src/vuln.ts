import { HttpError, getJson, iso, TtlCache, type Ctx } from "./core.ts";
import type { createKev } from "./threat.ts";

interface Cvss { score: number | null; version: string | null; severity: string | null; vector: string | null; basis: string }
interface Item {
  cve: string;
  cvss: Cvss;
  title: string | null;
  published: string | null;
  epss: number | null;
  percentile: number | null;
  kev: boolean | null;
  kevAdded: string | null;
  ransomware: boolean;
  problem: string | null;
}

const NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=";
const EPSS = "https://api.first.org/data/v1/epss?cve=";
const CVE = /CVE-\d{4}-\d{4,}/gi;

async function nvd(ctx: Ctx, cve: string): Promise<{ cvss: Cvss; title: string | null; published: string | null; rejected: boolean }> {
  const j = (await getJson(ctx, NVD + cve)) as { vulnerabilities?: { cve: Record<string, any> }[] };
  const c = j.vulnerabilities?.[0]?.cve;
  if (!c) throw new HttpError(404, "cve_not_found", { cve });
  const m = c.metrics ?? {};
  const pick = (arr: any[] | undefined) => (arr ?? []).find((x) => x.type === "Primary") ?? null;
  const v31 = pick(m.cvssMetricV31), v30 = pick(m.cvssMetricV30);
  const sel = v31 ?? v30;
  const d = sel?.cvssData;
  const cvss: Cvss = d
    ? { score: d.baseScore, version: d.version, severity: d.baseSeverity ?? null, vector: d.vectorString ?? null, basis: `NVD primary CVSS v${d.version}` }
    : { score: null, version: null, severity: null, vector: null, basis: "NVD has published no primary CVSS v3 score for this CVE" };
  return {
    cvss, rejected: /reject/i.test(String(c.vulnStatus ?? "")), published: c.published ?? null,
    title: ((c.descriptions ?? []).find((x: any) => x.lang === "en")?.value ?? "").slice(0, 160) || null,
  };
}

export function parseCves(raw: string): string[] {
  return [...new Set((raw.match(CVE) ?? []).map((x) => x.toUpperCase()))];
}

/** VULNERABILITY_TRIAGE_GENERAL: CVSS from NVD, exploitation probability from FIRST EPSS, active exploitation from CISA KEV. */
export function createVuln(ctx: Ctx, kev: ReturnType<typeof createKev>) {
  const cache = new TtlCache<{ cvss: Cvss; title: string | null; published: string | null; rejected: boolean }>(30 * 60_000, ctx.now);
  const MAX = 10;
  // NVD allows about 5 keyless requests per 30 s; after a refusal it is left alone for 30 s instead of being hammered
  let nvdPausedUntil = 0;
  return async function triage(rawIds: string, exposure = ""): Promise<Record<string, unknown>> {
    if (!rawIds.trim()) throw new HttpError(400, "missing_cve_id");
    const ids = parseCves(rawIds);
    if (ids.length === 0) throw new HttpError(400, "invalid_cve_id", { hint: "give CVE-YYYY-NNNN" });
    if (ids.length > MAX) throw new HttpError(400, "too_many_cves", { max: MAX });
    const exp = /internet|public|external|exposed/i.test(exposure) ? "internet-facing" : /internal|private|intranet|isolated|air/i.test(exposure) ? "internal" : "unstated";

    const askEpss = () => getJson(ctx, EPSS + ids.join(",")) as Promise<{ data?: { cve: string; epss: string; percentile: string }[] }>;
    const [epssRes] = await Promise.allSettled([askEpss().catch(askEpss)]);
    const epss = new Map<string, { e: number; p: number }>();
    if (epssRes.status === "fulfilled") for (const r of epssRes.value.data ?? []) epss.set(r.cve.toUpperCase(), { e: Number(r.epss), p: Number(r.percentile) });
    const kevOk = (await kev.lookup(ids[0]!)) !== null;

    const items: Item[] = [];
    for (const cve of ids) {
      let n = cache.get(cve);
      let problem: string | null = null;
      if (!n) {
        try {
          if (ctx.now() < nvdPausedUntil) throw new Error("http_429");
          n = await nvd(ctx, cve);
          cache.set(cve, n);
        } catch (e) {
          if (e instanceof HttpError && ids.length === 1) throw e;
          if (/http_(403|429)/.test(String((e as Error).message))) nvdPausedUntil = ctx.now() + 30_000;
          problem = e instanceof HttpError ? e.code : String((e as Error).message).startsWith("http_4") ? "nvd_rate_limited" : "nvd_unavailable";
          n = { cvss: { score: null, version: null, severity: null, vector: null, basis: "NVD did not answer" }, title: null, published: null, rejected: false };
        }
      }
      if (n.rejected && ids.length === 1) throw new HttpError(404, "cve_rejected", { cve });
      const k = kevOk ? kev.entry(cve) : undefined;
      const ep = epss.get(cve);
      items.push({
        cve, cvss: n.cvss, title: n.title, published: n.published, epss: ep?.e ?? null, percentile: ep?.p ?? null,
        kev: kevOk ? !!k : null, kevAdded: k?.added ?? null, ransomware: !!k?.ransomware, problem: problem ?? (n.rejected ? "rejected_cve" : null),
      });
    }
    if (ids.length === 1 && items[0]!.cvss.score === null && items[0]!.problem) throw new HttpError(502, "sources_unavailable", { cve: ids[0]!, reason: items[0]!.problem });

    // Rank: actively exploited first, then likelihood of exploitation, then severity; internet exposure raises everything one step.
    const key = (i: Item) => (i.kev ? 1000 : 0) + (i.ransomware ? 50 : 0) + (i.epss ?? 0) * 100 + (i.cvss.score ?? 0) * 5 + (exp === "internet-facing" ? 20 : exp === "internal" ? -10 : 0);
    const priority = (i: Item) => {
      const s = i.cvss.score ?? 0, e = i.epss ?? 0;
      if (i.kev || e >= 0.5 || (s >= 9 && exp === "internet-facing")) return "P1";
      if (i.problem) return "unrated"; // NVD gave no score: missing is not the same as low
      if (s >= 7 || e >= 0.1) return "P2";
      if (s >= 4) return "P3";
      return "P4";
    };
    const ranked = [...items].sort((a, b) => key(b) - key(a));
    const top = ranked[0]!;
    // Without KEV or EPSS an exploited CVE looks ordinary (CVE-2017-0144 came out P2), so only a lone, already certain P1 stands.
    if ((!kevOk || epssRes.status !== "fulfilled") && (ids.length > 1 || priority(top) !== "P1"))
      throw new HttpError(503, "triage_sources_incomplete", { missing: [kevOk ? "" : "CISA KEV", epssRes.status === "fulfilled" ? "" : "FIRST EPSS"].filter(Boolean).join(", "), hint: "try again shortly" });
    const fmt = (i: Item, n: number) =>
      `#${n} ${i.cve} ${priority(i)} (CVSS ${i.cvss.score ?? "n/a"}${i.cvss.severity ? " " + i.cvss.severity : ""}, EPSS ${i.epss === null ? "n/a" : (i.epss * 100).toFixed(1) + "%"}, KEV ${i.kev === null ? "unknown" : i.kev ? "yes" : "no"})`;
    return {
      cve_id: top.cve, cvss_base_score: top.cvss.score, cvss_version: top.cvss.version, cvss_severity: top.cvss.severity, cvss_vector: top.cvss.vector, cvss_basis: top.cvss.basis,
      epss_probability: top.epss, epss_percentile: top.percentile, in_cisa_kev: top.kev, kev_date_added: top.kevAdded, kev_ransomware_use: top.ransomware,
      priority: priority(top), exposure: exp, count: items.length, ranking: ranked.map((i, n) => fmt(i, n + 1)).join(" > "),
      unscored: items.filter((i) => i.cvss.score === null).map((i) => i.cve).join(", ") || "none", description: top.title,
      epss_available: epssRes.status === "fulfilled", kev_available: kevOk, checked_at: iso(ctx.now()),
    };
  };
}
