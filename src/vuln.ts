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
    if (ids.length === 0) {
      const g = describedTriage(rawIds, exposure, ctx.now());
      if (g) return g;
      throw new HttpError(400, "invalid_cve_id", { hint: "give CVE-YYYY-NNNN, a CVSS score, or the kind of weakness (for example 'cvss 8.8, remote code execution')" });
    }
    if (ids.length > MAX) throw new HttpError(400, "too_many_cves", { max: MAX });
    const exp = /internet|public|external|exposed/i.test(exposure) ? "internet-facing" : /internal|private|intranet|isolated|air/i.test(exposure) ? "internal" : "unstated";

    const askEpss = () => getJson(ctx, EPSS + ids.join(",")) as Promise<{ data?: { cve: string; epss: string; percentile: string }[] }>;
    const [epssRes] = await Promise.allSettled([askEpss().catch(askEpss)]);
    const epss = new Map<string, { e: number; p: number }>();
    if (epssRes.status === "fulfilled") for (const r of epssRes.value.data ?? []) epss.set(r.cve.toUpperCase(), { e: Number(r.epss), p: Number(r.percentile) });
    const kevOk = (await kev.lookup(ids[0]!)) !== null;

    const items: Item[] = [];
    const nvdNow = new Map<string, Awaited<ReturnType<typeof nvd>> | Error>();
    // fetch the uncached CVEs together so a list of three is not three slow calls in a row
    if (ctx.now() >= nvdPausedUntil) await Promise.all(ids.filter((c) => !cache.get(c)).map(async (c) => { try { nvdNow.set(c, await nvd(ctx, c)); } catch (e) { nvdNow.set(c, e as Error); } }));
    for (const cve of ids) {
      let n = cache.get(cve);
      let problem: string | null = null;
      if (!n) {
        try {
          if (ctx.now() < nvdPausedUntil && !nvdNow.has(cve)) throw new Error("http_429");
          const got = nvdNow.get(cve);
          if (got instanceof Error) throw got;
          n = got ?? await nvd(ctx, cve);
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
    const deadline = (i: Item) => { const p = priority(i); return p === "P1" ? (i.kev ? "within 24 hours (listed as exploited; CISA expects federal systems to patch within days)" : "within 72 hours") : p === "P2" ? "within 14 days" : p === "P3" ? "within 30 days" : p === "P4" ? "within 90 days, with routine patching" : "once NVD scores it; meanwhile treat as P3"; };
    const why = (i: Item) => [i.kev ? "on the CISA list of vulnerabilities exploited in the wild" : null, i.ransomware ? "used by ransomware groups" : null, i.epss !== null && i.epss >= 0.1 ? `EPSS ${(i.epss * 100).toFixed(0)}% chance of exploitation in 30 days` : null, i.cvss.score !== null && i.cvss.score >= 7 ? `CVSS ${i.cvss.score}` : null, exp === "internet-facing" ? "internet-facing" : null].filter(Boolean).join(", ") || "no sign of active exploitation and a moderate score";
    const top = ranked[0]!;
    // Without KEV or EPSS an exploited CVE looks ordinary (CVE-2017-0144 came out P2), so only a lone, already certain P1 stands.
    if ((!kevOk || epssRes.status !== "fulfilled") && (ids.length > 1 || priority(top) !== "P1"))
      throw new HttpError(503, "triage_sources_incomplete", { missing: [kevOk ? "" : "CISA KEV", epssRes.status === "fulfilled" ? "" : "FIRST EPSS"].filter(Boolean).join(", "), hint: "try again shortly" });
    const fmt = (i: Item, n: number) =>
      `#${n} ${i.cve} ${priority(i)} (CVSS ${i.cvss.score ?? "n/a"}${i.cvss.severity ? " " + i.cvss.severity : ""}, EPSS ${i.epss === null ? "n/a" : (i.epss * 100).toFixed(1) + "%"}, KEV ${i.kev === null ? "unknown" : i.kev ? "yes" : "no"})`;
    return {
      cve_id: top.cve, cvss_base_score: top.cvss.score, cvss_version: top.cvss.version, cvss_severity: top.cvss.severity, cvss_vector: top.cvss.vector, cvss_basis: top.cvss.basis,
      epss_probability: top.epss, epss_percentile: top.percentile, in_cisa_kev: top.kev, kev_date_added: top.kevAdded, kev_ransomware_use: top.ransomware,
      priority: priority(top), exposure: exp, count: items.length, cve_named: true,
      fix_first: `${top.cve}: ${why(top)}`, deadline: deadline(top), deadlines: ranked.map((i, n) => `#${n + 1} ${i.cve} ${deadline(i)}`).join("; "), reasons: ranked.map((i, n) => `#${n + 1} ${i.cve}: ${why(i)}`).join("; "), ranking: ranked.map((i, n) => fmt(i, n + 1)).join(" > "),
      unscored: items.filter((i) => i.cvss.score === null).map((i) => i.cve).join(", ") || "none", description: top.title,
      epss_available: epssRes.status === "fulfilled", kev_available: kevOk, checked_at: iso(ctx.now()),
    };
  };
}

const WEAK: [string, RegExp, number][] = [
  ["remote code execution", /\b(?:rce|remote code|arbitrary code|code execution|command injection|remote command)\b/i, 2],
  ["authentication bypass", /\b(?:auth\w* bypass|bypass\w* auth\w*|unauthenticated|pre-?auth\w*|missing auth\w*)\b/i, 2],
  ["SQL injection", /\bsql\s*injection|\bsqli\b/i, 1.5],
  ["deserialization", /\bdeserializ\w+/i, 1.5],
  ["privilege escalation", /\bprivilege escalation|\bprivesc\b|\blpe\b|\bescalat\w+ privileges?\b/i, 1],
  ["path traversal or file read", /\bpath traversal|\bdirectory traversal|\barbitrary file (?:read|write|upload)\b|\blfi\b/i, 1],
  ["SSRF", /\bssrf\b|server-?side request forgery/i, 1],
  ["cross-site scripting", /\bxss\b|cross-?site scripting/i, 0],
  ["information disclosure", /\binformation (?:disclosure|leak)|\binfo ?leak\b|\bdata (?:exposure|leak)\b/i, 0],
  ["denial of service", /\bdenial[- ]of[- ]service\b|\bdos\b/i, -1],
  ["CSRF", /\bcsrf\b|cross-?site request forgery/i, -0.5],
];
/** Triage from a score, a weakness type and an exposure when no CVE is named. No CVE-specific fact (exploitation, KEV, EPSS, affected products) is invented. */
function describedTriage(raw: string, exposure: string, now: number): Record<string, unknown> | null {
  const sm = raw.match(/\b(?:cvss(?:\s*v?[234](?:\.\d)?)?|score|severity|base\s*score)\s*(?:of|is|=|:)?\s*(\d{1,2}(?:\.\d)?)\b/i) ?? raw.match(/\b(\d{1,2}(?:\.\d)?)\s*\/\s*10\b/);
  let score = sm ? Number(sm[1]) : null;
  if (score !== null && (score < 0 || score > 10)) score = null;
  const sevWord = /\bcritical\b/i.test(raw) ? 9.5 : /\bhigh\b/i.test(raw) ? 8 : /\bmedium|moderate\b/i.test(raw) ? 5.5 : /\blow\b/i.test(raw) ? 2.5 : null;
  const weak = WEAK.filter(([, re]) => re.test(raw));
  if (score === null && weak.length === 0 && sevWord === null) return null;
  const all = raw + " " + exposure;
  const exp = /internet|public|external|exposed|edge|dmz/i.test(all) && !/\bnot (?:internet|public|exposed)/i.test(all) ? "internet-facing" : /internal|private|intranet|isolated|air-?gap|behind (?:the )?(?:vpn|firewall)/i.test(all) ? "internal" : "unstated";
  const given = score ?? sevWord;
  const adj = (given ?? 5) + Math.max(0, ...weak.map((w) => w[2] as number)) * 0.5 + (weak.length ? Math.min(0, ...weak.map((w) => w[2] as number)) * 0.5 : 0) + (exp === "internet-facing" ? 0.5 : exp === "internal" ? -0.5 : 0);
  const priority = adj >= 9 || (given !== null && given >= 8 && exp === "internet-facing" && weak.some((w) => (w[2] as number) >= 1.5)) ? "P1" : adj >= 7 ? "P2" : adj >= 4 ? "P3" : "P4";
  const deadline = priority === "P1" ? "within 72 hours" : priority === "P2" ? "within 14 days" : priority === "P3" ? "within 30 days" : "within 90 days";
  const severity = given === null ? null : given >= 9 ? "CRITICAL" : given >= 7 ? "HIGH" : given >= 4 ? "MEDIUM" : "LOW";
  return {
    cve_id: null, cve_named: false, cvss_base_score: score, cvss_version: null, cvss_severity: score === null ? null : severity, cvss_vector: null,
    cvss_basis: score !== null ? "score stated in your request (no CVE named, so not checked against NVD)" : "no score given",
    epss_probability: null, epss_percentile: null, in_cisa_kev: null, kev_date_added: null, kev_ransomware_use: false,
    priority, exposure: exp, count: 0, weakness: weak.map((w) => w[0]).join(", ") || null, deadline, deadlines: deadline,
    ranking: "", unscored: "none", description: null, epss_available: false, kev_available: false, checked_at: iso(now),
    fix_first: "no CVE was named, so nothing specific could be looked up",
  };
}
