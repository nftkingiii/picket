import { lookup as dnsLookup } from "node:dns/promises";
import { isIP } from "node:net";
import { HttpError, UA, iso, TtlCache, type Ctx } from "./core.ts";
import { doh } from "./doh.ts";
import type { createFeeds } from "./feeds.ts";

type Feeds = ReturnType<typeof createFeeds>;

const TWO_LEVEL = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp", "com.br", "com.cn", "com.mx",
  "co.in", "co.za", "com.ng", "com.tr", "com.ar", "co.kr", "com.sg", "com.hk", "co.id", "com.my", "co.nz", "com.vn",
]);

export function registeredDomain(host: string): string {
  const l = host.split(".");
  if (l.length <= 2) return host;
  const last2 = l.slice(-2).join(".");
  return TWO_LEVEL.has(last2) ? l.slice(-3).join(".") : last2;
}

export function parseTarget(raw: string): URL {
  const s = raw.trim();
  if (!s) throw new HttpError(400, "missing_url");
  let u: URL;
  try {
    u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : `http://${s}`);
  } catch {
    throw new HttpError(400, "invalid_url");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new HttpError(400, "unsupported_scheme");
  const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!isIP(host) && !/^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z0-9-]{2,}$/.test(host)) throw new HttpError(400, "invalid_host");
  return u;
}

const SURBL_LISTS: [number, string][] = [[8, "phishing"], [16, "malware"], [64, "abuse"], [128, "cracked"]];

interface Check {
  source: string;
  listed: boolean;
  detail: string;
}

/** DNS-based reputation for one host: SURBL multi and Cloudflare's malware-blocking resolver. */
async function dnsChecks(ctx: Ctx, host: string): Promise<{ checks: Check[]; resolves: boolean | null }> {
  if (isIP(host)) return { checks: [], resolves: true };
  const reg = registeredDomain(host);
  const [surbl, sec, plain] = await Promise.allSettled([
    doh(ctx, "google", `${reg}.multi.surbl.org`, "A"),
    doh(ctx, "cloudflare_security", host, "A"),
    doh(ctx, "cloudflare", host, "A"),
  ]);
  const checks: Check[] = [];
  if (surbl.status === "fulfilled" && (surbl.value.Status === 0 || surbl.value.Status === 3)) {
    const ip = surbl.value.Answer?.find((a) => a.type === 1)?.data;
    const last = ip?.startsWith("127.0.0.") ? Number(ip.split(".")[3]) : 0;
    // 127.0.0.1 is SURBL's "query blocked" reply, not a listing
    if (last !== 1) {
      const lists = SURBL_LISTS.filter(([bit]) => last & bit).map(([, n]) => n);
      checks.push({ source: "SURBL", listed: lists.length > 0, detail: lists.length ? `${reg} on ${lists.join(", ")} list` : "not listed" });
    }
  }
  let resolves: boolean | null = null;
  if (plain.status === "fulfilled") {
    resolves = plain.value.Status === 0 && (plain.value.Answer ?? []).some((a) => a.type === 1 || a.type === 5);
  }
  if (sec.status === "fulfilled" && (sec.value.Status === 0 || sec.value.Status === 3)) {
    const blocked = (sec.value.Answer ?? []).some((a) => a.type === 1 && a.data === "0.0.0.0");
    checks.push({ source: "Cloudflare security DNS", listed: blocked, detail: blocked ? "blocked as malware or phishing" : "not blocked" });
  }
  return { checks, resolves };
}

function verdictOf(detections: number, checked: number): "Safe" | "Suspicious" | "Malicious" | "Unknown" {
  if (detections >= 2) return "Malicious";
  if (detections === 1) return "Suspicious";
  return checked >= 3 ? "Safe" : "Unknown";
}

const PRIVATE = [
  /^0\./, /^10\./, /^127\./, /^169\.254\./, /^172\.(1[6-9]|2\d|3[01])\./, /^192\.168\./, /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./,
  /^::1$/, /^fc/i, /^fd/i, /^fe80/i, /^::ffff:(10|127|192\.168|169\.254)\./i, /^::$/,
];
export const isPrivate = (ip: string) => PRIVATE.some((r) => r.test(ip));

interface Hop {
  url: string;
  status: number;
}

/** Follows redirects by hand (at most 5) so every hop can be checked, and never connects to a private address. */
async function visit(ctx: Ctx, start: URL): Promise<{ hops: Hop[]; finalUrl: string; tlsError?: string; error?: string }> {
  const hops: Hop[] = [];
  let cur = start;
  for (let i = 0; i < 6; i++) {
    if (cur.port && cur.port !== "80" && cur.port !== "443") return { hops, finalUrl: cur.href, error: "non_web_port" };
    const host = cur.hostname.replace(/^\[|\]$/g, "");
    try {
      const addrs = isIP(host) ? [{ address: host }] : await dnsLookup(host, { all: true });
      if (addrs.some((a) => isPrivate(a.address))) return { hops, finalUrl: cur.href, error: "private_address" };
    } catch {
      return { hops, finalUrl: cur.href, error: "does_not_resolve" };
    }
    let r: Response;
    try {
      r = await ctx.fetch(cur.href, { method: "GET", redirect: "manual", headers: { "user-agent": UA }, signal: AbortSignal.timeout(ctx.timeoutMs) });
      void r.body?.cancel();
    } catch (e) {
      const code = String((e as { cause?: { code?: string } })?.cause?.code ?? "");
      if (/CERT|TLS|SSL|SELF_SIGNED|UNABLE_TO_VERIFY/i.test(code)) return { hops, finalUrl: cur.href, tlsError: code };
      return { hops, finalUrl: cur.href, error: code ? `connect_${code}` : "connect_failed" };
    }
    hops.push({ url: cur.href, status: r.status });
    const loc = r.headers.get("location");
    if (r.status >= 300 && r.status < 400 && loc) {
      try {
        cur = new URL(loc, cur);
      } catch {
        return { hops, finalUrl: cur.href, error: "bad_redirect" };
      }
      if (cur.protocol !== "http:" && cur.protocol !== "https:") return { hops, finalUrl: cur.href, error: "unsupported_redirect_scheme" };
      continue;
    }
    return { hops, finalUrl: cur.href };
  }
  return { hops, finalUrl: cur.href, error: "too_many_redirects" };
}

export function createUrl(ctx: Ctx, feeds: Feeds) {
  const cache = new TtlCache<Record<string, unknown>>(5 * 60_000, ctx.now);

  async function reputation(u: URL) {
    const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
    const [f, d] = await Promise.all([feeds.lookup(u.href, host), dnsChecks(ctx, host)]);
    const checks: Check[] = [
      ...f.checked.map((name) => ({ source: name, listed: f.listed.includes(name), detail: f.listed.includes(name) ? "listed" : "not listed" })),
      ...d.checks,
    ];
    return { host, checks, resolves: d.resolves, feedAgesMin: f.ages };
  }

  async function safe(raw: string): Promise<Record<string, unknown>> {
    const u = parseTarget(raw);
    const key = `safe:${u.href}`;
    const hit = cache.get(key);
    if (hit) return hit;
    const r = await reputation(u);
    if (r.checks.length < 2) throw new HttpError(502, "sources_unavailable", { checked: r.checks.map((c) => c.source) });
    const flagged = r.checks.filter((c) => c.listed);
    const verdict = verdictOf(flagged.length, r.checks.length);
    const body: Record<string, unknown> = {
      url: u.href,
      host: r.host,
      verdict,
      detections: flagged.length,
      flagged_by: flagged.map((c) => `${c.source}: ${c.detail}`).join("; ") || "none",
      sources_checked: r.checks.map((c) => c.source).join(", "),
      sources_count: r.checks.length,
      domain_resolves: r.resolves,
      summary:
        flagged.length > 0
          ? `${r.host} is flagged by ${flagged.length} of ${r.checks.length} threat sources: ${flagged.map((c) => c.source).join(", ")}.`
          : `${r.host} is not flagged by any of the ${r.checks.length} sources checked (${r.checks.map((c) => c.source).join(", ")}). No listing found, which does not prove the page is harmless.`,
      checked_at: iso(ctx.now()),
    };
    cache.set(key, body);
    return body;
  }

  async function scan(raw: string): Promise<Record<string, unknown>> {
    const u = parseTarget(raw);
    const key = `scan:${u.href}`;
    const hit = cache.get(key);
    if (hit) return hit;
    const first = await reputation(u);
    if (first.checks.length < 2) throw new HttpError(502, "sources_unavailable", { checked: first.checks.map((c) => c.source) });
    const v = await visit(ctx, u);
    // every host the redirect chain passes through is checked too
    const extraHosts = [...new Set([...v.hops.map((h) => h.url), v.finalUrl].map((x) => new URL(x).hostname.toLowerCase()))].filter((h) => h !== first.host);
    const extra = await Promise.all(extraHosts.slice(0, 4).map((h) => reputation(new URL(`http://${h}/`))));
    const flagged = [first, ...extra].flatMap((r) => r.checks.filter((c) => c.listed).map((c) => `${c.source} (${r.host})`));
    const reasons: string[] = [];
    if (flagged.length) reasons.push(`flagged by ${flagged.join(", ")}`);
    if (v.tlsError) reasons.push(`TLS certificate rejected (${v.tlsError})`);
    if (v.error === "does_not_resolve") reasons.push("the host does not resolve");
    if (v.error === "private_address") reasons.push("the host points to a private network address");
    const safeToVisit = reasons.length === 0 && !v.error;
    const body: Record<string, unknown> = {
      url: u.href,
      final_url: v.finalUrl,
      host: first.host,
      safe: safeToVisit,
      verdict: flagged.length ? "malicious" : v.tlsError ? "bad_certificate" : v.error ? "unreachable" : "safe",
      detections: flagged.length,
      flagged_by: flagged.join("; ") || "none",
      redirects: Math.max(0, v.hops.length - 1),
      http_status: v.hops.at(-1)?.status ?? null,
      https: v.finalUrl.startsWith("https:"),
      fetch_error: v.error ?? v.tlsError ?? null,
      sources_checked: first.checks.map((c) => c.source).join(", "),
      sources_count: first.checks.length,
      unsafe_reasons: reasons.join("; ") || "none",
      checked_at: iso(ctx.now()),
    };
    cache.set(key, body);
    return body;
  }

  return { safe, scan };
}
