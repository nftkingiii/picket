import { HttpError, iso, TtlCache, type Ctx } from "./core.ts";
import { checkTarget, guardedRequest, type Fetched } from "./guard.ts";

export type Requester = (u: URL, o: { timeoutMs: number; maxBytes: number; accept?: string }) => Promise<Fetched>;

const MAX_REDIRECTS = 4;
const BUDGET_MS = 4500;

export function target(raw: string): URL {
  const s = raw.trim();
  if (!s) throw new HttpError(400, "missing_url");
  let u: URL;
  try {
    u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : `https://${s}`);
  } catch {
    throw new HttpError(400, "invalid_url");
  }
  checkTarget(u);
  return u;
}

const errCode = (e: unknown): string => {
  const c = (e as { code?: string })?.code;
  if (c === "EBLOCKED") return "private_address";
  if (c) return String(c);
  return (e as Error)?.message || "connect_failed";
};
const TLS_ERR = /CERT|TLS|SSL|SELF_SIGNED|UNABLE_TO_VERIFY|ERR_TLS|HOSTNAME_MISMATCH|DEPTH_ZERO/i;

interface Hop { url: string; status: number }
interface Probe { hops: Hop[]; last?: Fetched; finalUrl: string; error?: string; tlsError?: string; blocked?: boolean }

/** Follows redirects by hand. Every hop is checked before it is requested and again at connect time. */
async function probe(ctx: Ctx, start: URL, req: Requester, maxBytes: number, accept?: string): Promise<Probe> {
  const started = performance.now();
  const hops: Hop[] = [];
  let cur = start;
  let last: Fetched | undefined;
  for (let i = 0; i <= MAX_REDIRECTS; i++) {
    const left = BUDGET_MS - (performance.now() - started);
    if (left < 300) return { hops, last, finalUrl: cur.href, error: "timeout" };
    try {
      checkTarget(cur);
    } catch (e) {
      return { hops, last, finalUrl: cur.href, error: e instanceof HttpError ? e.code : "blocked", blocked: true };
    }
    try {
      last = await req(cur, { timeoutMs: Math.min(ctx.timeoutMs, left), maxBytes, accept });
    } catch (e) {
      const code = errCode(e);
      if (code === "private_address") return { hops, last, finalUrl: cur.href, error: code, blocked: true };
      if (TLS_ERR.test(code)) return { hops, last, finalUrl: cur.href, tlsError: code };
      return { hops, last, finalUrl: cur.href, error: code };
    }
    hops.push({ url: cur.href, status: last.status });
    const loc = last.headers["location"];
    if (last.status >= 300 && last.status < 400 && loc) {
      try {
        cur = new URL(loc, cur);
      } catch {
        return { hops, last, finalUrl: cur.href, error: "bad_redirect" };
      }
      continue;
    }
    return { hops, last, finalUrl: cur.href };
  }
  return { hops, last, finalUrl: cur.href, error: "too_many_redirects" };
}

const NOTE = "One probe from this server at request time. There is no uptime history, so this says whether the server answers now, not how reliably it has.";

export function createLive(ctx: Ctx, req: Requester = (u, o) => guardedRequest(u, o)) {
  const cache = new TtlCache<Record<string, unknown>>(20_000, ctx.now);
  const base = (u: URL, p: Probe) => ({
    url: u.href, final_url: p.finalUrl, host: u.hostname, redirects: Math.max(0, p.hops.length - 1), http_status: p.last && !p.error && !p.tlsError ? p.last.status : p.last?.status ?? null,
    latency_ms: p.last?.timings.total_ms ?? null, dns_ms: p.last?.timings.dns_ms ?? null, connect_ms: p.last?.timings.connect_ms ?? null, tls_ms: p.last?.timings.tls_ms ?? null, ttfb_ms: p.last?.timings.ttfb_ms ?? null,
    server: p.last?.headers["server"] ?? null, tls_valid: p.finalUrl.startsWith("https:") ? !p.tlsError : null,
    cert_days_left: p.last?.tls?.valid_to ? Math.floor((Date.parse(p.last.tls.valid_to) - ctx.now()) / 86_400_000) : null,
    check_location: "single probe from the Picket server", history: "none held", checked_at: iso(ctx.now()), note: NOTE,
  });

  async function uptime(raw: string): Promise<Record<string, unknown>> {
    const u = target(raw);
    const hit = cache.get(`up:${u.href}`);
    if (hit) return hit;
    const p = await probe(ctx, u, req, 4096);
    if (p.blocked) throw new HttpError(400, p.error === "private_address" ? "private_address" : p.error!, { hint: "private, loopback and reserved hosts are never contacted" });
    const status = p.last?.status ?? null;
    const gotAnswer = !p.error && !p.tlsError && status !== null;
    const up = gotAnswer && status! < 500;
    const body = {
      ...base(u, p), is_up: up,
      state: p.tlsError ? "tls_error" : p.error === "does_not_resolve" || p.error === "ENOTFOUND" ? "does_not_resolve" : p.error ? "unreachable" : status! >= 500 ? "server_error" : status! >= 400 ? "up_but_refusing" : "up",
      error: p.tlsError ?? p.error ?? null,
    };
    cache.set(`up:${u.href}`, body);
    return body;
  }

  async function apiHealth(raw: string): Promise<Record<string, unknown>> {
    const u = target(raw);
    const hit = cache.get(`api:${u.href}`);
    if (hit) return hit;
    const p = await probe(ctx, u, req, 262_144, "application/json, */*;q=0.5");
    if (p.blocked) throw new HttpError(400, p.error === "private_address" ? "private_address" : p.error!, { hint: "private, loopback and reserved hosts are never contacted" });
    const status = p.last?.status ?? null;
    const gotAnswer = !p.error && !p.tlsError && status !== null && !!p.last;
    const ct = (p.last?.headers["content-type"] ?? "").toLowerCase();
    let validJson: boolean | null = null;
    let reported: string | null = null;
    let jsonKeys: number | null = null;
    if (gotAnswer && p.last!.body.trim() !== "") {
      const looksJson = ct.includes("json") || /^[\s]*[{[]/.test(p.last!.body);
      if (looksJson && !p.last!.truncated) {
        try {
          const j = JSON.parse(p.last!.body) as unknown;
          validJson = true;
          if (j && typeof j === "object" && !Array.isArray(j)) {
            jsonKeys = Object.keys(j).length;
            const o = j as Record<string, unknown>;
            const s = o.status ?? o.state ?? o.health ?? o.ok ?? o.healthy;
            if (typeof s === "string" || typeof s === "boolean") reported = String(s);
          }
        } catch {
          validJson = false;
        }
      } else if (looksJson) validJson = null;
    }
    const BAD = /^(down|error|fail|failed|failing|unhealthy|degraded|false|critical|outage)$/i;
    const reportedBad = reported !== null && BAD.test(reported);
    const ok2xx = gotAnswer && status! >= 200 && status! < 300;
    const healthy = ok2xx && validJson !== false && !reportedBad;
    const problems = [
      !gotAnswer ? (p.tlsError ? `TLS certificate rejected (${p.tlsError})` : `no response (${p.error})`) : "",
      gotAnswer && !ok2xx ? `HTTP ${status}` : "",
      validJson === false ? "the body is not valid JSON" : "",
      reportedBad ? `the body reports status "${reported}"` : "",
    ].filter(Boolean);
    const out = {
      ...base(u, p), healthy, is_up: gotAnswer && status! < 500, content_type: ct || null, valid_json: validJson, json_top_level_keys: jsonKeys, reported_status: reported,
      body_bytes: p.last?.bodyBytes ?? null, body_truncated: p.last?.truncated ?? null, problems: problems.join("; ") || "none", error: p.tlsError ?? p.error ?? null,
    };
    cache.set(`api:${u.href}`, out);
    return out;
  }
  return { uptime, apiHealth };
}
