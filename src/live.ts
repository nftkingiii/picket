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

const TLS_WORDS: [RegExp, string][] = [
  [/CERT_HAS_EXPIRED/i, "the certificate has expired"],
  [/SELF_SIGNED|DEPTH_ZERO/i, "the certificate is self-signed or its chain ends in an untrusted root"],
  [/UNABLE_TO_VERIFY_LEAF|UNABLE_TO_GET_ISSUER|ISSUER_CERT/i, "the certificate chain is incomplete or signed by an unknown authority"],
  [/ALTNAME|HOSTNAME_MISMATCH|ERR_TLS_CERT/i, "the certificate is not valid for this host name"],
  [/CERT_NOT_YET_VALID/i, "the certificate is not valid yet"],
  [/CERT_REVOKED/i, "the certificate has been revoked"],
];
const SLOW_MS = 2000;

interface Diagnosis { verdict: string; cause: string; basis: "proven" | "inferred" | "none"; text: string }

/** Says what happened and how sure it is: "proven" means the status code or error code itself shows it, "inferred" means it is the usual reason but nothing here confirms it. */
function diagnose(p: Probe, status: number | null, latency: number | null, ct: string, validJson: boolean | null, reportedBad: boolean, reported: string | null, dnsProof: string | null): Diagnosis {
  if (p.tlsError) {
    const why = TLS_WORDS.find(([re]) => re.test(p.tlsError!))?.[1];
    return { verdict: "unhealthy", cause: why ?? "the TLS certificate was rejected", basis: why ? "proven" : "inferred", text: `The host accepted a connection but its TLS certificate was rejected (${p.tlsError}): ${why ?? "the reason was not specific"}. Clients that validate certificates, which is normal for API clients, would fail the same way. This is not the same as the server being down.` };
  }
  if (p.error) {
    const e = p.error;
    if (e === "ENOTFOUND" || e === "does_not_resolve" || e === "EAI_AGAIN")
      return { verdict: "unreachable", cause: "the host name does not resolve", basis: dnsProof ? "proven" : "inferred", text: dnsProof ? `The host name does not exist: ${dnsProof}. Likely causes, not confirmed here: a misspelled name, an expired or unregistered domain, or a record that was removed.` : "The host name could not be resolved from this server. That was seen once here and not confirmed by a second resolver, so a temporary DNS failure on this side is possible; a misspelled or removed name is the usual cause (inferred)." };
    if (e === "ECONNREFUSED") return { verdict: "unreachable", cause: "connection refused", basis: "proven", text: "The host answered the connection attempt with a refusal: nothing is listening on that port. Why (service stopped, wrong port, firewall rule) is inferred, not shown." };
    if (e === "ETIMEDOUT" || e === "timeout") return { verdict: "unreachable", cause: `no answer within ${BUDGET_MS / 1000} s`, basis: "inferred", text: `No response arrived within ${BUDGET_MS / 1000} s. The server may be overloaded, down, or filtering this server's address, or the route from here may be slow; this single probe cannot tell which (inferred).` };
    if (e === "ECONNRESET" || e === "EPIPE") return { verdict: "unreachable", cause: "connection reset", basis: "proven", text: "The connection was reset by the other end or a device on the way. The reason is inferred (a crash, a firewall, a protocol mismatch)." };
    if (e === "too_many_redirects") return { verdict: "unhealthy", cause: "redirect loop", basis: "proven", text: `The endpoint redirected more than ${MAX_REDIRECTS} times without arriving anywhere.` };
    return { verdict: "unreachable", cause: `connection failed (${e})`, basis: "inferred", text: `The request could not be completed (${e}); the underlying reason is inferred, not shown.` };
  }
  const st = status!;
  if (st >= 200 && st < 300) {
    if (validJson === false) return { verdict: "unhealthy", cause: "the body is not valid JSON", basis: "proven", text: `The endpoint answered HTTP ${st} but the body does not parse as JSON, so an API client would fail to read it.` };
    if (reportedBad) return { verdict: "unhealthy", cause: `the body reports "${reported}"`, basis: "proven", text: `HTTP ${st}, but the service's own status field says "${reported}".` };
    if (latency !== null && latency > SLOW_MS) return { verdict: "degraded", cause: `slow: ${latency} ms`, basis: "inferred", text: `It answers correctly (HTTP ${st}) but took ${latency} ms, over the ${SLOW_MS} ms line used here. This is measured from one location at one moment, so the cause (load, distance, a cold start) is inferred.` };
    if (ct && !ct.includes("json") && validJson === null) return { verdict: "healthy", cause: "none", basis: "proven", text: `HTTP ${st} with content type ${ct}: it answers, but it is not a JSON response, so this checks reachability and not an API contract.` };
    return { verdict: "healthy", cause: "none", basis: "proven", text: `HTTP ${st}${validJson ? ", valid JSON" : ""}${reported ? `, the body reports "${reported}"` : ""}, in ${latency ?? "n/a"} ms.` };
  }
  if (st === 401 || st === 403)
    return { verdict: "reachable_unauthorised", cause: st === 401 ? "authentication required" : "access refused", basis: "proven", text: `The server answered HTTP ${st}: it is up and reachable and is refusing this request because it carries no accepted credentials (an API key, token or allowed address). It is not down. Its functional health behind the key cannot be checked without one.` };
  if (st === 429) return { verdict: "reachable_rate_limited", cause: "rate limited", basis: "proven", text: "The server answered HTTP 429: it is up and is limiting the request rate. It is not down; try again later." };
  if (st === 404 || st === 410) return { verdict: "unhealthy", cause: "path not found", basis: "proven", text: `The server is up but HTTP ${st} says nothing is served at this path. Whether the path is wrong, moved or retired is inferred.` };
  if (st >= 400 && st < 500) return { verdict: "unhealthy", cause: `client error ${st}`, basis: "proven", text: `The server is up and rejected the request with HTTP ${st}. The exact reason (missing parameter, wrong method, bad input) is inferred; this probe sends a plain GET.` };
  if (st >= 500) return { verdict: "unhealthy", cause: st === 502 || st === 503 || st === 504 ? `gateway or availability error ${st}` : `server error ${st}`, basis: "proven", text: `The server answered HTTP ${st}, so something answered but failed.${st === 502 || st === 503 || st === 504 ? " A proxy or load balancer in front is the usual source (inferred): it could not get a good answer from the backend." : " A fault inside the application is the usual cause (inferred)."}` };
  if (st >= 300) return { verdict: "unhealthy", cause: `redirect ${st} without a usable location`, basis: "proven", text: `HTTP ${st} redirect with no usable Location header.` };
  return { verdict: "unhealthy", cause: `unexpected status ${st}`, basis: "proven", text: `Unexpected HTTP status ${st}.` };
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
    let dnsProof: string | null = null;
    if (p.error === "ENOTFOUND" || p.error === "does_not_resolve") {
      try {
        const r = await ctx.fetch(`https://dns.google/resolve?name=${encodeURIComponent(u.hostname)}&type=A`, { headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(2500) });
        const j = (await r.json()) as { Status?: number; Answer?: unknown[] };
        if (j.Status === 3) dnsProof = "Google Public DNS also answers NXDOMAIN (no such domain)";
        else if (j.Status === 0 && j.Answer?.length) dnsProof = null;
      } catch { /* no second opinion, so the cause stays inferred */ }
    }
    const dg = diagnose(p, status, p.last?.timings.total_ms ?? null, ct, validJson, reportedBad, reported, dnsProof);
    const out = {
      ...base(u, p), healthy, health_verdict: dg.verdict, cause: dg.cause, cause_basis: dg.basis, diagnosis: dg.text, reachable: gotAnswer || !!p.tlsError, slow: (p.last?.timings.total_ms ?? 0) > SLOW_MS, is_up: gotAnswer && status! < 500, content_type: ct || null, valid_json: validJson, json_top_level_keys: jsonKeys, reported_status: reported,
      body_bytes: p.last?.bodyBytes ?? null, body_truncated: p.last?.truncated ?? null, problems: problems.join("; ") || "none", error: p.tlsError ?? p.error ?? null,
    };
    cache.set(`api:${u.href}`, out);
    return out;
  }
  return { uptime, apiHealth };
}
