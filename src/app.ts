import { HttpError, type Ctx, type Reply } from "./core.ts";
import { createDns } from "./dns.ts";
import { createEmail } from "./email.ts";
import { explain } from "./explain.ts";
import { createFeeds } from "./feeds.ts";
import { createGeo } from "./geo.ts";
import { createHash } from "./hash.ts";
import { createSsl, type Probe, type Resolve } from "./ssl.ts";
import { createIpReputation } from "./ipreputation.ts";
import { createLive, type Requester } from "./live.ts";
import { createVuln } from "./vuln.ts";
import { createIpFeeds, createKev, createThreat } from "./threat.ts";
import { createUrl } from "./url.ts";
import { createPayment } from "./payment.ts";
import { createSecurityReview } from "./secreview.ts";
import { createContract } from "./contract.ts";
import { createRisk } from "./risk.ts";

export const defaultCtx = (): Ctx => ({
  fetch: (url, init) => fetch(url, init),
  now: () => Date.now(),
  timeoutMs: 6000,
});

/** Routes that take pasted code, manifests or case details may carry longer values. */
const LONG: Record<string, number> = { "/security-review": 20_000, "/contract-audit": 20_000, "/fraud-risk": 4_000, "/tx-risk": 4_000 };

const SUMMARY = new Set(["/security-review", "/contract-audit", "/fraud-risk", "/tx-risk"]);

/** A parameter that holds a sentence is searched for the first URL or host name in it. */
export function findUrl(v: string): string {
  const s = v.trim();
  if (!/\s/.test(s)) return s;
  const m = s.match(/\bhttps?:\/\/[^\s"'<>)]+/i) ?? s.match(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:\/[^\s"'<>)]*)?/i);
  return (m?.[0] ?? s).replace(/[.,;:!?]+$/, "");
}

export interface Deps {
  resolve?: Resolve;
  probe?: Probe;
  request?: Requester;
}

export function createApp(ctx: Ctx = defaultCtx(), feeds = createFeeds(ctx), deps: Deps = {}) {
  const hash = createHash(ctx);
  const url = createUrl(ctx, feeds);
  const email = createEmail(ctx);
  const geo = createGeo(ctx, deps.resolve);
  const dns = createDns(ctx);
  const ssl = createSsl(ctx, deps.resolve, deps.probe);
  const ipFeeds = createIpFeeds(ctx);
  const kev = createKev(ctx);
  const ipRep = createIpReputation(ctx, ipFeeds);
  const vuln = createVuln(ctx, kev);
  const live = createLive(ctx, deps.request);
  const threat = createThreat(ctx, { ipFeeds, kev, hash, urlSafe: url.safe });
  const payment = createPayment(ctx);
  const review = createSecurityReview(ctx);
  const contract = createContract(ctx);
  const risk = createRisk(ctx, ipFeeds);
  const p = (q: URLSearchParams, ...ks: string[]): string => ks.map((k) => q.get(k)).find((v) => v) ?? "";

  const routes: Record<string, (q: URLSearchParams) => Promise<Record<string, unknown>>> = {
    "/malware": (q) => hash(p(q, "indicator", "hash", "sha256")),
    "/url-safe": (q) => url.safe(p(q, "url", "domain")),
    "/url-scan": (q) => url.scan(p(q, "url")),
    "/email-security": (q) => email(p(q, "domain"), p(q, "record_type", "type")),
    "/ip-geolocation": (q) => geo(p(q, "ip")),
    "/dns": (q) => dns(p(q, "name", "domain", "host"), p(q, "record_type", "type")),
    "/ssl": (q) => ssl(p(q, "host", "domain", "url")),
    "/threat-ip": (q) => ipRep(p(q, "ip", "indicator")),
    "/vuln-triage": (q) => vuln(p(q, "cve_ids", "cve_id", "cve"), p(q, "exposure")),
    "/uptime": (q) => live.uptime(findUrl(p(q, "url", "host", "domain", "target", "service", "question", "query"))),
    "/api-health": (q) => live.apiHealth(findUrl(p(q, "url", "endpoint", "api", "target", "host", "domain", "service", "question", "query"))),
    "/payment-verify": (q) => payment({ bin: p(q, "bin"), card: p(q, "card_number", "card", "number", "pan"), iban: p(q, "iban"), routing: p(q, "routing", "aba", "routing_number") }),
    "/security-review": (q) => review(p(q, "target", "dependencies", "code", "package")),
    "/contract-audit": (q) => contract(p(q, "address", "contract", "target"), p(q, "chain", "network", "chain_id"), p(q, "source", "code")),
    "/fraud-risk": (q) => risk.fraud(p(q, "subject", "details")),
    "/tx-risk": (q) => risk.tx(p(q, "transaction", "tx", "hash", "tx_hash")),
    "/threat": (q) => threat(p(q, "indicator", "ip", "domain", "url", "hash")),
  };

  async function handle(path: string, query: URLSearchParams): Promise<Reply> {
    const route = routes[path];
    if (!route) return { status: 404, body: { error: "not_found" } };
    const cap = LONG[path] ?? 512;
    for (const v of query.values()) {
      if (v.length > cap) return { status: 400, body: { error: "param_too_long", max: cap } };
    }
    try {
      const body = await route(query);
      const e = explain(path, body);
      const summary = SUMMARY.has(path) ? { summary: body.summary ?? e.answer } : {};
      return { status: 200, body: { ...body, ...summary, ...e, confidence: Math.round(e.confidence * 100) / 100 } };
    } catch (e) {
      if (e instanceof HttpError) return { status: e.status, body: { error: e.code, ...e.extra } };
      return { status: 502, body: { error: "upstream_failure" } };
    }
  }
  return Object.assign(handle, { feeds, ipFeeds, kev });
}
