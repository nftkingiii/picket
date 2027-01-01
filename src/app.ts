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
import { createReview } from "./review.ts";
import { createContractRoute, ipFromText, noInput, orNoInput } from "./friendly.ts";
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

import { mergeReview, mergeRisk, refineReview, refineRisk, type Ask } from "./assist.ts";

export interface Deps {
  /** Optional language-model step for free text; absent means the rules answer alone. */
  ask?: Ask & { models?: string[] };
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
  const review = createReview(ctx);
  const contract = createContractRoute(ctx);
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
    "/threat-ip": async (q) => {
      const found = await ipFromText(ctx, p(q, "ip", "indicator", "address", "host", "target", "question", "query"));
      const none = { reputation: null, malicious: null, risk_score: null, ip: null };
      if (!found) return noInput(ctx, "No IP address was found in the question, so no reputation can be given. Send an IPv4 or IPv6 address (a host name is resolved to its address first). Private and reserved addresses are never looked up.", none);
      try { return { ...(await ipRep(found.ip)), ...(found.from ? { resolved_from: found.from } : {}) }; }
      catch (e) { if (e instanceof HttpError && (e.code === "invalid_ip" || e.code === "missing_ip")) return noInput(ctx, `"${found.ip}" is not a valid IP address, so no reputation can be given. Send a valid IPv4 (four numbers from 0 to 255) or IPv6 address.`, none); throw e; }
    },
    "/vuln-triage": (q) => vuln(p(q, "cve_ids", "cve_id", "cve"), p(q, "exposure")),
    "/uptime": (q) => orNoInput(ctx, ["missing_url", "invalid_url", "invalid_host"], "No web address or host name was found in the question, so nothing was checked. Send a URL or host name such as example.com. Private and internal hosts are never contacted.", { health_verdict: null, status: null }, () => live.uptime(findUrl(p(q, "url", "host", "domain", "target", "service", "question", "query")))),
    "/api-health": (q) => orNoInput(ctx, ["missing_url", "invalid_url", "invalid_host"], "No API address or host name was found in the question, so nothing was checked. Send the endpoint URL (for example https://api.example.com/health) or a host name. Private and internal hosts are never contacted.", { health_verdict: null, status: null }, () => live.apiHealth(findUrl(p(q, "url", "endpoint", "api", "target", "host", "domain", "service", "question", "query")))),
    "/payment-verify": (q) => payment({ bin: p(q, "bin"), card: p(q, "card_number", "card", "number", "pan"), iban: p(q, "iban"), routing: p(q, "routing", "aba", "routing_number") }),
    "/security-review": async (q) => { const text = p(q, "target", "dependencies", "code", "package"); const base = (await review(text)) as Record<string, unknown>; return mergeReview(base, await refineReview(deps.ask, text, base)); },
    "/contract-audit": (q) => contract(p(q, "address", "contract", "target"), p(q, "chain", "network", "chain_id"), p(q, "source", "code")),
    "/fraud-risk": async (q) => { const text = p(q, "subject", "details"); const base = (await risk.fraud(text)) as Record<string, unknown>; return mergeRisk(base, await refineRisk(deps.ask, "fraud", text, base)); },
    "/tx-risk": async (q) => { const text = p(q, "transaction", "tx", "hash", "tx_hash"); const base = (await risk.tx(text)) as Record<string, unknown>; return mergeRisk(base, await refineRisk(deps.ask, "tx", text, base)); },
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
      if (body.resolved_from) e.answer = `${body.resolved_from} resolves to ${body.ip}. ${e.answer}`;
      const summary = SUMMARY.has(path) ? { summary: body.summary ?? e.answer } : {};
      return { status: 200, body: { ...body, ...summary, ...e, confidence: Math.round(e.confidence * 100) / 100 } };
    } catch (e) {
      if (e instanceof HttpError) return { status: e.status, body: { error: e.code, ...e.extra } };
      return { status: 502, body: { error: "upstream_failure" } };
    }
  }
  return Object.assign(handle, { feeds, ipFeeds, kev, warm: risk.warm });
}
