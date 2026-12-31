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

export const defaultCtx = (): Ctx => ({
  fetch: (url, init) => fetch(url, init),
  now: () => Date.now(),
  timeoutMs: 6000,
});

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
    "/uptime": (q) => live.uptime(p(q, "url", "host", "domain")),
    "/api-health": (q) => live.apiHealth(p(q, "url", "endpoint", "api")),
    "/threat": (q) => threat(p(q, "indicator", "ip", "domain", "url", "hash")),
  };

  async function handle(path: string, query: URLSearchParams): Promise<Reply> {
    const route = routes[path];
    if (!route) return { status: 404, body: { error: "not_found" } };
    for (const v of query.values()) {
      if (v.length > 512) return { status: 400, body: { error: "param_too_long", max: 512 } };
    }
    try {
      const body = await route(query);
      const e = explain(path, body);
      return { status: 200, body: { ...body, ...e, confidence: Math.round(e.confidence * 100) / 100 } };
    } catch (e) {
      if (e instanceof HttpError) return { status: e.status, body: { error: e.code, ...e.extra } };
      return { status: 502, body: { error: "upstream_failure" } };
    }
  }
  return Object.assign(handle, { feeds, ipFeeds, kev });
}
