import { isIP } from "node:net";
import { HttpError, iso, TtlCache, type Ctx } from "./core.ts";
import { blockedAddress } from "./guard.ts";
import type { createIpFeeds } from "./threat.ts";

/** THREAT_IP_REPUTATION_GENERAL: where an IPv4 address stands on the public IP feeds, with every source named. */
export function createIpReputation(ctx: Ctx, feeds: ReturnType<typeof createIpFeeds>) {
  const cache = new TtlCache<Record<string, unknown>>(5 * 60_000, ctx.now);
  return async function reputation(raw: string): Promise<Record<string, unknown>> {
    const ip = raw.trim().replace(/^\[|\]$/g, "").replace(/:\d+$/, (m) => (raw.includes(".") ? "" : m)).replace(/\/32$/, "");
    if (!ip) throw new HttpError(400, "missing_ip");
    if (!isIP(ip)) throw new HttpError(400, "invalid_ip");
    const common = { ip, checked_at: iso(ctx.now()) };
    if (blockedAddress(ip))
      return { ...common, ip_version: ip.includes(":") ? 6 : 4, reputation: "not_public", malicious: false, risk_score: null, detections: 0, sources_count: 0, flagged_by: "none", sources_checked: "none (private or reserved address)" };
    if (ip.includes(":"))
      return { ...common, ip_version: 6, reputation: "not_checked", malicious: false, risk_score: null, detections: 0, sources_count: 0, flagged_by: "none", sources_checked: "none (the free feeds used here are IPv4 only)" };
    const hit = cache.get(ip);
    if (hit) return hit;
    const r = await feeds.lookup(ip);
    if (r.checked.length < 3) throw new HttpError(502, "sources_unavailable", { checked: r.checked.join(", ") });
    const n = r.listed.length;
    const body = {
      ...common, ip_version: 4, malicious: n > 0, detections: n, sources_count: r.checked.length,
      // 25 points per listing, capped; it counts listings and is not a probability
      risk_score: Math.min(100, n * 25), reputation: n >= 3 ? "high_risk" : n >= 1 ? "listed" : "no_listing_found",
      flagged_by: r.listed.map((l) => `${l.name} (${l.what})`).join("; ") || "none", sources_checked: r.checked.join(", ") + (r.missing.length ? ` (not loaded, so not checked: ${r.missing.join(", ")})` : ""),
    };
    if (!r.missing.length) cache.set(ip, body);
    return body;
  };
}
