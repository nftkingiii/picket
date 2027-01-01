import { isIP } from "node:net";
import { HttpError, UA, iso, TtlCache, type Ctx } from "./core.ts";
import { blockedAddress } from "./guard.ts";
import type { createIpFeeds } from "./threat.ts";
import { dnsbl, ipContext } from "./ipcontext.ts";

/** Well-known public services, so the answer can say what an address is instead of only that no list has it. */
const KNOWN: Record<string, { service: string; operator: string }> = {
  "8.8.8.8": { service: "Google Public DNS", operator: "Google" }, "8.8.4.4": { service: "Google Public DNS", operator: "Google" },
  "1.1.1.1": { service: "Cloudflare public DNS resolver", operator: "Cloudflare" }, "1.0.0.1": { service: "Cloudflare public DNS resolver", operator: "Cloudflare" },
  "9.9.9.9": { service: "Quad9 public DNS resolver", operator: "Quad9 (Quad9 Foundation)" }, "149.112.112.112": { service: "Quad9 public DNS resolver", operator: "Quad9 (Quad9 Foundation)" },
  "208.67.222.222": { service: "OpenDNS public resolver", operator: "Cisco OpenDNS" }, "208.67.220.220": { service: "OpenDNS public resolver", operator: "Cisco OpenDNS" },
  "94.140.14.14": { service: "AdGuard DNS", operator: "AdGuard" }, "94.140.15.15": { service: "AdGuard DNS", operator: "AdGuard" },
  "76.76.2.0": { service: "Control D public DNS", operator: "Control D" }, "185.228.168.9": { service: "CleanBrowsing DNS", operator: "CleanBrowsing" },
  "2001:4860:4860::8888": { service: "Google Public DNS", operator: "Google" }, "2606:4700:4700::1111": { service: "Cloudflare public DNS resolver", operator: "Cloudflare" },
  "2620:fe::fe": { service: "Quad9 public DNS resolver", operator: "Quad9 (Quad9 Foundation)" },
};

const v4n = (ip: string): number => ip.split(".").reduce((a, o) => (a << 8) + Number(o), 0) >>> 0;
const inV4 = (ip: string, net: string, len: number) => (v4n(ip) >>> (32 - len)) === (v4n(net) >>> (32 - len)) || len === 0;
/** What kind of non-public address this is, in words. */
export function classify(ip: string): { cls: string; note: string } {
  const lc = ip.toLowerCase();
  if (lc.includes(":")) {
    if (lc === "::1") return { cls: "loopback", note: "the IPv6 loopback address: it always means this same machine" };
    if (/^f[cd]/.test(lc)) return { cls: "private (unique local)", note: "an IPv6 unique-local address (fc00::/7), the IPv6 equivalent of a private network" };
    if (/^fe[89ab]/.test(lc)) return { cls: "link-local", note: "an IPv6 link-local address (fe80::/10), valid only on one local network segment" };
    if (/^ff/.test(lc)) return { cls: "multicast", note: "an IPv6 multicast address, which targets a group and not one host" };
    if (/^2001:0?db8/.test(lc)) return { cls: "documentation", note: "an IPv6 documentation address (2001:db8::/32) reserved for examples" };
    return { cls: "reserved", note: "an IPv6 address in a reserved or special-use range" };
  }
  if (inV4(ip, "127.0.0.0", 8))
    return { cls: "loopback", note: `a loopback address (127.0.0.0/8): it always means the machine you are on and is never routed on the internet.${ip === "127.0.0.2" ? " 127.0.0.2 is also the conventional test address for DNS blocklists (a DNSBL answers 'listed' for it on purpose), so a blocklist hit for it says nothing about a real host." : ""}` };
  if (inV4(ip, "10.0.0.0", 8) || inV4(ip, "172.16.0.0", 12) || inV4(ip, "192.168.0.0", 16)) return { cls: "private", note: "a private network address (RFC 1918). It is reused inside many home and company networks, so it identifies no single host on the internet" };
  if (inV4(ip, "169.254.0.0", 16)) return { cls: "link-local", note: "a link-local address (169.254.0.0/16), assigned automatically on one network segment" };
  if (inV4(ip, "100.64.0.0", 10)) return { cls: "shared (carrier-grade NAT)", note: "a shared carrier-grade NAT address (100.64.0.0/10) used inside internet providers' networks" };
  if (inV4(ip, "0.0.0.0", 8)) return { cls: "this network", note: "a 'this network' address (0.0.0.0/8), not a real host" };
  if (inV4(ip, "192.0.2.0", 24) || inV4(ip, "198.51.100.0", 24) || inV4(ip, "203.0.113.0", 24)) return { cls: "documentation", note: "a documentation address reserved for examples (RFC 5737)" };
  if (inV4(ip, "198.18.0.0", 15)) return { cls: "benchmarking", note: "a network benchmarking address (198.18.0.0/15)" };
  if (inV4(ip, "224.0.0.0", 4)) return { cls: "multicast", note: "a multicast address, which targets a group and not one host" };
  if (inV4(ip, "240.0.0.0", 4)) return { cls: "reserved", note: "a reserved address (240.0.0.0/4)" };
  return { cls: "reserved", note: "an address in a special-use range that is not routed on the public internet" };
}

interface TorRelay { checked: boolean; found: boolean; exit: boolean; nickname?: string; last_seen?: string; flags?: string[] }

/** THREAT_IP_REPUTATION_GENERAL: where an IPv4 address stands on the public IP feeds, with every source named. */
export function createIpReputation(ctx: Ctx, feeds: ReturnType<typeof createIpFeeds>) {
  const cache = new TtlCache<Record<string, unknown>>(5 * 60_000, ctx.now);
  /** Asks the Tor Project's own relay directory about one address; the answer is the relay's own record. */
  async function tor(ip: string): Promise<TorRelay> {
    try {
      const r = await ctx.fetch(`https://onionoo.torproject.org/details?search=${encodeURIComponent(ip)}&fields=nickname,flags,last_seen,running,exit_addresses,or_addresses`, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(Math.min(Math.max(ctx.timeoutMs, 3000), 5000)) });
      if (!r.ok) return { checked: false, found: false, exit: false };
      const j = (await r.json()) as { relays?: { nickname?: string; flags?: string[]; last_seen?: string; running?: boolean; exit_addresses?: string[]; or_addresses?: string[] }[] };
      const mine = (j.relays ?? []).filter((x) => [...(x.exit_addresses ?? []), ...(x.or_addresses ?? []).map((a) => a.replace(/:\d+$/, ""))].includes(ip));
      const x = mine.find((m) => m.running && m.flags?.includes("Exit")) ?? mine[0];
      if (!x) return { checked: true, found: false, exit: false };
      return { checked: true, found: true, exit: !!(x.running && x.flags?.includes("Exit")), nickname: x.nickname, last_seen: x.last_seen, flags: x.flags };
    } catch {
      return { checked: false, found: false, exit: false };
    }
  }

  return async function reputation(raw: string): Promise<Record<string, unknown>> {
    const ip = raw.trim().replace(/^\[|\]$/g, "").replace(/:\d+$/, (m) => (raw.includes(".") ? "" : m)).replace(/\/32$/, "");
    if (!ip) throw new HttpError(400, "missing_ip");
    if (!isIP(ip)) throw new HttpError(400, "invalid_ip");
    const common = { ip, checked_at: iso(ctx.now()) };
    const known = KNOWN[ip.toLowerCase()];
    if (blockedAddress(ip)) {
      const c = classify(ip);
      return {
        ...common, ip_version: ip.includes(":") ? 6 : 4, reputation: "not_public", malicious: false, risk_score: null, detections: 0, sources_count: 0, flagged_by: "none",
        sources_checked: "none (private or reserved address)", address_class: c.cls, address_note: c.note, known_service: null, operator: null, feed_freshness: "not applicable", tor_relay: "not applicable",
      };
    }
    if (ip.includes(":")) {
      const net6 = await ipContext(ctx, ip);
      const proxied = net6.checked && net6.proxy === true;
      return {
        ...common, ip_version: 6, reputation: proxied ? "listed" : "not_checked", malicious: proxied, risk_level: proxied ? "MEDIUM" : null, risk_score: proxied ? 25 : null, detections: proxied ? 1 : 0, sources_count: net6.checked ? 1 : 0,
        flagged_by: proxied ? `${net6.source} proxy detection (known anonymising proxy or VPN address, often used to hide the origin of abuse)` : "none",
        sources_checked: net6.checked ? `${net6.source} (proxy, VPN and hosting flags); the IPv4 blocklists do not cover IPv6` : "none (the free feeds used here are IPv4 only)", address_class: "public", address_note: null, known_service: known?.service ?? null, operator: known?.operator ?? null,
        network_owner: net6.checked ? [net6.org, net6.asn].filter(Boolean).join(", ") || null : null, country: net6.country ?? null, hosting_provider: net6.checked ? !!net6.hosting : null, anonymising_proxy: net6.checked && net6.proxy !== undefined ? !!net6.proxy : null, network_source: net6.checked ? net6.source : null,
        feed_freshness: "not applicable", tor_relay: "not checked (IPv6)",
      };
    }
    const hit = cache.get(ip);
    if (hit) return hit;
    const [r, relay, net, bl] = await Promise.all([feeds.lookup(ip), tor(ip), ipContext(ctx, ip), dnsbl(ctx, ip)]);
    if (r.checked.length < 3) throw new HttpError(502, "sources_unavailable", { checked: r.checked.join(", ") });
    const listed = [...r.listed];
    const checked = [...r.checked];
    const already = listed.some((l) => l.name === "Tor exit list");
    if (relay.checked) {
      checked.push("Tor Project relay directory (Onionoo)");
      if (relay.exit && !already) listed.push({ name: "Tor Project relay directory (Onionoo)", what: "running Tor exit relay, widely used for anonymous abuse traffic" });
    }
    for (const l of bl.listed) listed.push({ name: l.name, what: l.what });
    checked.push(...bl.checked);
    if (net.checked && net.proxy && !known) listed.push({ name: `${net.source} proxy detection`, what: "known anonymising proxy or VPN address, often used to hide the origin of abuse" });
    const n = listed.length;
    const missing = [...r.missing, ...(relay.checked ? [] : ["Tor Project relay directory (Onionoo)"])].filter((m) => !(m === "Tor exit list" && relay.checked) && !(m.startsWith("Tor Project") && r.checked.includes("Tor exit list")));
    const torText = relay.checked ? (relay.found ? `${relay.exit ? "a running Tor exit relay" : "a Tor relay that is not an exit"}${relay.nickname ? ` named ${relay.nickname}` : ""}${relay.last_seen ? `, last seen ${relay.last_seen} UTC` : ""}` : "not a Tor relay") : "not checked";
    const body = {
      ...common, ip_version: 4, malicious: n > 0, detections: n, sources_count: checked.length,
      // 25 points per listing, capped; it counts listings and is not a probability
      risk_level: listed.some((l) => /Feodo|DROP|botnet/i.test(l.name + l.what)) || n >= 3 ? "CRITICAL" : n >= 2 ? "HIGH" : n >= 1 ? "MEDIUM" : "LOW",
      risk_score: Math.min(100, n * 25), reputation: n >= 3 ? "high_risk" : n >= 1 ? "listed" : "no_listing_found",
      flagged_by: listed.map((l) => `${l.name} (${l.what})`).join("; ") || "none",
      sources_checked: checked.join(", ") + (missing.length ? ` (not loaded, so not checked: ${missing.join(", ")})` : ""),
      address_class: "public", address_note: null, known_service: known?.service ?? null, operator: known?.operator ?? null,
      network_owner: net.checked ? [net.org, net.asn].filter(Boolean).join(", ") || null : null, country: net.country ?? null, hosting_provider: net.checked ? !!net.hosting : null, anonymising_proxy: net.checked && net.proxy !== undefined ? !!net.proxy : null, network_source: net.checked ? net.source : null,
      feed_freshness: `${r.fresh.length} lists fetched live, the oldest copy ${Math.max(0, ...r.fresh.map((f) => f.minutes_old))} min old (each is re-fetched every 1 to 6 hours)${relay.checked ? "; the Tor relay directory was asked just now" : ""}`, tor_relay: torText,
    };
    if (!missing.length) cache.set(ip, body);
    return body;
  };
}
