import { isIP } from "node:net";
import { HttpError, getText, iso, TtlCache, type Ctx } from "./core.ts";
import { isPrivate } from "./url.ts";

type Cidr = [number, number]; // network, mask length

interface IpFeed {
  name: string;
  url: string;
  refreshMs: number;
  parse: (text: string) => { ips: Set<number>; cidrs: Cidr[] };
  ips: Set<number>;
  cidrs: Cidr[];
  loadedAt: number;
  loading?: Promise<void>;
}

export const ip4 = (s: string): number | null => {
  const m = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const p = m.slice(1).map(Number);
  return p.some((n) => n > 255) ? null : ((p[0]! << 24) | (p[1]! << 16) | (p[2]! << 8) | p[3]!) >>> 0;
};

const lines = (t: string) => t.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#") && !l.startsWith(";"));
const plainIps = (t: string) => ({ ips: new Set(lines(t).map((l) => ip4(l.split(/\s+/)[0]!)).filter((n): n is number => n !== null)), cidrs: [] });
/** IPsum counts how many public blocklists carry each address; 3 or more is its own recommended cut-off. */
const ipsum = (t: string) => ({ ips: new Set(lines(t).flatMap((l) => { const [a, n] = l.split(/\s+/); const v = ip4(a!); return v !== null && Number(n) >= 3 ? [v] : []; })), cidrs: [] });
const dshield = (t: string) => ({ ips: new Set<number>(), cidrs: lines(t).flatMap((l): Cidr[] => { const p = l.split(/\s+/); const v = ip4(p[0] ?? ""); const len = Number(p[2]); return v !== null && len >= 8 && len <= 32 ? [[v, len]] : []; }) });
const netset = (t: string) => {
  const ips = new Set<number>();
  const cidrs: Cidr[] = [];
  for (const l of lines(t)) {
    const [a, len] = l.split("/");
    const v = ip4(a!);
    if (v === null) continue;
    if (len) cidrs.push([v, Number(len)]);
    else ips.add(v);
  }
  return { ips, cidrs };
};
const torExit = (t: string) => ({ ips: new Set(lines(t).flatMap((l) => { const m = l.match(/^ExitAddress\s+(\S+)/); const v = m ? ip4(m[1]!) : null; return v === null ? [] : [v]; })), cidrs: [] });
const dropJson = (t: string) => ({
  ips: new Set<number>(),
  cidrs: lines(t).flatMap((l): Cidr[] => {
    try {
      const c = (JSON.parse(l) as { cidr?: string }).cidr;
      const [a, len] = (c ?? "").split("/");
      const v = ip4(a ?? "");
      return v !== null && len ? [[v, Number(len)]] : [];
    } catch {
      return [];
    }
  }),
});

export const SOURCES = [
  { name: "Feodo Tracker", url: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", min: 60, parse: plainIps, what: "botnet C2 server" },
  { name: "Spamhaus DROP", url: "https://www.spamhaus.org/drop/drop_v4.json", min: 360, parse: dropJson, what: "hijacked or criminal netblock" },
  { name: "Emerging Threats compromised IPs", url: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", min: 120, parse: plainIps, what: "known compromised host" },
  { name: "CINS Army", url: "https://cinsscore.com/list/ci-badguys.txt", min: 120, parse: plainIps, what: "active attacker" },
  { name: "FireHOL level 1", url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", min: 180, parse: netset, what: "on FireHOL's level 1 attack and malware blocklist" },
  { name: "blocklist.de", url: "https://lists.blocklist.de/lists/all.txt", min: 60, parse: plainIps, what: "reported for attacks in the last 48 hours" },
  { name: "Tor exit list", url: "https://check.torproject.org/exit-addresses", min: 60, parse: torExit, what: "Tor exit relay, widely used for anonymous abuse traffic" },
  { name: "GreenSnow", url: "https://blocklist.greensnow.co/greensnow.txt", min: 120, parse: plainIps, what: "brute-force and scanning source" },
  { name: "DShield top attackers", url: "https://feeds.dshield.org/block.txt", min: 180, parse: dshield, what: "network block with the most attack reports (SANS Internet Storm Center)" },
  { name: "Emerging Threats block list", url: "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt", min: 180, parse: netset, what: "address on the Emerging Threats firewall block list" },
  { name: "IPsum (3+ blocklists)", url: "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt", min: 360, parse: ipsum, what: "listed on three or more public blocklists" },
];

const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

export function createKev(ctx: Ctx) {
  let ids = new Set<string>();
  let entries = new Map<string, { added: string | null; ransomware: boolean; due: string | null }>();
  let loadedAt = 0;
  let loading: Promise<void> | undefined;
  const load = (): Promise<void> =>
    (loading ??= getText(ctx, KEV_URL, 60_000)
      .then((t) => {
        const rows = ((JSON.parse(t) as { vulnerabilities?: Record<string, string>[] }).vulnerabilities ?? []).filter((x) => x.cveID);
        if (rows.length === 0) throw new Error("empty_feed");
        entries = new Map(rows.map((x) => [x.cveID!.toUpperCase(), { added: x.dateAdded ?? null, ransomware: /known/i.test(x.knownRansomwareCampaignUse ?? ""), due: x.dueDate ?? null }]));
        ids = new Set(entries.keys());
        loadedAt = ctx.now();
      })
      .catch(() => undefined)
      .finally(() => {
        loading = undefined;
      }));
  return {
    async lookup(cve: string): Promise<boolean | null> {
      if (loadedAt === 0) await load();
      else if (ctx.now() - loadedAt > 6 * 3_600_000) void load();
      return loadedAt === 0 ? null : ids.has(cve.toUpperCase());
    },
    entry: (cve: string) => entries.get(cve.toUpperCase()) ?? null,
    warm: load,
  };
}

export function createIpFeeds(ctx: Ctx) {
  const feeds: (IpFeed & { what: string })[] = SOURCES.map((s) => ({
    name: s.name, url: s.url, refreshMs: s.min * 60_000, parse: s.parse, what: s.what, ips: new Set(), cidrs: [], loadedAt: 0,
  }));
  const load = (f: IpFeed): Promise<void> =>
    (f.loading ??= getText(ctx, f.url, 60_000)
      .then((t) => {
        const p = f.parse(t);
        if (p.ips.size + p.cidrs.length === 0) throw new Error("empty_feed");
        f.ips = p.ips;
        f.cidrs = p.cidrs;
        f.loadedAt = ctx.now();
      })
      .catch(() => undefined)
      .finally(() => {
        f.loading = undefined;
      }));
  async function ready() {
    // a feed that is still loading is waited for at most 5 s; after that the answer names it as not checked
    const all = Promise.all(
      feeds.map(async (f) => {
        if (f.loadedAt === 0) await load(f);
        else if (ctx.now() - f.loadedAt > f.refreshMs) void load(f);
      }),
    );
    let timer: ReturnType<typeof setTimeout> | undefined;
    await Promise.race([all, new Promise((r) => { timer = setTimeout(r, 5000); })]);
    clearTimeout(timer);
    return feeds.filter((f) => f.loadedAt > 0 && ctx.now() - f.loadedAt < 2 * f.refreshMs + 60 * 60_000);
  }
  async function lookup(ip: string) {
    const v = ip4(ip)!;
    const live = await ready();
    const listed = live.filter((f) => f.ips.has(v) || f.cidrs.some(([n, l]) => l === 0 || v >>> (32 - l) === n >>> (32 - l)));
    return { fresh: live.map((f) => ({ name: f.name, minutes_old: Math.max(0, Math.round((ctx.now() - f.loadedAt) / 60_000)) })), checked: live.map((f) => f.name), missing: feeds.filter((f) => !live.includes(f)).map((f) => f.name), listed: listed.map((f) => ({ name: f.name, what: f.what })) };
  }
  return { lookup, warm: () => Promise.all(feeds.map(load)) };
}

const HASH = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i;

/** THREAT_INTELLIGENCE_INDICATOR: malicious or not for an IPv4 address, domain, URL or file hash, from named public feeds. */
export function createThreat(
  ctx: Ctx,
  deps: { ipFeeds: ReturnType<typeof createIpFeeds>; kev?: ReturnType<typeof createKev>; hash: (h: string) => Promise<Record<string, unknown>>; urlSafe: (u: string) => Promise<Record<string, unknown>> },
) {
  const cache = new TtlCache<Record<string, unknown>>(5 * 60_000, ctx.now);
  return async function threat(raw: string): Promise<Record<string, unknown>> {
    const indicator = raw.trim();
    if (!indicator) throw new HttpError(400, "missing_indicator", { hint: "give an IPv4 address, domain, URL or MD5/SHA-1/SHA-256 hash" });
    const hit = cache.get(indicator.toLowerCase());
    if (hit) return hit;
    let body: Record<string, unknown>;
    if (HASH.test(indicator)) {
      const r = await deps.hash(indicator);
      body = {
        indicator, indicator_type: "file_hash", malicious: r.malicious, detections: r.detections, sources_count: r.sources_count,
        flagged_by: r.flagged_by, sources_checked: r.sources_checked, detail: r.verdict,
      };
    } else if (isIP(indicator)) {
      if (indicator.includes(":"))
        return { indicator, indicator_type: "ipv6", malicious: false, detections: 0, sources_count: 0, flagged_by: "none", sources_checked: "none (the free IP feeds used here are IPv4 only)", detail: "not_covered", checked_at: iso(ctx.now()) };
      if (isPrivate(indicator) || /^(22[4-9]|2[3-5]\d)\./.test(indicator))
        return { indicator, indicator_type: "non_public_ip", malicious: false, detections: 0, sources_count: 0, flagged_by: "none", sources_checked: "none (private, loopback and reserved addresses are in no public feed)", detail: "not_public", checked_at: iso(ctx.now()) };
      const r = await deps.ipFeeds.lookup(indicator);
      if (r.checked.length < 3) throw new HttpError(502, "sources_unavailable", { checked: r.checked.join(", ") });
      body = {
        indicator, indicator_type: "ipv4", malicious: r.listed.length > 0, detections: r.listed.length, sources_count: r.checked.length,
        flagged_by: r.listed.map((l) => `${l.name} (${l.what})`).join("; ") || "none", sources_checked: r.checked.join(", "),
        detail: r.listed.length ? "listed" : "not_listed",
      };
    } else if (/^CVE-\d{4}-\d{4,}$/i.test(indicator)) {
      const hit = deps.kev ? await deps.kev.lookup(indicator) : null;
      if (hit === null) throw new HttpError(502, "sources_unavailable", { checked: "CISA Known Exploited Vulnerabilities" });
      body = {
        indicator: indicator.toUpperCase(), indicator_type: "cve", malicious: hit, detections: hit ? 1 : 0, sources_count: 1,
        flagged_by: hit ? "CISA Known Exploited Vulnerabilities catalog (actively exploited in the wild)" : "none", sources_checked: "CISA Known Exploited Vulnerabilities catalog",
        detail: hit ? "known_exploited" : "not_in_kev",
      };
    } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(indicator) || /^[a-z0-9_-]+(\.[a-z0-9_-]+)*\.[a-z]{2,}(?:[/:?#].*)?$/i.test(indicator)) {
      const r = await deps.urlSafe(indicator);
      body = {
        indicator, indicator_type: /\//.test(indicator.replace(/^[a-z]+:\/\//i, "")) ? "url" : "domain", malicious: (r.detections as number) > 0,
        detections: r.detections, sources_count: r.sources_count, flagged_by: r.flagged_by, sources_checked: r.sources_checked, detail: r.verdict,
      };
    } else
      return { indicator, indicator_type: "unsupported", malicious: null, detections: 0, sources_count: 0, flagged_by: "none", sources_checked: "none (the free feeds used here list IPv4 addresses, domains, URLs, file hashes and CVE ids, not actor or technique names)", detail: "unsupported_indicator", checked_at: iso(ctx.now()) };
    body.checked_at = iso(ctx.now());
    cache.set(indicator.toLowerCase(), body);
    return body;
  };
}
