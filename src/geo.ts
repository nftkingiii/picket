import { isIP } from "node:net";
import { HttpError, getJson, iso, TtlCache, type Ctx } from "./core.ts";
import { realResolve, type Resolve } from "./ssl.ts";

interface Fix {
  source: string;
  country?: string;
  countryCode?: string;
  region?: string;
  city?: string;
  lat: number;
  lon: number;
  isp?: string;
}

const RESERVED = [
  /^0\./, /^10\./, /^127\./, /^169\.254\./, /^172\.(1[6-9]|2\d|3[01])\./, /^192\.168\./, /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./,
  /^22[4-9]\./, /^2[3-5]\d\./, /^192\.0\.2\./, /^198\.51\.100\./, /^203\.0\.113\./, /^198\.1[89]\./,
  /^::1?$/, /^f[cd]/i, /^fe[89ab]/i, /^ff/i, /^2001:db8/i,
];

const ANYCAST = new Set(["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220"]);

const num = (v: unknown) => (typeof v === "number" ? v : typeof v === "string" && v.trim() !== "" ? Number(v) : NaN);

async function ipApi(ctx: Ctx, ip: string): Promise<Fix> {
  const j = (await getJson(ctx, `http://ip-api.com/json/${ip}?fields=status,message,country,countryCode,regionName,city,lat,lon,isp,org,as`)) as Record<string, unknown>;
  if (j.status !== "success") throw new Error(String(j.message ?? "ip_api_fail"));
  return { source: "ip-api.com", country: j.country as string, countryCode: j.countryCode as string, region: j.regionName as string, city: j.city as string, lat: num(j.lat), lon: num(j.lon), isp: [j.isp, j.as].filter(Boolean).join(", ") };
}

async function ipinfo(ctx: Ctx, ip: string): Promise<Fix> {
  const j = (await getJson(ctx, `https://ipinfo.io/${ip}/json`)) as Record<string, unknown>;
  if (j.bogon || typeof j.loc !== "string") throw new Error("ipinfo_no_loc");
  const [lat, lon] = (j.loc as string).split(",").map(Number);
  return { source: "ipinfo.io", countryCode: j.country as string, region: j.region as string, city: j.city as string, lat: lat!, lon: lon!, isp: j.org as string };
}

async function ipwho(ctx: Ctx, ip: string): Promise<Fix> {
  const j = (await getJson(ctx, `https://ipwho.is/${ip}`)) as Record<string, unknown>;
  if (j.success !== true) throw new Error(String(j.message ?? "ipwho_fail"));
  const conn = (j.connection ?? {}) as Record<string, unknown>;
  return { source: "ipwho.is", country: j.country as string, countryCode: j.country_code as string, region: j.region as string, city: j.city as string, lat: num(j.latitude), lon: num(j.longitude), isp: [conn.isp, conn.asn ? `AS${conn.asn}` : ""].filter(Boolean).join(", ") };
}

/** Accepts 1.2.3.4, 1.2.3.4:80, 1.2.3.4/32, [::1]:80, a URL or a bare hostname; returns the bare address or hostname. */
export function cleanIp(raw: string): string {
  let s = raw.trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").replace(/[/?#].*$/, "");
  const v6 = s.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (v6) return v6[1]!;
  if (/^\d{1,3}(\.\d{1,3}){3}:\d+$/.test(s)) s = s.replace(/:\d+$/, "");
  return s.replace(/%.*$/, "");
}

/** Haversine-free distance score: plain squared degrees is enough to rank three readings of the same address. */
const dist = (a: Fix, b: Fix) => (a.lat - b.lat) ** 2 + ((a.lon - b.lon) * Math.cos((a.lat * Math.PI) / 180)) ** 2;

export function createGeo(ctx: Ctx, resolve: Resolve = realResolve) {
  const cache = new TtlCache<Record<string, unknown>>(30 * 60_000, ctx.now);
  return async function locate(raw: string): Promise<Record<string, unknown>> {
    let ip = cleanIp(raw);
    if (!ip) throw new HttpError(400, "missing_ip");
    let resolvedFrom: string | null = null;
    if (!isIP(ip)) {
      if (!/^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/i.test(ip)) throw new HttpError(400, "invalid_ip");
      const host = ip;
      const addrs = await resolve(host).catch(() => [] as string[]);
      const first = addrs.find((a) => isIP(a));
      if (!first) throw new HttpError(400, "does_not_resolve", { hint: "give an IP address, or a host name that resolves" });
      ip = first;
      resolvedFrom = host;
    }
    if (RESERVED.some((r) => r.test(ip))) {
      return {
        ip, country: null, country_code: null, region: null, city: null, latitude: null, longitude: null, isp: null, is_public: false,
        resolved_from: resolvedFrom, source: "none", sources_count: 0, sources_agree_country: 0, sources_agree_city: 0, other_readings: "none", anycast: false, checked_at: iso(ctx.now()),
      };
    }
    const hit = cache.get(ip);
    if (hit) return { ...hit, resolved_from: resolvedFrom };
    const got = await Promise.allSettled([ipApi(ctx, ip), ipinfo(ctx, ip), ipwho(ctx, ip)]);
    const fixes = got.filter((g): g is PromiseFulfilledResult<Fix> => g.status === "fulfilled").map((g) => g.value).filter((f) => Number.isFinite(f.lat) && Number.isFinite(f.lon));
    if (fixes.length === 0) throw new HttpError(502, "sources_unavailable");
    // the reading closest to the others is used, so one database that disagrees with the rest does not set the answer; ties go to ipwho.is, then ipinfo.io, then ip-api.com
    const rank = (f: Fix) => ["ipwho.is", "ipinfo.io", "ip-api.com"].indexOf(f.source);
    const spread = (f: Fix) => fixes.reduce((t, o) => t + (o === f ? 0 : dist(f, o)), 0);
    fixes.sort((a, b) => spread(a) - spread(b) || rank(a) - rank(b));
    const main = fixes[0]!;
    const agreeCountry = fixes.filter((f) => f.countryCode && f.countryCode === main.countryCode).length;
    const sameCity = fixes.filter((f) => f.city && main.city && f.city.toLowerCase() === main.city.toLowerCase()).length;
    const body: Record<string, unknown> = {
      ip,
      country: main.country ?? fixes.find((f) => f.country && f.countryCode === main.countryCode)?.country ?? main.countryCode ?? null,
      country_code: main.countryCode ?? null,
      region: main.region ?? null,
      city: main.city ?? null,
      latitude: Math.round(main.lat * 1e6) / 1e6,
      longitude: Math.round(main.lon * 1e6) / 1e6,
      isp: main.isp ?? fixes.find((f) => f.isp)?.isp ?? null,
      source: main.source,
      sources_count: fixes.length,
      sources_agree_country: agreeCountry,
      sources_agree_city: sameCity,
      other_readings: fixes.slice(1).map((f) => `${f.source}: ${[f.city, f.region, f.countryCode].filter(Boolean).join(", ")} (${f.lat}, ${f.lon})`).join("; ") || "none",
      is_public: true,
      resolved_from: resolvedFrom,
      anycast: ANYCAST.has(ip),
      checked_at: iso(ctx.now()),
    };
    cache.set(ip, body);
    return body;
  };
}
