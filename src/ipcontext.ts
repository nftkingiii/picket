import { UA, type Ctx } from "./core.ts";
import { doh } from "./doh.ts";

/** Who runs an address and whether it is known to be a proxy, VPN or hosting range. */
export interface IpContext { checked: boolean; country?: string; org?: string; asn?: string; hosting?: boolean; proxy?: boolean; mobile?: boolean; source?: string }

export async function ipContext(ctx: Ctx, ip: string): Promise<IpContext> {
  const ms = Math.min(ctx.timeoutMs, 4000);
  try {
    const r = await ctx.fetch(`http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,isp,org,as,proxy,hosting,mobile`, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(ms) });
    if (r.ok) {
      const j = (await r.json()) as { status?: string; country?: string; isp?: string; org?: string; as?: string; proxy?: boolean; hosting?: boolean; mobile?: boolean };
      if (j.status === "success") return { checked: true, country: j.country, org: j.org || j.isp, asn: j.as, hosting: !!j.hosting, proxy: !!j.proxy, mobile: !!j.mobile, source: "ip-api.com" };
    }
  } catch { /* fall through to the second source */ }
  try {
    const r = await ctx.fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(ms) });
    if (r.ok) {
      const j = (await r.json()) as { success?: boolean; country?: string; connection?: { org?: string; isp?: string; asn?: number; type?: string } };
      if (j.success) return { checked: true, country: j.country, org: j.connection?.org || j.connection?.isp, asn: j.connection?.asn ? `AS${j.connection.asn}` : undefined, hosting: j.connection?.type === "hosting", proxy: undefined, source: "ipwho.is" };
    }
  } catch { /* unavailable */ }
  return { checked: false };
}

/** Public DNS blocklists that answer queries from shared resolvers. A 127.x answer means listed; NXDOMAIN means not listed. */
const ZONES: { zone: string; name: string; what: string }[] = [
  { zone: "bl.spamcop.net", name: "SpamCop blocklist", what: "recently seen sending spam" },
  { zone: "dnsbl.dronebl.org", name: "DroneBL", what: "botnet, proxy or attack source" },
  { zone: "psbl.surriel.com", name: "Passive Spam Block List", what: "spam source" },
  { zone: "ix.dnsbl.manitu.net", name: "NiX Spam DNSBL", what: "spam source" },
];

export async function dnsbl(ctx: Ctx, ip: string): Promise<{ listed: { name: string; what: string }[]; checked: string[]; missing: string[] }> {
  const rev = ip.split(".").reverse().join(".");
  const res = await Promise.all(ZONES.map(async (z) => {
    try {
      const a = await doh(ctx, "google", `${rev}.${z.zone}`, "A");
      if (a.Status === 3) return { z, state: "clear" as const };
      if (a.Status === 0 && a.Answer?.some((x) => /^127\./.test(x.data))) return { z, state: "listed" as const };
      return { z, state: a.Status === 0 ? ("clear" as const) : ("unknown" as const) };
    } catch { return { z, state: "unknown" as const }; }
  }));
  return { listed: res.filter((r) => r.state === "listed").map((r) => ({ name: r.z.name, what: r.z.what })), checked: res.filter((r) => r.state !== "unknown").map((r) => r.z.name), missing: res.filter((r) => r.state === "unknown").map((r) => r.z.name) };
}
