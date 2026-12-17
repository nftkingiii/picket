import { getJson, type Ctx } from "./core.ts";

/** DNS-over-HTTPS JSON answer, as Google and Cloudflare return it. */
export interface DohAnswer {
  Status: number;
  Answer?: { name: string; type: number; TTL: number; data: string }[];
}

export const RCODE: Record<number, string> = {
  0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
};

export const RESOLVERS = {
  google: "https://dns.google/resolve",
  cloudflare: "https://cloudflare-dns.com/dns-query",
  cloudflare_security: "https://security.cloudflare-dns.com/dns-query",
} as const;

export async function doh(ctx: Ctx, resolver: keyof typeof RESOLVERS, name: string, type: string): Promise<DohAnswer> {
  const url = `${RESOLVERS[resolver]}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  const j = (await getJson(ctx, url, { headers: { accept: "application/dns-json" } })) as DohAnswer;
  if (typeof j?.Status !== "number") throw new Error("bad_doh_reply");
  return j;
}
