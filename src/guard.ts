import { lookup as dnsLookup } from "node:dns";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import { HttpError } from "./core.ts";

/** True for any address that must never be contacted: private, loopback, link-local, CGNAT, reserved, multicast, and IPv4 hidden inside IPv6. */
export function blockedAddress(raw: string): boolean {
  let ip = raw.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/%.*$/, "");
  const mapped = ip.match(/^(?:::ffff:|::)(\d+\.\d+\.\d+\.\d+)$/) ?? ip.match(/^64:ff9b::(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) ip = mapped[1]!;
  const hex = ip.match(/^(?:::ffff:|64:ff9b::)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hex) {
    const n = (parseInt(hex[1]!, 16) << 16) | parseInt(hex[2]!, 16);
    ip = [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
  }
  if (isIP(ip) === 4) {
    const [a, b, c] = ip.split(".").map(Number) as [number, number, number];
    return (
      ip === "168.63.129.16" || // Azure's own host service: looks public, but only machines inside Azure reach it
      a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) || (a === 192 && b === 0 && (c === 0 || c === 2)) ||
      (a === 198 && (b === 18 || b === 19)) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)
    );
  }
  if (isIP(ip) === 6) return ip === "::" || ip === "::1" || /^f[cd]/.test(ip) || /^fe[89ab]/.test(ip) || /^ff/.test(ip) || /^2001:(0)?db8/.test(ip) || /^2001:0?:/.test(ip) || /^fec0/.test(ip);
  return true; // not an address at all
}

export type LookupAll = (host: string) => Promise<string[]>;
const lookupOnce: LookupAll = (host) =>
  new Promise((res, rej) => dnsLookup(host, { all: true }, (e, a) => (e ? rej(e) : res(a.map((x) => x.address)))));
/** The system resolver can answer ENOTFOUND or EAI_AGAIN for a name that exists when it is busy, so a failure is asked once more. */
const systemLookup: LookupAll = async (host) => {
  try {
    return await lookupOnce(host);
  } catch (e) {
    if (!/ENOTFOUND|EAI_AGAIN|ETIMEOUT/.test(String((e as { code?: string }).code))) throw e;
    await new Promise((r) => setTimeout(r, 250));
    return lookupOnce(host);
  }
};

/** Checks a URL before any socket is opened: web schemes, ports 80 and 443 only, no credentials, and no address literal that is blocked. */
export function checkTarget(u: URL): void {
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new HttpError(400, "unsupported_scheme");
  if (u.username || u.password) throw new HttpError(400, "credentials_not_allowed");
  if (u.port && u.port !== "80" && u.port !== "443") throw new HttpError(400, "port_not_allowed", { hint: "only ports 80 and 443 are checked" });
  const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) throw new HttpError(400, "private_address", { hint: "private, loopback and reserved hosts are never contacted" });
  if (isIP(host)) {
    if (blockedAddress(host)) throw new HttpError(400, "private_address", { hint: "private, loopback and reserved hosts are never contacted" });
  } else if (!/^[a-z0-9_-]+(\.[a-z0-9_-]+)*\.[a-z0-9-]{2,}$/.test(host) || host.length > 253) throw new HttpError(400, "invalid_host");
}

export interface Timings {
  dns_ms: number | null;
  connect_ms: number | null;
  tls_ms: number | null;
  ttfb_ms: number;
  total_ms: number;
}
export interface Fetched {
  status: number;
  headers: Record<string, string>;
  body: string;
  bodyBytes: number;
  truncated: boolean;
  timings: Timings;
  address: string | null;
  tls: { valid_to: string | null; issuer: string | null } | null;
}

/**
 * One request to one URL. The address is checked at connect time, inside the socket's own DNS lookup, so a name that
 * answers with a public address to a first query and a private one to the next cannot be used to reach the private one.
 */
export function guardedRequest(u: URL, opts: { timeoutMs: number; maxBytes: number; lookup?: LookupAll; method?: string; accept?: string }): Promise<Fetched> {
  try {
    checkTarget(u);
  } catch (e) {
    return Promise.reject(e);
  }
  const resolveAll = opts.lookup ?? systemLookup;
  const t0 = performance.now();
  const ms = () => Math.round(performance.now() - t0);
  return new Promise((resolve, reject) => {
    let dnsAt: number | null = null, connectAt: number | null = null, tlsAt: number | null = null;
    let tls: Fetched["tls"] = null;
    let address: string | null = null;
    const lib = u.protocol === "https:" ? https : http;
    const req = lib.request(
      {
        protocol: u.protocol, hostname: u.hostname.replace(/^\[|\]$/g, ""), port: u.port || undefined, path: u.pathname + u.search, method: opts.method ?? "GET",
        headers: { "user-agent": "picket-miner/0.1", accept: opts.accept ?? "*/*", "accept-encoding": "identity" }, timeout: opts.timeoutMs, agent: false,
        lookup: ((host: string, o: { all?: boolean }, cb: (...a: unknown[]) => void) => {
          resolveAll(host).then(
            (addrs) => {
              dnsAt = ms();
              const bad = addrs.find((a) => blockedAddress(a));
              if (bad || addrs.length === 0) return cb(Object.assign(new Error("blocked_address"), { code: "EBLOCKED" }));
              address = addrs[0]!;
              if (o?.all) cb(null, addrs.slice(0, 1).map((a) => ({ address: a, family: isIP(a) })));
              else cb(null, addrs[0], isIP(addrs[0]!));
            },
            (e) => cb(e),
          );
        }) as never,
      },
      (res) => {
        const ttfb = ms();
        const chunks: Buffer[] = [];
        let n = 0, truncated = false;
        res.on("data", (c: Buffer) => {
          n += c.length;
          if (n <= opts.maxBytes) chunks.push(c);
          else if (!truncated) { truncated = true; res.destroy(); }
        });
        const done = () =>
          resolve({
            status: res.statusCode ?? 0, headers: Object.fromEntries(Object.entries(res.headers).map(([k, v]) => [k, Array.isArray(v) ? v.join(", ") : String(v ?? "")])),
            body: Buffer.concat(chunks).toString("utf8"), bodyBytes: n, truncated,
            timings: { dns_ms: dnsAt, connect_ms: connectAt === null ? null : Math.max(0, connectAt - (dnsAt ?? 0)), tls_ms: tlsAt === null || connectAt === null ? null : Math.max(0, tlsAt - connectAt), ttfb_ms: ttfb, total_ms: ms() },
            address, tls,
          });
        res.on("end", done);
        res.on("close", done);
        res.on("error", done);
      },
    );
    req.on("socket", (s) => {
      s.on("connect", () => (connectAt = ms()));
      s.on("secureConnect", () => {
        tlsAt = ms();
        try {
          const c = (s as import("node:tls").TLSSocket).getPeerCertificate();
          tls = { valid_to: c?.valid_to ? new Date(c.valid_to).toISOString().replace(/\.\d{3}Z$/, "Z") : null, issuer: c?.issuer?.O ?? c?.issuer?.CN ?? null };
        } catch { /* certificate details are optional */ }
      });
    });
    req.on("timeout", () => req.destroy(Object.assign(new Error("timeout"), { code: "ETIMEDOUT" })));
    req.on("error", (e) => reject(e));
    req.end();
  });
}
