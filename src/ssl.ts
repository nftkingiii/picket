import { lookup as dnsLookup } from "node:dns/promises";
import { isIP } from "node:net";
import tls from "node:tls";
import { HttpError, iso, TtlCache, type Ctx } from "./core.ts";
import { isPrivate } from "./url.ts";

export interface CertProbe {
  authorized: boolean;
  authorizationError: string | null;
  protocol: string | null;
  cert: { subject?: { CN?: string }; issuer?: { CN?: string; O?: string }; subjectaltname?: string; valid_from?: string; valid_to?: string; fingerprint256?: string };
  /** the raw certificate as node reports it, used for the hostname match */
  raw: tls.PeerCertificate;
}

export type Resolve = (host: string) => Promise<string[]>;
export type Probe = (host: string, address: string, timeoutMs: number) => Promise<CertProbe>;

export const realResolve: Resolve = async (host) => (await dnsLookup(host, { all: true })).map((a) => a.address);

/** Real handshake to one pinned address with the host as SNI. The chain is checked by Node; a bad one is reported, not refused. */
const realProbe: Probe = (host, address, timeoutMs) =>
  new Promise((resolve, reject) => {
    const s = tls.connect({ host: address, port: 443, servername: isIP(host) ? undefined : host, rejectUnauthorized: false, timeout: timeoutMs }, () => {
      const raw = s.getPeerCertificate(true);
      const out: CertProbe = { authorized: s.authorized, authorizationError: s.authorized ? null : String(s.authorizationError), protocol: s.getProtocol(), cert: raw, raw };
      s.end();
      if (!raw || !raw.valid_to) reject(new Error("no_certificate"));
      else resolve(out);
    });
    s.on("timeout", () => {
      s.destroy();
      reject(new Error("timeout"));
    });
    s.on("error", (e) => reject(e));
  });

export function sslHost(raw: string): string {
  let s = raw.trim().toLowerCase();
  if (!s) throw new HttpError(400, "missing_host");
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, "").replace(/[/?#].*$/, "").replace(/^[^@]*@/, "");
  const v6 = s.match(/^\[([^\]]+)\](?::\d+)?$/);
  s = v6 ? v6[1]! : s.replace(/:\d+$/, "");
  s = s.replace(/\.$/, "");
  if (!isIP(s) && (!/^[a-z0-9_-]+(\.[a-z0-9_-]+)*\.[a-z0-9-]{2,}$/.test(s) || s.length > 253)) throw new HttpError(400, "invalid_host");
  return s;
}

const DAY = 86_400_000;

/** SSL_VERIFICATION_CERT: a live TLS handshake on port 443. */
export function createSsl(ctx: Ctx, resolve: Resolve = realResolve, probe: Probe = realProbe) {
  const cache = new TtlCache<Record<string, unknown>>(60_000, ctx.now);
  return async function check(rawHost: string): Promise<Record<string, unknown>> {
    const host = sslHost(rawHost);
    const hit = cache.get(host);
    if (hit) return hit;
    let addrs: string[];
    try {
      addrs = isIP(host) ? [host] : await resolve(host);
    } catch {
      addrs = [];
    }
    if (addrs.some((a) => isPrivate(a))) throw new HttpError(400, "private_address", { hint: "private, loopback and link-local hosts are never contacted" });
    const base = { host, port: 443, checked_at: iso(ctx.now()) };
    const fail = (verdict: string, error: string): Record<string, unknown> => ({
      ...base, certificate_valid: false, verdict, hostname_match: null, trusted_chain: null, expired: null, days_left: null, issuer: null, subject: null,
      valid_from: null, valid_to: null, tls_protocol: null, error,
    });
    let body: Record<string, unknown>;
    if (addrs.length === 0) body = fail("unreachable", "does_not_resolve");
    else {
      let p: CertProbe | undefined;
      let err = "connect_failed";
      for (const a of addrs.slice(0, 2)) {
        try {
          p = await probe(host, a, ctx.timeoutMs);
          break;
        } catch (e) {
          err = (e as { code?: string }).code ? String((e as { code?: string }).code) : (e as Error).message || err;
        }
      }
      if (!p) body = fail(err === "no_certificate" ? "no_certificate" : "unreachable", err);
      else {
        const from = Date.parse(p.cert.valid_from ?? "");
        const to = Date.parse(p.cert.valid_to ?? "");
        const now = ctx.now();
        const expired = now > to;
        const notYet = now < from;
        const mismatch = tls.checkServerIdentity(host, p.raw) !== undefined;
        const trusted = p.authorized || p.authorizationError === "ERR_TLS_CERT_ALTNAME_INVALID";
        const valid = trusted && !expired && !notYet && !mismatch;
        const verdict = expired ? "expired" : notYet ? "not_yet_valid" : mismatch ? "hostname_mismatch" : !trusted ? "untrusted_chain" : "valid";
        body = {
          ...base,
          certificate_valid: valid,
          verdict,
          hostname_match: !mismatch,
          trusted_chain: trusted,
          chain_error: p.authorizationError,
          expired,
          days_left: Math.floor((to - now) / DAY),
          issuer: p.cert.issuer?.O ?? p.cert.issuer?.CN ?? null,
          issuer_cn: p.cert.issuer?.CN ?? null,
          subject: p.cert.subject?.CN ?? null,
          valid_from: new Date(from).toISOString().replace(/\.\d{3}Z$/, "Z"),
          valid_to: new Date(to).toISOString().replace(/\.\d{3}Z$/, "Z"),
          tls_protocol: p.protocol,
          error: null,
        };
      }
    }
    cache.set(host, body);
    return body;
  };
}
