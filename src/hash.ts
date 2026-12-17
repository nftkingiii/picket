import { HttpError, UA, iso, TtlCache, type Ctx } from "./core.ts";
import { doh } from "./doh.ts";

const TYPES: Record<number, "md5" | "sha1" | "sha256"> = { 32: "md5", 40: "sha1", 64: "sha256" };

interface Circl {
  found: boolean;
  md5?: string;
  sha1?: string;
  fileName?: string;
  knownMalicious?: string;
}

async function circl(ctx: Ctx, type: string, h: string): Promise<Circl> {
  const r = await ctx.fetch(`https://hashlookup.circl.lu/lookup/${type}/${h}`, {
    headers: { "user-agent": UA, accept: "application/json" },
    signal: AbortSignal.timeout(ctx.timeoutMs),
  });
  if (r.status === 404) return { found: false };
  if (!r.ok) throw new Error(`circl_${r.status}`);
  const j = (await r.json()) as Record<string, unknown>;
  const s = (k: string) => (typeof j[k] === "string" ? (j[k] as string) : undefined);
  return { found: true, md5: s("MD5")?.toLowerCase(), sha1: s("SHA-1")?.toLowerCase(), fileName: s("FileName"), knownMalicious: s("KnownMalicious") };
}

/** Team Cymru Malware Hash Registry: TXT "<last seen epoch> <AV detection %>" when listed, NXDOMAIN when not. MD5 and SHA-1 only. */
async function cymru(ctx: Ctx, h: string): Promise<{ listed: boolean; pct?: number; lastSeen?: string }> {
  let a;
  try {
    a = await doh(ctx, "google", `${h}.hash.cymru.com`, "TXT");
  } catch {
    a = await doh(ctx, "cloudflare", `${h}.hash.cymru.com`, "TXT");
  }
  if (a.Status === 3) return { listed: false };
  if (a.Status !== 0) throw new Error(`cymru_rcode_${a.Status}`);
  const txt = a.Answer?.find((x) => x.type === 16)?.data.replace(/"/g, "").trim();
  if (!txt) return { listed: false };
  const [epoch, pct] = txt.split(/\s+/).map(Number);
  return { listed: true, pct: Number.isFinite(pct) ? pct : undefined, lastSeen: Number.isFinite(epoch) ? iso(epoch! * 1000) : undefined };
}

export function createHash(ctx: Ctx) {
  const cache = new TtlCache<Record<string, unknown>>(10 * 60_000, ctx.now);
  return async function check(raw: string): Promise<Record<string, unknown>> {
    const h = raw.trim().toLowerCase();
    if (!h) throw new HttpError(400, "missing_indicator", { hint: "give an MD5, SHA-1 or SHA-256 file hash" });
    const type = /^[0-9a-f]+$/.test(h) ? TYPES[h.length] : undefined;
    if (!type) throw new HttpError(400, "not_a_file_hash", { hint: "give an MD5 (32 hex), SHA-1 (40 hex) or SHA-256 (64 hex) file hash" });
    const hit = cache.get(h);
    if (hit) return hit;

    const sources: string[] = [];
    const flagged: string[] = [];
    let c: Circl | undefined;
    try {
      c = await circl(ctx, type, h);
      sources.push("CIRCL hashlookup");
      if (c.knownMalicious) flagged.push(`CIRCL hashlookup (${c.knownMalicious})`);
    } catch {
      /* counted below */
    }
    // Cymru keys on MD5 or SHA-1; for a SHA-256 use the MD5/SHA-1 that CIRCL maps it to
    const key = type === "sha256" ? (c?.md5 ?? c?.sha1) : h;
    let m: Awaited<ReturnType<typeof cymru>> | undefined;
    if (key) {
      try {
        m = await cymru(ctx, key);
        sources.push("Team Cymru Malware Hash Registry");
        if (m.listed) flagged.push(`Team Cymru MHR (${m.pct ?? "?"}% of AV engines)`);
      } catch {
        /* counted below */
      }
    }
    if (sources.length === 0) throw new HttpError(502, "sources_unavailable");

    const malicious = flagged.length > 0;
    const verdict = malicious ? "malicious" : c?.found ? "known_file_not_flagged" : "not_found";
    const body: Record<string, unknown> = {
      hash: h,
      hash_type: type,
      malicious,
      verdict,
      detections: flagged.length,
      flagged_by: flagged.join("; ") || "none",
      sources_checked: sources.join(", "),
      sources_count: sources.length,
      av_detection_pct: m?.pct ?? null,
      registry_last_seen: m?.lastSeen ?? null,
      file_name: c?.fileName ?? null,
      known_file: c?.found ?? false,
      checked_at: iso(ctx.now()),
    };
    cache.set(h, body);
    return body;
  };
}
