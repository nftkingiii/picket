import { UA, type Ctx } from "./core.ts";

const BASE = "https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists/sanctioned_addresses_";
export const TICKERS = ["ETH", "USDT", "USDC", "ARB", "BSC", "ETC", "XBT", "BCH", "BSV", "BTG", "LTC", "DASH", "ZEC", "XRP", "XVG", "TRX", "SOL", "XMR"];
export const SDN_SOURCE = "the OFAC SDN digital-currency address lists (US Treasury; mirrored daily by 0xB10C from the official SDN list)";

const B58 = "[1-9A-HJ-NP-Za-km-z]";
const KINDS: [string, RegExp][] = [
  ["Ethereum-style (Ethereum, Base, Arbitrum, Optimism, Polygon, BSC, and USDT or USDC on them)", /^0x[0-9a-fA-F]{40}$/],
  ["Bitcoin", new RegExp(`^(?:[13]${B58}{25,34}|bc1[ac-hj-np-z02-9]{11,71})$`, "i")],
  ["Litecoin", new RegExp(`^(?:[LM]${B58}{26,33}|ltc1[ac-hj-np-z02-9]{11,71})$`)],
  ["TRON", new RegExp(`^T${B58}{33}$`)],
  ["Monero", /^[48][0-9A-Za-z]{94}$/],
  ["XRP", new RegExp(`^r${B58}{24,34}$`)],
  ["Dash", new RegExp(`^X${B58}{33}$`)],
  ["Zcash", new RegExp(`^t1${B58}{33}$`)],
  ["Solana", new RegExp(`^${B58}{32,44}$`)],
];
export const LISTS_FOR: Record<string, string[]> = { "Ethereum-style": ["ETH", "USDT", "USDC", "ARB", "BSC", "ETC"], Bitcoin: ["XBT", "BCH", "BSV", "BTG"], Litecoin: ["LTC"], TRON: ["TRX", "USDT"], Monero: ["XMR"], XRP: ["XRP"], Dash: ["DASH"], Zcash: ["ZEC"], Solana: ["SOL"] };
export const listsFor = (kinds: string[]) => [...new Set(kinds.flatMap((k) => LISTS_FOR[Object.keys(LISTS_FOR).find((x) => k.startsWith(x)) ?? ""] ?? []))];
export const addrKind = (t: string): string | null => KINDS.find(([, re]) => re.test(t))?.[0] ?? null;

/** Every token that reads like an address on a chain we know, at most 25, in order of appearance. */
export function findAddresses(text: string): { address: string; kind: string }[] {
  const out: { address: string; kind: string }[] = [];
  const seen = new Set<string>();
  for (const m of text.matchAll(/\b0x[0-9a-fA-F]{40}\b|\b[A-Za-z0-9]{25,100}\b/g)) {
    const t = m[0];
    if (/^[0-9a-fA-F]{64}$/.test(t) || seen.has(t.toLowerCase())) continue;
    const kind = addrKind(t);
    if (!kind) continue;
    // a long all-letter word is prose, not an address
    if (!/\d/.test(t) && !t.startsWith("0x")) continue;
    seen.add(t.toLowerCase());
    out.push({ address: t, kind });
    if (out.length >= 25) break;
  }
  return out;
}

export const EVM_CHAINS: { name: string; url: string; native: string }[] = [
  { name: "Ethereum", url: "https://ethereum-rpc.publicnode.com", native: "ETH" },
  { name: "Base", url: "https://base-rpc.publicnode.com", native: "ETH" },
  { name: "Arbitrum One", url: "https://arbitrum-one-rpc.publicnode.com", native: "ETH" },
  { name: "Optimism", url: "https://optimism-rpc.publicnode.com", native: "ETH" },
  { name: "Polygon", url: "https://polygon-bor-rpc.publicnode.com", native: "POL" },
  { name: "BNB Smart Chain", url: "https://bsc-rpc.publicnode.com", native: "BNB" },
];

export function createSanctions(ctx: Ctx) {
  const cache = new Map<string, { at: number; set: Set<string> }>();
  const norm = (a: string) => (a.startsWith("0x") ? a.toLowerCase() : a);
  async function load(t: string): Promise<Set<string> | null> {
    const c = cache.get(t);
    if (c && ctx.now() - c.at < 6 * 3600_000) return c.set;
    let r: Response | null = null;
    for (let attempt = 0; attempt < 2 && !r?.ok; attempt++) r = await ctx.fetch(`${BASE}${t}.txt`, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(Math.max(ctx.timeoutMs, 8000)) }).catch(() => null);
    if (!r?.ok) return c?.set ?? null;
    const set = new Set((await r.text()).split(/\s+/).map((s) => s.trim()).filter((s) => s.length > 20).map(norm));
    if (set.size === 0) return c?.set ?? null;
    cache.set(t, { at: ctx.now(), set });
    return set;
  }
  /** Loads every list that is not fresh in memory; the answer names the lists that could not be loaded. */
  async function screen(addrs: string[], tickers: string[] = TICKERS): Promise<{ listed: Map<string, string[]>; loaded: string[]; missing: string[] }> {
    const got = await Promise.all(tickers.map(async (t) => [t, await load(t)] as const));
    const listed = new Map<string, string[]>();
    for (const [t, set] of got) if (set) for (const a of addrs) { const n = norm(a); if (set.has(n) || (!a.startsWith("0x") && set.has(n.toLowerCase()))) listed.set(a, [...(listed.get(a) ?? []), t]); }
    return { listed, loaded: got.filter(([, s]) => s).map(([t]) => t), missing: got.filter(([, s]) => !s).map(([t]) => t) };
  }
  return { screen, warm: () => screen([], TICKERS).then(() => undefined, () => undefined) };
}

async function post(ctx: Ctx, url: string, body: unknown, ms = 4500): Promise<any> {
  // one retry: a single dropped connection must not read as "not found"
  for (let attempt = 0; ; attempt++) {
    try { return await post1(ctx, url, body, ms); } catch (e) { if (attempt >= 1) throw e; await new Promise((r) => setTimeout(r, 250)); }
  }
}
async function post1(ctx: Ctx, url: string, body: unknown, ms: number): Promise<any> {
  const r = await ctx.fetch(url, { method: "POST", headers: { "content-type": "application/json", "user-agent": UA }, body: JSON.stringify(body), signal: AbortSignal.timeout(Math.min(ms, Math.max(ctx.timeoutMs, 4500))) });
  if (!r.ok) throw new Error(`http_${r.status}`);
  const j = (await r.json()) as { result?: unknown; error?: unknown };
  if (j.error) throw new Error("rpc_error");
  return j.result;
}
export type ChainHit = { chain: string; native: string; tx: any; receipt: any };
/** Looks an EVM hash up on six chains at once. `failed` lists chains that did not answer, so "not found" is never claimed for them. */
export async function findEvm(ctx: Ctx, hash: string): Promise<{ hit: ChainHit | null; notFound: string[]; failed: string[] }> {
  const res = await Promise.all(EVM_CHAINS.map(async (c) => {
    try {
      const tx = await post(ctx, c.url, { jsonrpc: "2.0", id: 1, method: "eth_getTransactionByHash", params: [hash] });
      if (!tx) return { c, state: "none" as const };
      const receipt = await post(ctx, c.url, { jsonrpc: "2.0", id: 1, method: "eth_getTransactionReceipt", params: [hash] }).catch(() => null);
      return { c, state: "found" as const, tx, receipt };
    } catch { return { c, state: "failed" as const }; }
  }));
  const f = res.find((x) => x.state === "found") as { c: (typeof EVM_CHAINS)[number]; tx: any; receipt: any } | undefined;
  return { hit: f ? { chain: f.c.name, native: f.c.native, tx: f.tx, receipt: f.receipt } : null, notFound: res.filter((x) => x.state === "none").map((x) => x.c.name), failed: res.filter((x) => x.state === "failed").map((x) => x.c.name) };
}
export async function findSolana(ctx: Ctx, sig: string): Promise<{ hit: any | null; failed: boolean }> {
  try {
    const r = await post(ctx, "https://solana-rpc.publicnode.com", { jsonrpc: "2.0", id: 1, method: "getTransaction", params: [sig, { encoding: "json", maxSupportedTransactionVersion: 0 }] }, 5000);
    return { hit: r ?? null, failed: false };
  } catch { return { hit: null, failed: true }; }
}
export async function findBitcoin(ctx: Ctx, hash: string): Promise<{ hit: any | null; failed: boolean }> {
  try {
    const r = await ctx.fetch(`https://blockstream.info/api/tx/${hash}`, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(Math.max(ctx.timeoutMs, 5000)) });
    if (r.status === 404 || r.status === 400) return { hit: null, failed: false };
    if (!r.ok) return { hit: null, failed: true };
    return { hit: await r.json(), failed: false };
  } catch { return { hit: null, failed: true }; }
}
