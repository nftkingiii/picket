import { isIP } from "node:net";
import { HttpError, UA, iso, type Ctx } from "./core.ts";
import { chainId, createContract } from "./contract.ts";
import { EVM_CHAINS } from "./txrisk.ts";

/** An answer for a question that names nothing to check: 200, no grade, and what would make an answer possible. */
export const noInput = (ctx: Ctx, message: string, fields: Record<string, unknown> = {}) => ({ no_input: true, ...fields, message, checked_at: iso(ctx.now()) });

/** Turns "missing or unreadable input" refusals into a plain answer; refusals for misuse (private addresses, ports, schemes) still pass through. */
export async function orNoInput(ctx: Ctx, codes: string[], message: string, fields: Record<string, unknown>, run: () => Promise<Record<string, unknown>>): Promise<Record<string, unknown>> {
  try { return await run(); } catch (e) {
    if (e instanceof HttpError && codes.includes(e.code)) return noInput(ctx, message, fields);
    throw e;
  }
}

/** The first IP address in a sentence; failing that, the first host name, resolved to an address with DNS over HTTPS. */
export async function ipFromText(ctx: Ctx, raw: string): Promise<{ ip: string; from?: string } | null> {
  const s = raw.trim();
  const toks = s.split(/[\s,;()<>"']+/).map((x) => x.replace(/^\[|\]$/g, "").replace(/[.?!]+$/, "")).filter(Boolean);
  const valid = toks.find((x) => isIP(x));
  if (valid) return { ip: valid };
  const shaped = toks.find((x) => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(x));
  if (shaped) return { ip: shaped };
  const host = s.match(/\b(?:https?:\/\/)?((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,})\b/i)?.[1];
  if (!host) return null;
  try {
    const r = await ctx.fetch(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`, { headers: { "user-agent": UA, accept: "application/dns-json" }, signal: AbortSignal.timeout(Math.max(ctx.timeoutMs, 5000)) });
    const j = (await r.json()) as { Answer?: { type: number; data: string }[] };
    const a = j.Answer?.find((x) => x.type === 1)?.data;
    return a ? { ip: a, from: host } : null;
  } catch { return null; }
}

/** Asks for verified source on each chain at once; a chain whose lookup failed is asked once more and is reported as not checked, never as "not verified". */
export async function findVerified(contract: (a: string, c: string, s: string) => Promise<Record<string, unknown>>, addr: string, chains: string[]): Promise<{ ok: { chain: string; value: Record<string, unknown> } | null; notVerified: string[]; unavailable: string[] }> {
  const run = async (c: string) => { try { return { c, value: await contract(addr, c, "") }; } catch (e) { return { c, err: e instanceof HttpError && e.code === "contract_not_verified" ? "nv" : "unavailable" }; } };
  let res = await Promise.all(chains.map(run));
  const again = res.filter((r) => r.err === "unavailable");
  if (again.length && !res.some((r) => r.value)) { const second = await Promise.all(again.map((r) => run(r.c))); res = res.map((r) => second.find((s) => s.c === r.c) ?? r); }
  const hit = res.find((r) => r.value);
  return { ok: hit ? { chain: hit.c, value: hit.value! } : null, notVerified: res.filter((r) => r.err === "nv").map((r) => r.c), unavailable: res.filter((r) => r.err === "unavailable").map((r) => r.c) };
}

const CHAIN_WORD = /\b(ethereum|mainnet|sepolia|optimism|bsc|bnb|polygon|matic|base|arbitrum|avalanche|avax|linea|scroll|zksync|gnosis)\b/i;
export function createContractRoute(ctx: Ctx) {
  const contract = createContract(ctx);
  const nothing = (message: string, fields: Record<string, unknown> = {}) => ({
    audited: false, verdict: null, total_findings: 0, high: 0, medium: 0, low: 0, info: 0, vulnerability_count: 0, findings: "none", message, ...fields,
    scope: "No contract code was read, so nothing is concluded about it: a missing result is not a clean result.", checked_at: iso(ctx.now()),
  });
  return async function audit(addrRaw: string, chainRaw: string, pasted: string): Promise<Record<string, unknown>> {
    const text = addrRaw.trim();
    const src = pasted.trim() || (/\bpragma\s+solidity\b|\bcontract\s+\w+\s*(?:is\s+[\w\s,]+)?\{/.test(text) ? text : "");
    if (src) return contract("", chainRaw, src);
    const addr = text.match(/\b0x[0-9a-fA-F]{40}\b/)?.[0];
    if (!addr) return nothing(text ? "No contract address (0x followed by 40 hex characters) was found in the question, and no Solidity source was given, so there is nothing to audit. Send the address and the chain (for example Ethereum, Base, Arbitrum, Optimism, Polygon or BNB Chain), or paste the source." : "Nothing to audit was given. Send a contract address and its chain, or paste the Solidity source.", { audited_scope: "nothing" });
    const named = chainRaw.trim() || text.match(CHAIN_WORD)?.[1] || "";
    const known = named && chainId(named) !== null;
    const tryChains = known ? [named] : ["ethereum", "base", "arbitrum", "optimism", "polygon", "bsc"];
    const found = await findVerified(contract, addr, tryChains);
    if (found.ok) return { ...found.ok.value, chains_tried: tryChains.join(", ") };
    if (!found.notVerified.length) throw new HttpError(502, "sourcify_unavailable", { hint: "Sourcify did not answer, so nothing is concluded about this contract" });
    const code = await Promise.all(EVM_CHAINS.map(async (ch) => {
      try {
        const r = await ctx.fetch(ch.url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getCode", params: [addr, "latest"] }), signal: AbortSignal.timeout(5000) });
        const j = (await r.json()) as { result?: string };
        return { chain: ch.name, bytes: typeof j.result === "string" ? (j.result.length - 2) / 2 : -1 };
      } catch { return { chain: ch.name, bytes: -1 }; }
    }));
    const deployed = code.filter((x) => x.bytes > 0);
    const where = deployed.length ? `contract code exists on ${deployed.map((x) => `${x.chain} (${x.bytes} bytes)`).join(", ")}` : code.every((x) => x.bytes < 0) ? "the chains could not be queried for code just now" : "no contract code was found at this address on Ethereum, Base, Arbitrum, Optimism, Polygon or BNB Chain (it may be a wallet, not deployed, or on another chain)";
    return nothing(`${addr} has no verified source on Sourcify for ${found.notVerified.join(", ")}${found.unavailable.length ? ` (Sourcify did not answer for ${found.unavailable.join(", ")}, so those were not checked)` : ""}${named && !known ? ` (the chain "${named}" is not supported here, so the common chains were tried)` : ""}, so its code was NOT audited. What was checked: Sourcify's verified-source records and the deployed bytecode size (${where}). What was not checked: what the code does, admin keys, liquidity and audits. This says nothing about whether the contract is safe. To get an audit, verify the source on Sourcify or the block explorer, or paste the Solidity here.`, { address: addr, chains_tried: tryChains.join(", "), bytecode: where });
  };
}
