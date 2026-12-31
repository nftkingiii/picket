import { HttpError, UA, iso, type Ctx } from "./core.ts";
import { redactSecrets } from "./secreview.ts";

const CHAINS: Record<string, number> = { ethereum: 1, eth: 1, mainnet: 1, sepolia: 11155111, optimism: 10, op: 10, bsc: 56, bnb: 56, binance: 56, gnosis: 100, polygon: 137, matic: 137, pol: 137, base: 8453, arbitrum: 42161, arb: 42161, avalanche: 43114, avax: 43114, linea: 59144, scroll: 534352, zksync: 324 };
export const chainId = (c: string): number | null => (/^\d+$/.test(c) ? Number(c) : CHAINS[c.toLowerCase()] ?? null);

export interface CFinding { rule: string; severity: "HIGH" | "MEDIUM" | "LOW" | "INFO"; file: string; line: number; what: string; code: string }
interface Rule { id: string; sev: CFinding["severity"]; what: string; re: RegExp }
export const CRULES: Rule[] = [
  { id: "tx-origin", sev: "HIGH", what: "tx.origin used (phishable if used for authorisation)", re: /\btx\.origin\b/ },
  { id: "delegatecall", sev: "HIGH", what: "delegatecall runs foreign code in this contract's storage; check the target cannot be attacker-chosen", re: /\.delegatecall\s*\(|\bdelegatecall\s*\(/ },
  { id: "selfdestruct", sev: "HIGH", what: "selfdestruct can remove the contract and send its balance", re: /\b(?:selfdestruct|suicide)\s*\(/ },
  { id: "unchecked-low-level-call", sev: "MEDIUM", what: "low-level call whose success value is not captured", re: /^\s*(?:[\w.\[\]()]+)\.(?:call|send|staticcall)(?:\{[^}]*\})?\s*\([^;]*\)\s*;/ },
  { id: "ecrecover", sev: "MEDIUM", what: "raw ecrecover: check for a zero-address result and signature malleability / replay", re: /\becrecover\s*\(/ },
  { id: "timestamp", sev: "LOW", what: "block.timestamp (or now) used; miners can shift it by seconds", re: /\bblock\.timestamp\b|(?<![\w.])now\b(?!\w)/ },
  { id: "blockhash-random", sev: "MEDIUM", what: "blockhash or block.difficulty/prevrandao is predictable and is not a safe random source", re: /\bblockhash\s*\(|\bblock\.(?:difficulty|prevrandao|coinbase)\b/ },
  { id: "unchecked-block", sev: "LOW", what: "unchecked block disables overflow checks", re: /\bunchecked\s*\{/ },
  { id: "inline-assembly", sev: "LOW", what: "inline assembly bypasses compiler safety checks", re: /\bassembly\s*(?:\(\s*"memory-safe"\s*\)\s*)?\{/ },
  { id: "transfer-2300", sev: "LOW", what: "transfer/send forward a fixed 2300 gas and can break with smart-contract recipients", re: /\.(?:transfer|send)\s*\(\s*[^,()]+\)\s*;/ },
  { id: "tx-gasprice", sev: "INFO", what: "tx.gasprice used", re: /\btx\.gasprice\b/ },
  { id: "approve-max", sev: "INFO", what: "unlimited approval constant", re: /type\s*\(\s*uint(?:256)?\s*\)\s*\.max|0x[fF]{64}|2\s*\*\*\s*256\s*-\s*1/ },
];
const SEV: Record<string, number> = { HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };

/** Strips comments so patterns are not matched in prose. Keeps line numbers. */
function code(src: string): string[] {
  let inBlock = false;
  return src.split(/\r?\n/).map((l) => {
    let out = "";
    for (let i = 0; i < l.length; i++) {
      if (inBlock) { if (l[i] === "*" && l[i + 1] === "/") { inBlock = false; i++; } continue; }
      if (l[i] === "/" && l[i + 1] === "*") { inBlock = true; i++; continue; }
      if (l[i] === "/" && l[i + 1] === "/") break;
      out += l[i];
    }
    return out;
  });
}

export function auditSource(files: Record<string, string>): { findings: CFinding[]; pragmas: string[]; lines: number; safemath: boolean } {
  const findings: CFinding[] = [];
  const pragmas = new Set<string>();
  let lines = 0, safemath = false;
  for (const [file, src] of Object.entries(files)) {
    if (src.length > 1_500_000) continue;
    const ls = code(src);
    lines += ls.length;
    if (/SafeMath/.test(src)) safemath = true;
    let fnStart = -1, depth = 0, callLine = -1;
    ls.forEach((l, i) => {
      const pm = l.match(/pragma\s+solidity\s+([^;]+);/);
      if (pm) pragmas.add(pm[1]!.trim());
      for (const r of CRULES) if (r.re.test(l)) findings.push({ rule: r.id, severity: r.sev, file, line: i + 1, what: r.what, code: redactSecrets(l.trim()).slice(0, 100) });
      // reentrancy heuristic: a value-sending external call followed by a state write in the same function
      if (/\bfunction\b/.test(l)) { fnStart = i; callLine = -1; depth = 0; }
      depth += (l.match(/\{/g) ?? []).length - (l.match(/\}/g) ?? []).length;
      if (fnStart >= 0) {
        if (/\.call\s*\{\s*value|\.call\.value\s*\(|\.call\s*\(\s*""|\.call\s*\(\s*abi/.test(l) && callLine < 0) callLine = i;
        else if (callLine >= 0 && /^\s*[\w.]+(?:\[[^\]]*\])*\s*(?:-=|\+=|=)(?!=)\s*[^;]+;/.test(l) && !/^\s*(?:bool|uint\d*|bytes\d*|address)\b/.test(l.trim()) && !/\(\s*bool\b/.test(l)) {
          findings.push({ rule: "reentrancy-order", severity: "HIGH", file, line: callLine + 1, what: `external value call at line ${callLine + 1} is followed by a state write at line ${i + 1} (checks-effects-interactions order; heuristic, a guard may exist)`, code: redactSecrets(ls[callLine]!.trim()).slice(0, 100) });
          callLine = -1;
        }
        if (depth <= 0 && i > fnStart && /\}/.test(l)) { fnStart = -1; callLine = -1; }
      }
    });
  }
  const old = [...pragmas].filter((p) => /(?:\^|>=|=|~)?\s*0\.[0-7]\./.test(p) && !/0\.8/.test(p));
  if (old.length && !safemath)
    findings.push({ rule: "old-compiler-no-overflow-checks", severity: "MEDIUM", file: "(pragma)", line: 0, what: `Solidity ${old.join(", ")} predates built-in overflow checks and no SafeMath was seen`, code: `pragma solidity ${old[0]}` });
  return { findings, pragmas: [...pragmas], lines, safemath };
}

export function createContract(ctx: Ctx) {
  async function sourcify(chain: number, addr: string): Promise<any | null> {
    const r = await ctx.fetch(`https://sourcify.dev/server/v2/contract/${chain}/${addr}?fields=all`, { headers: { "user-agent": UA, accept: "application/json" }, signal: AbortSignal.timeout(Math.max(ctx.timeoutMs, 8000)) }).catch(() => null);
    if (!r) throw new HttpError(502, "sourcify_unavailable", { hint: "source could not be fetched, so nothing is concluded about this contract" });
    if (r.status === 404) return null;
    if (!r.ok) throw new HttpError(502, "sourcify_unavailable", { status: r.status });
    return r.json();
  }
  const toFiles = (j: any): Record<string, string> => Object.fromEntries(Object.entries((j?.sources ?? {}) as Record<string, { content?: string }>).filter(([, v]) => typeof v?.content === "string").map(([k, v]) => [k, v.content!]));

  return async function audit(addrRaw: string, chainRaw: string, pasted: string): Promise<Record<string, unknown>> {
    const addr = addrRaw.trim();
    let files: Record<string, string> = {};
    let origin = "";
    let meta: Record<string, unknown> = {};
    if (pasted.trim()) {
      files = { "pasted.sol": pasted };
      origin = "source supplied in the request (not verified against any chain)";
    } else {
      if (!addr) throw new HttpError(400, "missing_target", { hint: "give a contract address (0x…) and chain, or paste the Solidity source" });
      if (!/^0x[0-9a-fA-F]{40}$/.test(addr)) throw new HttpError(400, "invalid_address");
      const id = chainId(chainRaw.trim() || "ethereum");
      if (id === null) throw new HttpError(400, "unsupported_chain", { supported: Object.keys(CHAINS).join(", ") });
      const j = await sourcify(id, addr);
      if (!j) throw new HttpError(404, "contract_not_verified", { hint: "no verified source on Sourcify for this address, so it is NOT audited; this says nothing about whether it is safe", chain_id: id });
      files = toFiles(j);
      if (!Object.keys(files).length) throw new HttpError(404, "contract_not_verified", { hint: "Sourcify returned no source files" });
      origin = `Sourcify ${j.match ?? "verified"} match on chain ${id}`;
      meta = { contract_name: j.compilation?.name ?? null, compiler: j.compilation?.compilerVersion ?? null, match: j.match ?? null, chain_id: id };
      const impl = j.proxyResolution?.implementations?.[0]?.address;
      if (j.proxyResolution?.isProxy && impl) {
        meta.proxy = true; meta.implementation = impl;
        try {
          const ij = await sourcify(id, impl);
          if (ij) for (const [k, v] of Object.entries(toFiles(ij))) files[`impl:${k}`] = v;
          else meta.implementation_note = "implementation source is not verified, so only the proxy was reviewed";
        } catch { meta.implementation_note = "implementation source could not be fetched, so only the proxy was reviewed"; }
      }
    }
    const { findings, pragmas, lines, safemath } = auditSource(files);
    findings.sort((a, b) => SEV[b.severity]! - SEV[a.severity]! || a.file.localeCompare(b.file) || a.line - b.line);
    const n = (s: string) => findings.filter((f) => f.severity === s).length;
    return {
      address: addr || null, ...meta, source_origin: origin, files_reviewed: Object.keys(files).length, lines_reviewed: lines, solidity_pragmas: pragmas.join(", ") || "none found", safemath_present: safemath,
      high: n("HIGH"), medium: n("MEDIUM"), low: n("LOW"), info: n("INFO"), vulnerability_count: n("HIGH") + n("MEDIUM"), total_findings: findings.length,
      verdict: n("HIGH") ? "Needs changes" : n("MEDIUM") ? "Review recommended" : n("LOW") ? "Minor notes only" : n("INFO") ? "Informational notes only" : "No known patterns matched",
      findings: findings.slice(0, 30).map((f) => `${f.file}:${f.line} ${f.severity} ${f.rule}: ${f.what}`).join(" | ") || "none",
      rules_applied: CRULES.length + 2, scope: "Automated first pass using pattern rules over verified source. It is not a full audit: it does not follow logic, economics, access control design, upgrade paths or cross-contract flows, and 'no known patterns matched' does not mean the contract is safe.",
      checked_at: iso(ctx.now()),
    };
  };
}
