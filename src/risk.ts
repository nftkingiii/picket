import { HttpError, UA, iso, type Ctx } from "./core.ts";
import { blockedAddress } from "./guard.ts";
import type { createIpFeeds } from "./threat.ts";

export interface Hit { rule: string; weight: number; detail: string }
export interface Facts { hits: Hit[]; seen: string[]; unscored: string[] }

const SANCTIONED = ["iran", "north korea", "dprk", "syria", "cuba", "myanmar", "burma", "crimea"];
const DISPOSABLE = /\b(?:mailinator|guerrillamail|10minutemail|tempmail|temp-mail|yopmail|trashmail|sharklasers|getnada|dispostable|throwawaymail)(?:\.[a-z]+)?\b/i;
const MAJOR = new Set(["usd", "eur", "gbp", "$", "€", "£", "us$", "dollars", "euros", "pounds"]);
const NUM = (s: string) => Number(s.replace(/,/g, ""));

/** Rules read only what the text says. Nothing a rule does not find is treated as reassuring. */
export function extractFacts(text: string): Facts {
  const t = text.slice(0, 4000);
  const lc = t.toLowerCase();
  const hits: Hit[] = [], seen: string[] = [], unscored: string[] = [];
  const hit = (rule: string, weight: number, detail: string) => { hits.push({ rule, weight, detail }); };

  // amount
  const am = t.match(/(?:(usd|eur|gbp|ngn|inr|jpy|cad|aud|zar|kes|ghs|cny|brl|mxn|[$€£₦¥₹])\s?([\d][\d,]*(?:\.\d+)?)\s?(k|m)?)|(?:([\d][\d,]*(?:\.\d+)?)\s?(k|m)?\s?(usd|eur|gbp|ngn|inr|jpy|cad|aud|zar|kes|ghs|cny|brl|mxn|dollars|euros|pounds))/i);
  if (am) {
    const cur = (am[1] ?? am[6] ?? "").toLowerCase();
    let v = NUM(am[2] ?? am[4]!);
    const mult = (am[3] ?? am[5] ?? "").toLowerCase();
    if (mult === "k") v *= 1e3; if (mult === "m") v *= 1e6;
    seen.push(`amount ${v} ${cur || "(no currency)"}`);
    if (!cur || MAJOR.has(cur)) {
      if (v >= 10000) hit("large-amount", 0.25, `amount ${v} is 10,000 or more`);
      else if (v >= 5000) hit("large-amount", 0.15, `amount ${v} is 5,000 or more`);
      else if (v >= 1000) hit("large-amount", 0.05, `amount ${v} is 1,000 or more`);
      if (v >= 1000 && v % 1000 === 0 && /transfer|wire|send|payment|withdraw/.test(lc)) hit("round-amount", 0.05, "round amount");
    } else unscored.push(`amount in ${cur.toUpperCase()}: thresholds are set for USD, EUR and GBP, so the size is not scored`);
  }
  // countries
  const hc = SANCTIONED.filter((c) => new RegExp(`\\b${c}\\b`).test(lc));
  if (hc.length) hit("sanctioned-or-high-risk-country", 0.35, `mentions ${hc.join(", ")} (FATF call-for-action or comprehensively sanctioned)`);
  // payee
  if (/\b(?:new|first[- ]time|unknown|unfamiliar|never (?:paid|sent))\b[^.;,]{0,20}\b(?:payee|beneficiary|recipient|account)\b|\b(?:payee|beneficiary|recipient) (?:was )?(?:added|created) (?:just now|today|minutes ago|\d+ (?:minutes?|hours?) ago)/.test(lc)) hit("new-payee", 0.15, "new or unfamiliar payee");
  else if (/\b(?:existing|known|saved|regular|usual)\b[^.;,]{0,15}\b(?:payee|beneficiary|recipient)\b/.test(lc)) seen.push("known payee");
  // velocity
  const vel = lc.match(/(\d+)\s*(?:\w+\s){0,2}?(?:transactions?|payments?|attempts?|transfers?|orders?|purchases?|logins?)\s*(?:within|in|over|inside)\s*(?:the last |about |just )?(\d+)?\s*(minute|min|hour|hr|second|sec)s?/);
  if (vel) {
    const n = Number(vel[1]), span = Number(vel[2] ?? 1) * (/^(?:hour|hr)/.test(vel[3]!) ? 60 : /^sec/.test(vel[3]!) ? 1 / 60 : 1);
    seen.push(`${n} events in ${Math.round(span * 10) / 10} min`);
    if (n >= 5 && span <= 60) hit("velocity", 0.3, `${n} events within ${Math.round(span)} minutes`);
    else if (n >= 3 && span <= 10) hit("velocity", 0.25, `${n} events within ${Math.round(span)} minutes`);
  }
  const fl = lc.match(/(\d+)\s*(?:failed|declined|rejected|unsuccessful)\s*(?:login|log-in|attempt|payment|transaction|card|password|otp|pin)/);
  if (fl) { seen.push(`${fl[1]} failed attempts`); if (Number(fl[1]) >= 3) hit("failed-attempts", 0.25, `${fl[1]} failed attempts`); }
  // time
  const hr = lc.match(/\b(?:at\s)?([01]?\d|2[0-3]):([0-5]\d)\s?(am|pm)?\b/) ?? lc.match(/\bat\s(\d{1,2})\s?(am|pm)\b/);
  if (hr) {
    let h = Number(hr[1]);
    const ap = (hr.length === 4 ? hr[3] : hr[2])?.toLowerCase();
    if (ap === "pm" && h < 12) h += 12; if (ap === "am" && h === 12) h = 0;
    seen.push(`hour ${h}`);
    if (h >= 0 && h < 5) hit("odd-hours", 0.1, `at ${String(h).padStart(2, "0")}:00 local time`);
  }
  if (/\b(?:new|unrecognised|unrecognized|unknown|different)\s+(?:device|browser|phone|handset)\b|\bfirst (?:login|sign-?in) from\b/.test(lc)) hit("new-device", 0.15, "new or unrecognised device");
  if (/\b(?:vpn|tor\b|proxy|anonymi[sz]er|tor exit)/.test(lc)) hit("anonymised-connection", 0.2, "VPN, proxy or Tor mentioned");
  if (/\b(?:billing|shipping|delivery)\b[^.;]{0,30}\b(?:mismatch|differ|different|does not match|doesn't match)|\b(?:mismatch|different)\b[^.;]{0,20}\b(?:billing|shipping) address/.test(lc)) hit("address-mismatch", 0.2, "billing and shipping addresses differ");
  if (/\b(?:ip|geo\w*|location)\b[^.;]{0,30}\b(?:mismatch|differs?|different)\b[^.;]{0,25}\b(?:card|billing|account|country)|\b(?:country|card) mismatch\b/.test(lc)) hit("geo-mismatch", 0.25, "location does not match the card or account country");
  if (/\bcvv\b[^.;]{0,15}\b(?:fail|mismatch|wrong|incorrect|declined)|\b(?:fail\w*|wrong|incorrect)\b[^.;]{0,10}\bcvv\b/.test(lc)) hit("cvv-fail", 0.3, "CVV check failed");
  if (/\bavs\b[^.;]{0,15}\b(?:fail|mismatch|no match|declined)/.test(lc)) hit("avs-fail", 0.25, "AVS check failed");
  const age = lc.match(/account\s(?:was\s)?(?:opened|created|registered|is)\s*(?:just\s)?(\d+)?\s*(minute|hour|day|week|month|year)s?(?:\s(?:old|ago))?/);
  if (age) {
    const days = Number(age[1] ?? 1) * ({ minute: 1 / 1440, hour: 1 / 24, day: 1, week: 7, month: 30, year: 365 }[age[2]!] ?? 1);
    seen.push(`account age ${Math.round(days * 10) / 10} days`);
    if (days <= 7) hit("new-account", 0.2, `account is about ${Math.round(days * 10) / 10} days old`);
    else if (days <= 30) hit("new-account", 0.1, "account under a month old");
  }
  if (DISPOSABLE.test(t)) hit("disposable-email", 0.2, "disposable email domain");
  if (/\b(?:gift ?cards?|prepaid cards?|crypto(?:currency)?|bitcoin|usdt|western union|moneygram|wires?(?: transfer)?|money order)\b/.test(lc)) hit("hard-to-reverse-channel", 0.15, "gift card, crypto, wire or similar hard-to-reverse channel");
  if (/\b(?:urgent(?:ly)?|immediately|right now|within the hour|act now|don't tell|do not tell|keep (?:this )?secret)\b/.test(lc)) hit("pressure", 0.15, "urgency or secrecy wording");
  if (/\b(?:remote access|anydesk|teamviewer|screen shar)/.test(lc)) hit("remote-access", 0.3, "remote-access tool mentioned");
  if (/\b(?:guaranteed (?:returns?|profit)|double your|risk[- ]free|lottery|inheritance|romance|dating|advance fee|release fee|tax to claim|prize)\b/.test(lc)) hit("scam-pattern", 0.3, "wording typical of investment, advance-fee or romance scams");
  if (/\bchargebacks?\b/.test(lc) && !/\bno chargebacks?\b/.test(lc)) hit("chargeback-history", 0.25, "chargebacks mentioned");
  if (/\b(?:previously (?:flagged|reported)|known fraud|blacklisted|on a watch ?list|fraud (?:flag|report))\b/.test(lc)) hit("prior-flag", 0.4, "prior fraud flag mentioned");
  if (/\b(?:matches?|same as) (?:the )?(?:usual|normal|typical|home)\b|\bsame device\b/.test(lc)) seen.push("familiar pattern stated");
  return { hits, seen, unscored };
}

export const level = (s: number) => (s >= 0.75 ? "CRITICAL" : s >= 0.5 ? "HIGH" : s >= 0.25 ? "MEDIUM" : "LOW");
/** Noisy-or: each rule's weight is the chance it alone points to fraud; they combine as independent signals. */
export const combine = (hits: Hit[]) => Math.round((1 - hits.reduce((p, h) => p * (1 - h.weight), 1)) * 100) / 100;

const rank = (hits: Hit[]) => [...hits].sort((a, b) => b.weight - a.weight);
const OFAC = {
  eth: "https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists/sanctioned_addresses_ETH.txt",
  xbt: "https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists/sanctioned_addresses_XBT.txt",
};

export function createRisk(ctx: Ctx, ipFeeds: ReturnType<typeof createIpFeeds>) {
  const lists = new Map<string, { at: number; set: Set<string> }>();
  async function ofac(kind: "eth" | "xbt"): Promise<Set<string>> {
    const c = lists.get(kind);
    if (c && ctx.now() - c.at < 6 * 3600_000) return c.set;
    const r = await ctx.fetch(OFAC[kind], { headers: { "user-agent": UA }, signal: AbortSignal.timeout(Math.max(ctx.timeoutMs, 8000)) }).catch(() => null);
    if (!r?.ok) throw new HttpError(502, "sanctions_list_unavailable", { hint: "the OFAC address list could not be loaded, so no score is given" });
    const set = new Set((await r.text()).split(/\s+/).map((s) => s.trim().toLowerCase()).filter((s) => s.length > 20));
    if (set.size < 10) throw new HttpError(502, "sanctions_list_unavailable", { hint: "the OFAC address list looked empty" });
    lists.set(kind, { at: ctx.now(), set });
    return set;
  }
  async function rpc(method: string, params: unknown[]): Promise<any> {
    const r = await ctx.fetch("https://ethereum-rpc.publicnode.com", { method: "POST", headers: { "content-type": "application/json", "user-agent": UA }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }), signal: AbortSignal.timeout(Math.max(ctx.timeoutMs, 8000)) }).catch(() => null);
    if (!r?.ok) throw new HttpError(502, "chain_data_unavailable", { hint: "the transaction could not be read, so no score is given" });
    const j = (await r.json()) as { result?: unknown; error?: unknown };
    if (j.error) throw new HttpError(502, "chain_data_unavailable");
    return j.result;
  }

  function reply(subject: string, hits: Hit[], seen: string[], unscored: string[], extra: Record<string, unknown> = {}) {
    const score = combine(hits);
    const r = rank(hits);
    return {
      risk_level: level(score), risk_score: score, rules_triggered: hits.length, signals: r.map((h) => `${h.rule} (+${h.weight}): ${h.detail}`).join(" | ") || "none",
      facts_read: seen.join("; ") || "none", not_scored: unscored.join("; ") || "none",
      method: "Rule score: each triggered rule has a fixed weight; weights combine as 1 - product(1 - weight). Level: LOW below 0.25, MEDIUM from 0.25, HIGH from 0.5, CRITICAL from 0.75.",
      scope: "Scored only from the facts supplied and the sources named. Facts not supplied are not assumed to be fine, so LOW means no rule fired, not that the activity is safe.",
      subject_length: subject.length, ...extra, checked_at: iso(ctx.now()),
    };
  }

  async function fraud(raw: string): Promise<Record<string, unknown>> {
    const subject = raw.trim();
    if (!subject) throw new HttpError(400, "missing_subject");
    const { hits, seen, unscored } = extractFacts(subject);
    const extra: Record<string, unknown> = {};
    // public IPs in the text are looked up on the IP feeds; a feed that failed refuses rather than scoring lower
    const ips = [...new Set(subject.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [])].filter((ip) => ip.split(".").every((o) => Number(o) <= 255)).slice(0, 3);
    for (const ip of ips) {
      if (blockedAddress(ip)) { seen.push(`${ip} is a private address`); continue; }
      const r = await ipFeeds.lookup(ip);
      if (r.checked.length < 3) throw new HttpError(502, "sources_unavailable", { hint: "IP reputation feeds did not load, so the address could not be scored" });
      seen.push(`${ip} checked on ${r.checked.length} feeds`);
      if (r.listed.length) hits.push({ rule: "ip-on-blocklists", weight: Math.min(0.5, 0.25 + 0.1 * r.listed.length), detail: `${ip} listed by ${r.listed.map((l) => l.name).join(", ")}` });
      if (r.missing.length) unscored.push(`feeds not loaded for ${ip}: ${r.missing.join(", ")}`);
    }
    extra.ips_checked = ips.length;
    if (seen.length + hits.length < 2 && hits.length === 0) throw new HttpError(422, "insufficient_facts", { hint: "give concrete facts such as the amount, the payee, the country, the time, the device, recent attempts or the account age; with too few facts no level is given" });
    return reply(subject, hits, seen, unscored, extra);
  }

  async function tx(raw: string): Promise<Record<string, unknown>> {
    const t = raw.trim();
    if (!t) throw new HttpError(400, "missing_transaction");
    const evmHash = t.match(/\b0x[0-9a-fA-F]{64}\b/)?.[0];
    const btcHash = !evmHash && /^[0-9a-fA-F]{64}$/.test(t) ? t : null;
    const addr = !evmHash && !btcHash ? t.match(/^0x[0-9a-fA-F]{40}$/)?.[0] : null;
    if (addr) {
      const set = await ofac("eth");
      if (set.has(addr.toLowerCase())) return reply(addr, [{ rule: "ofac-sanctioned-address", weight: 0.95, detail: "the address is on the US Treasury OFAC sanctioned list" }], ["address screened against OFAC list"], [], { chain: "ethereum", screening: "OFAC sanctioned digital currency addresses (0xB10C mirror)" });
      throw new HttpError(422, "insufficient_facts", { ofac_listed: false, hint: "an address alone gives no transaction facts. It is not on the OFAC list, which says nothing more about it. Give a transaction hash or the transaction details" });
    }
    if (evmHash) {
      const [set, txn, rcpt] = await Promise.all([ofac("eth"), rpc("eth_getTransactionByHash", [evmHash]), rpc("eth_getTransactionReceipt", [evmHash])]);
      if (!txn) throw new HttpError(404, "transaction_not_found", { hint: "not found on Ethereum mainnet; other chains are not checked" });
      const hits: Hit[] = [], seen: string[] = [`Ethereum mainnet transaction ${evmHash.slice(0, 10)}…`];
      const from = String(txn.from).toLowerCase(), to = txn.to ? String(txn.to).toLowerCase() : null;
      if (set.has(from)) hits.push({ rule: "ofac-sanctioned-sender", weight: 0.95, detail: `sender ${from.slice(0, 8)}… is on the OFAC sanctioned list` });
      if (to && set.has(to)) hits.push({ rule: "ofac-sanctioned-recipient", weight: 0.95, detail: `recipient ${to.slice(0, 8)}… is on the OFAC sanctioned list (this includes Tornado Cash contracts)` });
      const eth = Number(BigInt(txn.value ?? "0x0") / 10n ** 14n) / 1e4;
      seen.push(`value ${eth} ETH`, rcpt ? (rcpt.status === "0x1" ? "succeeded" : "failed") : "pending");
      if (eth >= 1000) hits.push({ rule: "very-large-value", weight: 0.2, detail: `${eth} ETH moved` });
      else if (eth >= 100) hits.push({ rule: "large-value", weight: 0.1, detail: `${eth} ETH moved` });
      if (!to) hits.push({ rule: "contract-creation", weight: 0.1, detail: "the transaction deploys a contract" });
      const input = String(txn.input ?? "0x");
      if (input.startsWith("0x095ea7b3") && /f{40,}$/i.test(input)) hits.push({ rule: "unlimited-approval", weight: 0.2, detail: "grants an unlimited token allowance" });
      if (input.startsWith("0xa22cb465") && /0*1$/.test(input)) hits.push({ rule: "approval-for-all", weight: 0.2, detail: "approves a spender for every token of a collection" });
      if (rcpt && rcpt.status === "0x0") hits.push({ rule: "failed-transaction", weight: 0.05, detail: "the transaction reverted" });
      return reply(evmHash, hits, seen, [], { chain: "ethereum", screening: "OFAC sanctioned digital currency addresses (0xB10C mirror)", block: txn.blockNumber ? parseInt(txn.blockNumber, 16) : null });
    }
    if (btcHash) {
      const [set, r] = await Promise.all([ofac("xbt"), ctx.fetch(`https://blockstream.info/api/tx/${btcHash}`, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(Math.max(ctx.timeoutMs, 8000)) }).catch(() => null)]);
      if (r?.status === 404) throw new HttpError(404, "transaction_not_found", { hint: "not found on Bitcoin mainnet" });
      if (!r?.ok) throw new HttpError(502, "chain_data_unavailable", { hint: "the transaction could not be read, so no score is given" });
      const j = (await r.json()) as any;
      const addrs = (xs: any[], k: string) => xs.map((x) => String(x?.[k]?.scriptpubkey_address ?? "").toLowerCase()).filter(Boolean);
      const ins = addrs(j.vin ?? [], "prevout"), outs = (j.vout ?? []).map((o: any) => String(o.scriptpubkey_address ?? "").toLowerCase()).filter(Boolean);
      const hits: Hit[] = [], seen = [`Bitcoin transaction ${btcHash.slice(0, 10)}…`, `${ins.length} inputs, ${outs.length} outputs`, j.status?.confirmed ? "confirmed" : "unconfirmed"];
      if (ins.some((a) => set.has(a))) hits.push({ rule: "ofac-sanctioned-sender", weight: 0.95, detail: "an input address is on the OFAC sanctioned list" });
      if (outs.some((a: string) => set.has(a))) hits.push({ rule: "ofac-sanctioned-recipient", weight: 0.95, detail: "an output address is on the OFAC sanctioned list" });
      const btc = ((j.vout ?? []) as any[]).reduce((s, o) => s + (o.value ?? 0), 0) / 1e8;
      seen.push(`${Math.round(btc * 1e4) / 1e4} BTC out`);
      if (btc >= 100) hits.push({ rule: "large-value", weight: 0.15, detail: `${btc} BTC moved` });
      if (ins.length >= 50) hits.push({ rule: "many-inputs", weight: 0.1, detail: `${ins.length} inputs (consolidation or mixing pattern)` });
      if (outs.length >= 50) hits.push({ rule: "many-outputs", weight: 0.1, detail: `${outs.length} outputs (distribution or mixing pattern)` });
      if (!j.status?.confirmed) hits.push({ rule: "unconfirmed", weight: 0.03, detail: "not yet confirmed" });
      return reply(btcHash, hits, seen, [], { chain: "bitcoin", screening: "OFAC sanctioned digital currency addresses (0xB10C mirror)" });
    }
    // otherwise treat it as supplied details
    const f = extractFacts(t);
    const ips = [...new Set(t.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [])];
    if (ips.length) return fraud(t);
    if (f.hits.length === 0 && f.seen.length < 2) throw new HttpError(422, "insufficient_facts", { hint: "give a transaction hash (Ethereum 0x… or Bitcoin) or details such as amount, payee, country, time and device" });
    return reply(t, f.hits, f.seen, f.unscored);
  }
  return { fraud, tx };
}
