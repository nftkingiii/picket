import { HttpError, UA, iso, type Ctx } from "./core.ts";
import { blockedAddress } from "./guard.ts";
import type { createIpFeeds } from "./threat.ts";

export interface Hit { rule: string; weight: number; detail: string }
export interface Facts { hits: Hit[]; seen: string[]; unscored: string[]; protective: string[] }

const DISPOSABLE = /\b(?:mailinator|guerrillamail|10minutemail|tempmail|temp-mail|yopmail|trashmail|sharklasers|getnada|dispostable|throwawaymail)(?:\.[a-z]+)?\b/i;
const MAJOR = new Set(["usd", "eur", "gbp", "$", "€", "£", "us$", "dollars", "euros", "pounds"]);
const NUM = (s: string) => Number(s.replace(/,/g, ""));
const WORDS: Record<string, number> = { one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10, eleven: 11, twelve: 12, fifteen: 15, twenty: 20 };
const NEG = /\b(?:no|not|without|never|none|zero|isn'?t|wasn'?t|aren'?t|hasn'?t|haven'?t|didn'?t|doesn'?t|free of|absence of|nothing)\b/;
/** Words that are themselves a subject: a negation never reaches past one ("no VPN card not present" negates VPN only). */
const STOP = new Set(["dispute", "disputes", "vpn", "proxy", "tor", "chargeback", "chargebacks", "cardnotpresent", "device", "browser", "payee", "beneficiary", "recipient", "email", "attempts", "cvv", "avs", "order", "orders", "payment", "payments", "transfer", "transfers", "wire", "login", "logins"]);
/** True when a negation word sits directly before position `idx`: at most two plain words in between, none of them a number. "card not present 2 chargebacks" is not negated; "no prior chargebacks" is. */
function negatedAt(clause: string, idx: number): boolean {
  const before = clause.slice(Math.max(0, idx - 40), idx);
  // the nearest negation word is the one that counts
  const all = [...before.matchAll(/\b(?:no|not|without|never|none|zero|isn'?t|wasn'?t|aren'?t|hasn'?t|haven'?t|didn'?t|doesn'?t|free of|absence of|nothing)\b/g)];
  const last = all[all.length - 1];
  if (!last) return false;
  const between = before.slice(last.index! + last[0].length).split(/\s+/).filter(Boolean);
  // "no history whatsoever of X": words that only say how much evidence there is do not use up the reach
  const rest = between.filter((w) => !BRIDGE.has(w.toLowerCase()));
  if (between.length > 7 || rest.length > 2) return false;
  return !rest.some((w) => /^\d/.test(w) || w in WORDS || STOP.has(w.toLowerCase()) || NEG_WORD.test(w));
}
const BRIDGE = new Set(["history", "record", "records", "recorded", "sign", "signs", "evidence", "report", "reports", "reported", "any", "prior", "previous", "whatsoever", "at", "all", "of", "for", "a", "the", "known", "past"]);
const NEG_WORD = /^(?:no|not|without|never|none|zero)$/i;

const COUNTRIES: [string, string][] = [
  ["nigeria", "NG"], ["united states", "US"], ["usa", "US"], ["america", "US"], ["united kingdom", "GB"], ["britain", "GB"], ["england", "GB"], ["canada", "CA"], ["ghana", "GH"], ["kenya", "KE"], ["south africa", "ZA"],
  ["india", "IN"], ["china", "CN"], ["russia", "RU"], ["ukraine", "UA"], ["germany", "DE"], ["france", "FR"], ["spain", "ES"], ["italy", "IT"], ["netherlands", "NL"], ["brazil", "BR"], ["mexico", "MX"], ["australia", "AU"],
  ["japan", "JP"], ["singapore", "SG"], ["united arab emirates", "AE"], ["dubai", "AE"], ["turkey", "TR"], ["pakistan", "PK"], ["bangladesh", "BD"], ["philippines", "PH"], ["indonesia", "ID"], ["vietnam", "VN"], ["iran", "IR"],
  ["north korea", "KP"], ["syria", "SY"], ["cuba", "CU"], ["myanmar", "MM"], ["ireland", "IE"], ["sweden", "SE"], ["norway", "NO"], ["poland", "PL"], ["romania", "RO"], ["egypt", "EG"], ["morocco", "MA"], ["saudi arabia", "SA"],
  ["israel", "IL"], ["argentina", "AR"], ["colombia", "CO"], ["ethiopia", "ET"], ["tanzania", "TZ"], ["uganda", "UG"], ["cameroon", "CM"], ["senegal", "SN"], ["ivory coast", "CI"], ["portugal", "PT"], ["switzerland", "CH"],
  ["belgium", "BE"], ["austria", "AT"], ["denmark", "DK"], ["finland", "FI"], ["greece", "GR"], ["thailand", "TH"], ["malaysia", "MY"], ["hong kong", "HK"], ["new zealand", "NZ"], ["south korea", "KR"],
];
const CODE_WORDS: Record<string, string> = { US: "US", UK: "GB", GB: "GB", NG: "NG", CA: "CA", IN: "IN", DE: "DE", FR: "FR", AU: "AU", ZA: "ZA", GH: "GH", KE: "KE", AE: "AE", CN: "CN", RU: "RU", BR: "BR" };
const ROLES: [string, RegExp][] = [
  ["billing", /billing|bill-to/], ["shipping", /shipping|delivery|ship(?:s|ped)? to/], ["card", /\bcard\b|issuer|issued|issuing|\bbank\b|\bbin\b/],
  ["ip", /\bip\b|geoloc|location|login from|logs? in from|connecting from|connected from|\bvpn exit\b/], ["phone", /\bphone\b|mobile|\bsim\b/],
];

/** Countries stated with a role (billing, card, IP, shipping, phone). A country with no comparison adds nothing. */
function countryRoles(t: string): { role: string; code: string; name: string }[] {
  const out: { role: string; code: string; name: string }[] = [];
  for (const clause of t.split(/[.;!?\n,]+/)) {
    const lc = clause.toLowerCase();
    const found: { idx: number; code: string; name: string }[] = [];
    for (const [n, c] of COUNTRIES) { const m = new RegExp(`\\b${n}\\b`).exec(lc); if (m) found.push({ idx: m.index, code: c, name: n }); }
    for (const m of clause.matchAll(/\b(US|UK|GB|NG|CA|IN|DE|FR|AU|ZA|GH|KE|AE|CN|RU|BR)\b/g)) found.push({ idx: m.index!, code: CODE_WORDS[m[1]!]!, name: m[1]! });
    for (const f of found) {
      const before = lc.slice(Math.max(0, f.idx - 45), f.idx);
      let best: { role: string; at: number } | null = null;
      for (const [role, re] of ROLES) { const g = new RegExp(re.source, "g"); let m; while ((m = g.exec(before))) if (!best || m.index > best.at) best = { role, at: m.index }; }
      if (best) out.push({ role: best.role, code: f.code, name: f.name });
    }
  }
  return out;
}

/** Looks for a pattern clause by clause. A match preceded by a negation in its own clause counts as the opposite fact. */
function scan(t: string, re: RegExp): "yes" | "negated" | "no" {
  let negated = false;
  for (const clause of t.split(/[.;!?\n,]+|\bbut\b/)) {
    const g = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
    let m;
    while ((m = g.exec(clause))) {
      if (negatedAt(clause, m.index)) negated = true;
      else return "yes";
      if (m[0] === "") g.lastIndex++;
    }
  }
  return negated ? "negated" : "no";
}

const RULES: { id: string; w: number; re: RegExp; detail: string; calm: string }[] = [
  { id: "card-not-present", w: 0.1, re: /\bcardnotpresent\b/, detail: "card-not-present transaction", calm: "card present" },
  { id: "new-payee", w: 0.15, re: /\b(?:new|first[- ]time|unknown|unfamiliar)\s+(?:payee|beneficiary|recipient)\b|\b(?:payee|beneficiary|recipient)\s+(?:was\s+)?(?:added|created)\s+(?:just now|today|\d+\s+(?:minutes?|hours?)\s+ago)|\bnever (?:paid|sent)\b/, detail: "new or unfamiliar payee", calm: "no new payee" },
  { id: "new-device", w: 0.15, re: /\b(?:new|unrecogni[sz]ed|unknown|different)\s+(?:device|browser|phone|handset)\b|\bfirst (?:login|sign-?in) from\b/, detail: "new or unrecognised device", calm: "no new device" },
  { id: "anonymised-connection", w: 0.2, re: /\b(?:vpn|tor exit|tor browser|\btor\b|proxy|anonymi[sz]er)/, detail: "VPN, proxy or Tor", calm: "no VPN, proxy or Tor" },
  { id: "disposable-email", w: 0.2, re: /\b(?:disposable|temporary|throwaway|burner|temp)\s+(?:e-?mail|address|inbox)|\be-?mail\b[^,;.]{0,25}\b(?:disposable|temporary|throwaway|burner)\b/, detail: "disposable email address", calm: "no disposable email" },
  { id: "address-mismatch", w: 0.2, re: /\b(?:billing|shipping|delivery)\b[^.;,]{0,40}\b(?:mismatch\w*|differ\w*|different|does not match|doesn'?t match|not match(?:ing)?)|\b(?:mismatch\w*|different)\b[^.;,]{0,20}\b(?:billing|shipping)\b/, detail: "billing and shipping addresses differ", calm: "no address mismatch" },
  { id: "cvv-fail", w: 0.3, re: /\bcvv\b[^.;,]{0,15}\b(?:fail\w*|mismatch\w*|wrong|incorrect|declined)|\b(?:fail\w*|wrong|incorrect)\b[^.;,]{0,10}\bcvv\b/, detail: "CVV check failed", calm: "no CVV failure" },
  { id: "avs-fail", w: 0.25, re: /\bavs\b[^.;,]{0,15}\b(?:fail\w*|mismatch\w*|no match|declined)/, detail: "AVS check failed", calm: "no AVS failure" },
  { id: "chargeback-history", w: 0.25, re: /\bcharge-?backs?\b|\bdisputes?\b/, detail: "chargebacks or disputes mentioned", calm: "no chargebacks" },
  { id: "prior-flag", w: 0.4, re: /\b(?:previously (?:flagged|reported)|known fraud(?:ster)?|blacklisted|watch ?list|fraud (?:flags?|reports?))\b/, detail: "prior fraud flag mentioned", calm: "no prior fraud flag" },
  { id: "remote-access", w: 0.3, re: /\b(?:remote access|anydesk|teamviewer|screen shar)/, detail: "remote-access tool mentioned", calm: "no remote-access tool" },
  { id: "scam-pattern", w: 0.3, re: /\b(?:guaranteed (?:returns?|profit)|double your|risk[- ]free|lottery|inheritance|romance|dating|advance fee|release fee|tax to claim|prize)\b/, detail: "wording typical of investment, advance-fee or romance scams", calm: "no scam wording" },
  { id: "hard-to-reverse-channel", w: 0.15, re: /\b(?:gift ?cards?|prepaid cards?|crypto(?:currency)?|bitcoin|usdt|western union|moneygram|wires?(?: transfer)?|money order)\b/, detail: "gift card, crypto, wire or similar hard-to-reverse channel", calm: "no hard-to-reverse payment channel" },
  { id: "pressure", w: 0.15, re: /\b(?:urgent(?:ly)?|immediately|right now|within the hour|act now|don't tell|do not tell|keep (?:this )?secret)\b/, detail: "urgency or secrecy wording", calm: "no pressure wording" },
];
const PROTECT: [RegExp, (m: RegExpMatchArray) => string][] = [
  [/\b(?:trusted|loyal|long-?standing|returning|established)\s+(?:customer|member|client|account)\b/, () => "trusted or returning customer"],
  [/\b(?:customer|member|client|account(?: holder)?)\s+(?:(?:for|since)\s+)?(?:over |more than |about )?(\d+)\s*(year|month)s?|\b(\d+)[- ](year|month)s?[- ](?:old )?(?:customer|member|client|account|history|relationship)/, (m) => `long-standing customer (${m[1] ?? m[3]} ${m[2] ?? m[4]}s)`],
  [/\b(?:usual|familiar|same|known|trusted|recogni[sz]ed|regular|registered)\s+(?:device|browser|phone|handset)\b/, () => "usual device"],
  [/\b(?:home|usual|saved|verified|registered)\s+address\b|\b(?:billing|shipping|delivery)(?: and (?:billing|shipping|delivery))? address(?:es)? (?:match|matches|is the same|are the same)\b|\bships? to (?:the )?(?:billing|home) address\b/, () => "usual or matching address"],
  [/\b(?:existing|known|saved|regular|usual|trusted)\s+(?:payee|beneficiary|recipient)\b/, () => "known payee"],
  [/\b(?:2fa|mfa|two-factor|3-?d ?secure|identity verified|kyc (?:passed|verified|complete)|otp (?:passed|verified)|passed (?:2fa|mfa|3-?d))\b/, () => "strong authentication or verification passed"],
  [/\b(?:avs|cvv)\b[^.;,]{0,12}\b(?:match(?:ed|es)?|pass(?:ed)?|ok)\b/, () => "card checks passed"],
];

/** Rules read only what the text says. Nothing a rule does not find is treated as reassuring except facts the text itself states as calm. */
export function extractFacts(text: string): Facts {
  let t = text.slice(0, 4000);
  t = t.replace(/\b(one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|fifteen|twenty)\b(?=\s+(?:\w+\s+){0,2}?(?:transactions?|payments?|attempts?|transfers?|orders?|purchases?|logins?|failed))/gi, (w) => String(WORDS[w.toLowerCase()]));
  t = t.replace(/\bcard[- ]not[- ]present\b|\bcnp\b/gi, "cardnotpresent").replace(/\b(device|browser|phone|handset)\s+(?:is\s+|was\s+)?(?:not|isn'?t|wasn'?t)\s+(?:recogni[sz]ed|known|trusted|familiar)\b/gi, "unrecognised $1");
  t = t.replace(/\b(avs|cvv)\s+(?:did not|didn'?t|does not|doesn'?t|was not|wasn'?t|has not|hasn'?t|never)\s+(?:fail\w*|mismatch\w*)/gi, "$1 passed");
  const lc = t.toLowerCase();
  const hits: Hit[] = [], seen: string[] = [], unscored: string[] = [], protective: string[] = [];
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
  // countries: only a mismatch between stated roles counts
  const cr = countryRoles(t);
  if (cr.length) {
    seen.push(`countries stated: ${[...new Set(cr.map((c) => `${c.role} ${c.name}`))].join(", ")}`);
    const roles = new Map<string, { code: string; name: string }>();
    for (const c of cr) if (!roles.has(c.role)) roles.set(c.role, c);
    const list = [...roles.entries()];
    const diffs: string[] = [];
    for (let i = 0; i < list.length; i++) for (let j = i + 1; j < list.length; j++) if (list[i]![1].code !== list[j]![1].code) diffs.push(`${list[i]![0]} ${list[i]![1].name} vs ${list[j]![0]} ${list[j]![1].name}`);
    if (diffs.length) hit("country-mismatch", 0.25, diffs.join("; "));
    else if (list.length >= 2) protective.push(`stated countries agree (${list.map(([r, c]) => `${r} ${c.name}`).join(", ")})`);
  }
  // velocity and failures
  const vel = lc.match(/(\d+)\s+(?:\w+\s+){0,2}?(?:transactions?|payments?|attempts?|transfers?|orders?|purchases?|logins?)\b[^.;]{0,30}?\b(?:within|in|over|inside)\s+(?:the last |about |just |an? )?(\d+)?\s*(minute|min|hour|hr|second|sec|day)s?\b/);
  if (vel && !/\b(?:no|not|without|never)\s*$/.test(lc.slice(0, vel.index ?? 0))) {
    const unit = vel[3]!;
    const span = Number(vel[2] ?? 1) * (/^(?:hour|hr)/.test(unit) ? 60 : /^sec/.test(unit) ? 1 / 60 : /^day/.test(unit) ? 1440 : 1);
    const n = Number(vel[1]);
    seen.push(`${n} events in ${Math.round(span * 10) / 10} min`);
    if (n >= 5 && span <= 60) hit("velocity", 0.3, `${n} events within ${Math.round(span)} minutes`);
    else if (n >= 3 && span <= 10) hit("velocity", 0.25, `${n} events within ${Math.round(span)} minutes`);
  }
  const fls = [...lc.matchAll(/(\d+)\s*(?:failed|declined|rejected|unsuccessful)\s*(?:login|log-in|attempt|payment|transaction|card|password|otp|pin)/g)];
  const fl = fls.length ? [fls[0]![0], String(Math.max(...fls.map((x) => Number(x[1]))))] : null;
  if (fl) { seen.push(`${fl[1]} failed attempts`); if (Number(fl[1]) >= 3) hit("failed-attempts", 0.25, `${fl[1]} failed attempts`); }
  else if (scan(lc, /\bfailed (?:login|attempt|payment|password)s?\b/) === "negated") protective.push("no failed attempts");
  // time
  const hr = lc.match(/\b(?:at\s)?([01]?\d|2[0-3]):([0-5]\d)\s?(am|pm)?\b/) ?? lc.match(/\bat\s(\d{1,2})\s?(am|pm)\b/);
  if (hr) {
    let h = Number(hr[1]);
    const ap = (hr.length === 4 ? hr[3] : hr[2])?.toLowerCase();
    if (ap === "pm" && h < 12) h += 12; if (ap === "am" && h === 12) h = 0;
    seen.push(`hour ${h}`);
    if (h >= 0 && h < 5) hit("odd-hours", 0.1, `at ${String(h).padStart(2, "0")}:00 local time`);
  }
  // account age
  const age = lc.match(/account\s(?:was\s)?(?:opened|created|registered|is)\s*(?:just\s)?(\d+)?\s*(minute|hour|day|week|month|year)s?(?:\s(?:old|ago))?/) ?? lc.match(/\b(\d+)[- ](minute|hour|day|week)s?[- ]old account/);
  let aged = false;
  if (age) {
    const days = Number(age[1] ?? 1) * ({ minute: 1 / 1440, hour: 1 / 24, day: 1, week: 7, month: 30, year: 365 }[age[2]!] ?? 1);
    seen.push(`account age ${Math.round(days * 10) / 10} days`);
    aged = true;
    if (days <= 7) hit("new-account", 0.2, `account is about ${Math.round(days * 10) / 10} days old`);
    else if (days <= 30) hit("new-account", 0.1, "account under a month old");
  }
  if (!aged && scan(lc, /\b(?:new|brand[- ]new|first[- ]time)\s+(?:account|customer|user|signup)\b/) === "yes") hit("new-account", 0.15, "new account or first-time customer");
  // rule table, with negation
  for (const r of RULES) {
    const s = scan(lc, r.re);
    if (s === "yes") hit(r.id, r.w, r.detail);
    else if (s === "negated") protective.push(r.calm);
  }
  if (DISPOSABLE.test(t) && !hits.some((h) => h.rule === "disposable-email")) hit("disposable-email", 0.2, "disposable email domain");
  for (const [re, label] of PROTECT) { const m = lc.match(re); if (m && !negatedAt(lc, m.index!)) protective.push(label(m)); }
  return { hits, seen, unscored, protective: [...new Set(protective)] };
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

  function reply(subject: string, hits: Hit[], seen: string[], unscored: string[], extra: Record<string, unknown> = {}, protective: string[] = []) {
    const score = combine(hits);
    const r = rank(hits);
    return {
      risk_level: level(score), risk_score: score, rules_triggered: hits.length, signals: r.map((h) => `${h.rule} (+${h.weight}): ${h.detail}`).join(" | ") || "none",
      facts_read: seen.join("; ") || "none", low_risk_facts: protective.join("; ") || "none", not_scored: unscored.join("; ") || "none",
      method: "Rule score: each triggered rule has a fixed weight; weights combine as 1 - product(1 - weight). Level: LOW below 0.25, MEDIUM from 0.25, HIGH from 0.5, CRITICAL from 0.75.",
      scope: "Scored only from the facts supplied and the sources named. Facts not supplied are not assumed to be fine, so LOW means no rule fired, not that the activity is safe.",
      subject_length: subject.length, ...extra, checked_at: iso(ctx.now()),
    };
  }

  async function fraud(raw: string): Promise<Record<string, unknown>> {
    const subject = raw.trim();
    if (!subject) throw new HttpError(400, "missing_subject");
    const { hits, seen, unscored, protective } = extractFacts(subject);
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
    if (hits.length === 0 && seen.length + protective.length < 2) throw new HttpError(422, "insufficient_facts", { hint: "give concrete facts such as the amount, the payee, the country, the time, the device, recent attempts or the account age; with too few facts no level is given" });
    return reply(subject, hits, seen, unscored, extra, protective);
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
    if (f.hits.length === 0 && f.seen.length + f.protective.length < 2) throw new HttpError(422, "insufficient_facts", { hint: "give a transaction hash (Ethereum 0x… or Bitcoin) or details such as amount, payee, country, time and device" });
    return reply(t, f.hits, f.seen, f.unscored, {}, f.protective);
  }
  return { fraud, tx };
}
