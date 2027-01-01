import { HttpError, UA, iso, type Ctx } from "./core.ts";
import { blockedAddress } from "./guard.ts";
import type { createIpFeeds } from "./threat.ts";
import { mitigants, typologyHits } from "./typology.ts";
import { SDN_SOURCE, createSanctions, findAddresses, findBitcoin, findEvm, findSolana, listsFor } from "./txrisk.ts";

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
  { id: "scam-pattern", w: 0.3, re: /\b(?:guaranteed (?:returns?|profit)|double your|risk[- ]free|lottery|inheritance|romance|dating|advance fee|release fee|tax to claim|prize|airdrop|giveaway|investment opportunity|recovery (?:service|agent|expert)|(?:found|got|saw|received|met)\b[^.;,]{0,40}\b(?:on|via|through|from)\s+(?:telegram|discord|whatsapp|twitter|instagram|facebook|tiktok|reddit|social media|a dm|dm|an? (?:ad|advert|website|stranger))|\bstranger\b|\bmet (?:\w+ ){0,2}online)\b/, detail: "wording typical of investment, advance-fee or romance scams", calm: "no scam wording" },
  { id: "hard-to-reverse-channel", w: 0.15, re: /\b(?:gift ?cards?|prepaid cards?|crypto(?:currency)?|bitcoin|usdt|western union|moneygram|wires?(?: transfer)?|money order)\b/, detail: "gift card, crypto, wire or similar hard-to-reverse channel", calm: "no hard-to-reverse payment channel" },
  { id: "pressure", w: 0.15, re: /\b(?:urgent(?:ly)?|immediately|right now|within the hour|act now|don't tell|do not tell|keep (?:this )?secret)\b/, detail: "urgency or secrecy wording", calm: "no pressure wording" },
];
const PROTECT: [RegExp, (m: RegExpMatchArray) => string][] = [
  [/\b(?:regular|repeat|frequent|longtime|long-time)\s+(?:customer|client|buyer|shopper|member)\b/, () => "regular customer"],
  [/\b(?:usual|familiar|saved|same|regular|known|on-file|on file)\s+(?:card|payment method|bank account)\b/, () => "usual payment method"],
  [/\bsame\s+(?:billing |shipping |home |delivery )?address\b/, () => "same address as before"],
  [/\b(?:clean|spotless|good|perfect)\s+(?:history|record|track record|payment history)\b|\bno\s+(?:prior |previous )?(?:issues|problems|incidents)\b/, () => "clean history"],
  [/\bmy (?:friend|brother|sister|mother|father|mum|mom|dad|son|daughter|wife|husband|partner|colleague|landlord|cousin|uncle|aunt)\b/, () => "payee described as a friend or relative"],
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
    const cur0 = (am[1] ?? am[6] ?? "").toLowerCase();
    const cur = ({ dollars: "usd", euros: "eur", pounds: "gbp" } as Record<string, string>)[cur0] ?? cur0;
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
  for (const h of typologyHits(lc)) if (!hits.some((x) => x.rule === h.rule)) hits.push(h);
  for (const m of mitigants(lc)) protective.push(m);
  if (protective.includes("payment or change confirmed through a second channel")) for (const h of hits) if (h.rule === "invoice-redirection" || h.rule === "account-takeover") { h.weight = 0.3; h.detail += " (but it was confirmed through a second channel, which lowers it)"; }
  if (DISPOSABLE.test(t) && !hits.some((h) => h.rule === "disposable-email")) hit("disposable-email", 0.2, "disposable email domain");
  for (const [re, label] of PROTECT) { const m = lc.match(re); if (m && !negatedAt(lc, m.index!)) protective.push(label(m)); }
  return { hits, seen, unscored, protective: [...new Set(protective)] };
}

export const level = (s: number) => (s >= 0.75 ? "CRITICAL" : s >= 0.5 ? "HIGH" : s >= 0.25 ? "MEDIUM" : "LOW");
/** Noisy-or: each rule's weight is the chance it alone points to fraud; they combine as independent signals. */
export const combine = (hits: Hit[]) => Math.round((1 - hits.reduce((p, h) => p * (1 - h.weight), 1)) * 100) / 100;

const rank = (hits: Hit[]) => [...hits].sort((a, b) => b.weight - a.weight);
export function createRisk(ctx: Ctx, ipFeeds: ReturnType<typeof createIpFeeds>) {
  const sanctions = createSanctions(ctx);

  function reply(subject: string, hits: Hit[], seen: string[], unscored: string[], extra: Record<string, unknown> = {}, protective: string[] = [], screeningGap = false) {
    let score = combine(hits);
    // two or more calm facts soften a picture made only of weak signals; a strong signal is never softened
    const mitigated = protective.length >= 2 && hits.length > 0 && Math.max(...hits.map((h) => h.weight)) < 0.25 && hits.every((h) => ["large-amount", "round-amount", "card-not-present", "odd-hours", "new-device", "rush-delivery", "high-risk-merchant"].includes(h.rule));
    if (mitigated) score = Math.round(score * 0.6 * 100) / 100;
    // a sanctions list that did not load must never make a result look safer: without a hit the level is withheld
    if (screeningGap && level(score) === "LOW") return nullReply(subject, `The sanctions screening could not be completed (${unscored.find((x) => x.startsWith("sanctions lists not loaded")) ?? "a list did not load"}), so no level is given: a LOW here would look like a clean screening. Facts read: ${seen.join("; ") || "none"}. Try again shortly.`, { ...extra, facts_read: seen.join("; ") || "none", assessment: "screening_incomplete" });
    const r = rank(hits);
    return {
      risk_level: level(score), risk_score: score, rules_triggered: hits.length, signals: r.map((h) => `${h.rule} (+${h.weight}): ${h.detail}`),
      mitigated,
      facts_read: seen.join("; ") || "none", low_risk_facts: protective.join("; ") || "none", not_scored: unscored.join("; ") || "none",
      method: "Rule score: each triggered rule has a fixed weight; weights combine as 1 - product(1 - weight). Level: LOW below 0.25, MEDIUM from 0.25, HIGH from 0.5, CRITICAL from 0.75.",
      scope: "Scored only from the facts supplied and the sources named. Facts not supplied are not assumed to be fine, so LOW means no rule fired, not that the activity is safe.",
      subject_length: subject.length, ...extra, checked_at: iso(ctx.now()),
    };
  }

  /** Nothing supports a level: risk_level and risk_score stay null, and the reply says what was checked and what would allow an assessment. */
  function nullReply(subject: string, message: string, extra: Record<string, unknown> = {}) {
    return {
      risk_level: null, risk_score: null, rules_triggered: 0, signals: [], facts_read: "none", low_risk_facts: "none", not_scored: "none", assessment: "not_possible", message,
      method: "No rule could be applied, so no level or score is given.", scope: "A missing level is not a clean result: it means there was nothing to assess.",
      subject_length: subject.length, ...extra, checked_at: iso(ctx.now()),
    };
  }

  async function fraud(raw: string): Promise<Record<string, unknown>> {
    const subject = raw.trim();
    if (!subject) return nullReply("", "No description was given. Tell me the facts of the case, for example the amount, the payee (new or known), the country of billing and card, the device, the account age, recent failed attempts and any chargebacks, and a rule-based level can be given.");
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
    if (hits.length === 0 && protective.length === 0 && seen.length < 2 && subject.trim().length < 100) return nullReply(subject, "Too few concrete facts to assess: no level is given, and this is not a LOW result. Add facts such as the amount, whether the payee is new or known, the billing and card countries, the device, the account age, recent failed attempts, chargebacks or how it was paid, and a rule-based score can be given.", { facts_read: seen.join("; ") || "none", low_risk_facts: protective.join("; ") || "none" });
    return reply(subject, hits, seen, unscored, extra, protective);
  }

  async function tx(raw: string): Promise<Record<string, unknown>> {
    const t = raw.trim();
    if (!t) return nullReply("", "No transaction was given. Send a transaction hash (Ethereum-style 0x…, Bitcoin or Solana), or the wallet address you want screened, or the facts of the transaction (amount, payee, countries, device) for a rule-based score.");
    const evmHash = t.match(/\b0x[0-9a-fA-F]{64}\b/)?.[0];
    const bareHash = !evmHash ? t.match(/\b[0-9a-fA-F]{64}\b/)?.[0] : undefined;
    const solSig = !evmHash && !bareHash ? t.match(/\b[1-9A-HJ-NP-Za-km-z]{86,90}\b/)?.[0] : undefined;
    const addrs = findAddresses(t);
    const facts = extractFacts(t);

    // ---- a transaction hash: look it up on every supported chain at once
    if (evmHash || bareHash || solSig) {
      const checked: string[] = [], failed: string[] = [];
      let found: { chain: string; hits: Hit[]; seen: string[]; extra: Record<string, unknown>; addrs: string[] } | null = null;
      const evm = evmHash ?? (bareHash ? "0x" + bareHash : undefined);
      const [e, btc, sol] = await Promise.all([evm ? findEvm(ctx, evm) : null, bareHash ? findBitcoin(ctx, bareHash) : null, solSig ? findSolana(ctx, solSig) : null]);
      if (e) { checked.push(...e.notFound); failed.push(...e.failed); }
      if (btc) (btc.failed ? failed : checked).push("Bitcoin");
      if (sol) (sol.failed ? failed : checked).push("Solana");
      const hits: Hit[] = [], seen: string[] = [];
      if (e?.hit) {
        const { tx: x, receipt: r, chain, native } = e.hit;
        const from = String(x.from).toLowerCase(), to = x.to ? String(x.to).toLowerCase() : null;
        const val = Number(BigInt(x.value ?? "0x0") / 10n ** 14n) / 1e4;
        seen.push(`${chain} transaction ${(evm as string).slice(0, 10)}…`, `value ${val} ${native}`, r ? (r.status === "0x1" ? "succeeded" : "failed") : "pending");
        const s = await sanctions.screen([from, ...(to ? [to] : [])], listsFor(["Ethereum-style"]));
        if (s.listed.has(from)) hits.push({ rule: "ofac-sanctioned-sender", weight: 0.95, detail: `sender ${from.slice(0, 8)}… is on the OFAC SDN list` });
        if (to && s.listed.has(to)) hits.push({ rule: "ofac-sanctioned-recipient", weight: 0.95, detail: `recipient ${to.slice(0, 8)}… is on the OFAC SDN list (this includes Tornado Cash contracts)` });
        if (val >= 1000) hits.push({ rule: "very-large-value", weight: 0.2, detail: `${val} ${native} moved` });
        else if (val >= 100) hits.push({ rule: "large-value", weight: 0.1, detail: `${val} ${native} moved` });
        if (!to) hits.push({ rule: "contract-creation", weight: 0.1, detail: "the transaction deploys a contract" });
        const input = String(x.input ?? "0x");
        if (input.startsWith("0x095ea7b3") && /f{40,}$/i.test(input)) hits.push({ rule: "unlimited-approval", weight: 0.2, detail: "grants an unlimited token allowance" });
        if (input.startsWith("0xa22cb465") && /0*1$/.test(input)) hits.push({ rule: "approval-for-all", weight: 0.2, detail: "approves a spender for every token of a collection" });
        if (r && r.status === "0x0") hits.push({ rule: "failed-transaction", weight: 0.05, detail: "the transaction reverted" });
        return reply(evm as string, hits, seen, s.missing.length ? [`sanctions lists not loaded: ${s.missing.join(", ")}`] : [], { chain, screening: SDN_SOURCE, block: x.blockNumber ? parseInt(x.blockNumber, 16) : null, also_checked: e.notFound.join(", ") || "none" }, [], s.missing.length > 0);
      }
      if (btc?.hit) {
        const j = btc.hit as any;
        const ins = ((j.vin ?? []) as any[]).map((x) => String(x?.prevout?.scriptpubkey_address ?? "")).filter(Boolean);
        const outs = ((j.vout ?? []) as any[]).map((o) => String(o.scriptpubkey_address ?? "")).filter(Boolean);
        const s = await sanctions.screen([...new Set([...ins, ...outs])], listsFor(["Bitcoin"]));
        seen.push(`Bitcoin transaction ${bareHash!.slice(0, 10)}…`, `${ins.length} inputs, ${outs.length} outputs`, j.status?.confirmed ? "confirmed" : "unconfirmed");
        if (ins.some((a) => s.listed.has(a))) hits.push({ rule: "ofac-sanctioned-sender", weight: 0.95, detail: "an input address is on the OFAC SDN list" });
        if (outs.some((a) => s.listed.has(a))) hits.push({ rule: "ofac-sanctioned-recipient", weight: 0.95, detail: "an output address is on the OFAC SDN list" });
        const btcOut = ((j.vout ?? []) as any[]).reduce((n, o) => n + (o.value ?? 0), 0) / 1e8;
        seen.push(`${Math.round(btcOut * 1e4) / 1e4} BTC out`);
        if (btcOut >= 100) hits.push({ rule: "large-value", weight: 0.15, detail: `${btcOut} BTC moved` });
        if (ins.length >= 50) hits.push({ rule: "many-inputs", weight: 0.1, detail: `${ins.length} inputs (consolidation or mixing pattern)` });
        if (outs.length >= 50) hits.push({ rule: "many-outputs", weight: 0.1, detail: `${outs.length} outputs (distribution or mixing pattern)` });
        if (!j.status?.confirmed) hits.push({ rule: "unconfirmed", weight: 0.03, detail: "not yet confirmed" });
        return reply(bareHash!, hits, seen, s.missing.length ? [`sanctions lists not loaded: ${s.missing.join(", ")}`] : [], { chain: "Bitcoin", screening: SDN_SOURCE }, [], s.missing.length > 0);
      }
      if (sol?.hit) {
        const j = sol.hit as any;
        const keys = ((j.transaction?.message?.accountKeys ?? []) as any[]).map((k) => (typeof k === "string" ? k : k.pubkey)).filter(Boolean);
        const s = await sanctions.screen(keys, listsFor(["Solana"]));
        seen.push(`Solana transaction ${solSig!.slice(0, 10)}…`, `${keys.length} accounts`, j.meta?.err ? "failed" : "succeeded");
        if (keys.some((k) => s.listed.has(k))) hits.push({ rule: "ofac-sanctioned-account", weight: 0.95, detail: "an account in the transaction is on the OFAC SDN list" });
        if (j.meta?.err) hits.push({ rule: "failed-transaction", weight: 0.05, detail: "the transaction failed" });
        return reply(solSig!, hits, seen, s.missing.length ? [`sanctions lists not loaded: ${s.missing.join(", ")}`] : [], { chain: "Solana", screening: SDN_SOURCE }, [], s.missing.length > 0);
      }
      // nothing found anywhere: say so and give no level
      const hash = (evmHash ?? bareHash ?? solSig) as string;
      return nullReply(hash, `${checked.length ? `No transaction with this hash was found on ${checked.join(", ")}` : "No chain could be searched just now"}${failed.length ? `${checked.length ? ", and" : ":"} ${failed.join(", ")} did not return a result (their free public nodes may not serve this lookup), so it was not checked there` : ""}. Because nothing was found there is nothing to assess and no risk level or score is given. Usual reasons (inferred, not confirmed): the hash is from another chain or a testnet, it is very new and not yet included in a block, or it has a typo. To assess it, give the chain, or the sender and recipient addresses and the amount, and a screening against the US sanctions list and the rule score can be given.`, { chains_checked: checked.join(", ") || "none", chains_not_answering: failed.join(", ") || "none", assessment: "transaction_not_found" });
    }

    // ---- addresses: screened against the OFAC SDN lists for every chain
    if (addrs.length) {
      const s = await sanctions.screen(addrs.map((a) => a.address), listsFor(addrs.map((a) => a.kind)));
      const listed = addrs.filter((a) => s.listed.has(a.address));
      const clear = addrs.filter((a) => !s.listed.has(a.address));
      const hits: Hit[] = listed.map((a) => ({ rule: "ofac-sanctioned-address", weight: 0.95, detail: `${a.address} is on the OFAC SDN list (${s.listed.get(a.address)!.join(", ")})` }));
      hits.push(...facts.hits);
      const extra = { chain: [...new Set(addrs.map((a) => a.kind))].join("; "), screening: SDN_SOURCE, addresses_checked: addrs.length, listed_addresses: listed.map((a) => a.address).join(", ") || "none", not_listed_addresses: clear.map((a) => a.address).join(", ") || "none", lists_loaded: s.loaded.join(", "), lists_not_loaded: s.missing.join(", ") || "none" };
      if (listed.length) return reply(t, hits, [`${addrs.length} address(es) screened`, ...facts.seen], s.missing.length ? [`sanctions lists not loaded: ${s.missing.join(", ")}`] : [], { ...extra, assessment: "prohibited" }, facts.protective);
      if (facts.hits.length) return reply(t, hits, [`${addrs.length} address(es) screened, none listed`, ...facts.seen], [...facts.unscored, ...(s.missing.length ? [`sanctions lists not loaded: ${s.missing.join(", ")}`] : [])], { ...extra, assessment: "rule_score" }, facts.protective, s.missing.length > 0);
      const lost = s.missing.length ? ` The lists for ${s.missing.join(", ")} could not be loaded just now, so a screening against those was not done.` : "";
      if (!s.missing.length) return reply(t, [], [`${addrs.length} address(es) screened, none listed`, ...facts.seen], facts.unscored, { ...extra, assessment: "screening_only" }, facts.protective);
      return nullReply(t, `Not listed: ${clear.map((a) => a.address).join(", ")} ${clear.length > 1 ? "do" : "does"} not appear on ${SDN_SOURCE}.${lost} Absence from a sanctions list is not proof that an address is safe: it says nothing about scams, stolen funds, mixers or a counterparty's own risk, so no risk level or score is given. For a fuller assessment add the amount, what the address is (exchange, contract, person), the chain and the reason for the payment.`, { ...extra, assessment: "not_listed" });
    }

    // ---- plain facts
    if (facts.hits.length === 0 && facts.protective.length === 0 && facts.seen.length < 2 && t.length < 100)
      return nullReply(t, "This does not contain a transaction hash, a wallet address or enough facts to assess, so no risk level or score is given. Send a transaction hash (Ethereum-style 0x…, Bitcoin or Solana), the wallet address to screen against the US sanctions list, or facts such as the amount, payee, countries, device and any history.", { assessment: "insufficient_input" });
    return reply(t, facts.hits, facts.seen, facts.unscored, {}, facts.protective);
  }

  return { fraud, tx, warm: sanctions.warm };
}
