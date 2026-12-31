import { HttpError, getJson, iso, type Ctx } from "./core.ts";

const NETWORKS: { name: string; re: RegExp; lengths: number[] }[] = [
  { name: "American Express", re: /^3[47]/, lengths: [15] },
  { name: "Visa", re: /^4/, lengths: [13, 16, 19] },
  { name: "Mastercard", re: /^(5[1-5]|2(2[2-9][1-9]|2[3-9]|[3-6]|7[01]|720))/, lengths: [16] },
  { name: "Discover", re: /^(6011|65|64[4-9]|622(12[6-9]|1[3-9]|[2-8]|9[01]|92[0-5]))/, lengths: [16, 17, 18, 19] },
  { name: "UnionPay", re: /^62/, lengths: [16, 17, 18, 19] },
  { name: "JCB", re: /^35(2[89]|[3-8])/, lengths: [16, 17, 18, 19] },
  { name: "Diners Club", re: /^(30[0-5]|3095|36|3[89])/, lengths: [14, 15, 16, 17, 18, 19] },
  { name: "Maestro", re: /^(5018|5020|5038|5893|6304|6759|676[1-3])/, lengths: [12, 13, 14, 15, 16, 17, 18, 19] },
];

export function network(digits: string) {
  return NETWORKS.find((n) => n.re.test(digits)) ?? null;
}

export function luhn(d: string): boolean {
  let sum = 0;
  for (let i = 0; i < d.length; i++) {
    let n = Number(d[d.length - 1 - i]);
    if (i % 2 === 1) { n *= 2; if (n > 9) n -= 9; }
    sum += n;
  }
  return d.length > 0 && sum % 10 === 0;
}

export function abaValid(d: string): boolean {
  if (!/^\d{9}$/.test(d)) return false;
  const n = [...d].map(Number);
  return (3 * (n[0]! + n[3]! + n[6]!) + 7 * (n[1]! + n[4]! + n[7]!) + (n[2]! + n[5]! + n[8]!)) % 10 === 0;
}

const IBAN_LEN: Record<string, number> = Object.fromEntries(
  "AD24 AE23 AL28 AT20 AZ28 BA20 BE16 BG22 BH22 BR29 BY28 CH21 CR22 CY28 CZ24 DE22 DK18 DO28 EE20 EG29 ES24 FI18 FO18 FR27 GB22 GE22 GI23 GL18 GR27 GT28 HR21 HU28 IE22 IL23 IQ23 IS26 IT27 JO30 KW30 KZ20 LB28 LC32 LI21 LT20 LU20 LV21 LY25 MC27 MD24 ME22 MK19 MR27 MT31 MU30 NL18 NO15 PK24 PL28 PS29 PT25 QA29 RO24 RS22 SA24 SC31 SE24 SI19 SK24 SM27 ST25 SV28 TL23 TN24 TR26 UA29 VA22 VG24 XK20"
    .split(" ").map((x) => [x.slice(0, 2), Number(x.slice(2))]),
);

export function ibanMod97(iban: string): boolean {
  const s = iban.slice(4) + iban.slice(0, 4);
  let rem = 0;
  for (const ch of s) {
    const v = /\d/.test(ch) ? ch : String(ch.charCodeAt(0) - 55);
    for (const c of v) rem = (rem * 10 + Number(c)) % 97;
  }
  return rem === 1;
}

/** Shows the first six and last four of a card number at most, and nothing identifying of an IBAN or routing number beyond its ends. */
export const maskCard = (d: string) => `${d.slice(0, 6)}${"*".repeat(Math.max(0, d.length - 10))}${d.slice(-4)}`;
const maskIban = (s: string) => `${s.slice(0, 4)}${"*".repeat(Math.max(0, s.length - 8))}${s.slice(-4)}`;
const maskAba = (s: string) => `${s.slice(0, 2)}*****${s.slice(-2)}`;

const NOTE = "This is a structural check only. It does not show that an account or card exists, is active, has funds, or belongs to anyone.";

interface Issuer { bank: string | null; country: string | null; type: string | null; scheme: string | null }

/** PAYMENT_METHOD_VERIFY_GENERAL. Nothing here stores or logs the number; only a BIN (the first 6 to 8 digits) is ever sent out. */
export function createPayment(ctx: Ctx) {
  async function issuer(bin: string): Promise<Issuer | null> {
    try {
      const j = (await getJson({ ...ctx, timeoutMs: Math.min(ctx.timeoutMs, 2500) }, `https://lookup.binlist.net/${bin}`, { headers: { "accept-version": "3" } })) as Record<string, any>;
      return { bank: j.bank?.name ?? null, country: j.country?.name ?? null, type: j.type ?? null, scheme: j.scheme ?? null };
    } catch {
      return null;
    }
  }
  const base = () => ({ checked_at: iso(ctx.now()), account_active: "not checked", note: NOTE });

  return async function verify(a: { bin?: string; card?: string; iban?: string; routing?: string }): Promise<Record<string, unknown>> {
    const given = [a.card, a.iban, a.routing, a.bin].filter((x) => x && x.trim());
    if (given.length === 0) throw new HttpError(400, "missing_payment_input", { hint: "give a BIN (6 to 8 digits), a card number, an IBAN or a US routing number" });

    let card = a.card?.replace(/[\s-]/g, "") ?? "";
    let iban = a.iban?.replace(/\s/g, "").toUpperCase() ?? "";
    const routing = a.routing?.replace(/[\s-]/g, "") ?? "";
    const bin = a.bin?.replace(/[\s-]/g, "") ?? "";
    // a full number or an IBAN given as the BIN is handled as what it is, never echoed back
    if (!card && /^\d{9,19}$/.test(bin)) card = bin;
    if (!iban && /^[A-Za-z]{2}\d{2}[A-Za-z0-9]{10,30}$/.test(bin)) iban = bin.toUpperCase();

    if (iban) {
      if (!/^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$/.test(iban)) throw new HttpError(400, "not_an_iban", { hint: "an IBAN is two letters, two check digits and up to 30 letters or digits" });
      const cc = iban.slice(0, 2), want = IBAN_LEN[cc];
      const lengthOk = want === undefined ? null : iban.length === want;
      const sumOk = ibanMod97(iban);
      return { ...base(), method: "iban", valid: sumOk && lengthOk === true, checksum_checked: true, checksum_ok: sumOk, length_ok: lengthOk, expected_length: want ?? null, length: iban.length, issuing_country: cc, country_uses_iban: want !== undefined, masked: maskIban(iban), network: "IBAN", issuing_bank: null, card_type: null };
    }
    if (routing) {
      if (!/^\d{9}$/.test(routing)) throw new HttpError(400, "not_a_routing_number", { hint: "a US ABA routing number is 9 digits" });
      const ok = abaValid(routing);
      return { ...base(), method: "aba_routing", valid: ok, checksum_checked: true, checksum_ok: ok, length_ok: true, length: 9, masked: maskAba(routing), network: "ABA routing number", issuing_bank: null, issuing_country: "US", card_type: null };
    }
    if (card) {
      if (!/^\d{12,19}$/.test(card)) throw new HttpError(400, "not_a_card_number", { hint: "a card number is 12 to 19 digits, spaces and dashes allowed" });
      const net = network(card);
      const lengthOk = net ? net.lengths.includes(card.length) : null;
      const sumOk = luhn(card);
      const info = net ? await issuer(card.slice(0, 8)) : null;
      return {
        ...base(), method: "card_number", valid: sumOk && lengthOk === true, checksum_checked: true, checksum_ok: sumOk, length_ok: lengthOk, length: card.length, masked: maskCard(card),
        network: net?.name ?? null, issuing_bank: info?.bank ?? null, issuing_country: info?.country ?? null, card_type: info?.type ?? null, issuer_lookup: info ? "binlist.net, sent only the first 8 digits" : "unavailable",
      };
    }
    if (!/^\d{6,8}$/.test(bin)) throw new HttpError(400, "not_a_bin", { hint: "a BIN is the first 6 to 8 digits of a card number" });
    const net = network(bin);
    const info = await issuer(bin);
    const known = !!net || !!info?.scheme;
    return {
      ...base(), method: "bin", valid: known, checksum_checked: false, checksum_ok: null, length_ok: null, bin, masked: `${bin}${"*".repeat(Math.max(0, 16 - bin.length))}`,
      network: net?.name ?? (info?.scheme ? info.scheme.replace(/^./, (c) => c.toUpperCase()) : null), issuing_bank: info?.bank ?? null, issuing_country: info?.country ?? null, card_type: info?.type ?? null,
      issuer_lookup: info ? "binlist.net" : "unavailable",
    };
  };
}
