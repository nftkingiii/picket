/** Fraud and payment-risk typologies read from free text. Each is a named pattern with a weight, the chance that the pattern alone points to fraud.
 *  A pattern preceded by a negation in its own clause ("no sign of card testing") does not count. */
export interface TypologyHit { rule: string; weight: number; detail: string }

interface Typology { id: string; w: number; detail: string; test: (lc: string) => RegExpMatchArray | boolean | null }

const NEG_BEFORE = /\b(?:no|not|without|never|none|zero|isn'?t|wasn'?t|hasn'?t|didn'?t|doesn'?t|free of|ruled out|nothing)\b[^.;,]{0,30}$/;
const has = (lc: string, re: RegExp) => {
  const g = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
  let m: RegExpExecArray | null;
  while ((m = g.exec(lc))) {
    const before = lc.slice(Math.max(0, m.index - 40), m.index);
    const clauseStart = Math.max(before.lastIndexOf("."), before.lastIndexOf(";"), before.lastIndexOf(","));
    if (!NEG_BEFORE.test(before.slice(clauseStart + 1))) return m;
    if (m[0] === "") g.lastIndex++;
  }
  return null;
};
const all = (lc: string, ...res: RegExp[]) => res.every((r) => has(lc, r));
const num = (s?: string) => (s ? Number(s.replace(/,/g, "")) : NaN);
const WORD_NUM: Record<string, number> = { two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10, eleven: 11, twelve: 12, fifteen: 15, twenty: 20 };
const n = (s?: string) => (s && s.toLowerCase() in WORD_NUM ? WORD_NUM[s.toLowerCase()]! : num(s));

const CHANGE_AFTER = /\b(?:e-?mail|phone|number|password|address|2fa|recovery)\b[^.;]{0,25}\b(?:was |were |is |got |been )?(?:chang|updat|replac)ed\b|\breset(?:ting)?\s+(?:their|the|his|her|my|your)?\s*password\b|\bpassword\s+(?:was\s+)?reset\b/;
const CHANGE = /\b(?:chang(?:ed|ing)|updat(?:ed|ing)|replac(?:ed|ing)|add(?:ed|ing))\b[^.;]{0,30}\b(?:e-?mail|phone|number|password|address|2fa|recovery|security (?:question|code))/;

export const TYPOLOGIES: Typology[] = [
  { id: "account-takeover", w: 0.7, detail: "pattern of account takeover: a new device or location, credential or contact details changed, then money moved out",
    test: (lc) => all(lc, /\b(?:new|unrecogni[sz]ed|unfamiliar|unknown|different|another)\s+(?:device|browser|location|country|ip)\b|\bfrom (?:a |another )?(?:new )?(?:country|device)\b|\bpassword reset\b/, new RegExp(CHANGE.source + "|" + CHANGE_AFTER.source), /\b(?:wire[sd]?|transfer(?:red)?|withdr[ae]w\w*|sent out|send out|payee|beneficiary|cash(?:ed)? out|drain\w*)\b/) },
  { id: "credential-change", w: 0.3, detail: "e-mail, phone or other contact details changed shortly before a payment",
    test: (lc) => has(lc, CHANGE) && has(lc, /\b(?:within|in|after)\s+(?:\d+|a few|five|ten)\s*(?:minutes?|mins?|hours?)\b|\bjust (?:now|before)\b|\bright (?:before|after)\b/) },
  { id: "sim-swap", w: 0.5, detail: "SIM swap or number port-out, which lets an attacker receive one-time codes",
    test: (lc) => has(lc, /\bsim[- ]?swap\w*|\bport(?:ed)?[- ]?out\b|\bnumber (?:was )?ported\b|\bsim (?:was )?(?:replaced|reissued)\b/) },
  { id: "invoice-redirection", w: 0.65, detail: "supplier or invoice payment redirected to new bank details, a classic business-email-compromise pattern",
    test: (lc) => has(lc, /\b(?:bank|banking|account|payment|remittance|iban|wire)\s+(?:details?|instructions?|information|number)\b[^.;]{0,50}\b(?:chang\w*|updat\w*|new|different|replac\w*)\b|\b(?:chang\w*|updat\w*|new|different)\b[^.;]{0,30}\b(?:bank|banking|account|iban)\s+(?:details?|instructions?|number)\b|\bnew (?:bank )?account\b[^.;]{0,30}\b(?:supplier|vendor|invoice)\b/) && has(lc, /\b(?:invoice|supplier|vendor|payable|contractor|landlord|lawyer|solicitor|escrow|closing)\b/) },
  { id: "lookalike-sender", w: 0.4, detail: "sender or domain looks like the real one with a small difference, typical of spoofing",
    test: (lc) => has(lc, /\b(?:look-?alike|spoof\w*|typo-?squat\w*|differs? (?:by|in) (?:one|a single|1) (?:letter|character|char)|one letter (?:off|different)|slightly different (?:domain|address|e-?mail)|free (?:webmail|e-?mail) (?:address|account))\b/) },
  { id: "refund-abuse", w: 0.4, detail: "refunds requested on most recent orders, including items tracking shows as delivered",
    test: (lc) => { const m = has(lc, /\b(\d+|two|three|four|five|six|seven|eight|nine|ten)\s+of\s+(?:their|his|her|the|our)?\s*(?:last|recent|previous)?\s*(\d+|two|three|four|five|six|seven|eight|nine|ten|twelve|twenty)\s+(?:orders?|purchases?|transactions?)/); const refund = has(lc, /\brefund|chargeback|claimed|claims?\b|dispute|return/); if (m && refund && n(m[1]) / n(m[2]) >= 0.5 && n(m[1]) >= 3) return m; return has(lc, /\b(?:never (?:arrived|received)|not received|item not received|inr|snad)\b[^.;]{0,80}\b(?:delivered|proof of delivery|signed)\b|\b(?:delivered|proof of delivery)\b[^.;]{0,60}\b(?:never (?:arrived|received)|not received)\b|\brefund(?:s|ed)? (?:abuse|on (?:most|every|all))\b|\bserial refund\w*|\bwardrob\w+/); } },
  { id: "mule-pass-through", w: 0.65, detail: "many incoming transfers from unrelated senders moved straight out, the pattern of a money-mule account",
    test: (lc) => all(lc, /\b(?:\d+|several|multiple|many|numerous|a series of|two|three|four|five|six|seven|eight|nine|ten)\s+(?:small |incoming |inbound )*(?:transfers?|deposits?|payments?|credits?)\b[^.;]{0,60}\b(?:unrelated|different|multiple|various|many|unknown|distinct|separate)\s+(?:senders?|payers?|people|individuals|accounts?|sources?|addresses|wallets|customers|parties)|\bfrom\s+(?:\d+|several|many|multiple|unrelated)\s+(?:unrelated |different |distinct )?(?:senders?|people|accounts?|individuals|addresses|wallets)/, /\b(?:immediately|quickly|straight away|same day|within (?:minutes|hours|a day)|within (?:a|one|two|\d+) (?:hours?|days?))\b[^.;]{0,60}\b(?:sen[dt]s?|forwarded?|moved?|transfer\w*|withdr\w+|cash\w* out|out)\b|\b(?:sen[dt]s?|forwarded?|moved?|transfer\w*|withdr\w+|cashed out)\b[^.;]{0,40}\b(?:\d{2,3}%|almost all|most of|nearly all|the rest)/) },
  { id: "multi-account-farm", w: 0.6, detail: "many accounts created from the same device, address or network, typical of bonus abuse or a mule farm",
    test: (lc) => has(lc, /\b(?:\d+|several|multiple|many|dozens of|two|three|four|five|six|seven|eight|nine|ten|twelve|twenty)\s+(?:\w+\s+){0,2}(?:accounts?|sign-?ups?|registrations?|profiles?|wallets?)\b[^.;]{0,90}\b(?:same|single|one|shared|identical|common)\s+(?:\w+\s+)?(?:device|ip|fingerprint|address|phone|email|card|browser)\b/) || has(lc, /\b(?:same|single|shared|identical)\s+(?:\w+\s+)?(?:device|ip|fingerprint|browser)\b[^.;]{0,90}\b(?:\d+|several|multiple|many|dozens of|ten|twelve|twenty)\s+(?:\w+\s+){0,2}(?:accounts?|sign-?ups?|registrations?)\b/) || has(lc, /\b(?:sign-?up|welcome|referral|promo\w*|new[- ]user)\s+(?:bonus|reward|credit|offer)\s+(?:abuse|farming)\b|\bbonus (?:abuse|hunting|farming)\b|\bmulti-?account\w*/) },
  { id: "executive-impersonation", w: 0.6, detail: "an urgent, confidential payment request that appears to come from a senior executive, often from a new or personal address (CEO fraud)",
    test: (lc) => has(lc, /\b(?:ceo|cfo|coo|cto|president|director|chairman|managing partner|boss|executive|founder|owner)\b/) && has(lc, /\b(?:urgent\w*|immediately|today|asap|confidential\w*|secret\w*|discreet\w*|quietly|before (?:noon|end of day|close))\b/) && has(lc, /\b(?:payment|pay|wire|transfer|invoice|gift cards?|remit\w*|send)\b/) && has(lc, /\b(?:new|personal|private|different|unusual|gmail|yahoo|outlook|hotmail|free)\s+(?:\w+\s+)?(?:e-?mail|email|address|number|whatsapp|account)\b|\bemail(?:ed)? from\b|\bmessage from\b|\bwhatsapp\b|\btext(?:ed)?\b/) },
  { id: "impossible-travel", w: 0.6, detail: "the same card or account used in two distant places within minutes or hours, which one person cannot do",
    test: (lc) => has(lc, /\b(?:card|account|login|log-?in|transaction|purchase|atm|swipe[ds]?|used|charged)\b[^.;]{0,120}\b(\d+|a few|two|three|four|five|ten|twenty|thirty|forty|fifty|sixty)\s*(?:minutes?|mins?|hours?)\s+(?:later|after|apart|afterwards)\b[^.;]{0,80}\b(?:in|at|from)\s+[a-z]{3,}/) || has(lc, /\bimpossible travel\b|\bgeographically impossible\b/) },
  { id: "card-fallback-swipe", w: 0.25, detail: "a chip card that failed and fell back to a magnetic-stripe swipe, a sign of a cloned or skimmed card",
    test: (lc) => has(lc, /\bchip\b[^.;]{0,40}\b(?:fail\w*|error|damaged|unreadable|not (?:read|working))\b|\b(?:fallback|fall-back|fell back)\b[^.;]{0,30}\b(?:swipe|magstripe|magnetic|stripe)\b|\bswipe fallback\b|\bskimm\w+|\bclon(?:ed|ing)\b[^.;]{0,20}\bcard/) },
  { id: "refund-redirect", w: 0.4, detail: "a refund requested to a different card or account than the one that paid",
    test: (lc) => has(lc, /\brefund\w*\b[^.;]{0,60}\b(?:to|onto|into)\s+(?:a|an|the)?\s*(?:different|another|other|new|third-?party|someone else'?s)\s+(?:card|account|bank|wallet|payment method|iban|person)\b/) },
  { id: "new-payment-method", w: 0.25, detail: "card or payment method added only a short time before a high-value order",
    test: (lc) => has(lc, /\b(?:card|payment method|bank account|wallet)\b[^.;]{0,30}\b(?:was |were |is )?(?:added|registered|linked|saved|attached)\s+(?:this morning|today|just now|minutes? ago|an hour ago|recently|yesterday|earlier today|a few (?:minutes|hours) ago)\b|\b(?:newly|freshly|just)\s+(?:added|linked|registered)\s+(?:card|payment method|bank account)\b/) },
  { id: "new-delivery-address", w: 0.2, detail: "delivery to an address never used before by an existing customer",
    test: (lc) => has(lc, /\b(?:ship\w*|deliver\w*)\s+(?:it\s+)?(?:to\s+)?(?:a\s+)?(?:new|different|unfamiliar|another)\s+(?:\w+\s+)?(?:address|city|location|country)\b|\b(?:new|different|another)\s+(?:shipping|delivery)\s+address\b/) },
  { id: "payee-name-mismatch", w: 0.35, detail: "the payee or account holder does not match the named counterparty (a personal account for a company, or another name)",
    test: (lc) => has(lc, /\bpersonal\s+(?:bank\s+|checking\s+|savings\s+)?(?:account|bank|wallet|iban)\b/) && has(lc, /\b(?:company|business|corporate|vendor|supplier|contract|invoice|registered|agency)\b/) && has(lc, /\b(?:instead|but|whereas|while|although|names?|named|names a|should)\b/) || has(lc, /\b(?:account|payee|beneficiary)\s+(?:name|holder)\b[^.;]{0,40}\b(?:does not|doesn'?t|do not|differ\w*|mismatch\w*|not (?:match|the same)|is different)\b/) },
  { id: "payee-country-mismatch", w: 0.5, detail: "payment asked to go to an account in a different country from the supplier's registered location",
    test: (lc) => has(lc, /\b(?:wire|pay\w*|transfer|remit\w*|send)\b/) && has(lc, /\b(?:supplier|vendor|invoice|company|contractor|registered)\b/) && has(lc, /\b(?:country|location|jurisdiction|bank)\b[^.;]{0,50}\b(?:different|differs|differing|another|other|mismatch\w*|does not match|not the same)\b|\b(?:different|another|other|foreign|offshore)\s+(?:country|jurisdiction|bank)\b[^.;]{0,50}\b(?:account|bank|supplier|registered)\b/) },
  { id: "off-platform-payment", w: 0.45, detail: "a counterparty pushing the buyer to pay outside the platform or its buyer protection",
    test: (lc) => has(lc, /\b(?:outside|off|away from|bypass\w*)\s+(?:of\s+)?(?:the\s+|our\s+)?(?:platform|site|app|marketplace|escrow|checkout)\b|\bpay(?:ment)?\s+(?:directly|outside)\b|\bbank transfer instead\b|\b(?:avoid|skip|bypass)\w*\s+(?:the\s+)?(?:fees|escrow|platform)\b|\bcomplete (?:the )?(?:purchase|payment|deal|sale) (?:outside|off)\b/) },
  { id: "full-balance-withdrawal", w: 0.35, detail: "the whole balance withdrawn at once, repeatedly or to several different destinations",
    test: (lc) => has(lc, /\b(?:withdr[ae]w\w*|cash\w* out|sen[dt]s?|transferr?ed)\b[^.;]{0,30}\b(?:the\s+)?(?:full|entire|whole|all)\s+(?:of\s+(?:the|their|his|her)\s+)?(?:balance|amount|funds|money)\b|\bdrain\w*\s+(?:the\s+)?(?:account|wallet|balance)\b/) },
  { id: "repeated-limit-raise", w: 0.3, detail: "repeated requests to raise a limit in a short time",
    test: (lc) => has(lc, /\b(?:raise\w*|increase\w*|lift\w*)\b[^.;]{0,40}\blimits?\b[^.;]{0,50}\b(?:\d+|two|three|four|five|several|multiple)\s+times\b|\blimits?\b[^.;]{0,30}\b(?:raise\w*|increase\w*)\b[^.;]{0,40}\b(?:\d+|two|three|four|five|several|multiple)\s+times\b|\b(?:\d+|two|three|four|five|several|multiple)\s+(?:limit\s+(?:increase|raise)s?|times)\b[^.;]{0,50}\blimit/) },
  { id: "no-visible-income", w: 0.2, detail: "activity far above any stated income (student, unemployed or no income stated)",
    test: (lc) => has(lc, /\bno (?:stated |declared |visible |regular |verifiable )?income\b|\bunemployed\b|\bstudent\b|\bno (?:job|employment)\b/) && has(lc, /\b(?:transfers?|deposits?|incoming|payments?|funds)\b/) && /\$\s?\d|\b\d{3,}\b/.test(lc) },
  { id: "card-testing", w: 0.65, detail: "many small test charges across different card numbers, the pattern of card testing",
    test: (lc) => has(lc, /\bcard[- ]testing\b|\bbin[- ]attack\b|\b(?:\d+|several|many|dozens of)\s+(?:different |distinct |stolen )?(?:card numbers?|cards)\b[^.;]{0,80}\b(?:\$\s?[0-9.]{1,2}\b|small|tiny|test|declin\w+|minutes?)|\b(?:\$\s?[0-9.]{1,2}|tiny|micro|small)\s+(?:charges?|authori[sz]ations?|transactions?|payments?)\b[^.;]{0,60}\b(?:declin\w+|many|different cards?|several cards?)/) },
  { id: "structuring", w: 0.5, detail: "amounts kept just under a reporting or review threshold",
    test: (lc) => has(lc, /\b(?:just|right|kept|staying|stay(?:ed)?)\s+(?:under|below)\s+(?:the\s+)?(?:\$?\s?[\d,]+|reporting|review|limit|threshold)|\b(?:under|below)\s+(?:the\s+)?(?:reporting |review |kyc |aml )?(?:threshold|limit)\b|\bstructur(?:ed|ing)\b|\bsmurf\w*|\bsplit (?:into|across) (?:\w+ ){0,3}(?:smaller|several|multiple)\b|\bjust under \$?\s?[\d,]+/) },
  { id: "volume-spike", w: 0.5, detail: "volume suddenly many times the account's normal level",
    test: (lc) => { const m = has(lc, /\b(\d{1,4})\s?(?:x|times|×)\s+(?:their|its|the|his|her|a)?\s*(?:usual|normal|typical|average|daily|monthly|baseline|previous)\b/) ?? has(lc, /\bsudden(?:ly)?\b[^.;]{0,60}\b(\d{1,4})\s?(?:x|times|×)\b/); if (m && num(m[1]) >= 5) return m; return has(lc, /\b(?:sudden(?:ly)?|spike|surge|jump(?:ed)?)\b[^.;]{0,60}\b(?:volume|transactions?|processing|activity|payments?|transfers?)\b|\b(?:volume|processing)\b[^.;]{0,40}\b(?:sudden(?:ly)?|spike|surge|jump(?:ed)?)\b/); } },
  { id: "high-chargeback-rate", w: 0.35, detail: "chargeback rate above the 1% level card networks treat as excessive",
    test: (lc) => { const m = has(lc, /\bchargeback (?:rate|ratio)\b[^.;]{0,20}?(\d+(?:\.\d+)?)\s?%|(\d+(?:\.\d+)?)\s?%\s+chargeback/); const v = m ? Number(m[1] ?? m[2]) : NaN; return v >= 1 ? m : null; } },
  { id: "reshipper-address", w: 0.3, detail: "delivery to a freight forwarder, reshipper, hotel, PO box or mail drop",
    test: (lc) => has(lc, /\b(?:freight|package|parcel|mail|cargo)[- ]forward\w*|\breship\w*|\bmail[- ]?drop\b|\bpo box\b|\bp\.o\. box\b|\bcommercial mail receiving\b|\b(?:ship\w*|deliver\w*)\s+(?:it\s+)?to\s+(?:a|an|the|their)\s+hotel\b|\bhotel\b[^.;]{0,30}\b(?:deliver\w*|ship\w*)/) },
  { id: "throwaway-email", w: 0.2, detail: "e-mail address that looks freshly made or machine generated",
    test: (lc) => has(lc, /\b(?:fresh|brand[- ]new|just[- ]created|newly created|random(?:ly generated)?|auto-?generated)\s+(?:\w+\s+){0,2}(?:e-?mail|gmail|address|inbox)\b|\be-?mail\b[^.;]{0,40}\b(?:random|digits|gibberish|auto-?generated|created (?:today|minutes))|\b[a-z]{2,}\d{5,}@/) },
  { id: "card-check-retries", w: 0.2, detail: "security code or card details entered wrongly and retried",
    test: (lc) => has(lc, /\bcvv\b[^.;]{0,25}\b(?:retri\w+|re-?entered|multiple|several|twice|three times|repeated\w*|attempts?)|\b(?:retri\w+|re-?entered|multiple|several|repeated\w*)\s+(?:the\s+)?cvv\b|\b(?:several|multiple|repeated|many)\s+(?:card|cvv|security code|pin)\s+(?:entry|attempts|failures|retries)\b/) },
  { id: "many-countries", w: 0.4, detail: "access attempts from many different countries in a short time",
    test: (lc) => { const m = has(lc, /\b(\d+|three|four|five|six|seven|eight|nine|ten|twelve|fifteen|twenty)\s+(?:different|distinct|separate|unique)?\s*(?:countries|locations|regions)\b[^.;]{0,50}\b(?:hour|minutes?|day|session|short)/) ?? has(lc, /\b(?:impossible travel|logins? from (?:multiple|many|several) countries)\b/); return m && (!m[1] || n(m[1]) >= 3) ? m : null; } },
  { id: "credential-stuffing", w: 0.5, detail: "automated guessing of credentials: rotating agents or addresses, many failed attempts, or known stuffing terms",
    test: (lc) => has(lc, /\bcredential[- ]stuffing\b|\bpassword[- ]spray\w*|\bbrute[- ]?forc\w+|\b(?:rotating|changing|randomi[sz]ed|spoofed)\s+(?:user[- ]?agents?|ips?|ip addresses|proxies)\b|\bbot(?:net)?\b[^.;]{0,30}\b(?:login|attempts?)\b|\bmany (?:different )?accounts?\b[^.;]{0,30}\b(?:same|single|one) (?:ip|device)\b/) },
  { id: "credit-limit-jump", w: 0.35, detail: "large credit or limit increase requested soon after opening, before financials are verified",
    test: (lc) => { const m = has(lc, /\b(?:limit|credit|line|exposure)\b[^.;]{0,50}\$?\s?([\d,]+)\s*(k)?\s*(?:to|->|→|up to)\s*\$?\s?([\d,]+)\s*(k)?/); if (m) { const a = num(m[1]) * (m[2] ? 1000 : 1), b = num(m[3]) * (m[4] ? 1000 : 1); if (b / a >= 3 && a > 0) return m; } return null; } },
  { id: "unverified-financials", w: 0.15, detail: "financial statements, identity or source-of-funds documents not received or not verified",
    test: (lc) => has(lc, /\b(?:statements?|documents?|kyc|id|identity|proof of (?:funds|address|income)|source of (?:funds|wealth))\b[^.;]{0,40}\b(?:not (?:yet )?(?:received|provided|verified|supplied|submitted)|missing|outstanding|pending|unverified)\b|\b(?:unverified|refus\w+ to (?:provide|verify)|declin\w+ to (?:provide|verify))\b/) },
  { id: "bulk-gift-cards", w: 0.3, detail: "bulk purchase of gift cards or stored-value cards, favoured for cashing out and scams",
    test: (lc) => has(lc, /\b(?:\d+|several|multiple|many|two|three|four|five|six|seven|eight|nine|ten)\s+(?:\w+\s+){0,2}(?:gift ?cards?|prepaid cards?|vouchers?|steam cards?|itunes cards?|google play cards?)\b/) },
  { id: "rush-delivery", w: 0.1, detail: "express or overnight delivery requested on a high-value or first order",
    test: (lc) => has(lc, /\b(?:express|overnight|next[- ]day|same[- ]day|rush|expedited)\s+(?:delivery|shipping|shipment)\b|\b(?:asks?|asked|requests?|requested)\s+(?:for\s+)?(?:express|overnight|rush)\b/) },
  { id: "secrecy-from-bank", w: 0.45, detail: "the customer was told to keep the payment secret or to mislead the bank, typical of a coached scam victim",
    test: (lc) => has(lc, /\b(?:secret|hidden|private)\s+from\s+(?:the\s+|their\s+|his\s+|her\s+|my\s+|your\s+)?(?:bank|family|spouse|husband|wife|children)|\b(?:told|asked|instructed|coached)\b[^.;]{0,50}\b(?:not to (?:tell|mention)|to (?:lie|say|tell the bank)|what to say)\b|\bdon'?t tell (?:the )?(?:bank|anyone|family)\b/) },
  { id: "investment-scam", w: 0.45, detail: "investment or relationship scam wording: guaranteed or multiplied returns, or a person met online pushing a transfer",
    test: (lc) => has(lc, /\b(?:guarantee[d]?|assured|risk[- ]free)\s+(?:\d+x\s+)?(?:returns?|profits?|gains?|income|10x|\d+x)|\b\d{1,3}x\b[^.;]{0,30}\b(?:returns?|profits?|guaranteed)|\b(?:pig[- ]butcher\w*|romance scam|advance[- ]fee|recovery (?:scam|service|agent|fee)|fake (?:investment|trading|broker)|ponzi|pyramid)\b|\b(?:met|meet)\s+(?:\w+\s+){0,3}online\b[^.;]{0,80}\b(?:invest\w*|crypto|send|transfer|wire|guarantee\w*)\b|\bconvinc\w+[^.;]{0,50}\b(?:invest\w*|crypto|send|transfer)\b/) },
  { id: "synthetic-identity", w: 0.5, detail: "identity details that do not fit together (thin or mismatched credit history, stolen or invented identity)",
    test: (lc) => has(lc, /\bsynthetic (?:identity|id)\b|\bstolen (?:identity|id|ssn|passport|documents?)\b|\bidentity theft\b|\b(?:ssn|social security|date of birth|dob)\s+(?:does not|doesn'?t|do not|mismatch\w*|belongs? to|issued)\b|\bfake (?:id|passport|licen[sc]e|documents?)\b|\bforged\b|\bcounterfeit\b|\b(?:deceased|died|dead|passed away|late)\b[^.;]{0,50}\b(?:name|id|identity|ssn|passport|details)\b|\b(?:name|id|identity|details)\b[^.;]{0,50}\b(?:deceased|died|dead)\b|\b(?:edited|altered|doctored|photoshopped|tampered|fake|forged|manipulated)\b[^.;]{0,30}\b(?:bill|statement|document|id|passport|payslip|invoice|licen[sc]e)\b|\b(?:bill|statement|document|payslip)\b[^.;]{0,30}\b(?:appears?|looks?|seems?)\s+(?:to be\s+)?(?:edited|altered|doctored|fake|forged|tampered)\b/) },
  { id: "laundering-pattern", w: 0.5, detail: "layering or pass-through structure: shell entities, funnel accounts, round-tripping or rapid in-and-out movement",
    test: (lc) => has(lc, /\b(?:layering|shell (?:company|companies|entit\w+)|funnel account|round[- ]trip\w*|in and out|pass[- ]through|nominee|front company|trade[- ]based|over-?invoic\w+|under-?invoic\w+|hawala|cash[- ]intensive)\b/) },
  { id: "embargoed-jurisdiction", w: 0.45, detail: "a comprehensively sanctioned jurisdiction (Iran, North Korea, Syria, Cuba, Crimea) is involved",
    test: (lc) => has(lc, /\b(?:iran|iranian|north korea\w*|dprk|syria\w*|cuba\w*|crimea\w*|donetsk|luhansk)\b/) && has(lc, /\b(?:payment|transfer|wire|order|shipment|ship\w*|customer|payee|beneficiary|recipient|bank|counterparty|supplier|address|exchange|transaction)\b/) },
  { id: "mixer-exposure", w: 0.6, detail: "funds passed through a mixer or privacy tumbler (for example Tornado Cash), which is used to hide origin",
    test: (lc) => has(lc, /\b(?:tornado[- ]?cash|mixer|mixing service|tumbler|coinjoin|blender\.io|sinbad|chipmixer|railgun\b[^.;]{0,20}\bwithdraw)\b/) },
  { id: "stolen-funds", w: 0.75, detail: "funds described as proceeds of a hack, theft, ransomware, darknet market or a known threat group",
    test: (lc) => has(lc, /\b(?:stolen (?:funds|crypto|coins|tokens|assets)|hack(?:ed)? (?:proceeds|funds)|exploit proceeds|ransomware|ransom payment|darknet|dark web market|lazarus|drainer (?:wallet|address)|scam (?:wallet|address)|phishing (?:wallet|address)|rug[- ]?pull\w*|honeypot|blacklisted address|flagged address)\b/) },
  { id: "malicious-approval", w: 0.6, detail: "a token approval or signature that hands control of the wallet's assets to another address (drainer pattern)",
    test: (lc) => has(lc, /\b(?:unlimited|infinite|max(?:imum)?|unbounded)\s+(?:token\s+)?(?:approval|allowance)\b|\bapprov\w+[^.;]{0,40}\b(?:unlimited|infinite|all (?:your )?tokens|every token)\b|\bsetapprovalforall\b|\bpermit2?\b[^.;]{0,30}\bsignature\b|\bconnect(?:ed)? (?:your )?wallet to (?:claim|verify|validate)\b|\bclaim (?:your )?airdrop\b[^.;]{0,30}\b(?:link|connect|sign)\b|\bwallet drainer\b/) },
  { id: "address-poisoning", w: 0.6, detail: "look-alike address that copies the first and last characters of a familiar one (address poisoning)",
    test: (lc) => has(lc, /\baddress poisoning\b|\b(?:look-?alike|similar|matching first and last|same first and last)\s+(?:wallet\s+)?address\b|\bcopied from (?:the )?(?:transaction )?history\b[^.;]{0,40}\b(?:address|wallet)\b/) },
  { id: "scam-contract", w: 0.5, detail: "token or contract behaviour typical of a scam (cannot sell, unlocked liquidity removed, hidden owner functions)",
    test: (lc) => has(lc, /\b(?:cannot|can'?t|unable to|impossible to)\s+sell\b|\bliquidity\s+(?:was\s+)?(?:removed|pulled|drained|unlocked)\b|\bhidden (?:mint|owner|fee|function)\b|\bowner (?:can )?(?:mint|blacklist|freeze)\b[^.;]{0,30}\bunlimited\b|\b99%\s+(?:tax|fee)\b/) },
  { id: "unsolicited-contact", w: 0.3, detail: "the payee or wallet was obtained from an unsolicited message or a social-media stranger",
    test: (lc) => has(lc, /\b(?:found|got|received|obtained|saw|met|contacted|messaged|dm'?d|approached|given)\b[^.;]{0,50}\b(?:on|via|through|from|by)\s+(?:a\s+|an\s+)?(?:telegram|discord|whatsapp|twitter|x\.com|instagram|facebook|tiktok|reddit|snapchat|social media|dm|direct message|stranger|cold (?:call|e-?mail)|text message|sms|ad|advert|pop-?up|unsolicited)\b|\bunsolicited\b|\bcold[- ]call\w*/) },
  { id: "impersonation", w: 0.55, detail: "someone claims to be an authority or a known contact (bank, tax office, police, boss, relative) and asks for urgent payment",
    test: (lc) => has(lc, /\b(?:impersonat\w+|pos(?:es|ing|ed) as|claim(?:s|ing|ed) to be|pretend\w* to be|pretending)\b|\b(?:bank|irs|hmrc|tax (?:office|authority)|police|fbi|microsoft|apple|amazon|tech(?:nical)? support|ceo|boss|manager|director|cfo)\b[^.;]{0,40}\b(?:called|phoned|e-?mailed|texted|messaged|contacted)\b[^.;]{0,80}\b(?:urgent\w*|immediate\w*|today|gift cards?|transfer|wire|pay)\b|\b(?:ceo|boss|cfo|director)\s+(?:fraud|scam)\b|\bgrandparent scam\b|\bfamily emergency\b/) },
  { id: "remote-access-coaching", w: 0.55, detail: "a caller had the victim install remote-access software or move money to a 'safe account'",
    test: (lc) => has(lc, /\bsafe account\b|\b(?:anydesk|teamviewer|remote (?:access|desktop|support))\b[^.;]{0,60}\b(?:install\w*|download\w*|support|caller|called|asked)\b|\bcaller\b[^.;]{0,60}\b(?:asked|told)\b[^.;]{0,50}\b(?:transfer|move|send)\b/) },
  { id: "fresh-shell-entity", w: 0.3, detail: "newly created business or account transacting at volume with no track record",
    test: (lc) => has(lc, /\b(?:newly (?:registered|incorporated|formed)|incorporated (?:last|this) (?:month|week)|shell)\b[^.;]{0,60}\b(?:company|business|entity|merchant|account)\b|\b(?:company|business|entity|merchant|account)\b[^.;]{0,30}\b(?:newly (?:registered|incorporated|formed)|incorporated (?:last|this) (?:month|week)|opened (?:last|this) (?:month|week)|\d+ (?:days?|weeks?) old)\b/) },
  { id: "high-risk-merchant", w: 0.2, detail: "high-risk merchant category (gambling, adult, crypto exchange, forex, pharmacy, binary options) with elevated dispute rates",
    test: (lc) => has(lc, /\b(?:gambling|casino|betting|adult|forex|binary options|nutra|cbd|online pharmacy|crypto exchange|debt collection)\b/) },
];

/** Calm facts that change the reading of a heavy-looking amount; each one is named in the answer. */
export const MITIGANTS: [RegExp, string][] = [
  [/\b(?:3-?d ?secure|3ds|strong customer authentication|sca)\b[^.;]{0,20}\b(?:pass\w*|verified|completed|authenticated|success\w*)|\b(?:pass\w*|verified|completed)\s+3-?d ?secure\b/, "3-D Secure passed"],
  [/\b(?:confirmed|verified|approved|authori[sz]ed)\s+(?:by|via|with|through)\s+(?:an?\s+)?(?:sms|otp|one-time|text|push|call|callback|call-?back|fingerprint|biometric|face id|hardware key|app)\b|\b(?:call-?back|callback)\s+(?:verification\s+)?(?:confirmed|completed|verified|done)\b|\bverified\s+(?:by|via|with)\s+(?:phone|call)\b/, "payment or change confirmed through a second channel"],
  [/\b(?:saved|stored|on[- ]file|corporate|company)\s+(?:card|payment method)\b/, "saved or corporate payment method"],
  [/\b(?:payroll|salary|wages?|pension|rent|mortgage|utility|utilities|subscription|standing order|direct debit|recurring|scheduled|monthly)\b/, "recurring or scheduled payment type"],
  [/\b(?:to|from)\s+(?:their|his|her|my|our|the customer'?s)\s+own\s+(?:account|wallet)\b|\bown[- ]account\s+transfer\b|\btransfer between (?:their|his|her|own) (?:own )?accounts\b/, "move between the customer's own accounts"],
  [/\b(?:same|matching)\s+(?:billing|shipping|delivery)\s+(?:and\s+(?:billing|shipping|delivery)\s+)?address(?:es)?\b|\bshipp\w+\s+(?:address\s+)?(?:matches|same as)\s+billing\b|\bship(?:s|ped)? to (?:the )?(?:address on file|billing address|home address)\b|\baddress on file\b/, "delivery to the address on file"],
  [/\b(?:avs|cvv|address verification)\b[^.;]{0,15}\b(?:match\w*|pass\w*|ok|verified)\b/, "card checks passed"],
  [/\b(?:no|zero|never any)\s+(?:prior |previous |past )?(?:disputes?|chargebacks?|fraud(?: flags?| reports?)?|complaints?|incidents?)\b/, "no prior disputes or fraud flags"],
  [/\b(?:\d{2,}|many|dozens of|several|numerous)\s+(?:prior |previous |earlier |past |successful |regular )+(?:orders?|purchases?|transactions?|payments?)\b|\b(?:\d+|several|many)\s+(?:successful\s+)?(?:orders?|purchases?|payments?)\s+(?:before|previously|in the past)\b/, "long record of earlier successful orders"],
  [/\b(?:established|long[- ]standing|loyal|trusted|returning|repeat|regular|existing|long[- ]?time)\s+(?:customer|client|member|account|buyer|supplier|vendor|business|merchant)\b|\b(?:customer|client|member|account|supplier|vendor)\s+(?:for|since)\s+(?:over |more than |about |nearly |almost )?(?:\d+|two|three|four|five|six|seven|eight|nine|ten)\s*(?:\+\s*)?(?:years?|yrs?|months?)\b|\b(\d+)[- ](?:years?|yrs?)[- ]old\s+(?:customer|account|relationship)\b/, "established customer or counterparty"],
  [/\b(?:usual|familiar|same|known|trusted|recogni[sz]ed|registered|regular)\s+(?:device|browser|phone|handset|laptop)\b/, "usual device"],
  [/\b(?:existing|known|saved|regular|usual|trusted|verified|previously (?:paid|used))\s+(?:payee|beneficiary|recipient|supplier|vendor|contact)\b/, "known payee"],
  [/\b(?:kyc|identity|id)\s+(?:verified|passed|complete\w*|confirmed)\b|\b(?:2fa|mfa|two-factor)\b[^.;]{0,15}\b(?:pass\w*|verified|enabled|used)\b/, "identity or strong authentication verified"],
  [/\b(?:matches|consistent with)\s+(?:their|his|her|its|the)\s+(?:usual|normal|typical|historical|past|earlier)\s+(?:pattern|behaviou?r|spend\w*|activity|volume|order)\b|\b(?:usual|normal|typical|standard|regular|routine)\s+(?:monthly |weekly |annual )?(?:order|purchase|payment|amount|pattern)\b/, "consistent with the account's usual pattern"],
];

export function typologyHits(lc: string): TypologyHit[] {
  const out: TypologyHit[] = [];
  for (const t of TYPOLOGIES) { const r = t.test(lc); if (r) out.push({ rule: t.id, weight: t.w, detail: t.detail }); }
  return out;
}
export function mitigants(lc: string): string[] {
  const out: string[] = [];
  for (const [re, label] of MITIGANTS) { const m = has(lc, re); if (m) out.push(label); }
  return out;
}
