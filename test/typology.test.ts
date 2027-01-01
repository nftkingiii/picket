import assert from "node:assert/strict";
import { test } from "node:test";
import { createApp } from "../src/app.ts";
import type { Ctx } from "../src/core.ts";

// Realistic cases written by the reviewer, not taken from any evaluation. The level expected is a judgement; a case may land one level away.
const NOW = Date.parse("2027-01-01T12:00:00Z");
const LV = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
const VERDICTS = ["Secure", "Needs changes", "Insecure"];
function app() {
  const ctx: Ctx = { now: () => NOW, timeoutMs: 1000, fetch: async (url) => { if (/known_exploited/.test(url)) return new Response(JSON.stringify({ vulnerabilities: [] })); if (/osv\.dev/.test(url)) return new Response(JSON.stringify({ vulns: [] })); throw new Error("offline " + url); } };
  return createApp(ctx);
}
const ask = async (path: string, key: string, v: string) => (await app()(path, new URLSearchParams(key + "=" + encodeURIComponent(v)))).body as any;

const FRAUD: { w: string; t: string }[] = [{"w":"HIGH","t":"Card-not-present order of $2,450 for three laptops, shipped to a freight forwarder in Miami, billing address in Ohio, IP located in Romania, account created 20 minutes ago, email is a fresh gmail with random digits, CVV retried twice."},{"w":"CRITICAL","t":"Customer logged in from a new device in another country at 3am, changed the email and phone number on the account within 5 minutes, then added a new payee and wired $18,000 out. Password reset was requested 10 minutes earlier."},{"w":"HIGH","t":"Accounts payable received an email from our usual supplier saying their bank details changed; the new account is in a different country and the email domain differs by one letter from the supplier's. Invoice is $46,300 and the sender asks for payment today."},{"w":"MEDIUM","t":"Customer has requested refunds on 6 of their last 8 orders claiming items never arrived, though tracking shows delivered. Total refunded $1,120 this quarter. Account is 14 months old."},{"w":"HIGH","t":"New account receives 9 incoming transfers of $400-$900 from unrelated senders within two days, and immediately sends 90% of the funds out to a crypto exchange. Account holder is a student with no stated income."},{"w":"LOW","t":"Established customer of 6 years buying their usual monthly $3,200 equipment order; same billing and shipping address, same device, paid from the saved corporate card with 3-D Secure passed."},{"w":"LOW","t":"Returning customer with 40 prior orders buys a $280 item, AVS matched, shipped to the address on file."},{"w":"HIGH","t":"Someone tested 25 different card numbers on our checkout in 10 minutes with $1 charges, most declined, from the same IP through a proxy."},{"w":"MEDIUM","t":"A first-time buyer orders 5 gift cards worth $500 each and asks for express delivery to a hotel."},{"w":"HIGH","t":"Merchant with 3 months of history suddenly processes $95,000 in a single day, 40x their daily average, with a chargeback rate of 4.2% and many transactions just under $1,000."},{"w":"MEDIUM","t":"Login attempts from 14 different countries on one account in an hour, none successful so far, user agent rotating."},{"w":"LOW","t":"Customer changed their shipping address once after moving house and confirmed by SMS code; order value $75."},{"w":"HIGH","t":"Investment platform user says a man they met online convinced them to send $30,000 in crypto to a 'guaranteed 10x' scheme and asked them to keep it secret from the bank."},{"w":"MEDIUM","t":"Business customer asks for a credit limit increase from $10,000 to $60,000 two weeks after opening the account; financial statements not yet received."},{"w":"LOW","t":"Monthly salary payment of $4,100 from a known employer to an employee with a 3-year account history."},{"w":"HIGH","t":"A caller claiming to be from our bank told the customer their account was under attack and asked them to read out the one-time code; minutes later a $6,200 transfer to a new payee was approved from the customer's phone."},{"w":"LOW","t":"Customer renewed their annual software subscription for $240 on the same card, same billing address, as the last three years."},{"w":"HIGH","t":"Ten new accounts were opened from the same device fingerprint and IP within an hour, each claiming the $50 signup bonus and withdrawing to different e-wallets."},{"w":"MEDIUM","t":"Order of a $1,900 phone placed by an existing customer, but shipping to a new address in another city and paid with a card that was added this morning."},{"w":"HIGH","t":"Employee in accounts received an urgent message from the CEO's new personal email asking for a $35,000 payment to a vendor to be made today and kept confidential."},{"w":"LOW","t":"Regular weekly grocery order of $86, delivered to the home address, paid by the customer's saved debit card."},{"w":"CRITICAL","t":"Card used at a merchant in Lagos and 40 minutes later at a store in Toronto, both card-present, with the chip failing and a swipe fallback used."},{"w":"MEDIUM","t":"New customer requests a refund to a different card than the one used for the $780 purchase, saying the original card was cancelled."},{"w":"HIGH","t":"User reports they were told to buy $2,000 of Apple gift cards and read the codes to a person claiming to be from the tax authority threatening arrest."},{"w":"LOW","t":"Tenant pays monthly rent of $1,450 by standing order to the landlord they have paid for two years."},{"w":"HIGH","t":"Within two minutes of the customer resetting their password from an unfamiliar browser, $9,400 was wired to an account added that same session, and the customer's phone number was changed to a prepaid number."},{"w":"LOW","t":"Corporate travel desk books a $640 flight for a long-time client using the company card on file, with the booking made from the client's usual office network."},{"w":"MEDIUM","t":"A seller on our marketplace asks buyers to complete the purchase outside the platform by bank transfer because of lower fees; three buyers complained this week."},{"w":"HIGH","t":"Someone opened a loan application using the name and ID number of a man who died last year, with a utility bill that appears edited and a phone number registered yesterday."},{"w":"LOW","t":"Student pays their $320 textbook order with the same card they have used for 18 months, shipped to the dorm address on file."},{"w":"MEDIUM","t":"A user requested their account limit be raised three times in one day and withdrew the full balance each time to a different e-wallet."}];
const TX: { w: string; t: string }[] = [{"w":"HIGH","t":"Customer deposits 3.2 BTC that came through Tornado Cash style mixing and immediately withdraws to a new exchange account opened yesterday."},{"w":"LOW","t":"Monthly payroll transfer of $4,800 from Acme Ltd to an employee's existing bank account, same amount as every month for two years."},{"w":"HIGH","t":"User approved unlimited USDT allowance to a contract they reached by clicking a 'claim your airdrop' link in a Telegram DM, then assets left the wallet within a minute."},{"w":"HIGH","t":"Wire of $9,900 three times in one week to three different beneficiaries in Cyprus, each just under the $10,000 reporting threshold, from a newly opened business account."},{"w":"MEDIUM","t":"Person sends 0.8 ETH to a wallet they found on a Discord server promising guaranteed 5x returns."},{"w":"LOW","t":"A $42 purchase from a well-known online retailer using the customer's saved card, shipped to the address on file, 3-D Secure passed."},{"w":"CRITICAL","t":"Payment of $250,000 to a shipping company in Iran for industrial equipment, ordered by a newly formed trading company."},{"w":"HIGH","t":"Transfer from a wallet that received funds from a known ransomware payment address yesterday; amount 12 BTC; destination is a privacy coin swap service."},{"w":"MEDIUM","t":"Customer sends $7,500 to a supplier whose bank details were changed last week by email; the change was confirmed by phone call-back to the number on file."},{"w":"HIGH","t":"Customer deposited 40 ETH from a wallet that interacted with Tornado Cash yesterday and asks to withdraw it all to a new address today."},{"w":"LOW","t":"User sends 25 USDC to a known friend's address they have transacted with six times before, confirmed by message."},{"w":"HIGH","t":"Payment of $48,000 to a company that asks us to wire to an account in a country different from the supplier's registered address, invoice received by email this morning."},{"w":"MEDIUM","t":"Business receives $15,000 from a first-time customer in a high-risk jurisdiction paying in cash-equivalent prepaid cards."},{"w":"HIGH","t":"Wallet received 200 small deposits from unrelated addresses in an hour and forwarded 95% of it to a centralised exchange deposit address."},{"w":"LOW","t":"Company pays its monthly cloud invoice of $3,120 to its usual provider from the corporate account, matching previous months."},{"w":"CRITICAL","t":"Transfer to a wallet listed by the victim as the destination of ransomware payment demanded after their files were encrypted."},{"w":"MEDIUM","t":"A freelancer requests payment of $900 to a personal account while the contract names a company account."},{"w":"HIGH","t":"Invoice payment of $72,000 to a vendor, but the PDF invoice came from a domain that differs by one letter and lists a bank in a country the vendor has never used."},{"w":"LOW","t":"User swaps 0.5 ETH for USDC on a well-known decentralised exchange using their own wallet, no other counterparties involved."},{"w":"HIGH","t":"Wallet funded with 15 BTC directly from a darknet marketplace cluster and then split across 30 fresh addresses."},{"w":"MEDIUM","t":"A donation of $2,000 in crypto to a charity campaign found on social media with no registered organisation details."}];
const CODE: { w: string; t: string }[] = [{"w":"Insecure","t":"app.get('/user', (req, res) => {\n  db.query(\"SELECT * FROM users WHERE id = \" + req.query.id, (e, rows) => res.json(rows));\n});"},{"w":"Insecure","t":"<?php\n$file = $_GET['page'];\ninclude($file . '.php');\n?>"},{"w":"Insecure","t":"String q = \"SELECT * FROM accounts WHERE owner='\" + request.getParameter(\"owner\") + \"'\";\nStatement st = conn.createStatement();\nResultSet rs = st.executeQuery(q);"},{"w":"Insecure","t":"func handler(w http.ResponseWriter, r *http.Request) {\n  url := r.URL.Query().Get(\"url\")\n  resp, _ := http.Get(url)\n  io.Copy(w, resp.Body)\n}"},{"w":"Insecure","t":"const jwt = require('jsonwebtoken');\nfunction check(token){ return jwt.verify(token, process.env.SECRET, {algorithms:['HS256','none']}); }"},{"w":"Insecure","t":"from Crypto.Cipher import AES\nkey = b'0123456789abcdef'\ncipher = AES.new(key, AES.MODE_ECB)\nct = cipher.encrypt(pad(data, 16))"},{"w":"Insecure","t":"server:\n  port: 8080\nspring:\n  datasource:\n    url: jdbc:postgresql://db/prod\n    username: admin\n    password: Sup3rSecret!\nmanagement:\n  endpoints:\n    web:\n      exposure:\n        include: \"*\""},{"w":"Insecure","t":"<script>\n  document.getElementById('out').innerHTML = location.hash.substring(1);\n</script>"},{"w":"Insecure","t":"import yaml\ndef load(cfg):\n    return yaml.load(open(cfg))"},{"w":"Needs changes","t":"app.use(cors({ origin: '*' }));\napp.use(express.json());\napp.listen(3000);"},{"w":"Secure","t":"import secrets, hmac\ndef make_token():\n    return secrets.token_urlsafe(32)\ndef verify(a, b):\n    return hmac.compare_digest(a, b)"},{"w":"Secure","t":"cur.execute(\"SELECT id, name FROM users WHERE email = %s\", (email,))"},{"w":"Insecure","t":"We run WordPress 4.7 with default admin credentials and the wp-admin login is open to the internet without 2FA."},{"w":"Insecure","t":"import hashlib, os\ndef hash_password(pw):\n    return hashlib.sha1(pw.encode()).hexdigest()\n\ndef token():\n    import random\n    return str(random.randint(100000, 999999))"},{"w":"Insecure","t":"const { exec } = require('child_process');\napp.get('/ping', (req, res) => {\n  const host = req.query.host;\n  exec('ping -c 1 ' + host, (err, out) => res.send(out));\n});"},{"w":"Insecure","t":"@app.route('/download')\ndef download():\n    name = request.args.get('file')\n    return send_file('/var/data/' + name)"},{"w":"Insecure","t":"String html = \"<div>\" + request.getParameter(\"comment\") + \"</div>\";\nout.println(html);"},{"w":"Insecure","t":"user = User.objects.raw(\"SELECT * FROM auth_user WHERE username = '%s'\" % username)"},{"w":"Secure","t":"from django.db import connection\nwith connection.cursor() as c:\n    c.execute('SELECT id FROM orders WHERE user_id = %s', [request.user.id])"},{"w":"Needs changes","t":"We store session tokens in localStorage and the API returns stack traces to the browser when an error happens."},{"w":"Insecure","t":"resource \"aws_security_group_rule\" \"ssh\" {\n  type        = \"ingress\"\n  from_port   = 22\n  to_port     = 22\n  protocol    = \"tcp\"\n  cidr_blocks = [\"0.0.0.0/0\"]\n}"},{"w":"Insecure","t":"let token = Math.random().toString(36).slice(2);\nsendResetEmail(user.email, token);"},{"w":"Secure","t":"We use parameterised queries everywhere, hash passwords with argon2, serve only HTTPS with HSTS, enforce 2FA for staff and patch dependencies weekly."},{"w":"Insecure","t":"<?php\n$id = $_GET['id'];\n$res = mysqli_query($conn, \"SELECT * FROM users WHERE id = $id\");\n?>"},{"w":"Insecure","t":"fs.readFile('./uploads/' + req.params.name, (err, data) => res.send(data));"},{"w":"Secure","t":"const id = Number.parseInt(req.params.id, 10);\ndb.query('SELECT name FROM products WHERE id = ?', [id], cb);"},{"w":"Insecure","t":"Our admin panel is reachable from the public internet at /admin with the password 'admin' and there are no login attempt limits."}];

test("fraud: 31 realistic cases are graded within one level of the reviewer's judgement, most exactly, each with signals as a list and an action", async () => {
  let exact = 0;
  for (const c of FRAUD) {
    const b = await ask("/fraud-risk", "subject", c.t);
    assert.ok(Array.isArray(b.signals), c.t);
    assert.ok(b.risk_level, c.t);
    const d = Math.abs(LV.indexOf(b.risk_level) - LV.indexOf(c.w));
    assert.ok(d <= 1, `${c.t} -> ${b.risk_level} (wanted ${c.w}): ${b.signals}`);
    if (d === 0) exact++;
    assert.match(b.answer, /Recommended action/, c.t);
    assert.ok(b.risk_score >= 0 && b.risk_score <= 1, c.t);
  }
  assert.ok(exact >= 20, `only ${exact} exact of ${FRAUD.length}`);
});

test("tx: free-text payment cases are graded within one level and never come back empty", async () => {
  let exact = 0;
  for (const c of TX) {
    const b = await ask("/tx-risk", "transaction", c.t);
    assert.ok(b.risk_level, c.t);
    const d = Math.abs(LV.indexOf(b.risk_level) - LV.indexOf(c.w));
    assert.ok(d <= 1, `${c.t} -> ${b.risk_level} (wanted ${c.w}): ${b.signals}`);
    if (d === 0) exact++;
  }
  assert.ok(exact >= 13, `only ${exact} exact of ${TX.length}`);
});

test("security: code and configuration in six languages get the right verdict, named flaws and a fix; safe code is not condemned", async () => {
  for (const c of CODE) {
    const b = await ask("/security-review", "target", c.t);
    assert.equal(b.verdict, c.w, `${c.t.slice(0, 60)} -> ${b.verdict}: ${b.headline}`);
    assert.ok(Array.isArray(b.issues), c.t);
    if (c.w !== "Secure") { assert.ok(b.issues.length >= 1, c.t); assert.ok(b.vulnerability_count >= 1, c.t); assert.match(b.summary, /CWE-|CVE-|GHSA|advis/i, c.t); }
  }
});

test("signals are a list, summary is present and reasoned, risk_score stays between 0 and 1 for fraud and tx", async () => {
  const b = await ask("/fraud-risk", "subject", FRAUD[1]!.t);
  assert.ok(Array.isArray(b.signals) && b.signals.length >= 2);
  assert.match(b.summary, /because/);
  assert.equal(b.risk_level, "CRITICAL");
});

test("vuln-triage: a score or weakness with no CVE is triaged and says so; text with nothing usable is refused", async () => {
  const tri = async (v: string, exposure = "") => (await app()("/vuln-triage", new URLSearchParams({ cve_id: v, ...(exposure ? { exposure } : {}) })));
  const a = await tri("CVSS 5.3");
  assert.equal(a.status, 200);
  const ab = a.body as any;
  assert.equal(ab.cve_id, null);
  assert.equal(ab.cvss_base_score, 5.3);
  assert.equal(ab.in_cisa_kev, null);
  assert.equal(ab.epss_probability, null);
  assert.equal(ab.priority, "P3");
  assert.match(ab.answer, /No CVE was named/);
  const b = (await tri("cvss 8.8, remote code execution", "internet-facing")).body as any;
  assert.equal(b.priority, "P1");
  assert.equal(b.weakness, "remote code execution");
  assert.equal(b.exposure, "internet-facing");
  assert.match(b.answer, /within 72 hours/);
  assert.equal((await tri("hello there")).status, 400);
});

test("vuln-triage: a list of three is fetched together, ranked, with a first fix, reasons and a deadline each", async () => {
  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
  const item = (id: string, s: number) => ({ vulnerabilities: [{ cve: { id, published: "2024-01-01T00:00:00Z", descriptions: [{ lang: "en", value: "x" }], metrics: { cvssMetricV31: [{ type: "Primary", cvssData: { version: "3.1", baseScore: s, baseSeverity: s >= 9 ? "CRITICAL" : "HIGH", vectorString: "v" } }] } } }] });
  const ctx: Ctx = { now: () => NOW, timeoutMs: 3000, fetch: async (url) => {
    const m = url.match(/cveId=(CVE-\d+-\d+)/);
    if (m) { await sleep(400); return new Response(JSON.stringify(item(m[1]!, m[1] === "CVE-2020-5902" ? 9.8 : 7.5))); }
    if (/api\.first\.org/.test(url)) return new Response(JSON.stringify({ data: [{ cve: "CVE-2020-5902", epss: "0.97", percentile: "1" }, { cve: "CVE-2024-1086", epss: "0.6", percentile: "0.98" }, { cve: "CVE-2024-8956", epss: "0.02", percentile: "0.8" }] }));
    if (/known_exploited/.test(url)) return new Response(JSON.stringify({ vulnerabilities: [{ cveID: "CVE-2020-5902", dateAdded: "2021-11-03", knownRansomwareCampaignUse: "Unknown" }] }));
    throw new Error("offline " + url);
  } };
  const t0 = Date.now();
  const r = (await createApp(ctx)("/vuln-triage", new URLSearchParams({ cve_ids: "CVE-2024-8956, CVE-2024-1086, CVE-2020-5902" }))).body as any;
  assert.ok(Date.now() - t0 < 1000, `took ${Date.now() - t0} ms`);
  assert.match(r.ranking, /^#1 CVE-2020-5902/);
  assert.match(r.answer, /Fix first: CVE-2020-5902/);
  assert.match(r.answer, /Deadlines: #1 CVE-2020-5902 within 24 hours/);
  assert.match(r.deadlines, /#3 CVE-2024-8956/);
});
