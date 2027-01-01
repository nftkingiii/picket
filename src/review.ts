import { HttpError, iso, type Ctx } from "./core.ts";
import { createContract } from "./contract.ts";
import { findVerified } from "./friendly.ts";
import { checkTarget, guardedRequest } from "./guard.ts";
import { ECO, createSecurityReview, parseDeps, redactSecrets, type Sev } from "./secreview.ts";
import { GOOD, proseScan, type ProseFinding } from "./reviewdeep.ts";
import { EVM_CHAINS } from "./txrisk.ts";

const FILE_EXT = new Set(["json", "txt", "py", "js", "ts", "md", "yml", "yaml", "toml", "lock", "cfg", "ini", "xml", "html", "css", "java", "go", "rs", "rb", "php", "sh", "sol", "env", "conf", "log", "csv", "jsx", "tsx", "gradle", "mod", "sum", "c", "h", "cpp"]);
const CODE_SIGNAL = /\b(?:def|function|class|import|from\s+\w+\s+import|const|let|var|return|public|private|static|void|func|fn|package|using|namespace|require|module\.exports|SELECT|INSERT|UPDATE|DELETE|pragma\s+solidity|#include)\b[^\n]*[({:;=]|[\w)\]]\s*\([^()\n]*\)\s*[{;:]?\s*$|=>|<\?php|^\s*[\w.]+\s*=\s*[\w"'`({\[]|\$_(?:GET|POST)|\{\s*\n|^\s{2,}\S/m;
const SQLISH = /\b(?:SELECT\b[^\n]*\bFROM|INSERT\s+INTO|UPDATE\b[^\n]*\bSET|DELETE\s+FROM)\b/i;
const METHOD_CALL = /[\w\])]\s*\.\s*[A-Za-z_]\w*\s*\([^\n]*\)|\b(?:if|for|while|elif|else|try|catch|switch)\s*\(|\b\w+\s*=\s*[\w"'`({\[][^\n]*[;)]\s*$|["'`]\s*[+%]\s*\w/m;
const looksLikeCode = (t: string) => (CODE_SIGNAL.test(t) && (/\n/.test(t) || /[;{}]|=>|\w\(.*\)/.test(t))) || (SQLISH.test(t) && /["'`]\s*[+%]|\$\{|\{\w+\}|%s|=\s*["']/.test(t)) || METHOD_CALL.test(t) || /\w\s*\([^)\n]*\)\s*;/.test(t);

const STOPWORDS = new Set("is are the a an of for review security secure safe check audit package library module dependency dependencies npm pip pypi install using use version versions latest any known vulnerabilities vulnerability cve cves about in on my our this that it does has have what whats there please can you tell me how be to and with risk risks issues problems problem vulnerable exploit exploits advisories advisory should i we is to need which what when where who why would could will current newer older recent many much some all every each other affected fixed fix patch patched update updated upgrade needs used uses running run project app application code of do did at from by or if so as any also just really very".split(" "));
/** Words that look like package names when a short question is about a library, e.g. "Is lodash secure?" */
function bareNames(t: string): string[] {
  if (t.length > 120 || /[\n(){};=<>]/.test(t.replace(/^\s*(?:npm|pip|gem|cargo|go|composer|nuget)\s+(?:install|i|add|get)\s+/i, ""))) return [];
  const cleaned = t.replace(/^\s*(?:npm|pip3?|gem|cargo|go|composer|nuget|yarn|pnpm)\s+(?:install|i|add|get|require)\s+/i, "").replace(/[?!.,]+(?=\s|$)/g, " ").replace(/[`"']/g, " ");
  const toks = cleaned.split(/[\s,]+/).filter(Boolean).filter((w) => !STOPWORDS.has(w.toLowerCase()));
  const names = toks.filter((w) => /^@?[A-Za-z][\w.-]*(?:\/[\w.-]+)*$/.test(w) && w.length >= 2 && !/^(?:npm|pip|pypi|gem|cargo|go|composer|nuget|python|node|java|ruby|rust|php|maven)$/i.test(w));
  if (!names.length || names.length !== toks.filter((w) => !/^(?:npm|pip|pypi|gem|cargo|go|composer|nuget|python|node|java|ruby|rust|php|maven)$/i.test(w)).length) return [];
  return names.slice(0, 4);
}

const MAVEN: Record<string, string> = { "log4j-core": "org.apache.logging.log4j:log4j-core", log4j: "org.apache.logging.log4j:log4j-core", log4j2: "org.apache.logging.log4j:log4j-core", "jackson-databind": "com.fasterxml.jackson.core:jackson-databind", "spring-core": "org.springframework:spring-core", "spring-webmvc": "org.springframework:spring-webmvc", "spring-web": "org.springframework:spring-web", "struts2-core": "org.apache.struts:struts2-core", "commons-text": "org.apache.commons:commons-text", "commons-collections": "commons-collections:commons-collections", snakeyaml: "org.yaml:snakeyaml", gson: "com.google.code.gson:gson", "netty-codec-http": "io.netty:netty-codec-http", okhttp: "com.squareup.okhttp3:okhttp", "commons-io": "commons-io:commons-io", "spring-boot": "org.springframework.boot:spring-boot" };
const HINT_WORD = /\b(package|library|module|dependency|npm|pip|pypi|gem|cargo|crate|composer|nuget|maven|gradle|jar)\b/i;
const CHAIN_WORD = /\b(ethereum|mainnet|sepolia|optimism|bsc|bnb|polygon|matic|base|arbitrum|avalanche|avax|linea|scroll|zksync|gnosis)\b/i;

interface SiteFinding { sev: Sev; cwe: string; name: string; why: string; fix: string }

export function createReview(ctx: Ctx) {
  const core = createSecurityReview(ctx);
  const contract = createContract(ctx);

  const base = (over: Record<string, unknown>) => ({
    verdict: null, vulnerability_count: 0, code_findings: 0, critical_or_high: 0, findings: "none", most_serious: "none", why_exploitable: "none", fix: "none", ...over,
    scope: "Automated first pass. What was and was not looked at is listed in reviewed and not_reviewed.", checked_at: iso(ctx.now()),
  });

  function notReviewed(text: string, why: string): Record<string, unknown> {
    return base({ input_kind: "nothing_to_review", reviewed: "nothing", not_reviewed: "everything: there was no code, description, package, site or contract to look at", headline: `No review was possible: ${why} No verdict is given, and that is not a clean result. To get a real review, send one of: a code snippet (I name the flaw, the line, why it is exploitable, the CWE and the fix); a plain description of how the system works (how passwords are stored, how input reaches queries or commands, how users log in, what is exposed to the internet); a package with a version (lodash@4.17.15) or without one (advisories and fixed versions are listed); a website address (HTTPS and security headers are checked); or a verified contract address with its chain.`, subject_length: text.length });
  }

  // ------------------------------------------------------------------------- a website
  async function site(host: string): Promise<Record<string, unknown>> {
    const found: SiteFinding[] = [];
    const reviewed: string[] = [], notDone: string[] = [];
    const add = (sev: Sev, cwe: string, name: string, why: string, fix: string) => found.push({ sev, cwe, name, why, fix });
    let res: Awaited<ReturnType<typeof guardedRequest>> | null = null;
    let httpsErr = "";
    try { res = await guardedRequest(new URL(`https://${host}/`), { timeoutMs: 9000, maxBytes: 150_000, accept: "text/html,*/*" }); }
    catch (e) { httpsErr = String((e as { code?: string; message?: string })?.code ?? (e as Error)?.message ?? e); if (e instanceof HttpError) throw e; }
    if (!res) {
      const tlsBad = /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|ALTNAME|EPROTO|SSL|TLS/i.test(httpsErr);
      let plain: Awaited<ReturnType<typeof guardedRequest>> | null = null;
      try { plain = await guardedRequest(new URL(`http://${host}/`), { timeoutMs: 6000, maxBytes: 20_000 }); } catch { /* unreachable over http too */ }
      if (!plain && !tlsBad) return base({ input_kind: "site", target_host: host, reviewed: "a connection attempt over HTTPS and HTTP", not_reviewed: "the site itself: it could not be reached", headline: `${host} could not be reached (${httpsErr || "no answer"}), so nothing about it was reviewed and no verdict is given. Check the address, or tell me the reason if it is internal (private and internal hosts are never contacted).`, verdict: null });
      if (tlsBad) add("HIGH", "CWE-295", `TLS certificate problem (${httpsErr})`, "Browsers warn or block, and a certificate that does not validate cannot protect users from a man-in-the-middle.", "Install a valid certificate for the exact host name (for example a free Let's Encrypt certificate) and renew it automatically.");
      else add("HIGH", "CWE-319", "HTTPS is not available", "Everything, including logins and cookies, travels in clear text and can be read or changed by anyone on the path.", "Serve the site over HTTPS with a valid certificate and redirect all HTTP to it.");
      reviewed.push("whether HTTPS connects with a valid certificate");
      notDone.push("headers, cookies and content (the HTTPS connection failed)");
    } else {
      reviewed.push("HTTPS connection and certificate", "response headers of the home page", "cookies set by the home page", "HTTP to HTTPS redirect");
      const h = res.headers;
      if (!h["strict-transport-security"]) add("MEDIUM", "CWE-319", "no Strict-Transport-Security (HSTS) header", "Without HSTS a browser that first connects over http:// can be downgraded by an attacker on the network (SSL stripping).", "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.");
      if (!h["content-security-policy"]) add("MEDIUM", "CWE-693", "no Content-Security-Policy header", "Without a CSP any injected script runs unrestricted, so one XSS bug becomes account takeover.", "Add a Content-Security-Policy that limits script sources (start with default-src 'self').");
      if (!h["x-frame-options"] && !/frame-ancestors/i.test(h["content-security-policy"] ?? "")) add("MEDIUM", "CWE-1021", "pages can be framed by other sites", "An attacker site can load yours in a hidden frame and trick users into clicking (clickjacking).", "Send X-Frame-Options: DENY or CSP frame-ancestors 'none' ('self' if you frame yourself).");
      if (!/nosniff/i.test(h["x-content-type-options"] ?? "")) add("LOW", "CWE-693", "no X-Content-Type-Options: nosniff", "Browsers may treat an uploaded or misnamed file as script.", "Send X-Content-Type-Options: nosniff.");
      if (!h["referrer-policy"]) add("LOW", "CWE-200", "no Referrer-Policy header", "Full URLs (which may hold tokens or ids) are sent to other sites in the Referer header.", "Send Referrer-Policy: strict-origin-when-cross-origin.");
      const banner = [h["server"], h["x-powered-by"], h["x-aspnet-version"]].filter((x) => x && /\d+\.\d+/.test(x));
      if (banner.length) add("LOW", "CWE-200", `software version disclosed (${banner.join("; ").slice(0, 80)})`, "Exact versions let attackers pick known exploits for that release.", "Remove or generalise the Server and X-Powered-By headers.");
      const cookies = (h["set-cookie"] ?? "").split(/,(?=\s*[\w.-]+=)/).filter(Boolean);
      for (const c of cookies) {
        const nm = c.split("=")[0]!.trim();
        const miss = [!/;\s*secure/i.test(c) && "Secure", !/;\s*httponly/i.test(c) && "HttpOnly", !/;\s*samesite/i.test(c) && "SameSite"].filter(Boolean);
        if (miss.length) add("MEDIUM", "CWE-614", `cookie ${nm} lacks ${miss.join(", ")}`, "Without Secure it is sent over http, without HttpOnly scripts can read it, without SameSite other sites can trigger authenticated requests.", "Set Secure; HttpOnly; SameSite=Lax on session cookies.");
      }
      if ((h["access-control-allow-origin"] ?? "") === "*" && /true/i.test(h["access-control-allow-credentials"] ?? "")) add("HIGH", "CWE-942", "CORS allows any origin with credentials", "Any website can read authenticated responses as the visitor.", "Reply with an exact allowlisted origin only.");
      if (res.tls?.valid_to) { const days = Math.round((Date.parse(res.tls.valid_to) - ctx.now()) / 86_400_000); if (days < 14) add(days < 0 ? "HIGH" : "MEDIUM", "CWE-298", `certificate expires in ${days} days (${res.tls.valid_to})`, "An expired certificate makes browsers block the site and trains users to click through warnings.", "Renew now and automate renewal."); }
      try {
        const plain = await guardedRequest(new URL(`http://${host}/`), { timeoutMs: 6000, maxBytes: 5_000 });
        const to = plain.headers["location"] ?? "";
        if (plain.status >= 300 && plain.status < 400 && /^https:\/\//i.test(to)) { /* redirects to https: fine */ }
        else if (plain.status >= 200 && plain.status < 300) add("MEDIUM", "CWE-319", "http:// serves content instead of redirecting to HTTPS", "Users who type the bare address or follow an old link use the unencrypted version.", "Redirect every http:// request to https:// with a 301.");
      } catch { notDone.push("the HTTP to HTTPS redirect (port 80 did not answer)"); }
    }
    notDone.push("application logic, login and authorisation, server configuration, dependencies, and anything behind a login", "no scanning or probing of other paths or ports was done");
    const sevs = found.map((f) => f.sev);
    const verdict = sevs.includes("HIGH") || sevs.includes("CRITICAL") ? "Insecure" : found.length ? "Needs changes" : "Secure";
    const order: Record<Sev, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
    found.sort((a, b) => order[b.sev] - order[a.sev]);
    const t = found[0];
    return base({
      verdict, input_kind: "site", target_host: host, vulnerability_count: found.length, code_findings: found.length, critical_or_high: found.filter((f) => f.sev === "HIGH" || f.sev === "CRITICAL").length,
      findings: found.map((f) => `${f.sev} ${f.cwe} ${f.name} | why: ${f.why} | fix: ${f.fix}`).join(" || ") || "none",
      most_serious: t ? `${t.name} (${t.cwe}, ${t.sev.toLowerCase()})` : "none", why_exploitable: t?.why ?? "none", fix: t?.fix ?? "none", other_findings: found.slice(1, 8).map((f) => `${f.name} (${f.cwe})`).join("; ") || "none",
      reviewed: reviewed.join("; "), not_reviewed: notDone.join("; "),
      headline: `${verdict}: ${host} ${found.length ? `has ${found.length} issue(s) in what could be seen from outside. Most serious: ${t!.name} (${t!.cwe}, ${t!.sev.toLowerCase()}). Why it matters: ${t!.why} Fix: ${t!.fix}${found.length > 1 ? ` Also: ${found.slice(1, 6).map((f) => f.name).join("; ")}.` : ""}` : "showed none of the checked problems."} Reviewed: ${reviewed.join(", ")}. Not reviewed: ${notDone.join("; ")}. A clean outside check is not a clean bill of health.`,
    });
  }

  // ------------------------------------------------------------------------- a contract
  async function contractReview(addr: string, chainWord: string, pasted: string): Promise<Record<string, unknown>> {
    const tryChains = pasted ? [chainWord || "ethereum"] : chainWord ? [chainWord] : ["ethereum", "base", "arbitrum", "optimism", "polygon", "bsc"];
    const found = pasted ? null : await findVerified(contract, addr, tryChains);
    const pastedRes = pasted ? await contract(addr, tryChains[0]!, pasted) : null;
    const ok = pastedRes ? { c: tryChains[0]!, r: pastedRes } : found?.ok ? { c: found.ok.chain, r: found.ok.value } : null;
    if (ok) {
      const c = ok.r as Record<string, any>;
      const high = Number(c.high), med = Number(c.medium), low = Number(c.low);
      const verdict = high ? "Insecure" : med || low ? "Needs changes" : "Secure";
      const list = String(c.findings).split(" | ").filter((x) => x !== "none");
      return base({
        verdict, input_kind: pasted ? "solidity_source" : "contract_address", vulnerability_count: high + med + low, code_findings: high + med + low, critical_or_high: high, findings: String(c.findings),
        most_serious: list[0] ?? "none", why_exploitable: list[0] ? "see the rule named in the finding; each is a known Solidity weakness pattern" : "none", fix: list[0] ? "address the named pattern (checks-effects-interactions, access control on privileged functions, safe external calls)" : "none",
        reviewed: `the verified Solidity source (${c.files_reviewed} file(s), ${c.lines_reviewed} lines) from ${c.source_origin}, against ${c.rules_applied} known vulnerability patterns`,
        not_reviewed: "business logic and economics, upgrade and admin-key design, cross-contract interactions, off-chain parts, and a full manual audit",
        chain_id: c.chain_id ?? null, contract_name: c.contract_name ?? null,
        headline: `${verdict}: ${c.contract_name ?? "the contract"}${c.chain_id ? ` (chain ${c.chain_id})` : ""} — ${high} high, ${med} medium, ${low} low pattern finding(s) in ${c.lines_reviewed} lines. ${list.slice(0, 5).join("; ") || "No known pattern matched."} Reviewed: the verified source against known patterns. Not reviewed: logic, economics, admin-key and upgrade design, integrations. Not a full audit.`,
      });
    }
    // none verified: say where code exists, and that its code was not read
    const code = await Promise.all(EVM_CHAINS.map(async (ch) => {
      try {
        const r = await ctx.fetch(ch.url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getCode", params: [addr, "latest"] }), signal: AbortSignal.timeout(5000) });
        const j = (await r.json()) as { result?: string };
        return { chain: ch.name, bytes: typeof j.result === "string" ? (j.result.length - 2) / 2 : -1 };
      } catch { return { chain: ch.name, bytes: -1 }; }
    }));
    const deployed = code.filter((x) => x.bytes > 0);
    const failedOnly = !!found && found.unavailable.length > 0;
    const where = deployed.length ? `contract code exists on ${deployed.map((x) => `${x.chain} (${x.bytes} bytes)`).join(", ")}` : code.every((x) => x.bytes < 0) ? "the chains could not be queried for code just now" : "no contract code was found at this address on Ethereum, Base, Arbitrum, Optimism, Polygon or BNB Chain (it may be a wallet, undeployed, or on another chain)";
    const unverified = deployed.length > 0;
    return base({
      verdict: unverified ? "Needs changes" : null, input_kind: "contract_address", vulnerability_count: unverified ? 1 : 0, code_findings: unverified ? 1 : 0, critical_or_high: 0,
      findings: unverified ? "MEDIUM no verified source | why: users and auditors cannot read what the contract does, so hidden mint, pause, blacklist or drain functions cannot be ruled out | fix: verify the source on Sourcify or the block explorer (same compiler settings) and publish an audit" : "none",
      most_serious: unverified ? "source code not verified (transparency)" : "none", fix: unverified ? "verify the source code on Sourcify / Etherscan" : "none",
      reviewed: `a lookup of verified source on Sourcify for ${tryChains.join(", ")}${failedOnly ? " (Sourcify did not answer)" : ""}, and the deployed bytecode size: ${where}`,
      not_reviewed: "the contract's code and behaviour: without verified source nothing in it was audited, and no claim is made that it is safe or malicious",
      headline: `${unverified ? "Needs changes" : "No review was possible"}: no verified source was found for ${addr} on ${tryChains.join(", ")}, so its code was NOT reviewed. What was checked: Sourcify's verified-source records and the deployed bytecode size (${where}). What was not checked: what the code does (no decompilation or behaviour analysis), ownership and admin keys, liquidity, and audits. Unverified code is itself a finding because nobody can read it. To get a real review, verify the source or paste the Solidity here.${unverified ? "" : " No verdict is given."}`,
    });
  }

  return async function review(raw: string): Promise<Record<string, unknown>> {
    const target = raw.replace(/^\uFEFF/, "");
    const t = target.trim();
    if (!t) return notReviewed("", "the target was empty.");
    if (target.length > 20_000) throw new HttpError(400, "target_too_long", { max: 20_000 });
    const oneLine = !/\n/.test(t) && t.length <= 300;

    // a contract source pasted as text, or one address
    if (/\bpragma\s+solidity\b|\bcontract\s+\w+\s*(?:is\s+[\w\s,]+)?\{/.test(t)) return contractReview("", "", t).catch(() => notReviewed(t, "the contract source could not be analysed."));
    const addr = t.match(/\b0x[0-9a-fA-F]{40}\b/)?.[0];
    if (addr && oneLine && !looksLikeCode(t)) return contractReview(addr, (t.match(CHAIN_WORD)?.[1] ?? "").toLowerCase().replace(/^mainnet$/, "ethereum"), "");

    // an address literal or localhost as a site: private ones are refused, never contacted
    const lit = oneLine && t.match(/^\s*(?:https?:\/\/)?(\[[0-9a-f:]+\]|\d{1,3}(?:\.\d{1,3}){3}|localhost|[\w.-]+\.(?:local|internal|localhost))(?::\d+)?(?:\/\S*)?\s*$/i);
    if (lit) { checkTarget(new URL(`https://${lit[1]}/`)); return site(lit[1]!.replace(/^\[|\]$/g, "")); }

    // a website: a URL or a bare host name, in a short line that is not code
    const urlM = oneLine && !looksLikeCode(t) && (/^\s*https?:\/\/\S+\s*$/i.test(t) || !/[=();'"`{}<>]/.test(t)) ? t.match(/\b(?:https?:\/\/)?((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,})(?::\d+)?(?:\/\S*)?/i) : null;
    if (urlM && !FILE_EXT.has(urlM[1]!.split(".").pop()!.toLowerCase()) && (/^\s*https?:\/\//i.test(t) || t.split(/\s+/).length <= 8)) return site(urlM[1]!.toLowerCase());

    const isCode = looksLikeCode(t);
    const deps = parseDeps(t);
    const hinted = ECO[(t.match(/\b(npm|node|pypi|pip|python|golang|maven|cargo|crates|gem|rubygems|nuget|composer|packagist)\b/i)?.[1] ?? "").toLowerCase()];
    const ALL = ["npm", "PyPI", "RubyGems", "crates.io", "Packagist", "NuGet"];
    let source = t;
    let bare: string[] = [];
    let named = false;
    let prose: ProseFinding[] = [];
    let good: string[] = [];

    if (!isCode && !deps.length) {
      // "Is django 3.0 secure?": a name and a version inside a short question -> check that exact version
      const pairs = t.length <= 140 && !/\n/.test(t) ? [...t.matchAll(/(?<![\w@./-])(@?[A-Za-z][\w.-]*)\s+(?:version\s+|v)?(\d+(?:\.\d+){1,3})(?![\w%.])/gi)].filter((m) => !STOPWORDS.has(m[1]!.toLowerCase()) && !/^(?:tls|ssl|http|python|node|java|php|ruby|windows|ubuntu|debian|ios|android|macos|version|port|top|chrome|firefox)$/i.test(m[1]!)).slice(0, 4) : [];
      if (pairs.length) {
        const lines: string[] = [];
        for (const m of pairs) {
          const alias = MAVEN[m[1]!.toLowerCase()];
          const list = alias ? ["Maven"] : hinted ? [hinted] : ALL;
          const adv = await core.advisories(alias ?? m[1]!, list);
          const best = [...adv].filter((a) => a.count > 0).sort((a, b) => b.count - a.count)[0];
          const eco = best?.ecosystem ?? list[0]!;
          lines.push(`${eco}: ${alias ?? (["npm", "PyPI", "crates.io"].includes(eco) ? m[1]!.toLowerCase() : m[1])}@${m[2]}`);
        }
        source = lines.join("\n"); named = true;
      }
      if (!named) {
        const cand = bareNames(t);
        const explicit = HINT_WORD.test(t) || (cand.length === 1 && t.split(/[\s,]+/).map((w) => w.replace(/[?!.;:]+$/, "")).filter((w) => w && !STOPWORDS.has(w.toLowerCase())).length === 1);
        if (cand.length && explicit) {
          const names = cand.map((n) => MAVEN[n.toLowerCase()] ?? n);
          // without a package word, a lone word counts as a package only when OSV knows advisories under that name
          const known = HINT_WORD.test(t) || (await core.advisories(names[0]!, names[0]!.includes(":") ? ["Maven"] : ALL)).some((a) => a.count > 0);
          if (known) { bare = names; named = true; }
        }
      }
    }
    if (!named && (!isCode || t.split(/\r?\n/).some((l) => /^\s*(?:#|\/\/)\s*\w+(?:\s+\w+){3,}/.test(l)))) {
      const proseText = t.split(/\r?\n/).map((l) => l.replace(/^\s*(?:#|\/\/|\*|--)\s*/, "")).filter((l) => l.trim().split(/\s+/).length >= 3 && (!isCode || /^\s*(?:#|\/\/)/.test(l))).join(". ") || (isCode ? "" : t);
      const p = proseScan(proseText);
      prose = p.findings; good = p.good;
    }
    const res = (await core(source, prose, bare)) as Record<string, any>;
    const pkg = named && !isCode;
    res.input_kind = isCode ? "code" : pkg ? "package" : deps.length ? "dependencies" : "description";
    res.reviewed = [isCode && `the code you supplied (${res.code_lines_scanned} lines) against ${(res.sources_checked as string).match(/\((\d+) code rules/)?.[1] ?? "many"} code rules`, (!isCode && !pkg && !deps.length && t.split(/\s+/).length >= 3) && "your description, against a set of common weaknesses that are recognisable in plain words", res.dependencies_checked > 0 && `${res.dependencies_checked} dependencies with exact versions on OSV.dev`, bare.length && "known advisories for the named package(s) on OSV.dev, for all versions"].filter(Boolean).join("; ") || "nothing substantive";
    res.not_reviewed = [isCode ? "logic flaws that need the surrounding application (who calls this, what data reaches it, authentication)" : pkg || deps.length ? "how the package is used in your code, and its own dependencies beyond what OSV.dev lists" : "the real implementation: a description can hide or omit flaws, so nothing here is confirmed by reading code", res.dependencies_not_checked !== "none" && `packages without an exact version (${res.dependencies_not_checked})`].filter(Boolean).join("; ");
    const n = Number(res.vulnerability_count);
    const words = t.split(/\s+/).length;
    // nothing recognisable: do not invent a grade from an empty text
    if (!isCode && !pkg && !n && !deps.length && res.dependencies_not_checked === "none") {
      if (words < 4 || (/\?\s*$/.test(t) && !good.length)) return notReviewed(t, "the text is a question or a fragment with nothing concrete in it.");
      const positives = good.length >= 2;
      res.verdict = positives ? "Secure" : "Needs changes";
      res.headline = positives
        ? `Secure (low confidence): the description names good practices (${good.slice(0, 5).join(", ")}) and none of the common weaknesses recognisable in plain words. A description is not the implementation, so this is a judgement on what you wrote, not on the code.`
        : `Needs changes: the description does not give enough to confirm the basics, and nothing in it shows a listed weakness. Please confirm: how passwords are stored (salted slow hash?), whether every query is parameterised, whether all traffic is HTTPS, who can call each sensitive function and how that is checked on the server, how secrets and tokens are generated and stored, and what user input reaches files, commands or URLs. A description cannot prove the system is secure.`;
      return res;
    }
    const kindNote = isCode || pkg ? "" : " This is a review of a description, not of code.";
    const codeN = Number(res.code_findings);
    if (n) {
      const head1 = [codeN && `${codeN} issue(s) in the ${isCode ? "code" : "description"}`, res.dependency_vulnerabilities && `${res.dependency_vulnerabilities} known advisories for the pinned dependencies`, res.advisories_without_version && `${res.advisories_without_version} known advisories on record for the package(s) named (version not given, so which of them apply is not known)`].filter(Boolean).join(", ");
      res.headline = [
        `${res.verdict}: ${head1}.`,
        res.most_serious !== "none" ? `Most serious: ${res.most_serious}.` : "",
        res.why_exploitable !== "none" ? `Why it is exploitable: ${res.why_exploitable}` : "",
        res.fix !== "none" ? `Fix: ${String(res.fix).replace(/\.+$/, "")}.` : "",
        res.other_findings !== "none" ? `Also found: ${res.other_findings}.` : "",
        res.dependency_summary !== "none" ? `Dependencies with advisories: ${res.dependency_summary}.` : "",
        res.package_advisories !== "none" ? `Package advisories: ${res.package_advisories}` : "",
        res.dependencies_not_checked !== "none" ? `Not checked (no exact version given): ${res.dependencies_not_checked}.` : "",
        bare.length ? "Give the exact version you run (name@version) to see which of these apply." : "",
        pkg && !bare.length && res.issues !== "none" ? `Advisories include ${String(res.issues).split(", ").filter((x) => !x.startsWith("CWE-")).slice(0, 6).join(", ")}; upgrade to a release that no longer appears in them.` : "",
      ].filter(Boolean).join(" ") + kindNote;
    } else if (res.dependencies_not_checked !== "none" || res.package_lookup_failed !== "none") {
      res.headline = `Needs changes: the review is incomplete. ${res.dependencies_not_checked !== "none" ? `Not checked (no exact version given): ${res.dependencies_not_checked}. ` : ""}${res.package_advisories !== "none" ? `Advisory lookup without a version: ${res.package_advisories} ` : ""}${res.package_lookup_failed !== "none" ? `The advisory lookup for ${res.package_lookup_failed} did not answer. ` : ""}Write each dependency with its exact version (lodash@4.17.15, django==2.2) for a verdict.`;
    } else if (bare.length) {
      res.headline = `Secure (low confidence): ${res.package_advisories}. No advisory on record for any version; this also happens when the name is not a package in those ecosystems.`;
    } else {
      res.headline = `Secure (low confidence): ${res.dependencies_checked ? `${res.dependencies_checked} dependencies have no OSV.dev advisories at the given versions` : ""}${res.dependencies_checked && isCode ? " and " : ""}${isCode ? `no known weakness pattern matched in ${res.code_lines_scanned} lines` : ""}. This is a first pass with fixed rules, not a clean bill of health: it cannot see logic flaws, so read the code paths that handle user input yourself.`;
    }
    res.findings = redactSecrets(String(res.findings));
    return res;
  };
}
