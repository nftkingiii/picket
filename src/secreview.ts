import { HttpError, UA, iso, type Ctx } from "./core.ts";
import { LEGACY, deepScan, type ProseFinding } from "./reviewdeep.ts";

export type Sev = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export interface Finding { rule: string; severity: Sev; cwe: string; line: number; what: string; shown: string; why?: string; fix?: string; name?: string }
interface Rule { id: string; sev: Sev; cwe: string; what: string; re: RegExp; secret?: boolean; skipComment?: boolean }

/** Shows only enough of a secret to find it: four characters and the length. The full value is never repeated. */
export const maskSecret = (s: string, reveal = true) => `${reveal ? s.slice(0, 4) : ""}${reveal && s.length > 4 ? "…" : ""}[${s.length} chars]`;
/** Rules whose first capture group is the secret itself; for the others the whole match is the secret. */
const GROUP_SECRET = new Set(["hardcoded-password", "url-credentials"]);
const PREFIXED = new Set(["aws-access-key", "github-token", "slack-token", "stripe-live-key", "google-api-key", "jwt", "private-key"]);

/** Masks every secret on a line, whichever rule is quoting it: all secret patterns, then any long mixed letter-and-digit token as a safety net. */
export function redactSecrets(line: string): string {
  let out = line;
  for (const r of RULES) {
    if (!r.secret) continue;
    const g = new RegExp(r.re.source, r.re.flags.includes("g") ? r.re.flags : r.re.flags + "g");
    out = out.replace(g, (m: string, g1?: unknown) => (GROUP_SECRET.has(r.id) && typeof g1 === "string" && g1 ? m.replace(g1, maskSecret(g1, false)) : maskSecret(m, PREFIXED.has(r.id))));
  }
  // safety net: long opaque tokens (letters and digits mixed) that no rule named
  out = out.replace(/(?<![\w\[])[A-Za-z0-9+\/_=-]{20,}(?![\w\]])/g, (t) => (/[A-Za-z]/.test(t) && /\d/.test(t) && !/^\d+$/.test(t) ? maskSecret(t, false) : t));
  return out;
}

export const RULES: Rule[] = [
  { id: "aws-access-key", sev: "CRITICAL", cwe: "CWE-798", what: "hard-coded AWS access key id", re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/, secret: true },
  { id: "private-key", sev: "CRITICAL", cwe: "CWE-798", what: "private key in the source", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----/, secret: true },
  { id: "github-token", sev: "CRITICAL", cwe: "CWE-798", what: "hard-coded GitHub token", re: /\b(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b/, secret: true },
  { id: "slack-token", sev: "HIGH", cwe: "CWE-798", what: "hard-coded Slack token", re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/, secret: true },
  { id: "stripe-live-key", sev: "CRITICAL", cwe: "CWE-798", what: "hard-coded Stripe live key", re: /\b[sr]k_live_[A-Za-z0-9]{16,}\b/, secret: true },
  { id: "google-api-key", sev: "HIGH", cwe: "CWE-798", what: "hard-coded Google API key", re: /\bAIza[0-9A-Za-z_-]{35}\b/, secret: true },
  { id: "jwt", sev: "MEDIUM", cwe: "CWE-798", what: "hard-coded JSON Web Token", re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, secret: true },
  { id: "url-credentials", sev: "HIGH", cwe: "CWE-798", what: "credentials inside a URL", re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@'"]+:([^\s@'"]{3,})@[^\s'"]+/i, secret: true },
  { id: "hardcoded-password", sev: "HIGH", cwe: "CWE-798", what: "hard-coded password or secret", re: /\b(?:pass(?:word|wd)?|secret|api[_-]?key|auth[_-]?token|access[_-]?token|client[_-]?secret)\b["']?\s*[:=]\s*["']([^"'\s$<{][^"'\s]{5,})["']/i, secret: true, skipComment: true },
  { id: "eval", sev: "HIGH", cwe: "CWE-95", what: "eval() of dynamic code", re: /(?<![\w.])eval\s*\(\s*(?!["'`][^"'`]*["'`]\s*\))/, skipComment: true },
  { id: "shell-exec", sev: "HIGH", cwe: "CWE-78", what: "shell command built from a variable", re: /\b(?:child_process\.)?exec(?:Sync)?\s*\(\s*(?:[`"'][^`"']*(?:\$\{|["'`]\s*\+)|[a-zA-Z_]\w*\s*[,)])|\bos\.system\s*\(\s*(?:f["']|[^"')]*\+)|subprocess\.\w+\([^)]*shell\s*=\s*True/, skipComment: true },
  { id: "sql-concat", sev: "HIGH", cwe: "CWE-89", what: "SQL built by string concatenation or interpolation", re: /\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]*\b(?:FROM|INTO|SET|WHERE)\b[^;\n]*(?:["'`]\s*\+\s*\w|\$\{|%s["']\s*%|\{\w+\}["']\.format|f["'][^"']*\{)/i, skipComment: true },
  { id: "tls-verify-off", sev: "HIGH", cwe: "CWE-295", what: "TLS certificate verification turned off", re: /rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)/, skipComment: true },
  { id: "pickle-load", sev: "HIGH", cwe: "CWE-502", what: "unsafe deserialisation", re: /\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?Safe)|\bunserialize\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)|ObjectInputStream\s*\(/, skipComment: true },
  { id: "weak-hash", sev: "MEDIUM", cwe: "CWE-327", what: "MD5 or SHA-1 used (broken for passwords and signatures)", re: /\b(?:md5|sha1)\s*\(|createHash\(\s*["'](?:md5|sha1)["']|hashlib\.(?:md5|sha1)\s*\(|MessageDigest\.getInstance\(\s*["'](?:MD5|SHA-?1)["']/i, skipComment: true },
  { id: "insecure-random", sev: "MEDIUM", cwe: "CWE-338", what: "Math.random() or rand() used where a token or key may be made", re: /(?:token|secret|key|nonce|password|session|salt)\w*[^;\n]{0,40}\b(?:Math\.random|random\.random|rand)\s*\(|\b(?:Math\.random|random\.random|rand)\s*\([^;\n]{0,40}(?:token|secret|key|nonce|password|session|salt)/i, skipComment: true },
  { id: "innerhtml", sev: "MEDIUM", cwe: "CWE-79", what: "HTML written from a variable (innerHTML, document.write, dangerouslySetInnerHTML)", re: /\.innerHTML\s*=\s*(?!["'`][^"'`$]*["'`]\s*;?\s*$)|document\.write\s*\(|dangerouslySetInnerHTML/, skipComment: true },
  { id: "debug-on", sev: "MEDIUM", cwe: "CWE-489", what: "debug mode switched on", re: /\bDEBUG\s*=\s*True\b|\bdebug\s*[:=]\s*true\b|app\.run\([^)]*debug\s*=\s*True/, skipComment: true },
  { id: "cors-any", sev: "MEDIUM", cwe: "CWE-942", what: "CORS allows any origin", re: /Access-Control-Allow-Origin["']?\s*[:,]\s*["']?\*|origin\s*:\s*["']\*["']|allow_origins\s*=\s*\[\s*["']\*["']/i, skipComment: true },
  { id: "world-open", sev: "HIGH", cwe: "CWE-284", what: "open to the whole internet or world-writable (0.0.0.0/0, chmod 777)", re: /0\.0\.0\.0\/0|chmod\s+(?:-R\s+)?0?777|"?Principal"?\s*:\s*"\*"|acl\s*=\s*["']public-read(?:-write)?["']/i, skipComment: true },
  { id: "plain-http", sev: "LOW", cwe: "CWE-319", what: "plain http:// endpoint (not localhost)", re: /["'`]http:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|example\.(?:com|org)|schemas?\.|www\.w3\.org)[a-z0-9.-]+\.[a-z]{2,}/i, skipComment: true },
  { id: "privileged-container", sev: "MEDIUM", cwe: "CWE-250", what: "container runs as root or privileged", re: /^\s*USER\s+root\b|privileged\s*:\s*true|runAsUser\s*:\s*0\b/i, skipComment: true },
];

const COMMENT = /^\s*(?:\/\/|#|\*|\/\*|--|;)/;

export function scanCode(src: string): { findings: Finding[]; lines: number } {
  const findings: Finding[] = [];
  const lines = src.split(/\r?\n/);
  lines.forEach((text, i) => {
    if (text.length > 2000) text = text.slice(0, 2000);
    for (const r of RULES) {
      if (r.skipComment && COMMENT.test(text)) continue;
      const m = r.re.exec(text);
      if (!m) continue;
      const hit = GROUP_SECRET.has(r.id) ? m[1] ?? m[0] : m[0];
      // obvious placeholders are not secrets
      if (r.secret && /^(?:x{3,}|\*{3,}|changeme|change_me|your[_-]?\w*|example|dummy|test|password|secret|<.*>|\$\{.*\}|process\.env.*|env\..*)$/i.test(hit)) continue;
      findings.push({ rule: r.id, severity: r.sev, cwe: r.cwe, line: i + 1, what: r.what, why: LEGACY[r.id]?.why, fix: LEGACY[r.id]?.fix, name: r.what, shown: r.secret ? maskSecret(hit, PREFIXED.has(r.id)) : redactSecrets(text.trim()).slice(0, 80) });
    }
  });
  // explained rules: a finding from them replaces a plain one for the same line and weakness
  for (const f of deepScan(src)) {
    const dup = findings.findIndex((x) => x.line === f.line && (x.cwe === f.cwe || (f.rule === "weak-password-hash" && x.rule === "weak-hash")));
    const nf = { ...f, shown: redactSecrets(f.shown) };
    if (dup >= 0) findings[dup] = nf; else findings.push(nf);
  }
  return { findings, lines: lines.length };
}

export const ECO: Record<string, string> = { npm: "npm", node: "npm", pypi: "PyPI", pip: "PyPI", python: "PyPI", go: "Go", golang: "Go", maven: "Maven", cargo: "crates.io", crates: "crates.io", "crates.io": "crates.io", gem: "RubyGems", rubygems: "RubyGems", nuget: "NuGet", composer: "Packagist", packagist: "Packagist" };
export interface Dep { ecosystem: string; name: string; version: string; range: boolean }

/** name==1.2 or name@1.2, standing on its own (not part of a URL, a path or an email address). */
const PIN = /(?<![\w@./:=-])(@?[A-Za-z][\w.-]*(?:\/[\w.-]+)*)(?:\[[\w,-]+\])?\s*(===?|@)\s*(v?\d[\w.+-]*)(?![\w@/])/g;

/** What reads like a package but was not checked: no version, a version nobody can pin, or a name and version written as prose. */
export function uncheckedDeps(src: string, deps: Dep[]): string[] {
  const known = new Set(deps.map((d) => d.name.toLowerCase()));
  const out = new Set<string>();
  const t = src.trim();
  const add = (n: string) => { if (!known.has(n.toLowerCase())) out.add(n); };
  if (t.startsWith("{")) {
    try {
      const j = JSON.parse(t) as Record<string, unknown>;
      for (const k of ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]) if (j[k] && typeof j[k] === "object") Object.keys(j[k] as object).forEach(add);
      return [...out];
    } catch { /* not JSON */ }
  }
  for (const raw of src.split(/\r?\n/)) {
    const l = raw.replace(/\s+#.*$/, "").trim();
    if (!l || l.startsWith("#")) continue;
    // a bare name in a list that otherwise holds packages
    if (deps.length) for (const part of l.split(/\s*,\s*/)) { const b = part.match(/^(@?[A-Za-z][\w./-]*)(?:\[[\w,-]+\])?(?:\s*(?:[<>~^!=]=?|@).*)?$/); if (b) add(b[1]!); }
    // "lodash 4.17.15", "Django version 2.2" in a line that is not code
    if (!/[(){};]|\bimport\b|\bfunction\b/.test(l)) for (const p of l.matchAll(/(?<![\w@./-])([A-Za-z][\w.-]*)\s+(?:versions?\s+|v)?(\d+\.\d+(?:\.\d+)*)(?![\w%])/gi)) if (!/^(?:version|versions|is|are|at|to|of|and|or|tls|ssl|http|python|node|npm|pip)$/i.test(p[1]!)) add(p[1]!);
  }
  return [...out];
}

export function parseDeps(src: string): Dep[] {
  const deps: Dep[] = [];
  const push = (eco: string, name: string, ver: string) => {
    const range = /^[\^~<>=]/.test(ver);
    const v = ver.replace(/^[\^~<>=\s]+/, "").replace(/^v/, "").split(/[\s,|]/)[0]!;
    if (/^\d[\w.+-]*$/.test(v)) deps.push({ ecosystem: eco, name, version: v, range });
  };
  const t = src.trim();
  if (t.startsWith("{")) {
    try {
      const j = JSON.parse(t) as Record<string, unknown>;
      for (const k of ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]) {
        const o = j[k];
        if (o && typeof o === "object") for (const [n, v] of Object.entries(o as Record<string, unknown>)) if (typeof v === "string") push("npm", n, v);
      }
      return dedupe(deps);
    } catch { /* not JSON: fall through to line parsing */ }
  }
  let eco = "";
  for (const raw of src.split(/\r?\n/)) {
    const l = raw.replace(/\s+#.*$/, "").trim();
    if (!l || l.startsWith("#")) continue;
    let m = l.match(/^(npm|node|pypi|pip|python|go|golang|maven|cargo|crates\.io|crates|gem|rubygems|nuget|composer|packagist)\s*(?::|\s)\s*(.+)$/i);
    let rest = l;
    let e = eco;
    if (m) { e = ECO[m[1]!.toLowerCase()]!; rest = m[2]!.trim(); }
    const sepM = rest.match(/^([A-Za-z0-9@._/:-]+?)\s*(===|==|~=|>=|<=|@|=|:|\s)\s*([\^~>=<]*\s*v?\d[\w.+-]*)$/);
    if (sepM && (m || e || /^(?:===|==|~=|>=|<=|@)$/.test(sepM[2]!))) { const sep = sepM[2]!; push(e || guess(sepM[1]!) || (/^(?:===|==|~=|>=|<=)$/.test(sep) ? "PyPI" : "npm"), sepM[1]!, sepM[3]!); continue; }
    m = l.match(/^require\s+([\w./-]+)\s+v?(\d[\w.+-]*)/) ?? l.match(/^\s*([\w./-]+\.[\w./-]+)\s+v(\d[\w.+-]*)/);
    if (m) { push("Go", m[1]!, m[2]!); continue; }
    // several pins on one line ("a==1, b==2", "npm install a@1 b@2") or a pin inside a sentence
    for (const p of l.matchAll(PIN)) push(e || guess(p[1]!) || (p[2] === "@" ? "npm" : "PyPI"), p[1]!, p[3]!.replace(/[.+-]+$/, ""));
  }
  return dedupe(deps);
}
const guess = (n: string) => (n.includes(":") ? "Maven" : n.startsWith("github.com/") || n.startsWith("golang.org/") ? "Go" : n.startsWith("@") ? "npm" : "");
function dedupe(d: Dep[]) {
  const seen = new Set<string>();
  return d.filter((x) => x.ecosystem && !seen.has(`${x.ecosystem}|${x.name}|${x.version}`) && seen.add(`${x.ecosystem}|${x.name}|${x.version}`));
}

interface OsvVuln { id: string; aliases?: string[]; summary?: string; database_specific?: { severity?: string }; severity?: { type: string; score: string }[] }
const SEV_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MODERATE: 2, MEDIUM: 2, LOW: 1 };

export function createSecurityReview(ctx: Ctx, fetchFn = ctx.fetch) {
  /** One attempt, then one retry if it failed. Each attempt gets up to 8 s and the pair at most 14 s. A persistent failure still ends in a refusal. */
  async function post(url: string, body: unknown): Promise<any> {
    const started = Date.now();
    let lastErr: unknown;
    for (let attempt = 0; attempt < 2; attempt++) {
      const left = 14_000 - (Date.now() - started);
      if (left < 1500) break;
      try {
        const r = await fetchFn(url, { method: "POST", headers: { "content-type": "application/json", "user-agent": UA }, body: JSON.stringify(body), signal: AbortSignal.timeout(Math.min(Math.max(ctx.timeoutMs, 8000), left)) });
        if (r.status >= 400 && r.status < 500 && r.status !== 429) throw Object.assign(new Error(`http_${r.status}`), { final: true });
        if (!r.ok) throw new Error(`http_${r.status}`);
        return await r.json();
      } catch (e) {
        lastErr = e;
        if ((e as { final?: boolean }).final) break;
      }
    }
    throw lastErr ?? new Error("osv_failed");
  }
  async function get(url: string): Promise<any> {
    const r = await fetchFn(url, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(ctx.timeoutMs) });
    if (!r.ok) throw new Error(`http_${r.status}`);
    return r.json();
  }

  /** One /v1/query per dependency returns the full advisory records (aliases and severity) in a single call. */
  async function osv(deps: Dep[]): Promise<{ perDep: Map<Dep, string[]>; details: Map<string, OsvVuln>; detailGaps: number }> {
    const perDep = new Map<Dep, string[]>();
    const details = new Map<string, OsvVuln>();
    try {
      for (let i = 0; i < deps.length; i += 6)
        await Promise.all(deps.slice(i, i + 6).map(async (d) => {
          const ids: string[] = [];
          let token: string | undefined;
          for (let page = 0; page < 5; page++) {
            const res = await post("https://api.osv.dev/v1/query", { package: { name: d.name, ecosystem: d.ecosystem }, version: d.version, ...(token ? { page_token: token } : {}) });
            if (res === null || typeof res !== "object") throw new Error("bad_reply");
            for (const v of (res.vulns ?? []) as OsvVuln[]) { ids.push(v.id); details.set(v.id, v); }
            token = res.next_page_token;
            if (!token) break;
            if (page === 4) throw new Error("too_many_pages");
          }
          perDep.set(d, ids);
        }));
    } catch {
      throw new HttpError(502, "osv_unavailable", { hint: "dependencies could not be checked, so no verdict is given" });
    }
    return { perDep, details, detailGaps: 0 };
  }

  const cmpVer = (a: string, b: string): number => {
    const pa = a.split(/[.+-]/).map((x) => (/^\d+$/.test(x) ? Number(x) : 0)), pb = b.split(/[.+-]/).map((x) => (/^\d+$/.test(x) ? Number(x) : 0));
    for (let k = 0; k < Math.max(pa.length, pb.length); k++) { const d = (pa[k] ?? 0) - (pb[k] ?? 0); if (d) return d; }
    return 0;
  };
  /** Every advisory OSV holds for a package name, whatever the version, with the versions that fix each one. */
  async function advisories(name: string, ecosystems: string[]): Promise<{ ecosystem: string; count: number; list: { id: string; sev: string; summary: string; fixed: string[] }[] }[]> {
    const out: { ecosystem: string; count: number; list: { id: string; sev: string; summary: string; fixed: string[] }[] }[] = [];
    await Promise.all(ecosystems.map(async (eco) => {
      const nm = eco === "npm" || eco === "PyPI" || eco === "crates.io" ? name.toLowerCase() : name;
      const vulns: OsvVuln[] = [];
      let token: string | undefined;
      try {
        for (let page = 0; page < 4; page++) {
          const res = await post("https://api.osv.dev/v1/query", { package: { name: nm, ecosystem: eco }, ...(token ? { page_token: token } : {}) });
          vulns.push(...((res?.vulns ?? []) as OsvVuln[]));
          token = res?.next_page_token;
          if (!token) break;
        }
      } catch { out.push({ ecosystem: eco, count: -1, list: [] }); return; }
      // group ids that name each other, keep the CVE/GHSA label
      const seen = new Set<string>();
      const list: { id: string; sev: string; summary: string; fixed: string[] }[] = [];
      for (const v of vulns) {
        const key = [v.id, ...(v.aliases ?? [])].sort()[0]!;
        if (seen.has(key) || [v.id, ...(v.aliases ?? [])].some((x) => seen.has(x))) continue;
        [v.id, ...(v.aliases ?? [])].forEach((x) => seen.add(x));
        const fixed = new Set<string>();
        for (const a of (v as any).affected ?? []) if (String(a.package?.name ?? "").toLowerCase() === nm.toLowerCase()) for (const r of a.ranges ?? []) for (const e of r.events ?? []) if (e.fixed && /^\d/.test(e.fixed)) fixed.add(e.fixed);
        const sev = String(v.database_specific?.severity ?? "").toUpperCase() || "UNRATED";
        list.push({ id: (v.aliases ?? []).find((a) => a.startsWith("CVE-")) ?? v.id, sev, summary: (v.summary ?? "").slice(0, 110), fixed: [...fixed].sort(cmpVer) });
      }
      list.sort((a, b) => (SEV_RANK[b.sev] ?? 0) - (SEV_RANK[a.sev] ?? 0));
      out.push({ ecosystem: eco, count: list.length, list });
    }));
    return out;
  }

  const api = async function review(raw: string, prose: ProseFinding[] = [], bareHints: string[] = []): Promise<Record<string, unknown>> {
    const target = raw.replace(/^\uFEFF/, "");
    const deps = parseDeps(target);
    const looksManifest = deps.length > 0 && target.split(/\r?\n/).filter((l) => l.trim()).length <= deps.length * 3 + 20;
    const code = scanCode(target);
    const codeFindings = code.findings;
    if (deps.length > 50) throw new HttpError(400, "too_many_dependencies", { max: 50 });
    const unchecked = uncheckedDeps(target, deps);

    let vulnCount = 0;
    const issues: { id: string; sev: number; label: string }[] = [];
    let depLines: string[] = [];
    let gaps = 0;
    if (deps.length) {
      const o = await osv(deps);
      gaps = o.detailGaps;
      // one vulnerability often has a GHSA, a CVE and an ecosystem id: group ids that name each other
      const parent = new Map<string, string>();
      const find = (x: string): string => { let r = x; while (parent.get(r) && parent.get(r) !== r) r = parent.get(r)!; parent.set(x, r); return r; };
      const union = (a: string, b: string) => { const ra = find(a), rb = find(b); if (ra !== rb) parent.set(ra, rb); };
      const all = new Set<string>();
      for (const ids of o.perDep.values()) ids.forEach((i) => all.add(i));
      for (const id of all) { parent.set(id, parent.get(id) ?? id); for (const a of o.details.get(id)?.aliases ?? []) { if (!parent.has(a)) parent.set(a, a); union(id, a); } }
      const groups = new Map<string, string[]>();
      for (const id of all) { const g = find(id); groups.set(g, [...(groups.get(g) ?? []), id]); }
      for (const [d, ids] of o.perDep) {
        const gs = new Set(ids.map(find));
        if (gs.size) depLines.push(`${redactSecrets(d.name)}@${d.version}${d.range ? " (lower bound of a range)" : ""}: ${gs.size}`);
      }
      for (const ids of groups.values()) {
        const det = ids.map((i) => o.details.get(i)).filter(Boolean) as OsvVuln[];
        const sevs = det.map((x) => SEV_RANK[String(x.database_specific?.severity ?? "").toUpperCase()] ?? 0);
        const cve = ids.find((i) => i.startsWith("CVE-")) ?? det.flatMap((x) => x.aliases ?? []).find((a) => a.startsWith("CVE-")) ?? ids.find((i) => i.startsWith("GHSA-")) ?? ids[0]!;
        issues.push({ id: cve, sev: Math.max(0, ...sevs), label: cve });
      }
      vulnCount += groups.size;
    }
    const depVulns = vulnCount;

    // packages named without a version: every advisory on record, and the versions that fix them
    const bare = [...new Set([...bareHints, ...unchecked])].slice(0, 6);
    const bareReports: string[] = [];
    let bareCount = 0, bareHigh = 0;
    let bareFix = "";
    const bareFailed: string[] = [];
    for (const nm of bare) {
      const eco = ECO[(target.match(/\b(npm|node|pypi|pip|python|golang|maven|cargo|crates|gem|rubygems|nuget|composer|packagist)\b/i)?.[1] ?? "").toLowerCase()];
      const ecos = eco ? [eco] : nm.includes("/") && !nm.startsWith("@") ? ["Go", "npm"] : nm.includes(":") ? ["Maven"] : ["npm", "PyPI", "RubyGems", "crates.io", "Packagist", "NuGet"];
      const res = await advisories(nm.replace(/^@?([^/]+)$/, "$&"), ecos);
      const failed = res.filter((r) => r.count < 0).map((r) => r.ecosystem);
      if (failed.length === res.length) { bareFailed.push(nm); continue; }
      const hit = res.filter((r) => r.count > 0);
      if (!hit.length) { bareReports.push(`${redactSecrets(nm)}: no advisories in OSV.dev under ${res.filter((r) => r.count === 0).map((r) => r.ecosystem).join(", ")}${failed.length ? ` (${failed.join(", ")} could not be checked)` : ""}; without a version nothing more can be said about it`); continue; }
      for (const r of hit) {
        bareCount += r.count;
        bareHigh += r.list.filter((x) => (SEV_RANK[x.sev] ?? 0) >= 3).length;
        const fixes = r.list.flatMap((x) => x.fixed).filter((v) => !/-?(?:alpha|beta|rc|dev|pre|a\d|b\d)/i.test(v));
        const maxFix = fixes.sort(cmpVer).pop();
        const top = r.list.slice(0, 5).map((x) => `${x.id} (${x.sev.toLowerCase()}${x.fixed.length ? `, fixed in ${x.fixed.join(" / ")}` : ", no fixed version listed"}): ${x.summary}`).join("; ");
        bareReports.push(`${redactSecrets(nm)} (${r.ecosystem}): ${r.count} known advisories, ${r.list.filter((x) => (SEV_RANK[x.sev] ?? 0) >= 3).length} rated high or critical. Examples: ${top}.${maxFix ? ` The newest fix listed is ${maxFix}, so any version at or above it (or the latest release) avoids all of them` : ""}`);
        if (maxFix) bareFix = bareFix || `upgrade ${nm} to ${maxFix} or later`;
      }
    }
    vulnCount += bareCount;

    const all: { sev: Sev; cwe: string; name: string; line: number; why: string; fix: string; shown: string }[] = [
      ...codeFindings.map((f) => ({ sev: f.severity, cwe: f.cwe, name: f.name ?? f.what, line: f.line, why: f.why ?? "", fix: f.fix ?? "", shown: f.shown })),
      ...prose.map((f) => ({ sev: f.severity, cwe: f.cwe, name: f.name, line: 0, why: f.why, fix: f.fix, shown: f.evidence })),
    ].sort((a, b) => SEV_RANK[b.sev]! - SEV_RANK[a.sev]! || (a.line || 1e9) - (b.line || 1e9));
    for (const f of all) issues.push({ id: f.cwe, sev: SEV_RANK[f.sev]!, label: f.cwe });
    vulnCount += all.length;

    const crit = all.filter((f) => f.sev === "CRITICAL").length;
    const high = all.filter((f) => f.sev === "HIGH").length + issues.filter((x) => x.label.match(/^(CVE|GHSA|PYSEC|GO|RUSTSEC|MAL)/) && x.sev >= 3).length;
    const verdict = crit > 0 || high > 0 ? "Insecure" : vulnCount > 0 ? "Needs changes" : unchecked.length || bareFailed.length ? "Needs changes" : "Secure";
    issues.sort((a, b) => b.sev - a.sev);
    const one = (f: (typeof all)[number]) => `${f.name} (${f.cwe}, ${f.sev.toLowerCase()} severity${f.line ? `, line ${f.line}` : ""})`;
    const top = all[0];
    return {
      verdict, vulnerability_count: vulnCount, dependency_vulnerabilities: depVulns, advisories_without_version: bareCount, code_findings: all.length,
      critical_or_high: crit + high, issues: [...new Set(issues.map((i) => i.label))].slice(0, 15).join(", ") || "none",
      findings: all.slice(0, 25).map((f) => `${f.line ? `line ${f.line} ` : ""}${f.sev} ${f.cwe} ${f.name}${f.shown && f.line ? `: ${f.shown}` : ""}${f.why ? ` | why: ${f.why}` : ""}${f.fix ? ` | fix: ${f.fix}` : ""}`).join(" || ") || "none",
      most_serious: top ? `${one(top)}${top.shown && top.line ? `: ${top.shown}` : ""}` : "none", why_exploitable: top?.why || "none", fix: top?.fix || bareFix || "none",
      other_findings: all.slice(1, 8).map(one).join("; ") || "none",
      dependencies_checked: deps.length, dependencies_not_checked: unchecked.slice(0, 15).map(redactSecrets).join(", ") || "none", dependency_summary: depLines.slice(0, 15).join("; ") || "none",
      package_advisories: bareReports.join(" | ") || "none", package_lookup_failed: bareFailed.join(", ") || "none",
      is_manifest: looksManifest, code_lines_scanned: code.lines,
      detail_lookups_missing: gaps, sources_checked: [deps.length || bare.length ? "OSV.dev" : "", `built-in rule set (${RULES.length + 28} code rules, ${prose.length ? "plain-words rules" : "no plain-words rules triggered"})`].filter(Boolean).join(", "),
      scope: "Automated first pass: known-vulnerable dependency versions from OSV.dev and pattern rules for code and for descriptions. It is not a penetration test and finds no logic flaws.",
      checked_at: iso(ctx.now()),
    };
  };
  return Object.assign(api, { advisories });
}
