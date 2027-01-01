import type { Finding, Sev } from "./secreview.ts";
import type { Deep } from "./reviewdeep.ts";

const d = (id: string, cwe: string, sev: Sev, name: string, re: RegExp, why: string, fix: string, skipComment = true): Deep => ({ id, cwe, sev, name, re, why, fix, skipComment });

/** More single-line rules: other languages, configuration files, infrastructure and crypto settings. */
export const EXTRA: Deep[] = [
  d("config-secret", "CWE-798", "HIGH", "password or secret written into a configuration file", /^\s*["']?(?:[\w.-]*(?:password|passwd|pwd|secret|api[-_]?key|access[-_]?key|private[-_]?key|client[-_]?secret|auth[-_]?token))["']?\s*[:=]\s*["']?(?!\s*(?:\$\{|\$\(|<|%|\{\{|changeme|change_me|your[-_]|xxx|\*{3}|null|none|env|example|placeholder|true|false|""|''|$))[^\s"'#]{6,}/i,
    "Anyone who can read the repository, the image or a backup gets the credential, and it is almost never rotated once committed; scanners harvest public repositories for exactly this.", "Remove it from the file, rotate the credential, and load it from the environment or a secret manager at runtime."),
  d("actuator-exposed", "CWE-200", "HIGH", "management or debug endpoints exposed without restriction", /\bexposure\s*[:.]?\s*(?:web\.)?include\s*[:=]\s*["']?\*|management\.endpoints\.web\.exposure\.include\s*=\s*\*|\bactuator\/(?:env|heapdump|threaddump)\b|\bendpoints\.[\w.]*enabled\s*=\s*true|^\s*include\s*:\s*["']?\*["']?\s*$/,
    "Endpoints such as /actuator/env and /heapdump return configuration, secrets and memory contents to anyone who can reach the port, and some allow changing state.", "Expose only health and info, put the management port on an internal interface and require authentication."),
  d("allowed-hosts-wildcard", "CWE-1188", "MEDIUM", "host or origin allow-list set to a wildcard", /\bALLOWED_HOSTS\s*=\s*\[\s*["']\*["']|\ballowedOrigins?\s*[:=(]\s*\[?\s*["']\*["']|\bAllowAnyOrigin\(\)|\bAllowAnyHeader\(\)\s*\.\s*AllowAnyMethod/,
    "A wildcard disables the protection the setting exists for (host-header attacks, cross-site calls).", "List the exact hosts or origins that are expected."),
  d("cloud-public-acl", "CWE-732", "HIGH", "cloud storage or policy open to everyone", /\bACL\s*[:=]\s*["']?(?:public-read(?:-write)?)|["']?Principal["']?\s*:\s*["']\*["']|\bAllowPublicAccess\s*[:=]\s*true|["']?Action["']?\s*:\s*["']\*["']|\bblock_public_(?:acls|policy)\s*=\s*false/,
    "Anyone on the internet can read (or write) the bucket or assume the permissions, which is the usual cause of large data leaks.", "Remove the wildcard principal or action, block public access, and grant named roles only the actions they need."),
  d("network-open-to-world", "CWE-284", "HIGH", "administration or database port open to the whole internet", /0\.0\.0\.0\/0[^\n]*\b(?:22|3389|5432|3306|27017|6379|9200|2375)\b|\b(?:22|3389|5432|3306|27017|6379|9200|2375)\b[^\n]*0\.0\.0\.0\/0|cidr_blocks\s*=\s*\[\s*["']0\.0\.0\.0\/0["']\s*\][^\n]*/,
    "SSH, RDP and database ports exposed to any address are scanned within minutes and attacked with leaked or guessed credentials.", "Restrict the rule to a VPN or bastion address range and require key or certificate authentication."),
  d("container-root", "CWE-250", "MEDIUM", "container runs as root or with host access", /^\s*USER\s+root\b|\bnetwork_mode\s*:\s*["']?host|\bhostPID\s*:\s*true|\bhostNetwork\s*:\s*true|\ballowPrivilegeEscalation\s*:\s*true|\bcap_add\s*:\s*\[?\s*["']?(?:ALL|SYS_ADMIN)/i,
    "A compromise of the service becomes a compromise of the host or other containers, because root inside the container can reach far more than an unprivileged user.", "Run as a dedicated non-root user, drop capabilities and keep the host namespaces private."),
  d("csrf-disabled", "CWE-352", "MEDIUM", "CSRF protection switched off", /\bcsrf\(\)\s*\.\s*disable\(\)|\.csrf\s*\(\s*(?:csrf\s*->\s*csrf\.disable\(\)|AbstractHttpConfigurer::disable)|\bCSRF_COOKIE_SECURE\s*=\s*False|@csrf_exempt\b|\bWTF_CSRF_ENABLED\s*=\s*False|\bprotect_from_forgery\s+with:\s*:null_session|\bskip_before_action\s*:verify_authenticity_token/,
    "A malicious page can make a logged-in user's browser send state-changing requests that the server accepts as theirs.", "Keep CSRF tokens or SameSite cookies on for every state-changing request."),
  d("auth-bypass-config", "CWE-306", "HIGH", "endpoints configured to need no authentication", /\.permitAll\(\)|\bauthorizeRequests\(\)[^\n]*anyRequest\(\)\.permitAll|\bAllowAnonymous\b[^\n]*(?:admin|delete|update)|\bskip_authorization\b|\b@login_not_required\b|\bauth\s*[:=]\s*(?:false|none|off)\b/i,
    "Requests reach the protected functionality without any identity check, so anyone who knows or guesses the URL can use it.", "Require authentication by default and open only the specific public routes."),
  d("tls-trust-all", "CWE-295", "HIGH", "certificate or host-name validation disabled", /\bInsecureSkipVerify\s*:\s*true|\bverify\s*=\s*False|\bCERT_NONE\b|\brejectUnauthorized\s*:\s*false|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|\bTrustAllCerts?\b|\bALLOW_ALL_HOSTNAME_VERIFIER\b|\bX509TrustManager\b[^\n]*\{\s*\}|\bcurl_setopt\([^)]*CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)|-k\s+https?:|--insecure\b/,
    "Without validation anyone on the network path can present their own certificate and read or change the traffic (man in the middle), including credentials and tokens.", "Leave verification on; to trust a private CA, add that CA to the trust store instead of disabling checks."),
  d("memory-unsafe", "CWE-120", "HIGH", "unbounded copy into a fixed buffer", /\b(?:strcpy|strcat|gets|sprintf|vsprintf)\s*\(|\bscanf\s*\(\s*"%s"/,
    "Writing more bytes than the buffer holds overwrites adjacent memory, which attackers turn into code execution or data corruption.", "Use bounded functions (snprintf, strlcpy, fgets) and check lengths before copying."),
  d("format-string", "CWE-134", "HIGH", "user-controlled format string", /\b(?:printf|fprintf\s*\(\s*\w+\s*,|syslog\s*\(\s*\w+\s*,|sprintf\s*\(\s*\w+\s*,)\s*\(?\s*(?:argv\[\d\]|buf\w*|input|user\w*|line|msg|data)\s*\)?\s*[;)]/,
    "A % specifier in the value reads or writes memory (%x, %n), exposing secrets or allowing code execution.", "Always pass a constant format string: printf(\"%s\", value)."),
  d("dotnet-deserialize", "CWE-502", "CRITICAL", "insecure .NET or Ruby/PHP object deserialisation", /\bBinaryFormatter\b|\bNetDataContractSerializer\b|\bSoapFormatter\b|\bLosFormatter\b|\bTypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects|Arrays)|\bMarshal\.load\b|\bunserialize\s*\(\s*\$_|\bObjectInputStream\b[^\n]*readObject|\bXStream\b[^\n]*fromXML|\bObjectMapper\b[^\n]*enableDefaultTyping/,
    "The serialised data names the classes to create, so an attacker who controls it builds gadget chains that run commands on the server.", "Use a data-only format with a fixed schema, or restrict the allowed types explicitly."),
  d("nosql-injection", "CWE-943", "HIGH", "request object placed directly in a database query", /\b(?:find|findOne|findOneAndUpdate|updateOne|deleteOne|deleteMany|countDocuments|aggregate)\s*\(\s*\{[^}\n]*:\s*(?:req|request)\.(?:body|query|params)(?:\.\w+)?\s*[,}]|\b(?:find|findOne)\s*\(\s*(?:req|request)\.(?:body|query|params)\b|\$where\s*:/,
    "A JSON body like {\"password\": {\"$ne\": null}} is treated as an operator, not a string, so the login check matches any user; $where runs attacker-supplied JavaScript in the database.", "Cast inputs to the expected type (String(x)), validate against a schema, and never use $where with request data."),
  d("client-storage-token", "CWE-922", "MEDIUM", "access token kept in browser storage readable by scripts", /\b(?:localStorage|sessionStorage)\.setItem\(\s*["'][^"']*(?:token|jwt|session|secret|auth)[^"']*["']/i,
    "Any script that runs on the page, including one injected through a single XSS flaw, can read the token and send it away.", "Keep session tokens in HttpOnly, Secure, SameSite cookies."),
  d("document-write", "CWE-79", "HIGH", "page content written from request or location data", /\bdocument\.write(?:ln)?\s*\([^)\n]*(?:location|search|hash|href|referrer|param|query|input)|\.outerHTML\s*=\s*[^;\n]*(?:location|search|hash|param|query|input)|\binsertAdjacentHTML\s*\([^)\n]*(?:location|search|hash|param|query|input)|\bres\.(?:send|write)\s*\(\s*[`"'][^`"']*<[^`"']*(?:\$\{|["']\s*\+)\s*req\./,
    "The value is interpreted as markup, so a link containing script runs in the victim's session (cross-site scripting).", "Use textContent or a templating layer that escapes by default, and sanitise any HTML that must be allowed."),
  d("java-weak-crypto", "CWE-327", "HIGH", "weak or fixed-key cryptography", /\bCipher\.getInstance\(\s*"(?:DES|DESede|RC4|RC2|Blowfish|AES)(?:\/ECB[^"]*)?"\s*\)|\bMessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"\s*\)|\bSecretKeySpec\(\s*"[^"]{4,}"\.getBytes|\bcreateCipher\s*\(|\bhashlib\.new\(\s*["'](?:md5|sha1)|\bcrypto\.createHash\(\s*["'](?:md5|sha1)["']\s*\)/i,
    "The algorithm or mode is breakable (DES, ECB, MD5, SHA-1) or the key is a literal string in the source, so encrypted data can be recovered or forged.", "Use AES-GCM or ChaCha20-Poly1305 with a random nonce and a key from a key store; use SHA-256 or better, and a password KDF (argon2, bcrypt, scrypt) for passwords."),
  d("go-command", "CWE-78", "CRITICAL", "Go command run through a shell with a variable", /\bexec\.Command\(\s*["'](?:sh|bash|cmd|powershell)(?:\.exe)?["']\s*,\s*["']-?[ck]["']\s*,\s*[^"'\n]*(?:\+|Sprintf|\$\{)/,
    "The string is parsed by a shell, so ; or $( ) in the value runs extra commands.", "Call the program directly with an argument list, exec.Command(\"convert\", src, dst), and validate the arguments."),
  d("ruby-injection", "CWE-78", "CRITICAL", "Ruby code or command built from request data", /\b(?:system|exec|eval|instance_eval|class_eval|send|public_send|constantize|open|syscall)\s*\(?\s*(?:["'`][^"'`\n]*#\{\s*params|params\[)|`[^`\n]*#\{\s*params|\bfind_by_sql\s*\(\s*["'][^"'\n]*#\{|\.where\s*\(\s*["'][^"'\n]*#\{\s*params/,
    "Request data becomes part of the command, the evaluated code or the SQL text.", "Pass arguments as separate parameters, use bound parameters in queries and never evaluate request data."),
  d("dotnet-sql", "CWE-89", "HIGH", ".NET or JDBC query built from a variable", /\b(?:SqlCommand|OleDbCommand|NpgsqlCommand|MySqlCommand|createStatement|prepareStatement|executeQuery|executeUpdate|ExecuteSqlRaw|FromSqlRaw|\$"|Database\.SqlQuery)\s*\(?\s*\$?["'][^"'\n]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"'\n]*["']\s*\+|\$"[^"\n]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"\n]*\{\w+\}/i,
    "The value is pasted into the SQL text, so a crafted value changes the query.", "Use parameters (SqlParameter, PreparedStatement with ?), never string concatenation."),
  d("wordpress-default-creds", "CWE-1392", "HIGH", "default or well-known credentials", /\b(?:admin\s*[:\/]\s*admin|root\s*[:\/]\s*(?:root|toor|password)|admin\s*[:\/]\s*(?:password|123456|admin123)|user(?:name)?\s*[:=]\s*["']?admin["']?[\s,;]+pass(?:word)?\s*[:=]\s*["']?(?:admin|password|123456|1234|admin123|root))\b/i,
    "Default accounts are the first thing attackers and scanners try, so they give immediate administrative access.", "Change every default credential before deployment, disable the default account and enforce strong unique passwords with 2FA."),
];

/** Lightweight taint tracking inside one snippet: values that come from the request, followed through plain assignments to a dangerous call. */
const SOURCE = /\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|\b(?:req|request|ctx\.request)\.(?:query|body|params|args|form|values|json|GET|POST|cookies|headers|data)\b|\brequest\.(?:getParameter|getHeader|getQueryString|getAttribute)\s*\(|\brequest\.(?:Form|QueryString|Query|Headers|Cookies)\b|\br\.(?:URL\.Query\(\)\.Get|FormValue|PostFormValue|Header\.Get)\s*\(|\bparams\s*\[|\binput\s*\(|\bsys\.argv\b|\bprocess\.argv\b|\bgetenv\s*\(\s*["']HTTP_|\bc\.(?:Query|Param|PostForm|DefaultQuery)\s*\(|\bquery_params\b|\bflask\.request\b|\bself\.get_argument\s*\(/;
const SANITISERS = /\b(?:int|float|bool|Number|parseInt|parseFloat|intval|floatval|uuid\.UUID|UUID\.fromString|Integer\.parseInt|Long\.parseLong|strconv\.Atoi|escape|quote|quote_plus|basename|secure_filename|html\.escape|htmlspecialchars|urlencode|encodeURIComponent|shlex\.quote|escapeshellarg|realpath|commonpath|resolve|bleach\.clean|DOMPurify\.sanitize|validate\w*|sanitize\w*|allowlist|whitelist)\s*\(/i;

interface Sink { id: string; cwe: string; sev: Sev; name: string; re: RegExp; why: string; fix: string; needsFormat?: boolean }
const SINKS: Sink[] = [
  { id: "taint-sql", cwe: "CWE-89", sev: "HIGH", name: "request data reaches a SQL query as text", re: /\b(?:execute|executemany|query|raw|exec|executeQuery|executeUpdate|mysqli?_query|pg_query|sqlite3?_exec|prepare|createStatement|Query|QueryRow|Exec|find_by_sql|ExecuteSqlRaw|FromSqlRaw)\s*\(/, needsFormat: true,
    why: "The variable comes from the request and is inserted into the query text, so a crafted value changes what the query does (UNION, extra conditions, stacked statements).", fix: "Bind it as a parameter (cursor.execute(sql, (value,)), PreparedStatement ?), and allow-list any identifier such as a column name." },
  { id: "taint-shell", cwe: "CWE-78", sev: "CRITICAL", name: "request data reaches an operating-system command", re: /\b(?:os\.system|os\.popen|subprocess\.(?:run|call|Popen|check_output|check_call)|child_process\.(?:exec|execSync)|\bexec(?:Sync)?|system|shell_exec|passthru|popen|proc_open|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|Process\.Start|exec\.Command|backtick)\s*\(/,
    why: "The variable comes from the request and is part of the command line, so ; | $( ) or a newline in the value runs additional commands with the application's privileges.", fix: "Avoid the shell: pass an argument list, validate the value against an allow-list, or use a library call instead of a command." },
  { id: "taint-file", cwe: "CWE-22", sev: "HIGH", name: "request data selects a file or included script", re: /\b(?:open|readFile|readFileSync|writeFile|createReadStream|sendFile|send_file|send_from_directory|FileInputStream|FileReader|file_get_contents|file_put_contents|fopen|readfile|unlink|include|include_once|require|require_once|os\.Open|ioutil\.ReadFile|os\.ReadFile|File\.read|File\.open|render_file|Path\.of|Paths\.get|new File)\s*\(?\s*/,
    why: "The variable comes from the request and chooses the file, so ../ segments, an absolute path or a remote URL (for PHP include) read or execute files the caller should never reach.", fix: "Map the value to a fixed list of allowed names, or resolve the real path and check it is inside the intended directory with a path-aware comparison." },
  { id: "taint-url", cwe: "CWE-918", sev: "HIGH", name: "request data chooses the URL the server fetches", re: /\b(?:requests\.(?:get|post|put|head|request)|urlopen|urlretrieve|httpx\.(?:get|post)|http\.(?:Get|Post)|axios(?:\.(?:get|post))?|fetch|got|curl_init|HttpClient\.\w+|file_get_contents|new URL|URI\.open|Net::HTTP\.get|WebClient\.Download\w+)\s*\(/,
    why: "The variable comes from the request, so a caller makes the server request internal addresses such as 127.0.0.1 or the cloud metadata endpoint and reads the answer.", fix: "Allow only known hosts or resolve the host and refuse private, loopback and link-local addresses, and only follow validated redirects." },
  { id: "taint-eval", cwe: "CWE-95", sev: "CRITICAL", name: "request data is evaluated as code", re: /\b(?:eval|exec|Function|compile|setTimeout|setInterval|render_template_string|Template|assert|create_function|instance_eval|class_eval)\s*\(/,
    why: "The variable comes from the request and is executed as code or as a template, so the caller runs arbitrary code in the application.", fix: "Never evaluate request data: parse it as data (JSON) and dispatch on an allow-list of known operations." },
  { id: "taint-redirect", cwe: "CWE-601", sev: "MEDIUM", name: "request data chooses the redirect target", re: /\b(?:redirect|res\.redirect|Redirect|sendRedirect|header\s*\(\s*["']Location:|HttpResponseRedirect|RedirectResponse|redirect_to)\s*\(?\s*/,
    why: "The variable comes from the request, so a crafted link sends victims to an attacker's site after they trust your domain.", fix: "Redirect only to relative paths you validate (reject //, \\\\ and schemes) or to an allow-list of hosts." },
  { id: "taint-deserialize", cwe: "CWE-502", sev: "CRITICAL", name: "request data is deserialised", re: /\b(?:pickle\.loads?|yaml\.(?:load|unsafe_load)|unserialize|readObject|Marshal\.load|jsonpickle\.decode|BinaryFormatter\.Deserialize|marshal\.loads)\s*\(/,
    why: "The variable comes from the request, and these formats can create arbitrary objects while loading, which leads to remote code execution.", fix: "Use JSON with schema validation, or sign the payload and verify the signature before loading." },
  { id: "taint-xss", cwe: "CWE-79", sev: "HIGH", name: "request data written into the page without escaping", re: /\b(?:innerHTML|outerHTML|document\.write|echo|print|res\.send|res\.write|Response\.Write|\.html|render_template_string|HttpResponse|out\.println|Html\.Raw|dangerouslySetInnerHTML)\b\s*[(=:]?\s*/,
    why: "The variable comes from the request and is sent into the HTML, so a value with a <script> tag or an event attribute runs in the victim's browser session.", fix: "Escape output for its context (textContent, a templating engine with auto-escaping, htmlspecialchars) and sanitise any HTML that must be allowed." },
];

const ASSIGN = /^\s*(?:(?:const|let|var|final|String|string|int|auto|var|val|my|our|\$)\s+)?\$?([A-Za-z_][\w]*)(?:\s*:=|\s*=)\s*(.+)$/;
const DESTRUCT = /^\s*(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(.+)$/;

export function taintScan(src: string): (Finding & { why: string; fix: string; name: string })[] {
  const lines = src.split(/\r?\n/);
  const tainted = new Map<string, number>();
  const out: (Finding & { why: string; fix: string; name: string })[] = [];
  const mentions = (text: string, v: string) => new RegExp(`(?:^|[^\\w$.])\\$?${v.replace(/\$/g, "\\$")}(?![\\w])`).test(text);
  // function parameters of a request handler count as untrusted when the name says so
  lines.forEach((text) => {
    const fn = text.match(/\bdef\s+\w+\s*\(([^)]*)\)|\bfunction\s+\w+\s*\(([^)]*)\)|\b(?:public|private)\s+\w+\s+\w+\s*\(([^)]*)\)/);
    const params = (fn?.[1] ?? fn?.[2] ?? fn?.[3] ?? "").split(",").map((p) => p.trim().split(/[\s:=]/).pop()!.replace(/\W/g, "")).filter(Boolean);
    for (const p of params) if (/^(?:user_?input|untrusted|payload|raw_?\w*|input|url|uri|path|filename|file_?name|cmd|command|query|q|name|sort|order|order_?by|column|id|user_?id|search|term|redirect|next|target|host|address|data|body|param\w*|arg\w*)$/i.test(p)) tainted.set(p, 0);
  });
  for (let pass = 0; pass < 3; pass++) {
    lines.forEach((text, i) => {
      const dm = text.match(DESTRUCT);
      if (dm && SOURCE.test(dm[2]!)) for (const v of dm[1]!.split(",")) { const nm = v.split(":").pop()!.trim().replace(/\W/g, ""); if (nm) tainted.set(nm, i + 1); }
      const m = text.match(ASSIGN);
      if (!m) return;
      const [, name, rhs] = m;
      if (SOURCE.test(rhs!) && !SANITISERS.test(rhs!)) tainted.set(name!, i + 1);
      else if (!SANITISERS.test(rhs!)) for (const v of tainted.keys()) if (mentions(rhs!, v)) { tainted.set(name!, i + 1); break; }
    });
  }
  lines.forEach((text, i) => {
    if (/^\s*(?:#|\/\/|\*|--)/.test(text)) return;
    for (const s of SINKS) {
      const sm = s.re.exec(text);
      if (!sm) continue;
      const tail = text.slice(sm.index);
      const direct = SOURCE.test(tail) && !SANITISERS.test(tail);
      const via = [...tainted.keys()].find((v) => mentions(tail, v));
      if (!direct && !via) continue;
      if (SANITISERS.test(tail) && !direct) continue;
      if (s.needsFormat) {
        // a bound parameter is fine: the value must be pasted into the text (concatenation, formatting, interpolation)
        const pasted = /["'`]\s*(?:\+|%|\.format|\|\|)|(?:\+|%)\s*\w|\bf["']|\$\{|#\{|\{\w+\}|\bSprintf|\$\w+\s*["']|["'][^"']*\$\w+/.test(tail);
        if (!pasted) continue;
      }
      if (s.id === "taint-xss") {
        const viaLine = via ? lines[(tainted.get(via) ?? 1) - 1] ?? "" : "";
        if (!/[<>]/.test(text) && !/<[a-zA-Z\/]/.test(viaLine) && !/\binnerHTML|\bouterHTML|document\.write|\.html\(|\becho\b|Html\.Raw|dangerouslySetInnerHTML|res\.(?:send|write)\s*\(\s*`/.test(text)) continue;
      }
      out.push({ rule: s.id, severity: s.sev, cwe: s.cwe, line: i + 1, what: s.name, shown: text.trim().slice(0, 90), why: s.why, fix: s.fix, name: s.name });
    }
  });
  return out;
}
