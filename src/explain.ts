/** answer / confidence / reason for every reply, built only from fields already in the body. */
type B = Record<string, any>;

export function explain(path: string, b: B): { answer: string; confidence: number; reason: string } {
  if (b.no_input || b.audited === false) return { answer: String(b.message), confidence: 0.3, reason: String(b.scope ?? "Nothing was checked, so no grade is given; that is not a clean result.") };
  switch (path) {
    case "/malware": {
      const n = b.sources_count as number;
      if (b.malicious)
        return { answer: `Malicious: ${b.hash_type.toUpperCase()} ${b.hash} is flagged by ${b.flagged_by}.`, confidence: b.detections >= 2 ? 0.97 : 0.9, reason: `Checked ${b.sources_checked}${b.file_name ? `; known file name ${b.file_name}` : ""}.` };
      if (b.known_file)
        return { answer: `Not flagged: ${b.hash} is a known file${b.file_name ? ` (${b.file_name})` : ""} and no malware source lists it.`, confidence: n >= 2 ? 0.85 : 0.75, reason: `Found in CIRCL hashlookup's known-file sets, absent from ${b.sources_checked.includes("Cymru") ? "the Team Cymru Malware Hash Registry" : "every malware source checked"}.` };
      return { answer: `Not flagged: no source checked lists ${b.hash} as malware.`, confidence: 0.55, reason: `The hash is unknown to ${b.sources_checked}; an unseen file is not proof it is clean.` };
    }
    case "/url-safe":
      return {
        answer: b.detections > 0 ? `${b.verdict}: ${b.summary}` : `${b.verdict === "Safe" ? "Safe, as far as the feeds show" : b.verdict}. ${b.summary}`,
        confidence: b.verdict === "Malicious" ? 0.95 : b.verdict === "Suspicious" ? 0.7 : b.verdict === "Safe" ? Math.min(0.75, 0.5 + 0.05 * b.sources_count) : 0.4,
        reason: `${b.detections} of ${b.sources_count} live sources flag it (${b.sources_checked}).${b.domain_resolves === false ? " The domain does not currently resolve." : ""}`,
      };
    case "/url-scan":
      return {
        answer: b.safe ? `Safe: ${b.url} is clean on every threat source and loads normally${b.redirects ? ` after ${b.redirects} redirect(s) to ${b.final_url}` : ""}.` : `Not safe: ${b.url}: ${b.unsafe_reasons !== "none" ? b.unsafe_reasons : b.fetch_error}.`,
        confidence: b.detections > 0 ? 0.93 : b.safe ? 0.85 : 0.7,
        reason: `Reputation from ${b.sources_checked} for every host in the redirect chain; ${b.http_status ? `HTTP ${b.http_status}${b.https ? " over valid HTTPS" : ""}` : `no HTTP response (${b.fetch_error})`}.`,
      };
    case "/email-security":
      if (b.dkim_selectors_checked !== null && b.dkim_selectors_checked !== undefined)
        return {
          answer: b.lookup_ok ? `Yes: ${b.domain} publishes a DKIM key at selector(s) ${b.dkim_selectors_found} (found among ${b.dkim_selectors_checked} common selectors).` : `No DKIM key found: none of ${b.dkim_selectors_checked} common selectors has a key at <selector>._domainkey.${b.domain}. The domain may use a selector that was not tried.`,
          confidence: b.lookup_ok ? 0.9 : 0.55,
          reason: `DKIM keys live at <selector>._domainkey.<domain> and the selector is not published, so the common ones were asked of Google DNS. SPF: ${b.spf ? "present" : "none"}, DMARC ${b.dmarc_policy ? `p=${b.dmarc_policy}` : "none"}.`,
        };
      return {
        answer: b.lookup_ok
          ? `The DNS ${b.record_type} lookup for ${b.query_name} succeeded (NOERROR) with ${b.record_count} record(s)${b.record_count ? `: ${String(b.records).slice(0, 160)}` : ""}.`
          : `The DNS ${b.record_type} lookup for ${b.query_name} failed with ${b.dns_status}.`,
        confidence: b.resolvers_agree && b.resolvers >= 2 ? 0.98 : 0.85,
        reason: `Asked Google and Cloudflare DNS (${b.resolvers} answered${b.resolvers_agree ? ", same status" : ""}). Mail posture: MX ${b.mx ? "present" : "none"}, SPF ${b.spf ? b.spf_all ?? "present" : "none"}, DMARC ${b.dmarc_policy ? `p=${b.dmarc_policy}` : "none"}.`,
      };
    case "/ip-geolocation":
      if (b.is_public === false)
        return {
          answer: `${b.ip} is a private or reserved address (loopback, private network, link-local, documentation or multicast range), so it has no geographic location and none is given.`,
          confidence: 0.95,
          reason: "These ranges are not routed on the public internet, so no geolocation database can place them.",
        };
      return {
        answer: `${b.resolved_from ? `${b.resolved_from} resolves to ${b.ip}, which is` : `${b.ip} is`} located in ${[b.city, b.region, b.country].filter(Boolean).join(", ")} (latitude ${b.latitude}, longitude ${b.longitude}), operated by ${String(b.isp ?? "an unknown network").replace(/\.+$/, "")}.${b.anycast ? " It is an anycast address, so the physical server depends on where you connect from." : ""}`,
        confidence: b.anycast ? 0.6 : b.sources_agree_city >= 2 ? 0.9 : b.sources_agree_country >= 2 ? 0.8 : 0.65,
        reason: `From ${b.source}; ${b.sources_agree_country} of ${b.sources_count} databases agree on the country and ${b.sources_agree_city} on the city. Others: ${b.other_readings}.`,
      };
    case "/dns":
      return {
        answer: b.has_record
          ? `Yes: the DNS ${b.record_type} lookup for ${b.name} returned ${b.record_count} record(s): ${String(b.records).slice(0, 160).replace(/\.(?= \||$)/g, "")}.`
          : `No: the DNS ${b.record_type} lookup for ${b.name} returned no records (${b.dns_status}).`,
        confidence: b.resolvers >= 2 && b.resolvers_agree ? 0.97 : b.resolvers >= 2 ? 0.8 : 0.75,
        reason: `Asked ${b.resolver_names} DNS over HTTPS (${b.resolvers} answered${b.resolvers_agree ? ", same result" : ", results differed, so a resolver that returned records was preferred"}); status ${b.dns_status}${["SPF", "DMARC", "MTA-STS", "TLS-RPT", "BIMI"].includes(String(b.record_type)) ? `; ${b.record_type} is published as a TXT record, so the TXT records at ${b.name} were read` : ""}${b.ttl !== null ? `, TTL ${b.ttl} s` : ""}.`,
      };
    case "/ssl":
      if (b.error)
        return { answer: `No: no certificate could be read from ${b.host}:443 (${b.error}).`, confidence: 0.7, reason: "A live TLS handshake did not complete, so there is no certificate to call valid." };
      return {
        answer: b.certificate_valid
          ? `Yes: the TLS certificate for ${b.host} is valid and trusted, issued by ${b.issuer}, expires ${b.valid_to} (${b.days_left} days left), and the host name matches.`
          : `No: the TLS certificate for ${b.host} is not valid: ${String(b.verdict).replace(/_/g, " ")}${b.chain_error && b.verdict === "untrusted_chain" ? ` (${b.chain_error})` : ""}.`,
        confidence: 0.95,
        reason: `A live TLS handshake (${b.tls_protocol}) checked the chain against Node's trusted roots (${b.trusted_chain ? "trusted" : "not trusted"}), the validity window (${b.valid_from} to ${b.valid_to}) and the host name (${b.hostname_match ? "matches" : "does not match"}).`,
      };
    case "/threat": {
      if (b.detail === "not_covered" || b.detail === "not_public")
        return {
          answer: b.detail === "not_public" ? `No: ${b.indicator} is a private or reserved address, so no public threat feed lists it. That is not a verdict on what runs there.` : `No listing found: ${b.indicator} is an IPv6 address and the free feeds used here cover IPv4 only, so it could not be checked. This is not proof it is safe.`,
          confidence: 0.3,
          reason: `Checked ${b.sources_checked}.`,
        };
      if (b.detail === "unsupported_indicator")
        return {
          answer: `Not assessed: "${b.indicator}" is not an IP address, domain, URL, file hash or CVE id, so no feed could be asked and no verdict is given.`,
          confidence: 0.1,
          reason: `Checked ${b.sources_checked}.`,
        };
      if (b.indicator_type === "cve")
        return {
          answer: b.malicious ? `Yes: ${b.indicator} is in the CISA Known Exploited Vulnerabilities catalog, so it is reported as actively exploited.` : `No: ${b.indicator} is not in the CISA Known Exploited Vulnerabilities catalog. That means no known exploitation is recorded there, not that it is harmless.`,
          confidence: b.malicious ? 0.97 : 0.7,
          reason: "CISA's catalog lists only vulnerabilities with confirmed exploitation in the wild.",
        };
      const kind = String(b.indicator_type).replace("_", " ");
      return {
        answer: b.malicious
          ? `Yes: ${b.indicator} (${kind}) is reported as malicious by ${b.detections} of ${b.sources_count} sources: ${b.flagged_by}.`
          : `No listing found: ${b.indicator} (${kind}) is not listed by any of the ${b.sources_count} sources checked. This is not proof it is safe.`,
        confidence: b.malicious ? (b.detections >= 2 ? 0.95 : 0.85) : b.indicator_type === "file_hash" ? 0.6 : Math.min(0.8, 0.5 + 0.06 * (b.sources_count as number)),
        reason: `Checked ${b.sources_checked}. Absence from public feeds is not proof an indicator is safe.`,
      };
    }
    case "/threat-ip": {
      const who = b.known_service ? `${b.ip} is ${b.known_service}, operated by ${b.operator}, a well-known public service. ` : "";
      if (b.reputation === "not_public")
        return { answer: `Not a public address: ${b.ip} is ${String(b.address_note).replace(/\.$/, "")}. No public IP feed can list it, so none was consulted and there is no reputation to report. This is neither a safe nor a malicious verdict.`, confidence: 0.9, reason: `Address class: ${b.address_class}. Private, loopback and reserved ranges are not routed on the public internet.` };
      const netText = b.network_owner || b.country ? ` Network: ${[b.network_owner, b.country].filter(Boolean).join(", ")}${b.hosting_provider ? "; a hosting or data-centre range, so traffic from it is often automated or relayed" : ""}${b.anonymising_proxy ? "; flagged as an anonymising proxy or VPN" : ""}.` : "";
      if (b.reputation === "not_checked")
        return { answer: `${who}No listing found: ${b.ip} is an IPv6 address and the free blocklists used here are IPv4 only, so only network context was checked.${netText} This is not proof it is safe. Recommended action: treat as unknown; apply normal monitoring.`, confidence: 0.3, reason: "No IPv6 blocklist was consulted." };
      const missingPart = /\((not loaded[^)]*)\)/.exec(String(b.sources_checked));
      const tor = b.tor_relay && !/^not (?:a Tor relay|checked)/.test(String(b.tor_relay)) ? ` Tor: ${b.ip} is ${b.tor_relay}.` : b.tor_relay === "not a Tor relay" ? " Tor: not a Tor relay according to the Tor Project's own relay directory." : "";
      const action = b.malicious ? (Number(b.detections) >= 2 || b.risk_level === "CRITICAL" ? " Recommended action: block or challenge traffic from this address and review recent activity from it." : " Recommended action: treat as elevated risk: require step-up verification, rate-limit and monitor; one listing, especially Tor or VPN, is context and not proof of an attack.") : " Recommended action: no block is warranted from these sources; keep normal monitoring.";
      const out = {
        answer: b.malicious
          ? `${who}Poor reputation: ${b.ip} is listed by ${b.detections} of ${b.sources_count} sources (${b.flagged_by}). Risk level ${b.risk_level ?? "elevated"}, score ${b.risk_score}/100, a count of listings and not a probability.${netText}${tor}${/Tor/.test(String(b.flagged_by)) ? " A Tor exit listing identifies the address as public anonymising infrastructure that abusive traffic often uses; it is not evidence of an attack from this address." : ""} Sources checked: ${String(b.sources_checked).replace(/ \(not loaded.*$/, "")}.${missingPart ? ` Not checked: ${missingPart[1]!.replace("not loaded, so not checked: ", "")}.` : ""} Lists: ${b.feed_freshness}.`
          : `${who}No listing found: ${b.ip} is on none of the ${b.sources_count} sources checked (${String(b.sources_checked).replace(/ \(not loaded.*$/, "")}), risk score 0/100 (LOW).${netText}${tor}${missingPart ? ` Not checked because they did not load: ${missingPart[1]!.replace("not loaded, so not checked: ", "")}.` : ""} Lists: ${b.feed_freshness}. Absence from lists is not proof of safety; it only means these sources do not contain it.`,
        confidence: b.malicious ? (b.detections >= 2 ? 0.95 : 0.85) : missingPart ? 0.5 : b.known_service ? 0.8 : 0.7,
        reason: `Checked ${b.sources_checked}. Absence from public feeds does not clear an address. Lists were fetched live: ${b.feed_freshness}.`,
      };
      out.answer += action;
      return out;
    }
    case "/vuln-triage":
      if (b.cve_named === false) return {
        answer: `No CVE was named, so this is a triage from what you gave, not about a known vulnerability: ${b.cvss_base_score === null ? "no score" : `CVSS ${b.cvss_base_score}`}${b.weakness ? `, weakness type ${b.weakness}` : ""}, exposure ${b.exposure}. Priority ${b.priority}: patch or mitigate ${b.deadline}. Nothing was looked up: whether it is exploited in the wild, its exploitation probability and the affected products are unknown until you give the CVE ID.${b.priority === "P1" || b.priority === "P2" ? " Until patched, restrict network access to the service and watch its logs." : ""}`,
        confidence: 0.45,
        reason: "Rules on the stated score, the weakness type and the exposure only; no NVD, EPSS or CISA KEV lookup, because no CVE ID was given. P1 needs a score of about 9 or a high score with a code-execution or authentication-bypass flaw on an internet-facing system.",
      };
      return {
        answer: b.count > 1
          ? `Ranked ${b.count} CVEs for patching (exposure ${b.exposure}): ${b.ranking}. Fix first: ${b.fix_first}. Why, in order: ${b.reasons}. Deadlines: ${b.deadlines}.`
          : `${b.cve_id} is ${b.priority}: ${b.cvss_base_score === null ? "NVD has no CVSS v3 score for it" : `CVSS ${b.cvss_version} base score ${b.cvss_base_score} (${b.cvss_severity})`}, EPSS ${b.epss_probability === null ? "unavailable" : (b.epss_probability * 100).toFixed(1) + "% chance of exploitation in 30 days"}, ${b.in_cisa_kev === null ? "KEV status unavailable" : b.in_cisa_kev ? "in the CISA Known Exploited Vulnerabilities catalogue" : "not in the CISA KEV catalogue"}.`,
        confidence: b.cvss_base_score === null || !b.epss_available || !b.kev_available ? 0.6 : 0.93,
        reason: `${b.cvss_basis}; EPSS from FIRST; KEV from CISA. Priority: P1 if KEV, EPSS 50%+, or CVSS 9+ on an internet-facing system; P2 if CVSS 7+ or EPSS 10%+; then P3 and P4. Unscored: ${b.unscored}.`,
      };
    case "/uptime":
      return {
        answer: b.is_up
          ? `${b.url} is UP: HTTP ${b.http_status} in ${b.latency_ms} ms (first byte ${b.ttfb_ms} ms)${b.redirects ? `, after ${b.redirects} redirect(s)` : ""}${b.cert_days_left !== null ? `, certificate valid for ${b.cert_days_left} more days` : ""}. One probe from this server just now; no uptime history is held.`
          : `${b.url} is DOWN or unreachable: ${b.error ?? `HTTP ${b.http_status}`} (${String(b.state).replace(/_/g, " ")}). One probe from this server just now; it may be reachable from elsewhere.`,
        confidence: b.is_up ? 0.9 : b.state === "server_error" ? 0.85 : 0.75,
        reason: `A live request over ${String(b.final_url).startsWith("https") ? "HTTPS" : "HTTP"}, up meaning an HTTP answer below 500. DNS ${b.dns_ms ?? "n/a"} ms, connect ${b.connect_ms ?? "n/a"} ms, TLS ${b.tls_ms ?? "n/a"} ms.`,
      };
    case "/api-health": {
      const lead = b.health_verdict === "healthy" ? `${b.url} is healthy` : b.health_verdict === "degraded" ? `${b.url} is up but degraded` : b.health_verdict === "reachable_unauthorised" || b.health_verdict === "reachable_rate_limited" ? `${b.url} is reachable (not down) but could not be health-checked` : b.reachable ? `${b.url} is reachable but not healthy` : String(b.cause).startsWith("no answer") ? `${b.url} did not answer in time` : `${b.url} is not reachable`;
      return {
        answer: `${lead}: ${b.diagnosis} Cause: ${b.cause} (${b.cause_basis}). One GET from this server just now; no history.`,
        confidence: b.cause_basis === "proven" ? 0.9 : b.cause_basis === "inferred" ? 0.7 : 0.6,
        reason: `A live GET with a 4.5 s limit: healthy needs a 2xx answer, valid JSON when it looks like JSON, no failing status field and a response under ${2000} ms. "proven" means the status or error code itself shows the cause; "inferred" means it is the usual reason but not confirmed. ${b.content_type ? `Content type ${b.content_type}.` : "No content type."} Timings: DNS ${b.dns_ms ?? "n/a"} ms, connect ${b.connect_ms ?? "n/a"} ms, TLS ${b.tls_ms ?? "n/a"} ms, first byte ${b.ttfb_ms ?? "n/a"} ms.`,
      };
    }
    case "/payment-verify": {
      const what = b.method === "iban" ? "IBAN" : b.method === "aba_routing" ? "ABA routing number" : b.method === "card_number" ? "card number" : "BIN";
      const chk = b.method === "bin"
        ? `The BIN ${b.valid ? "belongs to a recognised card network" : "does not match a recognised card network"}${b.network ? ` (${b.network})` : ""}${b.issuing_bank ? `, issued by ${b.issuing_bank}` : ""}${b.issuing_country ? `, ${b.issuing_country}` : ""}. ${b.issuer_lookup === "unavailable" ? " Issuer details could not be looked up just now." : ""} No checksum can be tested from a BIN alone.`
        : b.valid ? `The ${what} ${b.masked} is structurally valid: the checksum passes${b.length_ok === true ? " and the length is right" : ""}${b.network && b.method === "card_number" ? ` (${b.network})` : ""}.`
        : `The ${what} ${b.masked} is NOT structurally valid: ${b.checksum_ok === false ? "the checksum fails" : ""}${b.checksum_ok === false && b.length_ok === false ? " and " : ""}${b.length_ok === false ? `the length (${b.length}) is wrong${b.expected_length ? ` (expected ${b.expected_length})` : ""}` : ""}.`;
      return { answer: `${chk} This is a structural check only; it does not show that an account or card exists, is active or has funds.`, confidence: b.method === "bin" ? 0.75 : 0.95, reason: `Checked by the standard ${b.method === "iban" ? "ISO 7064 mod-97 and the country's IBAN length" : b.method === "aba_routing" ? "ABA 3-7-1 weighted checksum" : b.method === "card_number" ? "Luhn checksum and the network's length rules" : "card-network prefix tables"}. ${b.issuer_lookup ? `Issuer data: ${b.issuer_lookup}. ` : ""}Nothing was stored or logged.` };
    }
    case "/security-review": {
      const n = Number(b.vulnerability_count);
      const conf = b.verdict === null ? 0.3 : b.input_kind === "description" ? (n ? 0.6 : 0.4) : b.input_kind === "package" ? 0.5 : b.verdict === "Needs changes" && n === 0 ? 0.4 : b.detail_lookups_missing ? 0.7 : n === 0 ? 0.55 : 0.85;
      return { answer: String(b.headline), confidence: conf, reason: `Reviewed: ${b.reviewed}. Not reviewed: ${b.not_reviewed}. Sources: ${b.sources_checked ?? "built-in checks"}. ${b.scope}` };
    }
    case "/contract-audit":
      return {
        answer: b.total_findings === 0
          ? `${b.contract_name ?? "The contract"}: no known patterns matched across ${b.files_reviewed} file(s) / ${b.lines_reviewed} lines. This is an automated first pass, not a full audit, and it does not mean the contract is safe.`
          : `${b.contract_name ?? "The contract"}: ${b.high} high, ${b.medium} medium, ${b.low} low pattern finding(s) in ${b.lines_reviewed} lines. ${String(b.findings).split(" | ").slice(0, 5).join("; ")}. Automated first pass, not a full audit.`,
        confidence: b.match === "exact_match" || b.match === "perfect" ? 0.7 : 0.6,
        reason: `Source: ${b.source_origin}${b.compiler ? `, compiler ${b.compiler}` : ""}. ${b.scope}`,
      };
    case "/fraud-risk":
    case "/tx-risk":
      if (b.risk_level === null) return { answer: String(b.message), confidence: 0.5, reason: `${b.method} ${b.scope}${b.screening ? ` Screening source: ${b.screening}.` : ""}` };
      if (b.assessment === "prohibited") return { answer: `Prohibited (${b.risk_level}, score ${b.risk_score}): ${((Array.isArray(b.signals) ? b.signals : String(b.signals).split(" | ")) as string[]).filter((x) => x.startsWith("ofac")).map((x) => x.replace(/^ofac-sanctioned-[a-z]+ \(\+[\d.]+\): /, "")).join("; ")}. Do not transact; block and escalate to compliance.${b.not_listed_addresses !== "none" ? ` Not listed: ${b.not_listed_addresses} (absence from the list is not proof of safety).` : ""}`, confidence: 0.95, reason: `Screened against ${b.screening}. ${b.method}` };
      if (b.assessment === "screening_only") return { answer: `LOW risk (score ${b.risk_score}, low confidence): ${String(b.not_listed_addresses)} ${String(b.not_listed_addresses).includes(",") ? "have" : "has"} no match on the ${b.lists_loaded} sanctions lists (${b.screening}). This is a sanctions screening only: on-chain behaviour, mixer exposure, scam reports, the counterparty and the purpose were not assessed, and no match is not proof that the address is safe. Recommended action: proceed if the payment purpose and counterparty are known and expected; for a larger or unfamiliar payment send the amount, chain and purpose for a fuller assessment.`, confidence: 0.4, reason: `Screened against ${b.screening}; ${b.lists_loaded}. ${b.method}` };
      return fraudAnswer(b, path);
    default:
      return { answer: "", confidence: 0, reason: "" };
  }
}

const ACTION: Record<string, string> = {
  LOW: "Recommended action: proceed with normal monitoring.",
  MEDIUM: "Recommended action: hold for manual review or step-up verification (call-back on a known number, 3-D Secure, or proof of identity) before releasing funds.",
  HIGH: "Recommended action: do not release; verify through an independent channel and escalate to the fraud or compliance team.",
  CRITICAL: "Recommended action: block and freeze, escalate immediately, preserve the evidence and consider a suspicious-activity report.",
};

/** A reasoned answer for fraud and transaction risk: the grade, the decisive signals in plain words, the calm facts that were weighed, what was not stated, and the action. */
function fraudAnswer(b: Record<string, unknown>, path: string): { answer: string; confidence: number; reason: string } {
  if (b.model_used === true) {
    const level = String(b.risk_level);
    const sigs = (Array.isArray(b.signals) ? b.signals : []) as string[];
    const ruleReasons = sigs.filter((s) => !s.startsWith("model: ")).slice(0, 4).map((s) => s.replace(/^[a-z0-9-]+ \(\+[\d.]+\): /, ""));
    return {
      answer: `${level} risk (score ${b.risk_score}), assessed with a language model (${b.model_name}) on top of the rule score (${b.rule_level ?? "no level"}, ${b.rule_score ?? "no score"}): ${b.model_summary}${ruleReasons.length ? ` Rule signals: ${ruleReasons.join("; ")}.` : ""} ${b.model_action ?? ACTION[level]}`,
      confidence: 0.7,
      reason: `A language model graded the text as data and could move the rule grade by one level down (never when a strong rule fired) or two up; sanctions and list hits are never sent to it. Rule grade: ${b.rule_level ?? "none"}. ${b.method}`,
    };
  }
  const level = String(b.risk_level);
  const sigs = (Array.isArray(b.signals) ? b.signals : []) as string[];
  const reasons = sigs.slice(0, 5).map((s) => s.replace(/^[a-z0-9-]+ \(\+[\d.]+\): /, ""));
  const calm = b.low_risk_facts !== "none" ? String(b.low_risk_facts) : "";
  const have = `${b.facts_read} ${calm}`.toLowerCase();
  const missing = ([["amount", /amount/], ["payee", /payee/], ["device", /device/], ["account age", /account|customer \(|established/], ["countries", /countr/], ["failed attempts", /failed/], ["chargebacks", /chargeback|dispute/]] as [string, RegExp][]).filter(([, re]) => !re.test(have)).map(([n]) => n);
  const onchain = b.chain ? `${b.chain} transaction found (${b.facts_read}). ` : "";
  let body: string;
  if (sigs.length) {
    body = `${level} risk (score ${b.risk_score}) because ${reasons.join("; ")}.${calm ? ` Calm facts weighed: ${calm}${b.mitigated ? " (they lowered the score)" : ""}.` : ""}`;
  } else if (calm) {
    body = `${level} risk (score ${b.risk_score}, low confidence): no risk fact was stated, and the text gives calm facts: ${calm}. Not stated, so not assumed fine: ${missing.join(", ") || "nothing else"}.`;
  } else {
    body = `${level} risk (score ${b.risk_score}, low confidence): no recognised fraud pattern is described and no calm fact is stated either, so this is the baseline reading and not a clearance. Not stated: ${missing.join(", ") || "nothing else"}.`;
  }
  const thin = !sigs.length;
  const action = thin && !calm ? "Recommended action: ask for the missing facts before relying on this grade; " + ACTION[level]!.replace("Recommended action: ", "") : ACTION[level]!;
  return {
    answer: `${onchain}${body} ${action}${sigs.length ? "" : " This is not proof the activity is safe."}`,
    confidence: b.chain ? 0.85 : thin ? 0.35 : Math.min(0.85, 0.55 + 0.08 * sigs.length),
    reason: `${b.method} Facts read: ${b.facts_read}.${b.screening ? ` Screened against ${b.screening}.` : ""}${thin ? " No rule fired, so confidence is low." : ""}`,
  };
}
