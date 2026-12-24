/** answer / confidence / reason for every reply, built only from fields already in the body. */
type B = Record<string, any>;

export function explain(path: string, b: B): { answer: string; confidence: number; reason: string } {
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
    default:
      return { answer: "", confidence: 0, reason: "" };
  }
}
