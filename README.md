# Picket

A Telegraph miner for security checks. It serves eight canonical intents from free, keyless public sources and names every source that flagged a target.

| Endpoint | Intent | Scored field | Sources |
|---|---|---|---|
| `/malware?indicator=` | MALWARE_DETECTION_HASH | `malicious` | CIRCL hashlookup, Team Cymru Malware Hash Registry (via DNS; a SHA-256 is mapped to its MD5 through CIRCL) |
| `/url-safe?url=` | URL_SAFE_GENERAL | `detections` | OpenPhish, Phishing.Database (active), CERT Polska warning list, SURBL multi, Cloudflare security DNS |
| `/url-scan?url=` | URL_SCAN_VERDICT | `safe` | The same five sources for every host on the redirect chain, plus a live fetch with TLS validation |
| `/email-security?domain=&record_type=` | EMAIL_SECURITY_GENERAL | `lookup_ok` | Google and Cloudflare DNS-over-HTTPS |
| `/ip-geolocation?ip=` | IP_GEOLOCATION_GENERAL | `latitude` | ip-api.com (primary), ipinfo.io, ipwho.is |
| `/dns?name=&record_type=` | DNS_RECORD_LOOKUP_GENERAL | `has_record` | Google and Cloudflare DNS-over-HTTPS |
| `/ssl?host=` | SSL_VERIFICATION_CERT | `certificate_valid` | A live TLS handshake from this server (`node:tls`) |
| `/threat?indicator=` | THREAT_INTELLIGENCE_INDICATOR | `malicious` | IPv4: Feodo Tracker, Spamhaus DROP, Emerging Threats, CINS Army, IPsum; domains and URLs: the URL sources; hashes: CIRCL and Cymru |

Every 200 reply also carries `answer`, `confidence` and `reason`. Errors are 4xx/5xx with an `error` code and never a guess.

## Rules

- **Hashes:** only MD5, SHA-1 or SHA-256 hex is accepted. A hash that no source has seen returns `malicious:false`, `verdict:not_found` and confidence 0.55, because an unseen file is not proof it is clean.
- **URL safe:** `detections` counts the sources that list the exact URL, the host, or (for domain lists) a parent domain.
  - Verdicts: 0 detections is Safe when at least 3 sources answered, otherwise Unknown; 1 is Suspicious; 2 or more is Malicious.
  - On shared hosts (docs.google.com, github.com, bit.ly…) only the exact listed URL counts.
  - SURBL's `127.0.0.1` "query blocked" reply is ignored.
- **URL scan:** follows up to 5 redirects by hand and checks every host on the way.
  - It is unsafe if any source flags a host, the certificate is rejected, or the host does not resolve or cannot be reached.
  - It never connects to private, loopback, link-local or CGNAT addresses, and only uses ports 80 and 443.
- **Email:** `lookup_ok` is true for DNS status NOERROR, even with no records. NXDOMAIN, SERVFAIL and the rest are false.
  - A SERVFAIL on one resolver yields to a definite answer on the other. NOERROR on one and NXDOMAIN on the other is refused with a 502.
  - SPF and DMARC map to TXT; DMARC is read at `_dmarc.<domain>`.
- **Geolocation:** ip-api.com is the reading. The other two databases are reported beside it with the number that agree on the country and city.
  - Known anycast resolvers (8.8.8.8, 1.1.1.1, 9.9.9.9…) are marked and given lower confidence.
  - Private, reserved and documentation ranges are refused.
- **DNS lookup:** `has_record` is true when a resolver returns at least one record of the asked type; a CNAME in the answer does not count as an A record. If the resolvers differ, the one that returned records wins and confidence drops. An IP with PTR is looked up by its reverse name; an IP with any other type is refused.
- **SSL:** a real handshake on port 443 to an address that was checked first. `certificate_valid` needs a trusted chain, a date window that includes now and a matching host name; the verdict says which failed (expired, not_yet_valid, hostname_mismatch, untrusted_chain). A host that does not resolve or refuses the connection is `certificate_valid:false` with an `error`. Private, loopback and link-local hosts (the same list the URL scan uses) are refused with a 400 and never contacted.
- **Threat indicator:** `malicious` is true when at least one source lists it. IPv4, domain, URL and hash are covered; IPv6, CVE ids and actor names are refused, because no keyless feed answers them. IPsum only counts an address listed on three or more of its blocklists. Absence from the feeds is reported as `malicious:false` with confidence capped at 0.8.

## Changes of 23 Dec 2026 (from the scored rounds)

- **Geolocation:** private, loopback, documentation and multicast addresses return 200 with `is_public:false`, null coordinates and an answer saying there is no location (they used to be a 400, scored 0). Ports, `/32`, brackets, URLs and host names are accepted. The reading used is the one closest to the other databases (ties: ipwho.is, ipinfo.io, ip-api.com) instead of always ip-api.com, because the scorer's reference moves between databases from round to round and ip-api.com was often the outlier on anycast addresses.
- **Email:** MTA-STS, TLS-RPT, BIMI and any other record type are looked up instead of refused. DKIM without a selector tries 25 common selectors; `lookup_ok` is true only if a key is found, and the answer says the domain may use another selector.
- **URL safe:** the Phishing.Database feed had moved (the old URL returned 404, so production ran on four sources); it now comes from phish.co.za, and the URLhaus malware-filter mirror is added. A clean result is worded as "no listing found, which does not prove the page is harmless", and confidence tops out at 0.75.
- **Threat indicator:** adds FireHOL level 1, blocklist.de and the Tor exit list for IPv4, and CVE ids against CISA's Known Exploited Vulnerabilities catalogue. IPv6 and private addresses return 200 saying they could not be checked.

## Full coverage set (branch full-coverage, `picket-full.yaml`)

`picket.yaml` is the registered file and is unchanged. `picket-full.yaml` lists the same eight intents plus four more, and is served at `/picket-full.yaml` beside `/picket.yaml`.

| Endpoint | Intent | Answer |
|---|---|---|
| `/threat-ip?ip=` | THREAT_IP_REPUTATION_GENERAL | `malicious`, `reputation`, `risk_score` (25 per listing, a count not a probability), the feeds that list it |
| `/vuln-triage?cve_id=&exposure=` | VULNERABILITY_TRIAGE_GENERAL | `cvss_base_score` (NVD primary v3.x), EPSS, CISA KEV, P1 to P4 and a ranking when given up to 10 CVEs |
| `/uptime?url=` | SERVER_UPTIME_MONITOR_GENERAL | `is_up` (any answer below HTTP 500), status, latency and DNS, connect, TLS and first-byte timings, certificate days left |
| `/api-health?url=` | API_HEALTH_CHECK_GENERAL | `healthy` (2xx, JSON that parses, no failing status field), status, latency, `valid_json` |

- **One probe, no history.** Uptime and API health are a single request from this server at question time. They do not hold uptime history and say so in every answer.
- **Private targets are never contacted.** The URL is checked before any socket opens (web schemes, ports 80 and 443, no credentials, no loopback, private, link-local, CGNAT, reserved or IPv4-in-IPv6 address, no `localhost`, `.local` or `.internal` names). Each redirect hop is checked again, and the address is checked a second time inside the socket's own DNS lookup, so a name that answers with a private address on a later lookup is refused. There is no port scanning.
- **Refuse rather than guess.** A CVE NVD has not scored gets a null score; an unknown CVE is a 404; a CVE list is capped at 10; a host that does not resolve is reported as such.

## Wide set (branch full-coverage, `picket-wide.yaml`)

`picket-wide.yaml` lists the 12 intents of `picket-full.yaml` plus five more. `picket.yaml` and `picket-full.yaml` are unchanged.
All five are free and keyless, treat supplied text as data (never run, never obeyed), and refuse instead of guessing.

| Intent | Route | What it does and what it will not say |
| --- | --- | --- |
| SECURITY_REVIEW_GENERAL | /security-review?target= | Dependencies (name@version, requirements.txt, package.json) go to OSV.dev, grouped by alias. Code and config go through 22 pattern rules with severity, CWE and line. A secret is shown as four characters and a length. OSV down is a 502, never Secure. A version-less dependency is refused. |
| PAYMENT_METHOD_VERIFY_GENERAL | /payment-verify?bin= (or card_number, iban, routing) | Structure only: Luhn and length, ABA checksum, IBAN mod-97 and country length. A BIN alone gives only the network and issuer, with no checksum. Always says it does not show an account is active. The number is masked, never logged or stored, and the log shows only parameter lengths. |
| SMART_CONTRACT_AUDIT_GENERAL | /contract-audit?address=&chain= (or source=) | Verified source from Sourcify (proxies followed), 12 pattern rules plus a reentrancy-order heuristic, with file and line. Unverified is a 404 "not audited". Always an automated first pass. |
| FRAUD_RISK_GENERAL | /fraud-risk?subject= | Rule score from facts in the text, each rule named with its weight, combined as 1 - product(1 - weight). IPs in the text are checked on the IP feeds, and a feed that did not load is a 502. Too few facts is a 422. LOW means no rule fired. |
| TRANSACTION_RISK_GENERAL | /tx-risk?transaction= | An Ethereum or Bitcoin hash is read from a public node and screened against the OFAC sanctioned-address list (0xB10C mirror). Text details use the fraud rules. List or node unavailable is a 502. |

Long values are allowed on these routes only (20,000 characters for review and audit, 4,000 for risk).

## Sources tried and not used

- URLhaus and MalwareBazaar (abuse.ch): need an Auth-Key since 21 Oct 2026.
- Spamhaus DBL: refuses public resolvers.
- Quad9: did not block known test domains from here.
- ThreatFox and SSL Blacklist (abuse.ch): need an Auth-Key. Binary Defense banlist redirects away.
- Tor exit list at check.torproject.org: bulk list URL is gone; IPsum already carries the big exit relays.

## Live checks run locally (17 Dec 2026)

| Request | Result |
|---|---|
| EICAR SHA-256 and MD5 | malicious, 2/2 sources, Cymru 100% of AV engines |
| Unknown SHA-256 | not_found, confidence 0.55 |
| A live OpenPhish URL (m365-uni-jena.de) | Malicious, 2 detections (OpenPhish, SURBL phishing) |
| `malware.testcategory.com` | flagged by Cloudflare security DNS |
| `www.google.com` | Safe, 0 of 5 |
| `http://github.com` scan | safe, 1 redirect to https, HTTP 200 |
| `expired.badssl.com` | not safe, CERT_HAS_EXPIRED |
| `169.254.169.254` | not safe, private address, never fetched |
| `gmail.com` MX | NOERROR, 5 records, both resolvers agree |
| `_dmarc.google.com` | p=reject |
| A domain that does not exist | NXDOMAIN, lookup_ok false |
| 8.8.8.8 | Ashburn, VA (39.03, -77.5), anycast |
| Facebook IPv6 address | Dublin, all three databases agree |
| `/dns` example.com A | has_record true, 2 records, both resolvers agree |
| `/dns` gmail.com MX | has_record true, 5 records |
| `/dns` a name that does not exist, A | has_record false, NOERROR with no answer |
| `/dns` 8.8.8.8 PTR | has_record true, dns.google |
| `/ssl` google.com, github.com | valid, TLSv1.3, 66 and 41 days left |
| `/ssl` expired.badssl.com | invalid, verdict expired, CERT_HAS_EXPIRED |
| `/ssl` self-signed.badssl.com | invalid, untrusted_chain, DEPTH_ZERO_SELF_SIGNED_CERT |
| `/ssl` wrong.host.badssl.com | invalid, hostname_mismatch |
| `/ssl` 169.254.169.254 | 400 private_address, never contacted |
| `/threat` 185.220.101.4 (Tor exit) | malicious, listed by IPsum |
| `/threat` 8.8.8.8 and 1.1.1.1 | not malicious, 0 of 5 sources |
| `/threat` malware.wicar.org | malicious, Cloudflare security DNS |

## Run

```
npm install
npm test        # 49 offline tests
npm start       # PORT=8080 by default
```

## Limits

- The URL scan resolves DNS before fetching, and the fetch resolves again, so a host that changes its DNS answer in between could slip past the private-address check.
- ip-api.com's free tier is HTTP-only and limited to 45 requests a minute; replies are cached for 30 minutes.
