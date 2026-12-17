# Picket

A Telegraph miner for security checks. It serves five canonical intents from free, keyless public sources and names every source that flagged a target.

| Endpoint | Intent | Scored field | Sources |
|---|---|---|---|
| `/malware?indicator=` | MALWARE_DETECTION_HASH | `malicious` | CIRCL hashlookup, Team Cymru Malware Hash Registry (via DNS; a SHA-256 is mapped to its MD5 through CIRCL) |
| `/url-safe?url=` | URL_SAFE_GENERAL | `detections` | OpenPhish, Phishing.Database (active), CERT Polska warning list, SURBL multi, Cloudflare security DNS |
| `/url-scan?url=` | URL_SCAN_VERDICT | `safe` | The same five sources for every host on the redirect chain, plus a live fetch with TLS validation |
| `/email-security?domain=&record_type=` | EMAIL_SECURITY_GENERAL | `lookup_ok` | Google and Cloudflare DNS-over-HTTPS |
| `/ip-geolocation?ip=` | IP_GEOLOCATION_GENERAL | `latitude` | ip-api.com (primary), ipinfo.io, ipwho.is |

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

## Sources tried and not used

- URLhaus and MalwareBazaar (abuse.ch): need an Auth-Key since 21 Oct 2026.
- Spamhaus DBL: refuses public resolvers.
- Quad9: did not block known test domains from here.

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

## Run

```
npm install
npm test        # 14 offline tests
npm start       # PORT=8080 by default
```

## Limits

- The URL scan resolves DNS before fetching, and the fetch resolves again, so a host that changes its DNS answer in between could slip past the private-address check.
- ip-api.com's free tier is HTTP-only and limited to 45 requests a minute; replies are cached for 30 minutes.
