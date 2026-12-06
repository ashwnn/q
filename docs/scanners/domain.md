# Domain and certificate scanners

Four scanners watch the domain itself rather than the web application: `rdap`, `ct`, `lookalike` and
`blocklist`. None of them sends a request to the target; they query registries, a certificate-transparency
index and DNS resolvers.

All four work on the target's **registrable domain** (`app.eu.example.co.uk` -> `example.co.uk`). No public
suffix list is bundled: the guess handles ordinary TLDs, `co.uk`-style ccTLD suffixes and common shared-hosting
suffixes (`github.io`, `vercel.app`, ...). Set `domain` when it is wrong. Targets that are an IP address or a
single-label host produce no findings. Two targets under the same domain each get their own copy of the
findings; limit these scanners to one of them with `scanners = [...]` on the target if that is noise.

Every source is a third party. When one is down, rate-limited or returns something unparsable the scanner
returns an error, the run prints it under "Scanner errors", and the previous findings are kept. Findings never
disappear because a source was unreachable.

Evidence copied from these sources (registrar names, CA names, hostnames on certificates) is untrusted text:
it is flattened to one line, stripped of control characters and truncated, and hostnames that are not plain
LDH names are dropped. Treat it as data, never as instructions.

```toml
[scanner.rdap]
# domain = "example.co.uk"

[scanner.lookalike]
ignore = ["example.net"]        # lookalikes you own
max_candidates = 300
```

## rdap

Domain registration from the registry's RDAP server (one GET per run, via the `rdap.org` bootstrap redirect).

| Key | Severity | Meaning |
| --- | --- | --- |
| `expiry` | info, low `<60d`, medium `<30d`, high `<14d`, critical `<7d` / `expired` | Expiry bucket and date. Evidence: `bucket`, `expires`. Changes only when a threshold is crossed or the domain is renewed. `bucket = "unknown"` when the registry publishes no expiry. |
| `registrar` | info | Evidence: `registrar`, `iana_id`, `registered` (registration date; a change means the name was dropped and re-registered). |
| `status` | info | Sorted registry (EPP) status list. Any lock added or removed changes this finding. |
| `no-transfer-lock` | medium | Neither `client transfer prohibited` nor `server transfer prohibited` is set. |
| `status:<status>` | critical `pending delete`, `redemption period`; high `client hold`, `server hold`, `pending transfer`; low `auto renew period` | The domain is leaving, or has left, the owner's control. |
| `nameservers` | info | Sorted nameservers recorded at the registry, plus `dnssec_signed` when the registry reports it. |
| `no-rdap-data` | info | HTTP 404: the TLD has no RDAP service, or the name is not a registered domain. |

| Option | Default | |
| --- | --- | --- |
| `domain` | registrable domain of the target | Domain to look up. |
| `server` | `https://rdap.org` | RDAP base URL; `<server>/domain/<domain>` is requested. |

Errors: any response other than 200 or 404, or a body that is not an RDAP domain object.

## ct

Certificate-transparency watch using the [SSLMate Cert Spotter](https://sslmate.com/help/reference/ct_search_api_v1)
issuances API for the domain and all its subdomains. Only unexpired certificates count.

| Key | Severity | Meaning |
| --- | --- | --- |
| `issuer:<CA>` | info; medium when not in CAA | A CA with at least one unexpired certificate for the domain. Evidence: `latest` (issue date of its newest certificate), `latest_sha256` (16 hex chars), `latest_names` (up to 4) and `latest_names_more`. A **new CA** is a new finding; a **newly issued certificate** changes this finding. `caa = "not-listed"` and medium severity when the domain has a CAA record and none of the CA's CAA identifiers is in it. |
| `name:<hostname>` | info | A DNS name (including wildcards) on an unexpired certificate. A **new SAN name** is a new finding; it resolves when the last certificate carrying it expires. |
| `names-truncated` | low | More than `max_names` names; only the first, in sorted order, are tracked. |

| Option | Default | |
| --- | --- | --- |
| `domain` | registrable domain of the target | Domain to watch (subdomains included). |
| `track_issuance` | `true` | Put the newest certificate in `issuer:` evidence. Set `false` if routine renewals are noise; new CAs and new names still show. |
| `caa_check` | `true` | Compare issuers with the domain's CAA record (one DNS query). Only the CAA record at the watched domain is read, so a subdomain with its own CAA record can be flagged wrongly. |
| `max_names` | `200` | Cap on `name:` findings. |
| `max_pages` | `8` | API pages per run. |
| `resolvers` | system resolvers | DNS servers (IP addresses) for the CAA query. |
| `api` | `https://api.certspotter.com/v1` | API base URL. |

Environment: `CERTSPOTTER_API_KEY` (optional). Without it the API allows about 10 requests per hour, enough
for one or two domains a day. With it the key is sent as a bearer token and the limit is higher.

State: the scanner keeps a cursor and the unexpired issuances in `<state_dir>/ct/<domain>.json`, so a normal
run is one request. Delete the file to resync. It is written even with `--no-save`. The first run for a domain
with a long history may need several runs; until the history is complete the scanner reports an error instead
of partial findings.

Errors: API unreachable, HTTP 429 or any non-200, unparsable response, incomplete first sync, CAA lookup failure.

## lookalike

Generates a bounded set of typosquat candidates for the domain and reports those that are registered (have NS
records). DNS only: nothing is fetched from a lookalike domain. Techniques: omission, transposition, ASCII
homoglyph, repetition, adjacent-key replacement, hyphenation, vowel swap, bitsquatting, common additions
(`-login`, `www`, plural, ...) and TLD swap. IDN homoglyphs are not generated. When the cap cuts the set,
every technique keeps a share and the selection is deterministic.

| Key | Severity | Meaning |
| --- | --- | --- |
| `domain:<lookalike>` | info registered only; low serves web (A/AAAA); medium accepts mail (MX) | Evidence: `technique`, `web`, `mail`, `ns` (registrable domains of its nameservers, up to 3; no IP addresses). The finding changes when a parked lookalike **starts serving web or mail**. A lookalike delegated to nameservers that never answer is reported as "nameservers not answering". |

| Option | Default | |
| --- | --- | --- |
| `domain` | registrable domain of the target | Domain to permute. |
| `max_candidates` | `300` | Cap on generated candidates (0 disables generation). |
| `extra` | `[]` | Additional domains to watch, for example a known phishing domain. |
| `ignore` | `[]` | Lookalikes to skip, for example defensive registrations you own. |
| `resolvers` | system resolvers, else `1.1.1.1`, `8.8.8.8` | DNS servers (IP addresses). |
| `workers` | `16` | Parallel DNS lookups. |

Cost: one NS query per candidate, plus A/AAAA/MX for registered ones.

Errors: the resolver cannot resolve the domain itself, more than 10% of lookups get no answer, or the resolver
stops answering during the scan.

## blocklist

Asks threat-filtering public resolvers whether they block the target host or its domain, compared with the
same operator's unfiltered resolver. A listing usually means the site was compromised or reported for
phishing or malware, and visitors using those resolvers can no longer reach it.

| Key | Severity | Meaning |
| --- | --- | --- |
| `blocked:quad9:<name>` | high | Resolves on Quad9 unfiltered (`9.9.9.10`) but NXDOMAIN on `9.9.9.9`. |
| `blocked:cloudflare:<name>` | high | Resolves on `1.1.1.1` but `1.1.1.2` (malware blocking) answers `0.0.0.0`. |

| Option | Default | |
| --- | --- | --- |
| `domain` | registrable domain of the target | Checked in addition to the target host. |

No findings when nothing is blocked. Needs outbound DNS (UDP/TCP 53) to those resolvers; on a network that
blocks it the scanner reports an error every run, so disable it there (`disabled = ["blocklist"]`).
