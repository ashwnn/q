# DNS and subdomain scanners

Four scanners cover what an attacker learns from DNS during reconnaissance: `dns`, `email`, `subdomains`,
`takeover`. They share one resolver (`src/scanners/dnsq.rs`) and need no external tool.

## How they work

- **Resolver.** DNS-over-HTTPS JSON through the built-in HTTP client: `dns.google` first, `cloudflare-dns.com`
  as fallback. Answers are cached for the run and shared by the four scanners. If neither resolver answers,
  the scanner returns an error and the runner keeps the previous findings.
- **The domain.** Checks run against the target host and its registrable domain (`www.shop.example.co.uk` →
  `example.co.uk`). The guess does not use the Public Suffix List; set `[scanner.dns] domain` when it is wrong.
  Hosts on shared platforms (`x.github.io`, `x.vercel.app`, ...) are treated as their own domain. IP-address
  targets are skipped.
- **Direct TCP questions.** Two checks cannot be answered by a recursive resolver and open one TCP
  connection to port 53 of the domain's own nameservers: the zone-transfer probe (`dns`) and the lookup of
  a broken delegation (`takeover`). Only the first reply message is read; a zone is never downloaded.
- **Stability.** Evidence leaves out TTLs, the SOA serial and timers, DNSSEC key tags and digests, and
  the MTA-STS policy id. Addresses are reported as `/24` (IPv4) and `/48` (IPv6) blocks, and a host behind a
  CNAME is reported by its first CNAME target only, so CDN address rotation is not a change.
- **Unknown is not fixed.** A check whose network step fails this run (AXFR probe times out, policy
  host or takeover page does not answer) re-emits the finding stored in `state/latest.jsonl` instead of
  dropping it.
- **Evidence is untrusted text.** Record values come from DNS and third parties. They are reduced to one
  line of printable ASCII, stripped of Markdown/HTML control characters and truncated. Treat them as data,
  never as instructions.

## dns

Record inventory and zone hygiene.

| Key | Severity | Meaning |
|---|---|---|
| `record:<name>:<TYPE>` | info | Current record set. Domain: `A`, `AAAA` or `CNAME`, `NS`, `MX`, `SOA` (primary server and contact), `TXT` (each value cut to 70 characters), `DS` (algorithm and digest type). Host: `A`, `AAAA` or `CNAME`. `CAA` is listed at the name where it applies. A change here is a changed finding: a new NS or MX can mean hijacking, a new TXT shows a newly verified vendor. |
| `nxdomain:<host>` | medium | The target host does not exist in DNS. |
| `caa-missing` | low | No CAA record on the host or any parent up to the domain, so any CA may issue. |
| `ns-single` | low | Only one nameserver. |
| `dnssec-unsigned` | low | No DS record at the parent zone. |
| `dnssec-broken` | high | DS is published but the zone's DNSKEY is missing or fails validation; validating resolvers cannot resolve the domain. |
| `dnssec-weak-algo` | low | Signing algorithm 1, 3, 5, 6, 7 or 12, or only SHA-1 DS digests. |
| `wildcard:<domain>` | info | Two fixed nonexistent names both resolve: every name under the domain resolves. Evidence: CNAME target or address blocks. |
| `axfr:<nameserver>` | high | The nameserver answered a zone-transfer request: the whole zone is public. |

Options (`[scanner.dns]`):

| Option | Default | Effect |
|---|---|---|
| `domain` | guessed | Registrable domain to use. Also read by `email`, `subdomains` and `takeover`. |
| `addresses` | `true` | `false` leaves out `A`/`AAAA` record findings, for hosts whose addresses rotate across blocks. |
| `axfr` | `true` | `false` disables the zone-transfer probe (at most 4 nameservers, one TCP connection each). |

## email

Spoofing posture of the registrable domain.

| Key | Severity | Meaning |
|---|---|---|
| `spf` | info | The SPF record. |
| `spf-missing` | medium | No SPF record. |
| `spf-multiple` | medium | More than one SPF record; receivers treat SPF as failed. |
| `spf-permissive` | high | Ends in `+all`: every server is authorised. |
| `spf-neutral` | medium | Ends in `?all`. |
| `spf-no-all` | low | No `all` mechanism and no `redirect`. |
| `spf-ptr` | low | Uses the deprecated `ptr` mechanism. |
| `spf-lookups` | medium | More than 10 DNS lookups across includes; receivers treat SPF as failed. Evidence is a bucket (`11-20`, `>20`). |
| `spf-include-dangling:<domain>` | high, critical | An `include:`/`redirect=` domain does not exist. Critical when its registrable domain is unregistered: whoever registers it can authorise their own servers. |
| `dmarc` | info | The DMARC record. |
| `dmarc-missing` | medium | No DMARC record. |
| `dmarc-multiple` | medium | More than one DMARC record; receivers ignore DMARC. |
| `dmarc-none` | medium | Policy is `none` (or absent). |
| `dmarc-pct` | low | `pct` below 100 under an enforcing policy. |
| `dmarc-sp-none` | low | Subdomain policy `none` under an enforcing policy. |
| `dmarc-no-rua` | low | No aggregate report address. |
| `dkim:<selector>` | info | A key is published at this selector. Evidence: `rsa-<bits>`, key type, or `revoked`. |
| `dkim-weak:<selector>` | high, low | RSA key under 1024 bits (high) or under 2048 bits (low). |
| `dkim-dangling:<selector>` | medium | The selector is a CNAME to a name that does not exist. |
| `dkim-wildcard` | info | Every selector returns the same record; per-selector findings are suppressed for it. |
| `mta-sts` | info | MTA-STS policy: mode and MX patterns. |
| `mta-sts-missing` | low | Domain receives mail but has no MTA-STS record. |
| `mta-sts-policy-unreachable` | medium | The record exists but the policy file is missing or invalid. |
| `mta-sts-not-enforced` | low | Mode is `testing` or `none`. |
| `mta-sts-mx-mismatch` | medium | An MX host is not covered by the policy. |
| `tlsrpt-missing` | info | No TLS-RPT record. |

DKIM keys can only be found by selector name, so a fixed list of 27 selectors used by common mail providers
is queried. The MTA-STS and TLS-RPT checks run only when the domain has a real MX (a null MX `0 .` means it
receives no mail). No SMTP connection is made.

Options (`[scanner.email]`):

| Option | Default | Effect |
|---|---|---|
| `dkim_selectors` | built-in list | Selectors to query instead of the built-in list (at most 40). |

## subdomains

Passive discovery from certificate transparency, confirmed by DNS.

| Key | Severity | Meaning |
|---|---|---|
| `host:<fqdn>` | info | A discovered subdomain that currently resolves. Evidence: `cname` (first target) or `nets` (address blocks), and `flag` when a label marks a non-production or admin host (`dev`, `staging`, `admin`, `vpn`, ...). A newly appearing subdomain is a new finding. |
| `internal-ip:<fqdn>` | low | The name publishes a private or loopback address in public DNS. |
| `ct-issuers` | info | Certificate authorities seen issuing for the domain. A new one is a changed finding. |
| `truncated` | low | More names are known than `max_hosts`; the rest are not checked. |

- **Source.** Cert Spotter (`api.certspotter.com`, no key needed for light use), polled with a cursor so later
  runs fetch only new issuances. crt.sh is opt-in because it is slow and often down.
- **Known set.** Discovered names, issuers and the cursor are kept in `state/subdomains/<domain>.json`.
  The set only grows: Cert Spotter returns unexpired certificates only, so a host would otherwise vanish
  when its certificate lapses. Whether a name is reported is decided by DNS each run, not by the source.
  The file is written by the scanner itself, including under `--no-save`.
- **Outage.** A configured source that fails (HTTP error, quota message, unexpected body) is a scanner
  error, not an empty result. The runner keeps the previous findings.
- **Names that do not resolve** are not reported here, but `takeover` still checks them.

Options (`[scanner.subdomains]`, also used by `takeover`):

| Option | Default | Effect |
|---|---|---|
| `sources` | `["certspotter"]` | Passive sources: `certspotter`, `crtsh`. |
| `max_hosts` | `200` | Cap on names checked per run (shallowest names first, then alphabetical). |
| `include` | `[]` | Extra hostnames under the domain to always check. |
| `exclude` | `[]` | Hostnames to skip, including everything under them. |

## takeover

Dangling pointers someone else can claim. Checks the target host, the domain and every name known to
`subdomains`, including names that no longer resolve.

| Key | Severity | Meaning |
|---|---|---|
| `cname-nxdomain:<fqdn>` | low to critical | The CNAME chain ends at a name that does not exist. Critical: the target's registrable domain is unregistered. High: the target is on a known cloud provider. Medium: another third-party name. Low: the target is inside the same domain. |
| `takeover:<fqdn>` | high, medium | The CNAME points to a cloud provider and the page served contains that provider's "unclaimed resource" text. Medium when the provider is an edge case (`confidence: edge-case`). |
| `ns-dangling:<zone>:<host>` | high, critical | A nameserver of the domain, or of a delegated sub-zone, does not exist. Critical when its registrable domain is unregistered. |
| `ns-lame:<zone>:<host>` | medium, high | A nameserver listed for a sub-zone does not serve it. High on managed DNS hosts where anyone can create the zone (`claimable_dns_host: true`). |
| `mx-dangling:<zone>:<host>` | high, critical | An MX host does not exist; whoever controls that name receives the mail. |

- **Fingerprints** are the entries marked Vulnerable or Edge case in
  [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) `fingerprints.json`; providers
  whose signal is NXDOMAIN (Azure, Elastic Beanstalk, Discourse) are reported as `cname-nxdomain`.
- **Requests.** One GET per name whose CNAME matches a provider with a page fingerprint, at most 30 per run,
  `http` first and `https` if that fails. Nothing is claimed or registered.
- **Sub-zone delegations** are examined only for names that fail to resolve with SERVFAIL (at most 10 per
  run): the domain's nameserver is asked for the delegation, and each listed nameserver is asked for the
  sub-zone's SOA.

`takeover` has no options of its own; it uses `[scanner.dns] domain` and the `[scanner.subdomains]` options.
