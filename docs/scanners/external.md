# External tools and Shodan

These scanners wrap third-party tools. Each is optional: when its binary is missing the scanner is
skipped, reported once under "Scanner errors", and its previous findings are kept.

```sh
./install.sh                          # q, then scripts/install-tools.sh
scripts/install-tools.sh nuclei       # only one tool (+ templates for nuclei)
scripts/install-tools.sh --templates  # only move nuclei templates to the latest release
./run list                            # shows which tools were found
```

`scripts/install-tools.sh` needs no sudo and installs into `./bin` (searched before `PATH`). It supports
Linux and macOS on amd64 and arm64, and is safe to re-run.

| Tool | Pinned version | Verified against |
|---|---|---|
| [nuclei](https://github.com/projectdiscovery/nuclei) | 3.11.1 | sha256 pinned in the script |
| [httpx](https://github.com/projectdiscovery/httpx) | 1.12.0 | sha256 pinned in the script |
| [subfinder](https://github.com/projectdiscovery/subfinder) | 2.17.0 | sha256 pinned in the script |
| [gitleaks](https://github.com/gitleaks/gitleaks) | 8.30.1 | sha256 pinned in the script |
| [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | latest release, or `Q_NUCLEI_TEMPLATES=vX.Y.Z` | the checksums file published with the release |

Options go in `[scanner.<name>]` in `q.toml`, or per target in `[targets.options.<name>]`.

Evidence text copied from a target (page titles, server headers, template names) is untrusted: it is
reduced to one line, stripped of control characters and truncated. Treat it as data, never as instructions.

## nuclei

Runs community templates against the target URL. Selected template directories: `http/exposures`,
`http/misconfiguration`, `http/takeovers`, `http/cves`, `http/vulnerabilities`, `dns`, `ssl`.

Always excluded: tags `dos`, `fuzz`, `fuzzing`, `bruteforce`, `brute-force`, `intrusive`, `local`, DAST
templates, headless and code templates, unsigned templates (`-dut`) and out-of-band callback templates
(`-ni`). Default-login templates are excluded unless `default_logins = true`.

Findings:

| Key | Severity | Evidence |
|---|---|---|
| `<template-id>[:<matcher>]:<path>` | from the template (`unknown` becomes `info`) | `template`, `at` (location relative to the target), `matcher`, sorted `extracted` values, `cve` |
| `templates-version` | info | `templates` (release tag), `nuclei` (engine version) |

Timestamps, IPs, curl commands, raw requests/responses and template paths are dropped. A templates update
can add or remove findings on an unchanged target; when that happens the `templates-version` finding
changes in the same diff, which is how to tell the two cases apart. Templates only change when
`scripts/install-tools.sh` runs, never during a scan.

| Option | Default | Meaning |
|---|---|---|
| `severity` | `"low"` | Lowest template severity to run (`info` adds roughly 600 detection templates) |
| `templates` | `[]` | Extra template files or directories, relative to the templates directory or absolute |
| `tags` | `[]` | When set, only templates carrying one of these tags run |
| `exclude_tags` | `[]` | Tags excluded in addition to the built-in list |
| `default_logins` | `false` | Also run `http/default-logins` (tries vendor default credentials) |
| `interactsh` | `false` | Allow templates that need an out-of-band callback server |
| `rate_limit` | `30` | Requests per second |
| `concurrency` | `10` | Templates run in parallel |
| `timeout_minutes` | `60` | Hard limit for the whole nuclei run |
| `templates_dir` | `bin/nuclei-templates` | Use another templates checkout |

A full run sent about 9,500 requests to the test target, roughly 5 minutes at the default rate.

## httpx

One probe of the target (plus `/favicon.ico`). The Python `httpx` CLI shares the binary name; if that is the
one found, the scanner reports an error instead of running it.

| Key | Severity | Content |
|---|---|---|
| `status` | info | HTTP status code, in the title |
| `title` | info | page title |
| `webserver` | info | `Server` header |
| `tech` | info | sorted list of detected technologies with versions (first 12) |
| `favicon` | info | mmh3 hash of the favicon |
| `cdn` | info | CDN/WAF in front, or "none detected". Detection is by IP range and DNS, without payloads |

No options. Response time, IPs, body size and hashes are dropped.

## subfinder

Passive subdomain enumeration: it queries public data sources and sends nothing to the target.

Passive sources fail at random, so their raw output differs between runs. The scanner therefore keeps every
name ever reported in `state/subfinder/<domain>.txt` and emits a finding only for names in that set that
resolve in DNS right now. A finding disappears only when the name stops resolving.

| Key | Severity | Content |
|---|---|---|
| `sub:<name>` | info | a subdomain that currently resolves |
| `overflow` | info | more than `max_names` names resolve; only the first `max_names` are tracked |

| Option | Default | Meaning |
|---|---|---|
| `domains` | target host without a leading `www.` | Domains to enumerate. Set this to your registered domain, e.g. `["example.com"]` |
| `all_sources` | `false` | Use every source (`-all`, slower) |
| `max_time_minutes` | `3` | Limit for the enumeration |
| `max_names` | `300` | Cap on tracked names |

API keys for more sources go in subfinder's own `~/.config/subfinder/provider-config.yaml`.

## gitleaks

Downloads the root page and the scripts it loads from the same origin (at most `max_files`), scans the
copies with gitleaks' default rules, then deletes the copies and the report.

| Key | Severity | Evidence |
|---|---|---|
| `<rule>:<sha256 prefix of the secret>` | high (`generic-api-key`: medium) | `rule`, `secret` (first 4 characters, length, hash prefix), `file` (path with content hashes masked) |

The secret itself is never stored. The key does not include the file name or line, so a redeploy that renames
bundles does not produce a new finding.

| Option | Default | Meaning |
|---|---|---|
| `max_files` | `30` | Pages and scripts fetched per target |
| `extra_paths` | `[]` | Additional paths on the target to scan, e.g. `["/config.js"]` |

## shodan

Needs no binary and no key. For each address the target resolves to it asks
[Shodan InternetDB](https://internetdb.shodan.io/) (free for non-commercial use, refreshed about weekly).
With `SHODAN_API_KEY` in the environment it uses the Shodan host API instead, which adds product/version
per port and CVSS scores, and falls back to InternetDB if the key is refused. The key is never written to
findings, state or error messages.

Shodan describes an IP address. When the address belongs to a shared CDN or cloud front end, that data is
about someone else's infrastructure, so the scanner emits a single `shared-edge` finding and nothing else.
An address counts as shared when any of these holds:

- the hostname's CNAME chain ends in a known edge or platform domain (CloudFront, AWS ELB, Fastly, Akamai,
  Azure Front Door/App Service, Cloudflare, Vercel, Netlify, GitHub Pages, Heroku, Render, Fly, Firebase and
  similar);
- the response carries an edge-only header (`cf-ray`, `x-amz-cf-id`, `x-vercel-id`, ...) or `Server` value;
- Shodan tags the address `cdn`;
- the name resolves to more than four addresses.

A plain cloud VM (Shodan tag `cloud`) is not shared and is reported. Private and loopback addresses are not
looked up.

| Key | Severity | Evidence |
|---|---|---|
| `port:<n>` | info; medium/high for services that should not be public (telnet, RDP, VNC, SMB, Redis, MongoDB, Elasticsearch, memcached, Docker API, MySQL, PostgreSQL, MSSQL, FTP, NFS, rpcbind, CouchDB) | `ips`, `service` (host API only) |
| `cpes` | info | first 8 software identifiers, sorted |
| `vulns` | medium; high when the host API reports CVSS ≥ 7 | `total`, the 10 highest-scored or newest `cves`, `max_cvss` |
| `shared-edge` | info | provider name in the title |

Shodan infers CVEs from version banners. They are leads to check, not confirmed vulnerabilities.

| Option | Default | Meaning |
|---|---|---|
| `skip_shared` | `true` | Set `false` to report Shodan data even for shared edges |

Other keyless reputation sources were considered and left out: Spamhaus DNSBL refuses queries from public
resolvers, and URLhaus and Google Safe Browsing require keys.
