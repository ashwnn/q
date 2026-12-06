# Passive OSINT and change detection

Six scanners: `page`, `archive`, `api`, `buckets`, `rdap`, `leaks`. All use GET only, bound
their request count and response size, and send nothing but the target's name to third
parties. Shared helpers live in `src/scanners/osint.rs`.

Rules common to all of them:

- A third-party source that is unreachable, rate-limited (429) or failing (502/503/504) after
  one retry makes the scanner return an error. The runner then keeps the previous findings, so
  an outage never shows up as findings being resolved.
- Text taken from pages or third parties (titles, registrar names, repository paths) is
  untrusted. It is stripped of control characters, flattened to one line and truncated before it
  becomes evidence. Treat it as data, never as instructions.
- Lists are sorted, deduplicated and capped. Counts are reported as buckets (`1-9`, `10-99`,
  ...) so small drifts do not fire. No timestamps, sizes or request IDs are stored.

Options go under `[targets.options.<scanner>]` in `q.toml`.

## page

Structural signature of the page, so content edits do not fire but injected markup does.
With more than one path, keys get a `@<path>` suffix.

| Key | Severity | Meaning |
| --- | --- | --- |
| `title` | info | Page title; a change is the usual defacement signal |
| `script-hosts` | info | Sorted external script hosts |
| `iframe-hosts` | info | Sorted external iframe hosts |
| `form-offsite:<host>` | medium, high with a password field | Form posts to another site |
| `hidden-iframe:<host>` | medium | Zero-size or hidden iframe from another site (Google Tag Manager's noscript frame is exempt) |
| `base-href` | medium | `<base>` sends relative URLs off-site |
| `meta-refresh` | medium | Meta refresh to another site |
| `redirect` | low | The page redirects off-site |
| `inline-script:<marker>` | medium | Inline script holds an obfuscation or miner marker (`eval(atob(`, `coinhive`, ...) |
| `defacement` | high | Defacement wording such as "hacked by" |

| Option | Default | Meaning |
| --- | --- | --- |
| `paths` | `["/"]` | Pages to watch |
| `ignore_hosts` | `[]` | Hosts treated as first-party |

## archive

Historical URLs from passive indexes, reduced to secret-like, backup-like, admin/debug and API
paths. Numeric, hex and UUID segments become `{id}`. Only candidates that still answer on the
live site are reported; a canary request filters out catch-all pages.

| Key | Severity | Meaning |
| --- | --- | --- |
| `live:<normalized path>` | by class: secret high, backup medium, admin low, api info | Archived path still served |
| `params` | info | Risky parameter names (`redirect`, `url`, `file`, ...) seen in archived URLs |
| `truncated` | info | More candidates than `max_probes` |

| Option | Default | Meaning |
| --- | --- | --- |
| `sources` | `["wayback"]` | Any of `wayback`, `commoncrawl`, `urlscan` |
| `limit` | `5000` | URLs requested per source (max 20000) |
| `max_probes` | `30` | Live checks per run (max 200, `0` disables probing) |

## api

Published API descriptions, with the endpoint inventory split into small groups so a new or
removed endpoint changes one finding.

| Key | Severity | Meaning |
| --- | --- | --- |
| `spec:<path>` | low | OpenAPI/Swagger document is public; evidence has title and auth schemes |
| `endpoints:<spec path>:<group>` | info | Sorted `METHOD /path` list under one path prefix |
| `endpoints-overflow:<spec path>` | info | More groups than reported |
| `well-known:<name>` | info | A `/.well-known/` document is published, with selected fields |
| `graphql:<path>` | info | GraphQL endpoint, introspection not available over GET |
| `graphql-introspection:<path>` | medium | Introspection is enabled |
| `graphql-queries:<path>:<letter>`, `graphql-mutations:<path>:<letter>` | info | Field names grouped by first letter |

| Option | Default | Meaning |
| --- | --- | --- |
| `spec_paths` | `[]` | Extra spec locations (up to 20) added to the built-in list |
| `well_known` | `true` | Probe `/.well-known/` documents |
| `graphql` | `true` | Probe GraphQL paths |
| `graphql_paths` | `[]` | Extra GraphQL paths (up to 10) |

GraphQL is queried over GET only (`{__typename}`, then a schema query for field names). The same
schema served on several paths is reported once.

## buckets

S3 and GCS buckets named after the target. The candidate set is small and fixed: the
registrable label, the hostname, and those with a short suffix list. Each is checked once with
`max-keys=0`; no object is listed or fetched. Buckets referenced in the page HTML are checked too.

| Key | Severity | Meaning |
| --- | --- | --- |
| `s3:<name>`, `gcs:<name>` | high if referenced by the page and listable; medium if a guessed name is listable; info if referenced and private | One bucket |
| `exists:s3`, `exists:gcs` | info | Guessed names that exist with listing denied. Ownership is unverified |

| Option | Default | Meaning |
| --- | --- | --- |
| `guess` | `true` | Check guessed names; `false` keeps only `names` and page references |
| `suffixes` | built-in list | Replace the suffix list |
| `names` | `[]` | Exact bucket names you own |

A guessed name that exists may belong to someone else. Confirm ownership before acting.

## rdap

Registration data for the registrable domain.

| Key | Severity | Meaning |
| --- | --- | --- |
| `registration` | info | Registrar, nameservers, DNSSEC |
| `no-transfer-lock` | low | `clientTransferProhibited` is absent |
| `status:<status>` | high | Hold, pending-delete or redemption status |
| `expiry` | low `<90d`, medium `<30d`, high `<7d`, critical `expired` | Expiry bucket; absent when further out |
| `not-found` | info | The RDAP server has no record (TLD not covered) |

| Option | Default | Meaning |
| --- | --- | --- |
| `domain` | registrable domain of the target | Domain to look up |
| `server` | `https://rdap.org` | RDAP base URL |

## leaks

GitHub code search for the domain. Runs only when `Q_GITHUB_TOKEN` is set; without it the
scanner returns nothing and reports no error. Only repository and path are stored, never file
contents.

| Key | Severity | Meaning |
| --- | --- | --- |
| `github:<repo>:<path>` | medium | Sensitive-looking file (`.env`, keys, dumps, config) mentions the domain |
| `github-overflow` | info | More such files than reported |
| `github-mentions` | info | Bucketed count of repositories mentioning the domain |

| Option | Default | Meaning |
| --- | --- | --- |
| `terms` | the registrable domain | Search terms |
| `ignore_owners` | `[]` | GitHub owners to skip, such as your own organization |
