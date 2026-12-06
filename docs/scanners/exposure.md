# HTTP exposure, TLS and fingerprint scanners

Eight scanners, all GET/HEAD/OPTIONS/TRACE or a TCP connect; nothing is exploited, guessed or
brute-forced. Options go in `[scanner.<name>]` (or `[targets.options.<name>]`).

Stability rules shared by all of them:

- Keys are built from fixed probe paths, class names or sanitized product tokens, never from
  response bodies. Lists in evidence are sorted and capped.
- No dates, day counts, sizes, request ids or body hashes. Expiry is a bucket:
  `expired`, `<7d`, `<14d`, `<30d` (nothing beyond 30 days).
- Text taken from the target (titles, header values, robots paths, issuer names) is untrusted:
  it is stripped of control/invisible characters, collapsed to one line and truncated, or reduced
  to a `[A-Za-z0-9._+-]` token. Secret values are never copied; a `.env` hit lists variable names only.
- If the target is unreachable, rate-limits (429) or drops more than 20% of probes, the scanner
  returns an error so the previous findings are kept instead of being reported as resolved.

## exposure

Requests a fixed list of about 170 paths (4 at a time, no redirects, 64 KiB cap) and reports a path
only when the body proves what it is. Three canary paths are fetched first; a response with the same
status and word shape as a canary is the site's soft 404 and is ignored. Non-HTML resources are also
rejected when the response is HTML.

| Key | Severity | Meaning / proof |
|---|---|---|
| `vcs:<path>` | medium-high | `.git/HEAD` (ref or sha), `.git/config`, `.svn`, `.hg` |
| `env:<path>` | high, critical if a secret-named variable has a value, low for `.env.example` | `.env` variants: mostly `NAME=value` lines; evidence lists up to 8 names |
| `secrets:<path>` | high-critical | AWS credentials, `.git-credentials`, `.npmrc` token, `.netrc`, `.htpasswd`, private keys, docker auth, terraform state |
| `backup:<path>` | high | `backup/site/www/db/dump/database/<host>/<label>` `.zip` `.tar.gz` `.sql`, sqlite files: magic bytes or SQL dump markers |
| `config:<path>` | low-critical | `wp-config` backups, PHP source backups, `web.config`, `.htaccess`, config json/yaml with credentials, Spring/ASP.NET/Django/Rails settings, docker-compose, Dockerfile, `WEB-INF/web.xml`, wildcard `crossdomain.xml` |
| `leftover:<path>` | info-high | `.DS_Store`, vim swap, `.idea`, `.vscode` (sftp.json is high) |
| `ci:<path>` | low | GitLab, Travis, CircleCI, Jenkinsfile, Bitbucket, Azure, Drone |
| `manifest:<path>` | low | package.json and lock files, composer, Gemfile, requirements.txt, go.mod, pom.xml, Cargo.toml |
| `status:<path>` | low-medium | Apache `server-status`/`server-info`, nginx/php-fpm status, `phpinfo()` (evidence: PHP version) |
| `actuator:<path>` | info-critical | Spring Boot actuator index, env, heapdump, mappings, configprops, loggers, threaddump, health; Jolokia |
| `debug:<path>` | low-high | Go pprof/expvar, Symfony profiler, Telescope, Ignition, ELMAH, trace.axd, Rails info, Werkzeug console, Prometheus metrics |
| `apidocs:<path>` | low | Swagger/OpenAPI documents, Swagger UI / ReDoc, GraphiQL / Playground / Altair |
| `graphql:<path>` | info | `/graphql` or `/api/graphql` answers `{__typename}` over GET |
| `graphql-introspection:<path>` | medium | the same endpoint answers a one-field `__schema` query |
| `admin:<path>` | info-high | WordPress login, phpMyAdmin, Adminer, Tomcat manager (401 realm), Jenkins, Grafana, Solr, Kibana, Elasticsearch API, generic `/admin` login form |
| `dirlist:<path>` | medium, high for `/.git/` | auto-index page on common directories and on up to 4 asset directories the root page references |

Options: `max_requests` (220), `concurrency` (4), `groups` (only these key prefixes),
`skip` (paths or groups to leave out), `max_asset_dirs` (4).

## wellknown

| Key | Severity | Meaning |
|---|---|---|
| `robots-interesting` | info | robots.txt Allow/Disallow paths with sensitive-looking segments (admin, backup, staging, ...), sorted, max 12 |
| `sitemap-interesting` | info | the same for `<loc>` entries of `/sitemap.xml` |
| `security-txt-missing` | low | neither `/.well-known/security.txt` nor `/security.txt` |
| `security-txt-legacy-location` | info | only at `/security.txt` |
| `security-txt-no-contact`, `security-txt-no-expires`, `security-txt-bad-expires` | low | required field absent or not RFC 3339 |
| `security-txt-expiry` | medium when `expired`, else info | `expires_in` bucket |

Options: `sitemap` (true), `security_txt` (true).

## tls

HTTPS targets only. Uses a rustls handshake whose verifier records the WebPKI verdict but lets the
handshake finish (so an invalid certificate can still be read), a minimal DER reader, and 12 raw
ClientHello probes that read only the ServerHello.

| Key | Severity | Meaning |
|---|---|---|
| `cert-expiry` | critical / high / medium / low | `expires_in`: `expired`, `<7d`, `<14d`, `<30d` |
| `cert-hostname-mismatch` | high | certificate not valid for the host |
| `cert-self-signed` | high | untrusted and issuer equals subject |
| `cert-untrusted-chain` | high | no path to a Mozilla root: missing intermediate or private CA |
| `cert-not-yet-valid`, `cert-invalid`, `cert-unparseable` | high / high / medium | other validation failures (`reason` is a fixed class) |
| `cert-weak-signature` | medium | SHA-1 or MD5 signature |
| `cert-weak-key` | high | RSA key under 2048 bits |
| `cert-issuer` | info | issuer organization (inventory: a CA change shows in the diff) |
| `protocol:sslv3`, `protocol:tls1.0`, `protocol:tls1.1` | high / medium / low | server completes a ServerHello for that version |
| `protocol-missing:tls1.3`, `protocol-missing:modern` | info / high | no TLS 1.3; neither 1.2 nor 1.3 |
| `cipher:null`, `cipher:export`, `cipher:anon` | high | class accepted in a TLS 1.2 hello offering only that class |
| `cipher:rc4`, `cipher:des`, `cipher:3des`, `cipher:rsa-kx` | medium / medium / low / info | as above; `rsa-kx` means no forward secrecy |
| `no-https-redirect` | medium | `http://host/` answers below 400 without a redirect to `https://` |
| `hsts-not-preloadable` | info, low if `preload` is set | HSTS present but missing `includeSubDomains`, `max-age>=31536000` or `preload` (absent HSTS is reported by `headers`) |

Options: `protocols` (true), `ciphers` (true), `http_redirect` (true), `timeout` (8 seconds).

## fingerprint

Inventory, all `info`. One finding per technology so an upgrade is a `changed` line and a new
component is a `new` line.

| Key | Meaning |
|---|---|
| `tech:<name>` | product from `Server`, `X-Powered-By`, `X-Generator`, `Via`, vendor headers (CDN, PaaS, proxy), cookie names, `<meta name=generator>`, HTML markers and library URLs; `version` when one is visible, `source` says where |
| `site` | status, `<title>`, and `final_url` when the target redirects elsewhere |
| `favicon` | first 16 hex of the SHA-256 of `/favicon.ico` |

When WordPress, Drupal or Joomla is detected without a version, one CMS-specific file is fetched for it.
Options: `known_paths` (true), `favicon` (true).

## cors

Four GETs per path with `Origin` set to `https://q-probe.invalid`, `null`,
`https://<host>.q-probe.invalid` and `http://<host>`. A finding needs the exact origin echoed in
`Access-Control-Allow-Origin`. `*` with credentials is reported by `headers`.

| Key | Severity (with / without credentials) | Meaning |
|---|---|---|
| `arbitrary:<path>` | high / low | any origin is reflected |
| `null:<path>` | high / low | `null` origin trusted (sandboxed iframes) |
| `prefix:<path>` | high / medium | origin check is a prefix match |
| `insecure-scheme:<path>` | medium / low | HTTPS site trusts its plain-HTTP origin |

Evidence: `credentials`, `origin_sent`, and `vary_origin: false` when `Vary: Origin` is absent.
Options: `paths` (extra paths such as `/api/me`, max 8).

## httpconf

| Key | Severity | Meaning |
|---|---|---|
| `methods` | low | OPTIONS advertises PUT, DELETE, PATCH, TRACE, TRACK or CONNECT |
| `webdav` | medium | `DAV` header or WebDAV methods advertised |
| `trace` | medium | TRACE answers 200 with `message/http` or echoes the probe header |
| `host-reflected` | medium | `Host: q-probe.invalid` comes back in `Location` or the body |
| `forwarded-host-reflected` | medium, high if the response is cacheable | the same for `X-Forwarded-Host` (cache-poisoning primitive); sent to `/?q-probe-7f3a9c1e=1` so no real URL is affected |
| `cacheable-set-cookie` | medium | root response sets a cookie under `Cache-Control: public` / `s-maxage` |
| `error-leak:<id>` | low-medium | stack trace or debug page on the root, a 404 or an odd path: `python-traceback`, `django-debug`, `werkzeug-debugger`, `java-stacktrace`, `spring-whitelabel`, `tomcat-error`, `aspnet-yellow-page`, `aspnet-stacktrace`, `php-error`, `laravel-debug`, `symfony-debug`, `rails-debug`, `node-stacktrace`, `go-panic`, `sql-error`, `express-default` |

Options: `methods` (true), `host_header` (true), `error_pages` (true).

## buckets

Reads the root page and up to `max_scripts` same-origin scripts for S3, GCS, Firebase Storage, Azure
Blob and DigitalOcean Spaces references, then asks each referenced bucket for a one-item listing.
Bucket names are never guessed.

| Key | Severity | Meaning |
|---|---|---|
| `ref:<provider>:<bucket>` | info | bucket is referenced (inventory) |
| `listing:<provider>:<bucket>` | high | anonymous listing works |
| `dangling:<provider>:<bucket>` | high | provider says the bucket does not exist: the name can be claimed |

Options: `max_scripts` (4), `max_buckets` (8).

## ports

TCP connect only, to 22 ports by default: 21, 22, 23, 25, 445, 1433, 2375, 3000, 3306, 3389, 5432,
5601, 5900, 6379, 8000, 8080, 8443, 8888, 9000, 9200, 11211, 27017. 80, 443 and the target's own
port are skipped.

| Key | Severity | Meaning |
|---|---|---|
| `open:<port>` | high for databases, caches, Docker API, telnet, SMB, RDP, VNC; medium for FTP, Kibana; low for alternate HTTP and unknown; info for SSH, SMTP | connection accepted |

Options: `ports` (replaces the list), `max_ports` (40), `timeout_ms` (2000).
