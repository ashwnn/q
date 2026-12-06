# Client-side scanners

Six scanners share one collection pass per target and run (`src/scanners/jscollect.rs`):

| scanner | reports |
|---|---|
| `js` | first-party bundle inventory, public source maps, development builds |
| `jssecrets` | secrets and credentials in bundles, inline scripts and source-map sources |
| `jsleaks` | endpoint and host inventories, internal names, env variables, GraphQL |
| `jslint` | risky patterns in readable source (not in minified bundles) |
| `jslibs` | library versions and known-vulnerable versions (offline table) |
| `thirdparty` | third-party and CSP origin inventory, missing SRI, dangling or compromised hosts |

## Collection

- Pages: the target URL plus `paths`. Scripts come from `<script src>`, `<link rel=modulepreload>`,
  `<link rel=preload as=script>` (honouring `<base href>`), inline scripts and `application/json` islands.
- Chunks referenced from bundles are followed two levels deep: quoted `.js`/`.mjs` paths (`import()`, Vite
  `assets/…`, Next `static/chunks/…`, build manifests) and webpack chunk-hash maps (`"static/js/"+e+"."+{…}[e]+".js"`).
- Only first-party script bodies are fetched (same registrable domain, guessed without a public-suffix list).
  Third-party scripts are inventoried by host and never downloaded.
- Source maps: the `sourceMappingURL` comment (including inline `data:` maps), `SourceMap`/`X-SourceMap` headers
  and one GET of `<script>.map`. A map counts only if it is JSON with `version` and `sources`, so a single-page-app
  fallback answering 200 with HTML is ignored. `sourcesContent` entries outside `node_modules` are scanned as
  original source.
- Requests are sequential GETs. The root page failing, or most declared scripts failing at network level, is a
  scanner error, so previous findings are carried rather than resolved.

Not seen: scripts injected at runtime (tag managers), pages behind login, chunks whose URL is computed in a
way the heuristics do not recognise.

### Stability

- Names are normalized: content hashes, build ids and numeric chunk ids are removed
  (`/static/js/main.3f9a1c2b.js` → `static/js/main.js`, `12.ab12cd34.chunk.js` → `N.chunk.js`).
- No finding key or evidence holds a hashed filename, byte size, offset or raw count. Counts are bucketed
  (`1`, `2-5`, `6-20`, `21-100`, `100+`).
- Inventories are one finding each with a sorted, capped list plus `set`, a hash of the full list, so a change
  beyond the cap still shows as one changed finding.
- Evidence copied from the target is single-line, truncated and restricted to a conservative character set.
  It is data, never instructions.

### Options (`[scanner.js]`, used by all six scanners)

| option | default | meaning |
|---|---|---|
| `paths` | `[]` | extra pages to read scripts from, e.g. `["/login"]` |
| `max_scripts` | `40` | first-party scripts fetched per target |
| `max_script_bytes` | `5000000` | cap per script |
| `max_total_bytes` | `40000000` | cap for bundles plus map sources |
| `max_map_bytes` | `20000000` | cap per source map |
| `probe_maps` | `true` | GET `<script>.map` when no comment or header names a map |
| `max_map_probes` | `20` | cap on those probes |

## `js`

| key | severity | meaning |
|---|---|---|
| `inventory` | info | first-party bundle set: `names`, `count`, `framework`, `set`. A bundle added or removed is one changed finding |
| `inline` | info | inline script count bucket; `inline_handlers` = `on*=` attributes present |
| `limit:<scripts\|bytes\|inline\|map-probes\|map-bytes>` | info | a cap was hit; coverage is partial |
| `map:<name>` | medium / low | public source map for that bundle; medium when it embeds original sources. `via` = comment, header, probe, inline |
| `map-paths` | low | source map leaks absolute build-machine paths (first three segments) |
| `deps` | info | npm package names listed in public maps (input for dependency-confusion review) |
| `dev-build` | medium | development build or dev server markers (`react`, `vue`, `vite`, `webpack-dev-server`) |

## `jssecrets`

Key: `secret:<rule>:<sha256 prefix of the value>`. The same secret in ten chunks, or after a redeploy, is one
finding. Evidence: `secret` (first 4 characters, length, sha256 prefix; never the value), `in` (up to three
normalized names), `origin` (`bundle`, `inline`, `map`), and for some rules `name`, `scheme`, `alg`, `claims`
(names only), `role`.

| rule | severity | matches |
|---|---|---|
| `aws-access-key-id` | high | `AKIA`/`ASIA` + 16 |
| `aws-secret-key` | critical | 40-character value assigned to a name containing `aws` and a credential word |
| `github-token`, `gitlab-token`, `npm-token`, `digitalocean-token`, `shopify-token` | critical | provider prefixes |
| `stripe-secret-key` / `stripe-test-secret-key` | critical / medium | `sk_live_`, `rk_live_` / `sk_test_`, `rk_test_` |
| `openai-key`, `anthropic-key`, `sendgrid-key`, `azure-storage-key` | critical | provider prefixes |
| `slack-token`, `square-token`, `mailgun-key` | high | provider prefixes |
| `slack-webhook`, `discord-webhook` | medium | webhook URLs |
| `google-api-key` | low | `AIza…`; browser keys are public by design, check the key's restrictions |
| `private-key` | critical | PEM private key block |
| `jwt` | critical / medium / info | decodable JWT; critical for `role: service_role`, info for `role: anon` |
| `connection-string` | critical | database/broker URL with a password (the password is the hashed value) |
| `basic-auth-url` | high | `http(s)://user:password@host` |
| `bearer-token` | high | literal `"Bearer <token>"` |
| `generic-secret` | medium | high-entropy literal assigned to a name containing secret, password, api key, token and similar |

Not reported: publishable keys (`pk_live_`), documentation examples, template variables, placeholders, UUIDs,
file paths, kebab-case identifiers. Accept a finding with `ignore = ["jssecrets:secret:<rule>:<hash>"]`.

## `jsleaks`

| key | severity | meaning |
|---|---|---|
| `endpoints` | info | API paths in client code (ids normalized to `{id}`): `interesting` (admin, internal, debug, graphql…), `sample`, `count`, `set` |
| `hosts` | info | hosts in absolute URLs, minus documentation hosts |
| `internal-host:<host>` | medium / low | `.internal`, `.corp`, `.local`… suffix (medium) or single-label host (low) |
| `private-ip:<ip>` | low / medium | RFC 1918, CGNAT or link-local address; medium for the cloud metadata address |
| `localhost-ref` | low | localhost URLs shipped to production; `ports` |
| `staging-host:<host>` | low | same-site host with a staging/dev/qa/uat-style label |
| `buckets` | info | cloud storage buckets referenced (S3, GCS, Azure, Firebase, Spaces, R2) |
| `env` | info / medium | names (never values) of `NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `NUXT_PUBLIC_*`, `GATSBY_*` and keys of `window.__ENV__`-style objects; medium when a name looks secret |
| `cred-comment:<hash>` | low | comment saying a credential is hardcoded or temporary; quoted literals masked; readable sources only |
| `graphql:<path>` | info / medium | GraphQL endpoint; medium when it answers introspection |

Option (`[scanner.jsleaks]`): `graphql_introspection` (default `true`) sends one GET
`?query={__schema{queryType{name}}}` to at most two endpoints. No POST is sent. A failed probe is a scanner error.

## `jslint`

Runs on original sources from public maps, unminified first-party scripts and inline scripts. Minified bundles
and library code are skipped. One finding per rule: `count` bucket, `files` (up to three), `tainted_input`
(URL, referrer, cookie or message data in the same statement). No code snippets are stored.

| key | severity | meaning |
|---|---|---|
| `lint:eval` | low, medium if tainted | `eval`, `new Function`, string `setTimeout`/`setInterval` |
| `lint:html-sink` | low, medium if tainted | `innerHTML`/`outerHTML` with a non-literal value, `insertAdjacentHTML`, `document.write` |
| `lint:framework-html-sink` | info, medium if tainted | `dangerouslySetInnerHTML`, `v-html`, `bypassSecurityTrust*` |
| `lint:postmessage-no-origin` | medium | `message` handler that never reads `.origin` |
| `lint:postmessage-wildcard` | low | `postMessage(…, "*")` |
| `lint:open-redirect` | medium | navigation target read from the query string or hash |
| `lint:token-in-storage` | low | token-like key written to `localStorage`/`sessionStorage` |
| `lint:insecure-random` | low | `Math.random()` used for a token, nonce or similar |

These are pattern matches, not data-flow analysis: treat them as review pointers.

## `jslibs`

Versions come from licence banners in fetched bundles and from CDN script URLs (`/name/1.2.3/`, `name@1.2.3`,
`name-1.2.3.min.js`). The vulnerability table is compiled in (snapshot of 2026-12, no network at scan time) and
covers jquery, jquery-ui, lodash, underscore, angularjs, bootstrap, moment, handlebars, dompurify, axios,
knockout and pdfjs. Libraries bundled without a banner are not detected, so no finding is weak evidence.

| key | severity | meaning |
|---|---|---|
| `libraries` | info | `name@version` list |
| `vuln:<library>` | medium / high | lowest detected version is in a vulnerable range: `version`, `advisories`, `fixed_in` |

## `thirdparty`

| key | severity | meaning |
|---|---|---|
| `origins` | info | third-party hosts by kind (`script`, `style`, `frame`), `count`, `set` |
| `csp-origins` | info | hosts allowed by the CSP: `script` (effective script sources), `all` (bucket), `set` |
| `csp-broad` | low | script sources anyone can publish to: `*`, `https:`, `data:`, shared-hosting wildcards, open CDNs |
| `no-sri:<host>` | low / medium | scripts from that host without `integrity`; medium for open CDNs (jsDelivr, unpkg, cdnjs…) |
| `sri-no-crossorigin:<host>` | info | `integrity` without `crossorigin` on a cross-origin script |
| `unpinned-cdn:<host>` | low | jsDelivr/unpkg package without an exact version |
| `mixed-content:<host>` | medium | `http://` script on an https page |
| `script-from-ip:<ip>` | low | script loaded from a bare IP |
| `compromised-cdn:<host>` | high | host from the 2024 polyfill.io incident (polyfill.io, bootcss.com, bootcdn.net, staticfile.org/.net) |
| `dangling-host:<host>` | high | host the page loads from, or allows in its CSP, does not resolve. `via` says where it is trusted |

`dangling-host` needs two definitive "no such name" answers from the system resolver; timeouts are skipped.

Options (`[scanner.thirdparty]`): `sri_exempt` (extra domains to leave out of `no-sri`; analytics, payment and
captcha loaders are exempt by default), `check_dns` (default `true`).
