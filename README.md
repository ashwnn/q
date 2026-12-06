# q

Web attack-surface monitoring for always-on agents. Clone it, list your URLs, run one command a day.
The agent reads only what changed since the last run, so a quiet day costs one line of tokens.

```sh
git clone https://github.com/ashwnn/q && cd q
cp q.example.toml q.toml      # set your targets
./run                         # first run: baseline. Every later run: the diff only.
```

```
$ ./run
q: no changes (41 findings unchanged)
```

```
$ ./run
# q diff vs previous run
+1 new, ~1 changed, -0 resolved, =40 unchanged

## New
- [high] prod takeover: dangling CNAME to unclaimed resource `3fa1c09be2d1` {"cname":"old-app.herokuapp.com","name":"beta.example.com"}

## Changed
- [low] prod headers: server discloses version `9c1e77aa01b4` {"value":["nginx/1.24.0","nginx/1.26.1"]}
```

Only scan targets you own or are authorized to test.

## Why

An always-on agent (Grok-based bots, OpenClaw, Devin, anything that can run a shell command on a schedule)
is a good security monitor only if each check is cheap. Feeding it full scanner output every day is not.
`q` does the scanning and bookkeeping deterministically and hands the model a small diff to reason about.

- **One binary.** Written in Rust, about 2 MB, no runtime. External tools such as nuclei are optional.
- **One command.** `./run` installs the binary on first use, scans everything, saves state, prints the diff.
- **Diff-first.** Exit code 0 and one line when nothing changed; exit code 10 and a compact diff when something did.
- **Stable findings.** Scanners keep timestamps, rotating asset hashes and other noise out of findings, so an
  unchanged site produces a byte-identical state file.
- **Failure-safe.** A scanner that errors or lacks its tool keeps its previous findings instead of reporting them fixed.

## Using it from an agent

Point the agent at [AGENTS.md](AGENTS.md). The loop is:

1. Run `./run` on a schedule (cron, a GitHub Actions workflow, or the agent's own scheduler).
2. Exit code 0: stop. Exit code 10: triage the printed diff and report.
3. `./run show <id>` for the full record of one finding. Accepted findings go in `ignore` in `q.toml`.

`state/` must persist between runs; it holds the baseline (`latest.jsonl`), recent runs and recent diffs.

## Commands

| Command | Purpose |
|---|---|
| `./run` | Scan all targets, save state, print the diff |
| `./run scan --only dns,headers --target prod` | Limit scanners or targets; the rest keep their findings |
| `./run scan --min-severity low` | Hide info-level changes |
| `./run scan --json` | Diff as JSON |
| `./run scan --no-save` | Dry run against the current baseline |
| `./run diff` | Reprint the last diff |
| `./run show [id]` | One finding in full, or all current findings as JSON lines |
| `./run list` | Scanners and whether their external tools are installed |

## Configuration

`q.toml` (see [q.example.toml](q.example.toml)):

```toml
[settings]
min_severity = "low"
ignore = ["headers:missing:permissions-policy"]   # "scanner:key" or a finding id

[[targets]]
url = "https://example.com"
name = "prod"

[[targets]]
url = "https://staging.example.com"
scanners = ["headers", "dns"]                     # default: all

[scanner.nuclei]                                   # per-scanner options
severity = "medium"
```

## Scanners

32 scanners are built in; `./run list` prints them and whether their external tools are installed.

| Area | Scanners | What they watch | Docs |
|---|---|---|---|
| DNS and email | `dns`, `email`, `subdomains`, `takeover` | Record inventory, CAA, DNSSEC, zone transfer, wildcard DNS; SPF, DMARC, DKIM, MTA-STS; passive subdomain inventory; dangling CNAME, NS and MX | [dns.md](docs/scanners/dns.md) |
| Domain and certificates | `rdap`, `ct`, `lookalike`, `blocklist` | Domain expiry, registrar and lock status; new certificates, issuers and names; registered typosquats; domain blocked by filtering resolvers | [domain.md](docs/scanners/domain.md) |
| JavaScript | `js`, `jssecrets`, `jsleaks`, `jslint`, `jslibs`, `thirdparty` | Bundles and public source maps; secrets (redacted); internal hosts, endpoints and env values; risky sinks in recovered sources; vulnerable library versions; third-party scripts and missing SRI | [js.md](docs/scanners/js.md) |
| HTTP and TLS | `headers`, `exposure`, `wellknown`, `tls`, `fingerprint`, `cors`, `httpconf`, `ports` | Security headers and cookies; exposed `.git`, `.env`, backups, debug and admin paths; robots, sitemap, security.txt; certificate and protocol health; technology versions; CORS; risky methods and host-header reflection; a short port list | [exposure.md](docs/scanners/exposure.md) |
| OSINT and change | `page`, `archive`, `api`, `buckets`, `leaks` | Injected scripts, off-site forms and defacement signs; archived URLs still live; OpenAPI and GraphQL surface; public cloud buckets; public code mentioning the domain | [osint.md](docs/scanners/osint.md) |
| External tools | `nuclei`, `httpx`, `subfinder`, `gitleaks`, `shodan` | Wrappers around tools installed by `./install.sh`; skipped cleanly when a tool is missing | [external.md](docs/scanners/external.md) |

Everything is unauthenticated, bounded and low-noise: no brute forcing, fuzzing or login attempts.
`ports`, `exposure` and `nuclei` send the most requests; turn any scanner off with `disabled` in `q.toml`.

Optional environment variables, all for higher quotas or extra sources:

| Variable | Used by |
|---|---|
| `CERTSPOTTER_API_KEY` | `ct`, `subdomains` (keyless works for one or two domains) |
| `SHODAN_API_KEY` | `shodan` (keyless InternetDB otherwise) |
| `Q_GITHUB_TOKEN` | `leaks` (skipped without it) |
| `URLSCAN_API_KEY` | `archive` (optional urlscan source) |

Scheduling with cron, GitHub Actions or Docker: [docs/scheduling.md](docs/scheduling.md).

## How it works

1. Every scanner runs against every target in parallel and emits normalized findings:
   `scanner`, `target`, `key`, `severity`, `title`, `evidence`. A finding's id is a hash of scanner, target and key.
2. The new set is compared with `state/latest.jsonl`: new ids, ids whose severity, title or evidence changed
   (shown as `field: [before, after]`), and ids that disappeared.
3. The diff is printed and saved to `state/diffs/`; the new set becomes the baseline.

Adding a scanner is one file: see [CONTRIBUTING.md](CONTRIBUTING.md).

## Install details

`./install.sh` puts `q` in `./bin`: built with `cargo` when Rust is present, otherwise the prebuilt binary from
the latest GitHub release (Linux and macOS, x86_64 and arm64). It then installs optional external tools into
`./bin` without sudo. `./run` calls it automatically the first time.
