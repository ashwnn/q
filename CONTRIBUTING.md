# Writing a scanner

Drop a module in `q/scanners/`. It is auto-discovered. See `q/scanners/headers.py` for a reference.

```python
NAME = "myscan"                 # id used in q.toml and in findings
DESCRIPTION = "one line"
REQUIRES = ["nuclei"]           # optional external binaries; scanner is skipped if missing

def scan(target, ctx):          # target: q.config.Target, ctx: q.scanners.Context
    r = ctx.fetch(target.url)   # cached, shared across scanners in a run
    yield Finding(NAME, target.name, key="stable-key", title="short title",
                  severity="low", evidence={"stable": "facts"})
```

Rules

- Python 3.11+ standard library only. External tools are optional and wrapped via `REQUIRES`.
- Findings must be identical on two runs against an unchanged target. No timestamps, request ids,
  nonces, response sizes or unordered lists in `key` or `evidence` (sort lists, bucket numbers).
  A flapping finding costs tokens every day.
- `key` identifies the finding within scanner+target. `evidence` holds the few facts an agent needs to
  triage; keep it under ~300 characters and never store a full secret (store a redacted preview + sha256 prefix).
- Severities: info, low, medium, high, critical. Inventory facts (e.g. "subdomain exists") are `info`, so
  a change still shows up in the diff.
- Stay low-noise and non-intrusive: GET/HEAD/DNS only, no exploitation, no brute force, respect
  `ctx.config.timeout`, and bound request counts. Read options with `ctx.opt(NAME, target, "name", default)`.
- Raise on scanner-level failure (the runner records it and carries old findings); for a per-item failure, skip the item.
- Add a unit test in `tests/` that needs no network (pass a fake `ctx`).

Check: `python3 -m unittest discover -s tests` and `./run` twice against a test target; the second run must print `q: no changes`.
