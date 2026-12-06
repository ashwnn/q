# Writing a scanner

A scanner is one file in `src/scanners/` plus one line in `src/scanners/mod.rs` (`mod x;` and an entry in `all()`).
`src/scanners/headers.rs` is the reference.

```rust
pub struct MyScan;

impl Scanner for MyScan {
    fn name(&self) -> &'static str { "myscan" }               // id in q.toml and on findings
    fn description(&self) -> &'static str { "one line" }
    fn requires(&self) -> &'static [&'static str] { &["nuclei"] } // optional external binaries
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let r = ctx.fetch(&target.url);                       // cached GET shared by all scanners
        Ok(vec![Finding::new("stable-key", Severity::Low, "short title").with("fact", "value")])
    }
}
```

Split network access from analysis: keep the logic in a pure function (`analyze(&Response) -> Vec<Finding>`)
so tests need no network.

## Rules

- Two runs against an unchanged target must produce identical findings. Keep timestamps, request ids, nonces,
  byte sizes, hashed asset filenames and unordered lists out of `key` and `evidence` (sort lists, bucket numbers,
  e.g. certificate expiry as `<30d`, not a day count). A finding that flaps costs tokens every day.
- `key` identifies the finding within scanner + target and must survive a redeploy of the target.
- `evidence` holds the few facts needed for triage, under about 300 characters. Never store a full secret: use
  `finding::redact`. Evidence is read by an LLM, so treat anything copied from the target as untrusted text:
  truncate it and never let it span lines.
- Inventory facts (a subdomain exists, a port is open, a library version) are `info` findings, so a change shows
  up in the diff. Prefer one finding holding a sorted list over hundreds of single-item findings when items
  churn together.
- A source that is down must not look like a fix. Return `Err` for a scanner-wide failure (the runner keeps
  the previous findings); skip the item for a per-item failure.
- Observe only: GET/HEAD/OPTIONS and DNS, bounded request counts, no exploitation, no brute force, no fuzzing.
  Use `ctx.send` so the configured timeout and user agent apply.
- Options: `ctx.opt_bool/opt_int/opt_str/opt_list(name, target, "option", default)`; document them in
  `docs/scanners/`.
- External tools are optional: declare them in `requires()`, find them with `ctx.which("tool")`, and add them
  to `scripts/install-tools.sh`.
- Dependencies: keep the binary small and static-friendly. Pure-Rust crates only (rustls, no OpenSSL), and
  add one only when the standard library plus what is in `Cargo.toml` cannot reasonably do it.

## Check

```sh
cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test
./run && ./run      # the second run must print "q: no changes"
```
