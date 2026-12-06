# q

Clone-and-run web attack-surface monitoring for always-on agents. One command scans your URLs; the agent
reads only what changed since the last run.

```sh
git clone https://github.com/ashwnn/q && cd q
cp q.example.toml q.toml      # set your targets
./run                         # first run: baseline. Later runs: diff only.
```

```
$ ./run
q: no changes (41 findings unchanged)
```

Only scan targets you own or are authorized to test.

- Agents: read [AGENTS.md](AGENTS.md).
- Adding a scanner: read [CONTRIBUTING.md](CONTRIBUTING.md). Scanner reference lives in `docs/scanners/`.

## How it works

1. Every scanner in `q/scanners/` runs against every target in parallel and emits normalized findings
   (`scanner`, `target`, `key`, `severity`, `title`, `evidence`).
2. Findings are stored in `state/latest.jsonl`. Volatile data (timestamps, hashes of rotating assets) is kept
   out, so an unchanged target produces a byte-identical file.
3. The new set is diffed against the previous one: new, changed (with before/after of the fields that moved),
   resolved. That diff is the only thing printed. Exit code is 10 when it is non-empty, 0 otherwise.
4. A scanner that fails or whose tool is missing carries its previous findings forward instead of resolving them.

Requires Python 3.11+ and nothing else. `./install.sh` adds optional external tools such as nuclei.
