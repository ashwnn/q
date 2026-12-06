# Running q every day

`./run` exits `0` when nothing changed and `10` when the diff is not empty. Any other code is a failure.
Everything q remembers is in `state/`; keep that directory between runs.

## cron

```cron
# daily scan at 06:17; the report of the last run is always in state/last-diff.md
17 6 * * *  cd /path/to/q && ./run > state/cron.out 2>&1
# weekly: new nuclei templates (new CVE checks). The next diff shows the templates-version change.
23 5 * * 1  cd /path/to/q && scripts/install-tools.sh --templates > state/install.out 2>&1
```

Put `SHODAN_API_KEY=...` in the crontab's environment if you use it.

## GitHub Actions

Copy [`examples/github-actions/q-daily.yml`](../examples/github-actions/q-daily.yml) to
`.github/workflows/` in a private repository that contains your `q.toml`. It restores `state/` from the
Actions cache, runs `./run`, saves `state/` again and writes the diff to the job summary. Caches unused for
seven days are evicted, so a daily schedule keeps the baseline alive.

## Docker

```sh
docker build -t q .
docker run --rm -v "$PWD/q.toml:/q/q.toml:ro" -v q-state:/q/state q
```

The image holds the `q` binary, the pinned tools and the nuclei templates current at build time; rebuild it to
update templates. Pass `-e SHODAN_API_KEY` to use the Shodan host API.
