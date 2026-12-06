"""Run every scanner against every target, in parallel, isolating failures."""
from __future__ import annotations

import shutil
from concurrent.futures import ThreadPoolExecutor

from .config import Config
from .finding import Finding
from .scanners import Context, load_all


def run(cfg: Config, only: set[str] | None = None, target_filter: set[str] | None = None):
    """Returns (findings by id, skipped (scanner, target) pairs, error strings)."""
    mods = load_all()
    ctx = Context(cfg)
    errors: list[str] = []
    skipped: set[tuple[str, str]] = set()
    jobs = []
    for t in cfg.targets:
        wanted = set(t.scanners) if t.scanners is not None else set(mods) - cfg.disabled
        filtered = (target_filter and t.name not in target_filter and t.url not in target_filter)
        for name, m in mods.items():
            if name not in wanted:
                continue  # disabled in config: its old findings resolve
            if filtered or (only and name not in only):
                skipped.add((name, t.name))
                continue
            missing = [b for b in getattr(m, "REQUIRES", []) if not shutil.which(b)]
            if missing:
                skipped.add((name, t.name))
                msg = f"{name}: skipped, missing {', '.join(missing)} (run ./install.sh)"
                if msg not in errors:
                    errors.append(msg)
                continue
            jobs.append((name, m, t))

    def one(job):
        name, m, t = job
        try:
            out = []
            for f in m.scan(t, ctx):
                f.scanner, f.target = name, t.name
                out.append(f)
            return job, out, None
        except Exception as e:  # one broken scanner must not lose the run
            return job, [], f"{name} on {t.name}: {type(e).__name__}: {e}"

    findings: dict[str, Finding] = {}
    with ThreadPoolExecutor(max_workers=max(1, cfg.concurrency)) as pool:
        for (name, _, t), out, err in pool.map(one, jobs):
            if err:
                errors.append(err)
                skipped.add((name, t.name))
            for f in out:
                findings[f.id] = f
    return findings, skipped, sorted(errors)
