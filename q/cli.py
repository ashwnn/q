"""q: one command scans, agents read only the diff."""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from pathlib import Path

from . import diff as qdiff
from . import store
from .config import load
from .finding import SEVERITIES
from .runner import run
from .scanners import load_all

EXIT_CHANGES = 10


def _cfg(args):
    p = Path(args.config)
    if not p.exists():
        raise SystemExit(f"{p} not found. Copy q.example.toml to q.toml and set your targets.")
    return load(p)


def cmd_scan(args) -> int:
    cfg = _cfg(args)
    latest = cfg.state_dir / "latest.jsonl"
    first = not latest.exists()
    old = store.read(latest)
    only = set(args.only.split(",")) if args.only else None
    targets = set(args.target) if args.target else None
    new, skipped, errors = run(cfg, only, targets)
    for fid, f in old.items():  # carry findings of scanners that did not run
        if (f.scanner, f.target) in skipped and fid not in new:
            new[fid] = f
    d = qdiff.compute(old, new, skipped)
    floor = SEVERITIES.index(args.min_severity or cfg.min_severity)
    keep = lambda f: (SEVERITIES.index(f.severity) >= floor and f.id not in cfg.ignore
                      and f"{f.scanner}:{f.key}" not in cfg.ignore)
    shown = qdiff.Diff([f for f in d.new if keep(f)], [f for f in d.resolved if keep(f)],
                       [p for p in d.changed if keep(p[1]) or keep(p[0])], d.unchanged)
    md = qdiff.render_md(shown, errors, first)
    if not args.no_save:
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        store.write(latest, new)
        store.write(cfg.state_dir / "runs" / f"{stamp}.jsonl", new)
        dd = cfg.state_dir / "diffs"
        dd.mkdir(parents=True, exist_ok=True)
        (dd / f"{stamp}.md").write_text(md)
        (dd / f"{stamp}.json").write_text(json.dumps(qdiff.to_json(d, errors), indent=1, sort_keys=True))
        (cfg.state_dir / "last-diff.md").write_text(md)
        _prune(cfg.state_dir, args.keep)
    print(json.dumps(qdiff.to_json(shown, errors), sort_keys=True) if args.json else md, end="" if not args.json else "\n")
    return 0 if shown.empty else EXIT_CHANGES


def _prune(state: Path, keep: int) -> None:
    for sub, per in (("runs", 1), ("diffs", 2)):
        files = sorted((state / sub).glob("*"))
        for f in files[: max(0, len(files) - keep * per)]:
            f.unlink()


def cmd_diff(args) -> int:
    p = _cfg(args).state_dir / "last-diff.md"
    print(p.read_text() if p.exists() else "q: no runs yet\n", end="")
    return 0


def cmd_show(args) -> int:
    cfg = _cfg(args)
    cur = store.read(cfg.state_dir / "latest.jsonl")
    hits = [f for f in cur.values() if f.id.startswith(args.id)] if args.id else list(cur.values())
    if args.id and not hits:
        print(f"q: no finding {args.id}", file=sys.stderr)
        return 1
    for f in sorted(hits, key=lambda f: (f.target, f.scanner, f.key)):
        print(json.dumps(f.to_dict(), indent=1 if args.id else None, sort_keys=True))
    return 0


def cmd_list(args) -> int:
    for name, m in load_all().items():
        req = getattr(m, "REQUIRES", [])
        missing = [b for b in req if not shutil.which(b)]
        state = f"MISSING {','.join(missing)}" if missing else "ok"
        print(f"{name:14} {state:22} {getattr(m, 'DESCRIPTION', '')}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="q", description=__doc__)
    ap.add_argument("-c", "--config", default="q.toml")
    sub = ap.add_subparsers(dest="cmd")
    s = sub.add_parser("scan", help="run all scanners, save state, print the diff (exit 10 if anything changed)")
    s.add_argument("--only", help="comma-separated scanner names")
    s.add_argument("--target", action="append", help="target name or url (repeatable)")
    s.add_argument("--min-severity", choices=SEVERITIES)
    s.add_argument("--json", action="store_true")
    s.add_argument("--no-save", action="store_true", help="do not update the baseline")
    s.add_argument("--keep", type=int, default=30, help="runs to retain")
    s.set_defaults(fn=cmd_scan)
    sub.add_parser("diff", help="reprint the last diff").set_defaults(fn=cmd_diff)
    sh = sub.add_parser("show", help="full detail for a finding id (or all current findings)")
    sh.add_argument("id", nargs="?")
    sh.set_defaults(fn=cmd_show)
    sub.add_parser("list", help="list scanners and whether their tools are installed").set_defaults(fn=cmd_list)
    args = ap.parse_args(argv)
    if not args.cmd:
        args = ap.parse_args(["scan", *(argv or sys.argv[1:])])
    return args.fn(args)
