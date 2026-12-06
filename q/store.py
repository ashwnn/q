"""State on disk: state/latest.jsonl (baseline) + state/runs/<stamp>.jsonl + state/diffs/."""
from __future__ import annotations

import json
from pathlib import Path

from .finding import Finding


def read(path: Path) -> dict[str, Finding]:
    if not path.exists():
        return {}
    out = {}
    for line in path.read_text().splitlines():
        if line.strip():
            f = Finding.from_dict(json.loads(line))
            out[f.id] = f
    return out


def write(path: Path, findings: dict[str, Finding]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = sorted(findings.values(), key=lambda f: (f.target, f.scanner, f.key))
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text("".join(json.dumps(f.to_dict(), sort_keys=True) + "\n" for f in rows))
    tmp.replace(path)
