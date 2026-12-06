"""Diff two finding sets and render the compact report an agent reads."""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from .finding import SEVERITIES, Finding


@dataclass
class Diff:
    new: list[Finding] = field(default_factory=list)
    resolved: list[Finding] = field(default_factory=list)
    changed: list[tuple[Finding, Finding]] = field(default_factory=list)  # (old, new)
    unchanged: int = 0

    @property
    def empty(self) -> bool:
        return not (self.new or self.resolved or self.changed)


def _rank(f: Finding):
    return (-SEVERITIES.index(f.severity), f.target, f.scanner, f.key)


def compute(old: dict[str, Finding], new: dict[str, Finding], skipped: set[tuple[str, str]] = frozenset()) -> Diff:
    """`skipped` = (scanner, target) pairs that did not run; their old findings are carried, not resolved."""
    d = Diff()
    for fid, f in new.items():
        if fid not in old:
            d.new.append(f)
        elif old[fid].digest != f.digest:
            d.changed.append((old[fid], f))
        else:
            d.unchanged += 1
    for fid, f in old.items():
        if fid not in new and (f.scanner, f.target) not in skipped:
            d.resolved.append(f)
    d.new.sort(key=_rank)
    d.resolved.sort(key=_rank)
    d.changed.sort(key=lambda p: _rank(p[1]))
    return d


def _ev(e: dict, limit: int = 300) -> str:
    s = json.dumps(e, sort_keys=True, separators=(",", ":"), default=str)
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _changed_fields(a: Finding, b: Finding) -> dict:
    out = {}
    if a.severity != b.severity:
        out["severity"] = [a.severity, b.severity]
    if a.title != b.title:
        out["title"] = [a.title, b.title]
    for k in sorted(set(a.evidence) | set(b.evidence)):
        if a.evidence.get(k) != b.evidence.get(k):
            out[k] = [a.evidence.get(k), b.evidence.get(k)]
    return out


def render_md(d: Diff, errors: list[str], first_run: bool) -> str:
    if d.empty and not errors:
        return f"q: no changes ({d.unchanged} findings unchanged)\n"
    head = "baseline (first run)" if first_run else "diff vs previous run"
    lines = [f"# q {head}",
             f"+{len(d.new)} new, ~{len(d.changed)} changed, -{len(d.resolved)} resolved, ={d.unchanged} unchanged", ""]
    if d.new:
        lines.append("## New")
        lines += [f"- [{f.severity}] {f.target} {f.scanner}: {f.title} `{f.id}` {_ev(f.evidence)}" for f in d.new]
        lines.append("")
    if d.changed:
        lines.append("## Changed")
        lines += [f"- [{b.severity}] {b.target} {b.scanner}: {b.title} `{b.id}` {_ev(_changed_fields(a, b))}"
                  for a, b in d.changed]
        lines.append("")
    if d.resolved:
        lines.append("## Resolved")
        lines += [f"- [{f.severity}] {f.target} {f.scanner}: {f.title} `{f.id}`" for f in d.resolved]
        lines.append("")
    if errors:
        lines.append("## Scanner errors")
        lines += [f"- {e}" for e in errors]
        lines.append("")
    return "\n".join(lines)


def to_json(d: Diff, errors: list[str]) -> dict:
    return {
        "new": [f.to_dict() for f in d.new],
        "changed": [{"id": b.id, "before": a.to_dict(), "after": b.to_dict()} for a, b in d.changed],
        "resolved": [f.to_dict() for f in d.resolved],
        "unchanged": d.unchanged,
        "errors": errors,
    }
