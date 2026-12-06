"""Load q.toml."""
from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse


@dataclass
class Target:
    url: str
    name: str = ""
    scanners: list[str] | None = None  # None = all enabled
    options: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if "://" not in self.url:
            self.url = "https://" + self.url
        self.url = self.url.rstrip("/")
        self.name = self.name or self.host

    @property
    def host(self) -> str:
        return urlparse(self.url).hostname or ""


@dataclass
class Config:
    targets: list[Target]
    state_dir: Path
    disabled: set[str] = field(default_factory=set)
    timeout: float = 15.0
    concurrency: int = 8
    user_agent: str = "q-monitor/1 (+authorized security monitoring)"
    min_severity: str = "info"
    scanner_options: dict = field(default_factory=dict)
    ignore: set[str] = field(default_factory=set)  # finding ids or 'scanner:key' accepted as known

    def opt(self, scanner: str, target: Target, name: str, default=None):
        t = target.options.get(scanner, {})
        if name in t:
            return t[name]
        return self.scanner_options.get(scanner, {}).get(name, default)


def load(path: Path) -> Config:
    data = tomllib.loads(path.read_text())
    s = data.get("settings", {})
    targets = [
        Target(t["url"], t.get("name", ""), t.get("scanners"), t.get("options", {}))
        for t in data.get("targets", [])
    ]
    if not targets:
        raise SystemExit(f"{path}: no [[targets]] defined")
    state = Path(os.environ.get("Q_STATE_DIR") or s.get("state_dir", "state"))
    if not state.is_absolute():
        state = path.parent / state
    return Config(
        targets=targets,
        state_dir=state,
        disabled=set(s.get("disabled", [])),
        timeout=float(s.get("timeout", 15)),
        concurrency=int(s.get("concurrency", 8)),
        user_agent=s.get("user_agent", Config.user_agent),
        min_severity=s.get("min_severity", "info"),
        scanner_options=data.get("scanner", {}),
        ignore=set(s.get("ignore", [])),
    )
