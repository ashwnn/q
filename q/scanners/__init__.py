"""Scanner registry.

A scanner is a module in this package exposing:

    NAME: str                 # short id, used in config and finding.scanner
    DESCRIPTION: str          # one line
    REQUIRES: list[str] = []  # external binaries; scanner is skipped (reported once) if missing
    def scan(target: Target, ctx: Context) -> Iterable[Finding]

Rules: findings must be deterministic for an unchanged target. Keep timestamps,
request ids, nonces and ordering noise out of `key` and `evidence`.
"""
from __future__ import annotations

import importlib
import pkgutil
from dataclasses import dataclass, field
from types import ModuleType

from ..config import Config, Target
from ..http import Response, fetch


@dataclass
class Context:
    config: Config
    cache: dict = field(default_factory=dict)  # shared across scanners within one run

    def fetch(self, url: str, **kw) -> Response:
        kw.setdefault("ua", self.config.user_agent)
        kw.setdefault("timeout", self.config.timeout)
        cacheable = not kw.keys() - {"ua", "timeout"}
        if cacheable and url in self.cache:
            return self.cache[url]
        r = fetch(url, **kw)
        if cacheable:
            self.cache[url] = r
        return r

    def opt(self, scanner: str, target: Target, name: str, default=None):
        return self.config.opt(scanner, target, name, default)


def load_all() -> dict[str, ModuleType]:
    mods = {}
    for info in pkgutil.iter_modules(__path__):
        if info.name.startswith("_"):
            continue
        m = importlib.import_module(f"{__name__}.{info.name}")
        if hasattr(m, "NAME") and hasattr(m, "scan"):
            mods[m.NAME] = m
    return dict(sorted(mods.items()))
