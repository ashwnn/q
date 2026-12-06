"""Finding: the single normalized record every scanner emits."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass
class Finding:
    scanner: str
    target: str
    key: str  # stable identity within scanner+target; never put volatile data here
    title: str
    severity: str = "info"
    evidence: dict = field(default_factory=dict)  # stable facts only (no timestamps, nonces)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"bad severity {self.severity!r}")

    @property
    def id(self) -> str:
        raw = f"{self.scanner}\x00{self.target}\x00{self.key}"
        return hashlib.sha256(raw.encode()).hexdigest()[:12]

    @property
    def digest(self) -> str:
        raw = json.dumps([self.severity, self.title, self.evidence], sort_keys=True, default=str)
        return hashlib.sha256(raw.encode()).hexdigest()[:12]

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "scanner": self.scanner,
            "target": self.target,
            "key": self.key,
            "severity": self.severity,
            "title": self.title,
            "evidence": self.evidence,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        return cls(d["scanner"], d["target"], d["key"], d["title"], d.get("severity", "info"), d.get("evidence", {}))
