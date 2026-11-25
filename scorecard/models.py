"""Core data types shared by every check."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any

PASS, WARN, FAIL, INFO, ERROR = "pass", "warn", "fail", "info", "error"

# Category keys and their weight in the overall score (sums to 100).
CATEGORIES: dict[str, tuple[str, int]] = {
    "email": ("Email security", 35),
    "web": ("Website & TLS", 35),
    "dns": ("DNS & domain", 20),
    "exposure": ("Public exposure", 10),
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Finding:
    id: str
    category: str
    title: str
    status: str              # pass | warn | fail | info | error
    severity: str = "low"    # critical | high | medium | low  (impact if not passing)
    weight: int = 1          # contribution inside its category
    detail: str = ""         # what we saw (technical)
    owner_fix: str = ""      # plain-English action for the owner
    tech_fix: str = ""       # specific instruction for IT
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
