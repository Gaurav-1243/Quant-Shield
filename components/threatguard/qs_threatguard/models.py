"""ThreatGuard data contracts (pure, dependency-free)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True)
class EventView:
    event_type: str
    severity: str = "info"
    source: str = "unknown"
    message: str = ""
    subject: str | None = None
    user_id: str | None = None
    device_id: str | None = None
    agent_id: str | None = None
    gateway_id: str | None = None
    session_id: str | None = None
    ip_address: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    occurred_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass(frozen=True)
class ThreatContext:
    """Counters computed from stored telemetry, supplied by the control plane."""

    failures_by_ip: int = 0
    failures_by_user: int = 0
    distinct_users_by_ip: int = 0
    denials_by_session: int = 0
    device_status: str | None = None
    device_registered: bool = True
    actor_role: str | None = None


@dataclass(frozen=True)
class Detection:
    rule: str
    title: str
    severity: str
    explanation: str
    risk_points: float
    tags: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "title": self.title,
            "severity": self.severity,
            "explanation": self.explanation,
            "risk_points": self.risk_points,
            "tags": list(self.tags),
        }


@dataclass(frozen=True)
class ScanResult:
    engine: str
    scanned_name: str
    size_bytes: int
    sha256: str
    infected: bool
    matches: tuple[str, ...] = ()
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "engine": self.engine,
            "scanned_name": self.scanned_name,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "infected": self.infected,
            "matches": list(self.matches),
            "detail": self.detail,
        }
