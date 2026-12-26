"""Gateway enforcement logic."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from qs_policy import action_allowed_under_obligations

ALLOW = "ALLOW"
ALLOWED = ALLOW
DENY = "DENY"
STEP_UP = "STEP_UP"
RESTRICT = "RESTRICT"
QUARANTINE = "QUARANTINE"

METHOD_ACTION = {
    "GET": "read",
    "HEAD": "read",
    "OPTIONS": "read",
    "POST": "write",
    "PUT": "write",
    "PATCH": "update",
    "DELETE": "delete",
}


@dataclass
class RateLimitState:
    hits: dict[str, list[float]] = field(default_factory=dict)

    def allow(self, key: str, limit: int, window: float = 60.0) -> bool:
        now = time.monotonic()
        bucket = [t for t in self.hits.get(key, []) if now - t < window]
        if len(bucket) >= limit:
            self.hits[key] = bucket
            return False
        bucket.append(now)
        self.hits[key] = bucket
        return True


rate_limits = RateLimitState()


@dataclass
class EnforcementOutcome:
    status_code: int
    decision: str
    allowed: bool
    resource: str
    action: str
    reasons: list[str] = field(default_factory=list)
    obligations: dict[str, Any] = field(default_factory=dict)
    risk_score: float = 0.0
    decision_id: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    message: str = ""


def action_for_method(method: str) -> str:
    return METHOD_ACTION.get(method.upper(), "read")


def outcome_from_decision(payload: dict[str, Any], *, resource: str, action: str) -> EnforcementOutcome:
    decision = payload.get("decision", DENY)
    reasons = payload.get("reasons", [])
    obligations = payload.get("obligations", {}) or {}
    base = {
        "decision": decision,
        "resource": resource,
        "action": action,
        "reasons": reasons,
        "obligations": obligations,
        "risk_score": payload.get("risk_score", 0.0),
        "decision_id": payload.get("decision_id"),
    }
    if decision == ALLOW:
        return EnforcementOutcome(status_code=200, allowed=True, message="allowed", **base)
    if decision == RESTRICT:
        if action_allowed_under_obligations(action, obligations):
            return EnforcementOutcome(
                status_code=200,
                allowed=True,
                message="allowed with restrictions (read-only)",
                headers={"X-QS-Restricted": "true"},
                **base,
            )
        return EnforcementOutcome(
            status_code=403,
            allowed=False,
            message="restricted: action not permitted under obligations",
            headers={"X-QS-Restricted": "true"},
            **base,
        )
    if decision == STEP_UP:
        return EnforcementOutcome(
            status_code=401,
            allowed=False,
            message="step-up authentication required",
            headers={"X-QS-Step-Up": "required", "WWW-Authenticate": 'QS-StepUp realm="quantshield"'},
            **base,
        )
    if decision == QUARANTINE:
        return EnforcementOutcome(
            status_code=403,
            allowed=False,
            message="device or identity quarantined",
            headers={"X-QS-Quarantined": "true"},
            **base,
        )
    return EnforcementOutcome(status_code=403, allowed=False, message="denied by policy", **base)


def fail_closed_outcome(*, resource: str, action: str, error: str) -> EnforcementOutcome:
    return EnforcementOutcome(
        status_code=503,
        decision="DENY",
        allowed=False,
        resource=resource,
        action=action,
        reasons=[f"authorization service unavailable: {error}", "gateway fails closed by configuration"],
        message="authorization unavailable (fail-closed)",
        headers={"X-QS-Fail-Closed": "true"},
    )


def utcnow() -> str:
    return datetime.now(UTC).isoformat()
