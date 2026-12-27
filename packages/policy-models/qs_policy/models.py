"""Zero Trust policy data model (AccessGuard).

The evaluator is pure and deterministic: the same inputs always produce the same
decision plus an explanation. Policy documents are versioned in the control
plane; this module only evaluates a snapshot.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from fnmatch import fnmatch
from typing import Any


class Decision(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    STEP_UP = "STEP_UP"
    RESTRICT = "RESTRICT"
    QUARANTINE = "QUARANTINE"


class DeviceStatus(StrEnum):
    PENDING = "pending"
    REGISTERED = "registered"
    TRUSTED = "trusted"
    QUARANTINED = "quarantined"
    REVOKED = "revoked"


class UserStatus(StrEnum):
    ACTIVE = "active"
    DISABLED = "disabled"
    LOCKED = "locked"


@dataclass(frozen=True)
class Subject:
    user_id: str
    email: str
    role: str
    status: str = UserStatus.ACTIVE
    mfa_verified: bool = False
    groups: tuple[str, ...] = ()
    session_valid: bool = True


@dataclass(frozen=True)
class DeviceContext:
    device_id: str | None
    status: str = DeviceStatus.PENDING
    trust_level: int = 0  # 0 unknown .. 100 hardware-attested
    attested: bool = False
    key_valid: bool = False
    revoked: bool = False


@dataclass(frozen=True)
class Context:
    risk_score: float = 0.0  # 0..100, produced by ThreatGuard signals
    ip_address: str | None = None
    gateway_id: str | None = None
    requires_mfa: bool = False


@dataclass(frozen=True)
class PolicyCondition:
    """Condition block. Every present key must be satisfied for the rule to apply."""

    min_device_trust: int | None = None
    device_statuses: tuple[str, ...] = ()
    require_attested_device: bool = False
    require_mfa: bool = False
    max_risk_score: float | None = None
    allowed_ip_cidrs: tuple[str, ...] = ()
    classifications: tuple[str, ...] = ()


@dataclass(frozen=True)
class PolicyRule:
    id: str
    name: str
    priority: int
    decision: str
    resources: tuple[str, ...] = ("*",)
    actions: tuple[str, ...] = ("*",)
    roles: tuple[str, ...] = ()
    users: tuple[str, ...] = ()
    conditions: PolicyCondition = field(default_factory=PolicyCondition)
    obligations: dict[str, Any] = field(default_factory=dict)
    enabled: bool = True

    def matches(self, req: "AccessRequest") -> bool:
        if not self.enabled:
            return False
        if self.roles and req.subject.role not in self.roles:
            return False
        if self.users and req.subject.user_id not in self.users and req.subject.email not in self.users:
            return False
        if not any(fnmatch(req.resource, pattern) for pattern in self.resources):
            return False
        return any(fnmatch(req.action, pattern) for pattern in self.actions)

    def condition_failures(self, req: "AccessRequest", *, ignore_risk: bool = False) -> list[str]:
        c, failures = self.conditions, []
        dev = req.device
        if c.device_statuses and dev.status not in c.device_statuses:
            failures.append(f"device status '{dev.status}' not in {list(c.device_statuses)}")
        if c.min_device_trust is not None and dev.trust_level < c.min_device_trust:
            failures.append(f"device trust {dev.trust_level} below required {c.min_device_trust}")
        if c.require_attested_device and not dev.attested:
            failures.append("device attestation evidence missing")
        if c.require_mfa and not (req.subject.mfa_verified or req.context.requires_mfa):
            failures.append("multi-factor authentication not verified for this session")
        if not ignore_risk and c.max_risk_score is not None and req.context.risk_score > c.max_risk_score:
            failures.append(
                f"risk score {req.context.risk_score:.1f} exceeds policy maximum {c.max_risk_score}"
            )
        if c.classifications and req.classification not in c.classifications:
            failures.append(f"resource classification '{req.classification}' not in {list(c.classifications)}")
        if c.allowed_ip_cidrs:
            from ipaddress import ip_address, ip_network

            ip = req.context.ip_address
            allowed = False
            if ip:
                try:
                    allowed = any(ip_address(ip) in ip_network(cidr, strict=False) for cidr in c.allowed_ip_cidrs)
                except ValueError:
                    allowed = False
            if not allowed:
                failures.append(f"source address {ip or 'unknown'} outside allowed networks")
        return failures


@dataclass(frozen=True)
class AccessRequest:
    subject: Subject
    device: DeviceContext
    resource: str
    action: str
    classification: str = "internal"
    context: Context = field(default_factory=Context)


@dataclass(frozen=True)
class AccessDecision:
    decision: Decision
    reasons: list[str]
    matched_policy_id: str | None = None
    matched_policy_name: str | None = None
    obligations: dict[str, Any] = field(default_factory=dict)
    risk_score: float = 0.0
    evaluated_policies: int = 0

    @property
    def allowed(self) -> bool:
        return self.decision in (Decision.ALLOW, Decision.RESTRICT)

    def as_dict(self) -> dict[str, Any]:
        return {
            "decision": str(self.decision),
            "allowed": self.allowed,
            "reasons": self.reasons,
            "matched_policy_id": self.matched_policy_id,
            "matched_policy_name": self.matched_policy_name,
            "obligations": self.obligations,
            "risk_score": self.risk_score,
            "evaluated_policies": self.evaluated_policies,
        }
