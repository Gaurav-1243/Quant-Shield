"""Deterministic detection rules.

Rules are intentionally simple, explainable predicates over a normalised event
plus counters derived from stored telemetry. No rule relies on fabricated data
or on unreviewed model output.
"""

from __future__ import annotations

from collections.abc import Callable

from .models import Detection, EventView, ThreatContext

RuleFn = Callable[[EventView, ThreatContext], Detection | None]

FAILURE_BURST_THRESHOLD = 5
DISTRIBUTED_FAILURE_THRESHOLD = 4
DENIAL_BURST_THRESHOLD = 8


def _auth_failure_burst(event: EventView, ctx: ThreatContext) -> Detection | None:
    if event.event_type != "auth.login.failure" or ctx.failures_by_ip < FAILURE_BURST_THRESHOLD:
        return None
    return Detection(
        rule="AUTH-001",
        title="Repeated authentication failures from one source",
        severity="high",
        explanation=(
            f"{ctx.failures_by_ip} failed logins from {event.ip_address or 'unknown source'} "
            f"within the detection window (threshold {FAILURE_BURST_THRESHOLD})."
        ),
        risk_points=35.0,
        tags=("credential-attack", "bfa"),
    )


def _distributed_failure(event: EventView, ctx: ThreatContext) -> Detection | None:
    if event.event_type != "auth.login.failure" or ctx.distinct_users_by_ip < DISTRIBUTED_FAILURE_THRESHOLD:
        return None
    return Detection(
        rule="AUTH-002",
        title="Password spraying across multiple accounts",
        severity="high",
        explanation=(
            f"{ctx.distinct_users_by_ip} distinct accounts failed authentication from "
            f"{event.ip_address or 'unknown source'}."
        ),
        risk_points=40.0,
        tags=("credential-attack", "spraying"),
    )


def _account_locked(event: EventView, _ctx: ThreatContext) -> Detection | None:
    if event.event_type != "auth.account.locked":
        return None
    return Detection(
        rule="AUTH-003",
        title="Account locked after repeated failures",
        severity="medium",
        explanation=f"Account {event.subject or event.user_id} was locked by the login protection policy.",
        risk_points=20.0,
        tags=("identity", "lockout"),
    )


def _off_hours_login(event: EventView, _ctx: ThreatContext) -> Detection | None:
    if event.event_type != "auth.login.success":
        return None
    hour = event.occurred_at.astimezone(tz=None).hour
    if 6 <= hour < 22:
        return None
    return Detection(
        rule="AUTH-004",
        title="Successful authentication outside business hours",
        severity="low",
        explanation=f"Successful login at {hour:02d}:00 local time; review if unexpected.",
        risk_points=8.0,
        tags=("identity", "off-hours"),
    )


def _unregistered_device(event: EventView, ctx: ThreatContext) -> Detection | None:
    if event.event_type not in ("access.denied", "access.step_up"):
        return None
    if ctx.device_registered:
        return None
    return Detection(
        rule="DEV-001",
        title="Access attempt from an unregistered device",
        severity="medium",
        explanation="The request originated from a device identity that is not enrolled in RootTrust.",
        risk_points=25.0,
        tags=("device-trust", "zero-trust"),
    )


def _revoked_device(event: EventView, ctx: ThreatContext) -> Detection | None:
    if ctx.device_status != "revoked":
        return None
    if event.event_type not in ("access.denied", "access.step_up", "gateway.request"):
        return None
    return Detection(
        rule="DEV-002",
        title="Revoked device credential used",
        severity="critical",
        explanation="A device whose credential was revoked attempted to reach a protected resource.",
        risk_points=55.0,
        tags=("device-trust", "containment"),
    )


def _denial_burst(event: EventView, ctx: ThreatContext) -> Detection | None:
    if event.event_type != "access.denied" or ctx.denials_by_session < DENIAL_BURST_THRESHOLD:
        return None
    return Detection(
        rule="ACC-001",
        title="Repeated authorization denials for one session",
        severity="medium",
        explanation=(
            f"{ctx.denials_by_session} denied decisions for this session in the detection window; "
            "possible enumeration or privilege probing."
        ),
        risk_points=25.0,
        tags=("access", "probing"),
    )


def _integrity_failure(event: EventView, _ctx: ThreatContext) -> Detection | None:
    if event.event_type != "data.integrity.failure":
        return None
    return Detection(
        rule="DAT-001",
        title="Protected file integrity failure",
        severity="high",
        explanation=(
            "A protected artifact no longer matches its signed manifest: "
            f"{event.metadata.get('reason', 'hash mismatch')}."
        ),
        risk_points=45.0,
        tags=("integrity", "tamper"),
    )


def _malware(event: EventView, _ctx: ThreatContext) -> Detection | None:
    if event.event_type != "threat.malware.detected":
        return None
    engine = event.metadata.get("engine", "scanner")
    return Detection(
        rule="MAL-001",
        title="Malware signature detected",
        severity="critical",
        explanation=f"{engine} matched a known signature in {event.metadata.get('path', event.subject)}.",
        risk_points=60.0,
        tags=("malware", "endpoint"),
    )


def _privilege_change(event: EventView, ctx: ThreatContext) -> Detection | None:
    if event.event_type != "policy.changed":
        return None
    if ctx.actor_role in ("admin", "security-admin"):
        return None
    return Detection(
        rule="ACC-002",
        title="Policy changed by a non-administrative identity",
        severity="high",
        explanation=f"Policy modification attempted by role {ctx.actor_role or 'unknown'}.",
        risk_points=40.0,
        tags=("policy", "privilege"),
    )


def _agent_tamper(event: EventView, _ctx: ThreatContext) -> Detection | None:
    if event.event_type not in ("agent.fim.change", "agent.process.event"):
        return None
    suspicious = bool(event.metadata.get("suspicious")) or event.event_type == "agent.fim.change"
    if not suspicious:
        return None
    return Detection(
        rule="AGT-001",
        title="Host integrity or process anomaly reported by the server agent",
        severity="medium" if event.event_type == "agent.fim.change" else "high",
        explanation=event.message or "Server agent reported a suspicious host change.",
        risk_points=20.0 if event.event_type == "agent.fim.change" else 30.0,
        tags=("endpoint", "fim"),
    )


def _identity_enumeration(event: EventView, ctx: ThreatContext) -> Detection | None:
    if event.event_type != "access.denied" or not event.metadata.get("unknown_resource"):
        return None
    return Detection(
        rule="ACC-003",
        title="Access to an unknown protected resource",
        severity="low",
        explanation="Requests for non-existent resources can indicate resource enumeration.",
        risk_points=10.0,
        tags=("access", "enumeration"),
    )


RULES: tuple[tuple[str, RuleFn], ...] = (
    ("AUTH-001", _auth_failure_burst),
    ("AUTH-002", _distributed_failure),
    ("AUTH-003", _account_locked),
    ("AUTH-004", _off_hours_login),
    ("DEV-001", _unregistered_device),
    ("DEV-002", _revoked_device),
    ("ACC-001", _denial_burst),
    ("ACC-002", _privilege_change),
    ("ACC-003", _identity_enumeration),
    ("DAT-001", _integrity_failure),
    ("MAL-001", _malware),
    ("AGT-001", _agent_tamper),
)


def evaluate(event: EventView, ctx: ThreatContext) -> list[Detection]:
    detections: list[Detection] = []
    for _rule_id, fn in RULES:
        try:
            detection = fn(event, ctx)
        except Exception:  # pragma: no cover - a broken rule must not drop telemetry
            continue
        if detection is not None:
            detections.append(detection)
    return detections


def describe_rules() -> list[dict[str, str]]:
    return [{"id": rid, "function": fn.__name__, "doc": (fn.__doc__ or "").strip()} for rid, fn in RULES]
