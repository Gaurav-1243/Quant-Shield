"""AccessGuard service: turns a request into a recorded policy decision."""

from __future__ import annotations

import time
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from qs_policy import AccessRequest, Context, DeviceContext, Decision, Subject, evaluate, policy_from_record
from qs_schemas import EventType, SecurityEventIn

from ..config import get_settings
from ..models import (
    AccessPolicy,
    Alert,
    Device,
    PolicyDecisionRecord,
    ProtectedResource,
    SecurityEvent,
    User,
    UserSession,
)
from ..security import hash_token, utcnow
from . import events as event_service

settings = get_settings()

RISK_WINDOW_MINUTES = 60


def risk_score_for(db: Session, *, user_id: str | None, device_id: str | None) -> float:
    """Derive a 0-100 risk score from recent ThreatGuard alerts."""
    since = utcnow() - timedelta(minutes=RISK_WINDOW_MINUTES)
    stmt = select(Alert).where(Alert.created_at >= since, Alert.status == "open")
    alerts = db.execute(stmt).scalars().all()
    if not alerts:
        return 0.0

    relevant: list[Alert] = []
    for alert in alerts:
        if alert.rule.startswith("ANOM"):
            # Behavioural anomaly scores are advisory signals, never authoritative
            # risk on their own (see THREATGUARD design notes).
            continue
        event = db.get(SecurityEvent, alert.event_id) if alert.event_id else None
        if event is None:
            continue
        if user_id and event.user_id == user_id:
            relevant.append(alert)
        elif device_id and event.device_id == device_id:
            relevant.append(alert)
    if not relevant:
        return 0.0
    top = max(a.risk_score for a in relevant)
    return min(100.0, top + 5.0 * max(0, len(relevant) - 1))


def _resolve_session(db: Session, token: str | None) -> UserSession | None:
    if not token:
        return None
    session = db.execute(
        select(UserSession).where(UserSession.token_hash == hash_token(token))
    ).scalar_one_or_none()
    if session is None or not session.active:
        return None
    return session


def decide(
    db: Session,
    *,
    resource: str,
    action: str = "read",
    session_token: str | None = None,
    user_id: str | None = None,
    device_uid: str | None = None,
    ip_address: str | None = None,
    gateway_id: str | None = None,
    mfa_verified: bool | None = None,
    session_hint: UserSession | None = None,
    assume_session: bool = False,
    emit_event: bool = True,
) -> dict[str, Any]:
    """Evaluate and record an access decision.

    The function is used by the administrative API (``/api/access/decide``) and by
    the gateway. It fails closed: any unexpected error yields DENY.
    """
    started = time.perf_counter()
    session = session_hint or _resolve_session(db, session_token)
    user = db.get(User, session.user_id) if session else (db.get(User, user_id) if user_id else None)

    # Device identity must be bound to the session that is being relied on. A caller
    # may name a device, but it is only trusted when it is the device recorded on the
    # session and owned by the same user; otherwise the request is treated as coming
    # from an unregistered device (which default-deny refuses).
    device: Device | None = None
    binding_errors: list[str] = []
    if device_uid:
        device = db.execute(select(Device).where(Device.device_uid == device_uid)).scalar_one_or_none()
        if session is not None:
            if session.device_id is None:
                binding_errors.append(
                    "device identity was supplied for a session that is not bound to an enrolled device"
                )
                device = None
            elif device is not None and device.id != session.device_id:
                binding_errors.append(
                    "device identity does not match the device bound to this session"
                )
                device = None
        if device is not None and user is not None and device.owner_user_id and device.owner_user_id != user.id:
            binding_errors.append("device is enrolled to a different user")
            device = None
    elif session and session.device_id:
        device = db.get(Device, session.device_id)

    resource_record = db.execute(
        select(ProtectedResource).where(ProtectedResource.identifier == resource)
    ).scalar_one_or_none()
    classification = resource_record.classification if resource_record else "internal"

    device_ctx = DeviceContext(
        device_id=device.id if device else None,
        status=(device.status if device else "unregistered"),
        trust_level=(device.trust_level if device else 0),
        attested=bool(device and device.attestation_type not in ("none", "software")),
        key_valid=bool(device and device.public_key_b64),
        revoked=bool(device and device.status == "revoked"),
    )
    risk = risk_score_for(db, user_id=user.id if user else None, device_id=device.id if device else None)

    subject = Subject(
        user_id=user.id if user else "anonymous",
        email=user.email if user else "anonymous",
        role=user.role if user else "anonymous",
        status=user.status if user else "unknown",
        mfa_verified=bool(
            mfa_verified if mfa_verified is not None else (session.mfa_verified if session else False)
        ),
        groups=tuple(user.groups or []) if user else (),
        session_valid=(session is not None and session.active) or assume_session,
    )
    request = AccessRequest(
        subject=subject,
        device=device_ctx,
        resource=resource,
        action=action,
        classification=classification,
        context=Context(
            risk_score=risk,
            ip_address=ip_address,
            gateway_id=gateway_id,
            requires_mfa=False,
        ),
    )

    policies = [
        policy_from_record(p)
        for p in db.execute(select(AccessPolicy).where(AccessPolicy.enabled.is_(True))).scalars()
    ]

    reasons: list[str] = []
    try:
        decision = evaluate(request, policies)
    except Exception as exc:  # pragma: no cover - fail-closed path
        decision = None
        reasons = [f"policy engine failure: {exc}", "request denied because security checks could not complete"]

    latency_ms = (time.perf_counter() - started) * 1000
    if decision is None:
        from qs_policy import AccessDecision

        decision = AccessDecision(Decision.DENY, reasons, risk_score=risk)

    if binding_errors:
        from qs_policy import AccessDecision

        decision = AccessDecision(
            Decision.DENY,
            [*binding_errors, *(decision.reasons or [])],
            risk_score=risk,
        )

    record = PolicyDecisionRecord(
        user_id=user.id if user else None,
        device_id=device.id if device else None,
        session_id=session.id if session else None,
        resource=resource,
        action=action,
        classification=classification,
        decision=str(decision.decision),
        reasons=decision.reasons,
        obligations=decision.obligations,
        risk_score=decision.risk_score,
        matched_policy_id=decision.matched_policy_id,
        latency_ms=round(latency_ms, 3),
        gateway_id=gateway_id,
        ip_address=ip_address,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    if emit_event:
        event_type = {
            Decision.ALLOW: EventType.ACCESS_ALLOWED,
            Decision.DENY: EventType.ACCESS_DENIED,
            Decision.STEP_UP: EventType.ACCESS_STEP_UP,
            Decision.RESTRICT: EventType.ACCESS_RESTRICTED,
            Decision.QUARANTINE: EventType.ACCESS_DENIED,
        }[decision.decision]
        severity = {
            Decision.ALLOW: "info",
            Decision.DENY: "medium",
            Decision.STEP_UP: "low",
            Decision.RESTRICT: "medium",
            Decision.QUARANTINE: "high",
        }[decision.decision]
        event_service.ingest(
            db,
            SecurityEventIn(
                event_type=event_type,
                severity=severity,
                source="gateway" if gateway_id else "control-api",
                message=f"{decision.decision} {action} on {resource}"
                + (f" for {user.email}" if user else " for unknown identity"),
                subject=user.email if user else None,
                user_id=user.id if user else None,
                device_id=device.id if device else None,
                gateway_id=gateway_id,
                session_id=session.id if session else None,
                ip_address=ip_address,
                metadata={
                    "resource": resource,
                    "action": action,
                    "decision": str(decision.decision),
                    "matched_policy": decision.matched_policy_id,
                    "risk_score": decision.risk_score,
                    "device_status": device_ctx.status,
                    "device_registered": device is not None,
                    "unknown_resource": resource_record is None,
                    "decision_id": record.id,
                },
            ),
        )

    return {
        "decision": str(decision.decision),
        "allowed": decision.allowed,
        "reasons": decision.reasons,
        "matched_policy_id": decision.matched_policy_id,
        "matched_policy_name": decision.matched_policy_name,
        "obligations": decision.obligations,
        "risk_score": decision.risk_score,
        "decision_id": record.id,
        "evaluated_policies": decision.evaluated_policies,
        "session_id": session.id if session else None,
        "user_id": user.id if user else None,
        "latency_ms": round(latency_ms, 3),
        "device_status": device_ctx.status,
    }
