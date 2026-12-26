"""AccessGuard decision API (used by the dashboard and the gateway)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from qs_schemas import DecisionRequest, DecisionResponse

from ..db import get_db
from ..deps import Principal, client_ip, get_current_principal, require_permission
from ..models import Device, PolicyDecisionRecord, User
from ..serializers import decision_out
from ..services import access as access_service

router = APIRouter(prefix="/api/access", tags=["access"])


class SimulateRequest(BaseModel):
    user_id: str
    device_uid: str | None = None
    resource: str
    action: str = "read"
    risk_score_override: float | None = None


@router.post("/decide", response_model=DecisionResponse)
def decide(
    payload: DecisionRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    result = access_service.decide(
        db,
        resource=payload.resource,
        action=payload.action,
        session_token=payload.session_token,
        session_hint=None if payload.session_token else principal.session,
        user_id=payload.user_id or principal.id,
        device_uid=payload.device_uid,
        ip_address=payload.ip_address or client_ip(request),
        gateway_id=payload.gateway_id,
        mfa_verified=payload.mfa_verified,
    )
    return result


@router.post("/simulate")
def simulate(
    payload: SimulateRequest,
    request: Request,
    principal: Principal = Depends(require_permission("policies:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """What-if evaluation for policy authors (recorded as a real decision)."""
    if db.get(User, payload.user_id) is None:
        raise HTTPException(status_code=404, detail="User not found")
    result = access_service.decide(
        db,
        resource=payload.resource,
        action=payload.action,
        session_token=None,
        user_id=payload.user_id,
        device_uid=payload.device_uid,
        ip_address=client_ip(request),
        gateway_id=None,
        mfa_verified=None,
        assume_session=True,
        emit_event=False,
    )
    if payload.risk_score_override is not None:
        result["note"] = (
            "risk_score_override is applied by the caller for what-if analysis; the recorded decision used the "
            "live ThreatGuard score."
        )
    return result


@router.get("/decisions")
def decisions(
    limit: int = Query(default=50, le=500),
    decision: str | None = Query(default=None),
    principal: Principal = Depends(require_permission("policies:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(PolicyDecisionRecord)
    if decision:
        stmt = stmt.where(PolicyDecisionRecord.decision == decision.upper())
    rows = db.execute(stmt.order_by(PolicyDecisionRecord.evaluated_at.desc()).limit(limit)).scalars().all()
    return {"items": [decision_out(r) for r in rows]}


@router.get("/context")
def context(
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Explain the caller's current trust context (used by the dashboard)."""
    device = db.get(Device, principal.session.device_id) if principal.session.device_id else None
    return {
        "user": {
            "id": principal.user.id,
            "email": principal.user.email,
            "role": principal.role,
            "status": principal.user.status,
            "mfa_enabled": principal.user.mfa_enabled,
        },
        "session": {
            "id": principal.session.id,
            "mfa_verified": principal.session.mfa_verified,
            "expires_at": principal.session.expires_at.isoformat(),
        },
        "device": None
        if device is None
        else {
            "device_uid": device.device_uid,
            "name": device.name,
            "status": device.status,
            "trust_level": device.trust_level,
            "attestation_type": device.attestation_type,
        },
        "risk_score": access_service.risk_score_for(
            db,
            user_id=principal.user.id,
            device_id=device.id if device else None,
        ),
        "obligations": "RESTRICT decisions list allowed_actions; the gateway enforces them.",
    }
