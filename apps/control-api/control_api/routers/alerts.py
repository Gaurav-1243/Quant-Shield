"""Alert and incident triage endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import record as audit_record
from ..db import get_db
from ..deps import Principal, require_permission
from ..models import Alert, Incident, SecurityEvent, UserSession
from ..security import utcnow
from ..serializers import alert_out, incident_out
from ..services import events as event_service

router = APIRouter(prefix="/api", tags=["incidents"])


class AlertUpdate(BaseModel):
    note: str = ""
    assignee: str | None = None


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    severity: str = "medium"
    summary: str = ""
    related_events: list[str] = Field(default_factory=list)


class IncidentUpdate(BaseModel):
    status: str | None = None
    severity: str | None = None
    summary: str | None = None
    owner: str | None = None


class ContainRequest(BaseModel):
    revoke_sessions: bool = True
    note: str = ""


@router.get("/alerts")
def list_alerts(
    status: str | None = Query(default="open"),
    severity: str | None = Query(default=None),
    limit: int = Query(default=100, le=500),
    principal: Principal = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(Alert)
    if status and status != "all":
        stmt = stmt.where(Alert.status == status)
    if severity:
        stmt = stmt.where(Alert.severity == severity)
    alerts = db.execute(stmt.order_by(Alert.created_at.desc()).limit(limit)).scalars().all()
    counts = {
        state: len(db.execute(select(Alert).where(Alert.status == state)).scalars().all())
        for state in ("open", "acknowledged", "closed")
    }
    return {"items": [alert_out(a) for a in alerts], "counts": counts}


@router.post("/alerts/{alert_id}/acknowledge")
def acknowledge(
    alert_id: str,
    payload: AlertUpdate,
    principal: Principal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "acknowledged"
    alert.acknowledged_at = utcnow()
    alert.assignee = payload.assignee or principal.id
    audit_record(
        db,
        actor_type="user",
        actor_id=principal.id,
        action="alert.acknowledged",
        resource_type="alert",
        resource_id=alert.id,
        details={"note": payload.note},
    )
    db.commit()
    return {"alert": alert_out(alert)}


@router.post("/alerts/{alert_id}/close")
def close_alert(
    alert_id: str,
    payload: AlertUpdate,
    principal: Principal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "closed"
    alert.closed_at = utcnow()
    audit_record(
        db,
        actor_type="user",
        actor_id=principal.id,
        action="alert.closed",
        resource_type="alert",
        resource_id=alert.id,
        details={"note": payload.note},
    )
    db.commit()
    return {"alert": alert_out(alert)}


@router.post("/alerts/{alert_id}/escalate")
def escalate(
    alert_id: str,
    principal: Principal = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    event = db.get(SecurityEvent, alert.event_id) if alert.event_id else None
    if event is None:
        raise HTTPException(status_code=400, detail="Alert has no linked event to escalate")
    incident = event_service._escalate_incident(db, alert=alert, event=event)
    alert.incident_id = incident.id
    audit_record(
        db,
        actor_type="user",
        actor_id=principal.id,
        action="incident.created_from_alert",
        resource_type="incident",
        resource_id=incident.id,
        details={"alert_id": alert.id},
    )
    db.commit()
    return {"incident": incident_out(incident)}


@router.get("/incidents")
def list_incidents(
    status: str | None = Query(default=None),
    principal: Principal = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(Incident)
    if status:
        stmt = stmt.where(Incident.status == status)
    incidents = db.execute(stmt.order_by(Incident.created_at.desc())).scalars().all()
    return {"items": [incident_out(i) for i in incidents]}


@router.post("/incidents", status_code=201)
def create_incident(
    payload: IncidentCreate,
    principal: Principal = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    incident = Incident(
        title=payload.title,
        severity=payload.severity,
        status="open",
        summary=payload.summary,
        owner=principal.id,
        related_events=payload.related_events,
    )
    db.add(incident)
    audit_record(
        db,
        actor_type="user",
        actor_id=principal.id,
        action="incident.created",
        resource_type="incident",
        resource_id=incident.id,
        details={"title": payload.title, "severity": payload.severity},
    )
    db.commit()
    return {"incident": incident_out(incident)}


@router.patch("/incidents/{incident_id}")
def update_incident(
    incident_id: str,
    payload: IncidentUpdate,
    principal: Principal = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    if payload.status:
        if payload.status not in ("open", "investigating", "contained", "resolved", "closed"):
            raise HTTPException(status_code=422, detail="Invalid incident status")
        incident.status = payload.status
        if payload.status in ("resolved", "closed"):
            incident.closed_at = utcnow()
    if payload.severity:
        incident.severity = payload.severity
    if payload.summary is not None:
        incident.summary = payload.summary
    if payload.owner:
        incident.owner = payload.owner
    audit_record(
        db,
        actor_type="user",
        actor_id=principal.id,
        action="incident.updated",
        resource_type="incident",
        resource_id=incident.id,
        details=payload.model_dump(exclude_none=True),
    )
    db.commit()
    return {"incident": incident_out(incident)}


@router.post("/incidents/{incident_id}/contain")
def contain(
    incident_id: str,
    payload: ContainRequest,
    principal: Principal = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Containment action: revoke the sessions linked to the incident's events."""
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    revoked = 0
    users: set[str] = set()
    if payload.revoke_sessions:
        for event_id in incident.related_events or []:
            event = db.get(SecurityEvent, event_id)
            if event is None:
                continue
            if event.user_id:
                users.add(event.user_id)
            if event.session_id:
                session = db.get(UserSession, event.session_id)
                if session and session.revoked_at is None:
                    session.revoked_at = utcnow()
                    session.revoked_reason = f"incident {incident.id} containment"
                    revoked += 1
    incident.status = "contained"
    incident.containment_actions = [
        *(incident.containment_actions or []),
        {
            "action": "revoke_sessions",
            "sessions_revoked": revoked,
            "affected_users": sorted(users),
            "at": utcnow().isoformat(),
            "by": principal.id,
            "note": payload.note,
        },
    ]
    audit_record(
        db,
        actor_type="user",
        actor_id=principal.id,
        action="incident.contained",
        resource_type="incident",
        resource_id=incident.id,
        details={"sessions_revoked": revoked, "affected_users": sorted(users)},
    )
    db.commit()
    return {"incident": incident_out(incident), "sessions_revoked": revoked}
