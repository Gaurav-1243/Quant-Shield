"""ThreatGuard telemetry endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from qs_schemas import BatchIngest, SecurityEventIn

from ..db import get_db
from ..deps import Principal, client_ip, require_permission
from ..models import SecurityEvent
from ..serializers import event_out
from ..services import events as event_service

router = APIRouter(prefix="/api/events", tags=["threat-detection"])


@router.get("")
def list_events(
    event_type: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    source: str | None = Query(default=None),
    limit: int = Query(default=100, le=500),
    principal: Principal = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(SecurityEvent)
    if event_type:
        stmt = stmt.where(SecurityEvent.event_type == event_type)
    if severity:
        stmt = stmt.where(SecurityEvent.severity == severity)
    if source:
        stmt = stmt.where(SecurityEvent.source == source)
    events = db.execute(stmt.order_by(SecurityEvent.occurred_at.desc()).limit(limit)).scalars().all()
    return {"items": [event_out(e) for e in events], "total": len(events)}


@router.post("")
def ingest_event(
    payload: SecurityEventIn,
    request: Request,
    principal: Principal = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    event = event_service.ingest(db, payload, source=payload.source or "control-api")
    return {"event": event_out(event)}


@router.post("/batch")
def ingest_batch(
    payload: BatchIngest,
    request: Request,
    principal: Principal = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    events = event_service.ingest_many(db, payload.events)
    return {"ingested": len(events), "items": [event_out(e) for e in events]}


@router.get("/detections")
def detections(principal: Principal = Depends(require_permission("events:read"))) -> dict[str, Any]:
    from qs_threatguard import describe_rules

    return {"rules": describe_rules(), "anomaly": event_service.anomaly_status(), "scanner": event_service.scanner_status()}


@router.get("/{event_id}")
def get_event(
    event_id: str,
    principal: Principal = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    event = db.get(SecurityEvent, event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Event not found")
    return {"event": event_out(event)}
