"""Audit log query and hash-chain verification."""

from __future__ import annotations

import csv
import io
from typing import Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import verify_chain
from ..db import get_db
from ..deps import Principal, require_permission
from ..models import AuditLog
from ..serializers import audit_out

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("")
def list_audit(
    action: str | None = Query(default=None),
    actor_id: str | None = Query(default=None),
    outcome: str | None = Query(default=None),
    limit: int = Query(default=100, le=1000),
    principal: Principal = Depends(require_permission("audit:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if actor_id:
        stmt = stmt.where(AuditLog.actor_id == actor_id)
    if outcome:
        stmt = stmt.where(AuditLog.outcome == outcome)
    entries = db.execute(stmt.order_by(AuditLog.id.desc()).limit(limit)).scalars().all()
    return {"items": [audit_out(e) for e in entries], "total": len(entries)}


@router.get("/verify")
def verify(
    principal: Principal = Depends(require_permission("audit:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return verify_chain(db)


@router.get("/export")
def export(
    principal: Principal = Depends(require_permission("audit:read")),
    db: Session = Depends(get_db),
) -> StreamingResponse:
    entries = db.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["id", "ts", "actor_type", "actor_id", "action", "resource_type", "resource_id", "outcome", "ip", "entry_hash"])
    for entry in entries:
        writer.writerow(
            [
                entry.id,
                entry.ts.isoformat(),
                entry.actor_type,
                entry.actor_id or "",
                entry.action,
                entry.resource_type,
                entry.resource_id or "",
                entry.outcome,
                entry.ip_address or "",
                entry.entry_hash,
            ]
        )
    buffer.seek(0)
    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="quantshield-audit.csv"'},
    )
