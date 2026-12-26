"""RecoveryGuard endpoints: backups, verification, restore approval and drills."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..deps import Principal, require_permission
from ..models import AuditLog, Backup, RestoreOperation
from ..serializers import backup_out, restore_out
from ..services import backups as backup_service

router = APIRouter(prefix="/api", tags=["recovery"])
settings = get_settings()


class BackupCreate(BaseModel):
    name: str = Field(min_length=3, max_length=120)
    scope: str = "protected-files"
    explicit_paths: list[str] | None = None
    retention_days: int = Field(default=30, ge=1, le=3650)


class RestoreRequest(BaseModel):
    target_path: str | None = None
    note: str = ""


class ApproveRequest(BaseModel):
    note: str = ""


@router.get("/backups")
def list_backups(
    principal: Principal = Depends(require_permission("backups:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    backups = db.execute(select(Backup).order_by(Backup.created_at.desc())).scalars().all()
    return {"items": [backup_out(b) for b in backups]}


@router.post("/backups", status_code=201)
def create_backup(
    payload: BackupCreate,
    principal: Principal = Depends(require_permission("backups:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        backup = backup_service.create_backup(
            db,
            name=payload.name,
            actor_id=principal.id,
            scope=payload.scope,
            explicit_paths=payload.explicit_paths,
            retention_days=payload.retention_days,
        )
    except backup_service.RecoveryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"backup": backup_out(backup)}


@router.get("/backups/{backup_id}")
def get_backup(
    backup_id: str,
    principal: Principal = Depends(require_permission("backups:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    backup = db.get(Backup, backup_id)
    if backup is None:
        raise HTTPException(status_code=404, detail="Backup not found")
    return {"backup": backup_out(backup)}


@router.post("/backups/{backup_id}/verify")
def verify_backup(
    backup_id: str,
    principal: Principal = Depends(require_permission("backups:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    backup = db.get(Backup, backup_id)
    if backup is None:
        raise HTTPException(status_code=404, detail="Backup not found")
    result = backup_service.verify_backup(db, backup, actor_id=principal.id)
    return {"verification": result, "backup": backup_out(backup)}


@router.post("/backups/{backup_id}/restore")
def request_restore(
    backup_id: str,
    payload: RestoreRequest,
    principal: Principal = Depends(require_permission("recovery:execute")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    backup = db.get(Backup, backup_id)
    if backup is None:
        raise HTTPException(status_code=404, detail="Backup not found")
    operation = backup_service.request_restore(
        db, backup, actor_id=principal.id, target_path=payload.target_path, note=payload.note
    )
    return {
        "restore": restore_out(operation),
        "notice": "A second operator with recovery:approve must approve this restore (separation of duties).",
    }


@router.post("/backups/{backup_id}/drill")
def recovery_drill(
    backup_id: str,
    principal: Principal = Depends(require_permission("recovery:execute")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    backup = db.get(Backup, backup_id)
    if backup is None:
        raise HTTPException(status_code=404, detail="Backup not found")
    return backup_service.recovery_drill(db, backup, actor_id=principal.id)


@router.get("/restores")
def list_restores(
    principal: Principal = Depends(require_permission("backups:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    operations = db.execute(select(RestoreOperation).order_by(RestoreOperation.started_at.desc())).scalars().all()
    return {"items": [restore_out(o) for o in operations]}


@router.post("/restores/{restore_id}/approve")
def approve_restore(
    restore_id: str,
    payload: ApproveRequest,
    principal: Principal = Depends(require_permission("recovery:approve")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    operation = db.get(RestoreOperation, restore_id)
    if operation is None:
        raise HTTPException(status_code=404, detail="Restore request not found")
    try:
        operation = backup_service.approve_and_execute(
            db, operation, approver_id=principal.id, note=payload.note
        )
    except backup_service.RecoveryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"restore": restore_out(operation)}


@router.get("/recovery/status")
def recovery_status(
    principal: Principal = Depends(require_permission("backups:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    backups = db.execute(select(Backup)).scalars().all()
    operations = db.execute(select(RestoreOperation)).scalars().all()
    verified = sum(1 for b in backups if b.verified_at is not None)
    last_drill = db.execute(
        select(AuditLog.ts)
        .where(AuditLog.action == "recovery.drill.completed")
        .order_by(AuditLog.ts.desc())
        .limit(1)
    ).scalar_one_or_none()
    return {
        "backups": len(backups),
        "verified": verified,
        "verified_backups": verified,
        "last_drill_at": last_drill.isoformat() if last_drill else None,
        "pending_restores": sum(1 for o in operations if o.status == "pending_approval"),
        "completed_restores": sum(1 for o in operations if o.status == "completed"),
        "failed_restores": sum(1 for o in operations if o.status == "failed"),
        "immutable": all(b.immutable for b in backups) if backups else True,
        "storage_dir": str(settings.subdir("backups")),
        "limitations": (
            "Backups are encrypted and signed and stored with read-only permissions in a separate directory. "
            "This is not WORM storage and is not ransomware-proof."
        ),
    }
