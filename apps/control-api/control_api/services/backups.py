"""RecoveryGuard service: isolated encrypted backups, verification and restore."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from qs_recoveryguard import RecoveryGuard
from qs_schemas import EventType, SecurityEventIn

from ..audit import record as audit_record
from ..config import get_settings
from ..models import Backup, ProtectedFile, RestoreOperation, new_id
from ..security import utcnow
from . import events as event_service
from . import keys as key_service

settings = get_settings()


class RecoveryError(Exception):
    pass


def _engine() -> RecoveryGuard:
    return RecoveryGuard(settings.subdir("backups"))


def _protected_artifacts(db: Session) -> list[Path]:
    paths: list[Path] = []
    for file in db.execute(select(ProtectedFile)).scalars():
        for version in file.versions:
            path = Path(version.storage_path)
            if path.exists():
                paths.append(path)
    return paths


def create_backup(
    db: Session,
    *,
    name: str,
    actor_id: str | None,
    scope: str = "protected-files",
    explicit_paths: list[str] | None = None,
    retention_days: int = 30,
) -> Backup:
    if explicit_paths is not None:
        sources = [Path(p) for p in explicit_paths]
        scope = "explicit-paths"
    else:
        sources = _protected_artifacts(db)
    if not sources:
        raise RecoveryError("Nothing to back up: no protected artifacts are available")

    kek_key = key_service.active_key(db, "backup-encryption")
    signing_key = key_service.active_key(db, "backup-signing")
    backup_id = new_id()
    artifact = _engine().create_backup(
        backup_id=backup_id,
        name=name,
        sources=sources,
        kek=key_service.private_material(kek_key),
        key_id=kek_key.key_id,
        signing_key_id=signing_key.key_id,
        signing_private_seed=key_service.private_material(signing_key),
        signature_algorithm=signing_key.algorithm,
        retention_days=retention_days,
    )
    key_service.mark_used(db, kek_key)
    backup = Backup(
        id=backup_id,
        name=name,
        scope=scope,
        source_paths=[str(p) for p in sources],
        file_count=artifact.file_count,
        size_bytes=artifact.size_bytes,
        storage_path=artifact.archive_path,
        algorithm="AES-256-GCM",
        key_id=kek_key.key_id,
        manifest_sha256=artifact.manifest_sha256,
        signature_b64=artifact.signature_b64,
        signature_algorithm=artifact.signature_algorithm,
        signing_key_id=signing_key.key_id,
        status="available",
        immutable=True,
        retention_until=utcnow() + timedelta(days=retention_days),
        created_by=actor_id,
    )
    db.add(backup)
    db.flush()
    verification = _engine().verify_backup(
        archive_path=artifact.archive_path,
        manifest_path=artifact.manifest_path,
        kek=key_service.private_material(kek_key),
        signing_public_key=key_service.public_material(signing_key),
    )
    backup.verification = verification
    backup.verified_at = utcnow() if verification["valid"] else None
    backup.status = "available" if verification["valid"] else "unverified"
    db.flush()

    audit_record(
        db,
        actor_type="user" if actor_id else "system",
        actor_id=actor_id,
        action="recovery.backup.created",
        resource_type="backup",
        resource_id=backup.id,
        details={
            "name": name,
            "files": backup.file_count,
            "size_bytes": backup.size_bytes,
            "verified": verification["valid"],
        },
    )
    event_service.ingest(
        db,
        SecurityEventIn(
            event_type=EventType.BACKUP_CREATED,
            severity="info",
            source="control-api",
            message=f"Backup '{name}' created ({backup.file_count} files, signature {backup.signature_algorithm})",
            subject=name,
            user_id=actor_id,
            metadata={
                "backup_id": backup.id,
                "file_count": backup.file_count,
                "size_bytes": backup.size_bytes,
                "verified": verification["valid"],
                "immutable": True,
            },
        ),
    )
    db.commit()
    db.refresh(backup)
    return backup


def verify_backup(db: Session, backup: Backup, *, actor_id: str | None) -> dict[str, Any]:
    kek = key_service.usable_key_by_id(db, backup.key_id)
    signing = key_service.usable_key_by_id(db, backup.signing_key_id)
    manifest_path = Path(backup.storage_path).with_suffix(".manifest.json")
    result = _engine().verify_backup(
        archive_path=backup.storage_path,
        manifest_path=manifest_path,
        kek=key_service.private_material(kek),
        signing_public_key=key_service.public_material(signing),
    )
    backup.verification = result
    backup.verified_at = utcnow() if result["valid"] else backup.verified_at
    backup.status = "available" if result["valid"] else "corrupt"
    db.flush()
    audit_record(
        db,
        actor_type="user" if actor_id else "system",
        actor_id=actor_id,
        action="recovery.backup.verified",
        resource_type="backup",
        resource_id=backup.id,
        outcome="success" if result["valid"] else "failure",
        details=result,
    )
    event_service.ingest(
        db,
        SecurityEventIn(
            event_type=EventType.BACKUP_VERIFIED if result["valid"] else EventType.FILE_INTEGRITY_FAILURE,
            severity="info" if result["valid"] else "high",
            source="control-api",
            message=(
                f"Backup '{backup.name}' verified" if result["valid"] else f"Backup '{backup.name}' failed verification"
            ),
            subject=backup.name,
            user_id=actor_id,
            metadata={"backup_id": backup.id, "verification": result},
        ),
    )
    db.commit()
    return result


def request_restore(
    db: Session,
    backup: Backup,
    *,
    actor_id: str | None,
    target_path: str | None = None,
    note: str = "",
) -> RestoreOperation:
    target = Path(target_path) if target_path else settings.subdir("restore-drills") / f"restore-{utcnow():%Y%m%d%H%M%S}"
    operation = RestoreOperation(
        backup_id=backup.id,
        requested_by=actor_id,
        target_path=str(target),
        status="pending_approval",
        note=note,
    )
    db.add(operation)
    db.flush()
    audit_record(
        db,
        actor_type="user" if actor_id else "system",
        actor_id=actor_id,
        action="recovery.restore.requested",
        resource_type="restore_operation",
        resource_id=operation.id,
        details={"backup_id": backup.id, "target": str(target)},
    )
    db.commit()
    db.refresh(operation)
    return operation


def approve_and_execute(
    db: Session,
    operation: RestoreOperation,
    *,
    approver_id: str,
    note: str = "",
) -> RestoreOperation:
    if operation.status != "pending_approval":
        raise RecoveryError(f"Restore operation is '{operation.status}', not awaiting approval")
    if operation.requested_by and operation.requested_by == approver_id:
        raise RecoveryError("Separation of duties: the approver must not be the requester")
    backup = db.get(Backup, operation.backup_id)
    if backup is None:
        raise RecoveryError("Backup not found")
    kek = key_service.usable_key_by_id(db, backup.key_id)
    signing = key_service.usable_key_by_id(db, backup.signing_key_id)
    manifest_path = Path(backup.storage_path).with_suffix(".manifest.json")
    result = _engine().restore_backup(
        archive_path=backup.storage_path,
        manifest_path=manifest_path,
        target_dir=operation.target_path,
        kek=key_service.private_material(kek),
        signing_public_key=key_service.public_material(signing),
    )
    operation.approved_by = approver_id
    operation.status = "completed" if result["restored"] else "failed"
    operation.verification = {
        "backup_verification": result["verification"],
        "files": result["files"],
        "restored": result["restored"],
    }
    operation.completed_at = utcnow()
    operation.note = (operation.note + " | " + note).strip(" |")
    db.flush()
    audit_record(
        db,
        actor_type="user",
        actor_id=approver_id,
        action="recovery.restore.executed",
        resource_type="restore_operation",
        resource_id=operation.id,
        outcome="success" if result["restored"] else "failure",
        details={"backup_id": backup.id, "files": len(result["files"]), "restored": result["restored"]},
    )
    event_service.ingest(
        db,
        SecurityEventIn(
            event_type=EventType.RESTORE_COMPLETED if result["restored"] else EventType.RESTORE_FAILED,
            severity="info" if result["restored"] else "high",
            source="control-api",
            message=(
                f"Restore of '{backup.name}' completed and verified ({len(result['files'])} files)"
                if result["restored"]
                else f"Restore of '{backup.name}' failed verification"
            ),
            subject=backup.name,
            user_id=approver_id,
            metadata={
                "backup_id": backup.id,
                "restore_id": operation.id,
                "files": result["files"],
                "target": operation.target_path,
            },
        ),
    )
    db.commit()
    db.refresh(operation)
    return operation


def recovery_drill(db: Session, backup: Backup, *, actor_id: str | None) -> dict[str, Any]:
    """Verify a backup and restore it into a disposable drill directory."""
    drill_root = settings.subdir("restore-drills") / f"drill-{utcnow():%Y%m%d%H%M%S}"
    kek = key_service.usable_key_by_id(db, backup.key_id)
    signing = key_service.usable_key_by_id(db, backup.signing_key_id)
    manifest_path = Path(backup.storage_path).with_suffix(".manifest.json")
    result = _engine().restore_backup(
        archive_path=backup.storage_path,
        manifest_path=manifest_path,
        target_dir=drill_root,
        kek=key_service.private_material(kek),
        signing_public_key=key_service.public_material(signing),
    )
    audit_record(
        db,
        actor_type="user" if actor_id else "system",
        actor_id=actor_id,
        action="recovery.drill.completed",
        resource_type="backup",
        resource_id=backup.id,
        outcome="success" if result["restored"] else "failure",
        details={"files": len(result["files"])},
    )
    event_service.ingest(
        db,
        SecurityEventIn(
            event_type=EventType.RECOVERY_DRILL,
            severity="info" if result["restored"] else "high",
            source="control-api",
            message=f"Recovery drill for '{backup.name}': {'restored and verified' if result['restored'] else 'FAILED'}",
            subject=backup.name,
            user_id=actor_id,
            metadata={"backup_id": backup.id, "restored": result["restored"], "target": str(drill_root)},
        ),
    )
    db.commit()
    return {
        "backup_id": backup.id,
        "restored": result["restored"],
        "verification": result["verification"],
        "files": result["files"],
        "target_dir": str(drill_root),
    }


def prune_expired(db: Session) -> dict[str, Any]:
    """Remove backups past retention that are not immutable."""
    now = datetime.now(UTC)
    removed = 0
    for backup in db.execute(select(Backup)).scalars():
        retention = backup.retention_until
        if retention and retention.tzinfo is None:
            retention = retention.replace(tzinfo=UTC)
        if retention and retention < now and not backup.immutable:
            Path(backup.storage_path).unlink(missing_ok=True)
            Path(backup.storage_path).with_suffix(".manifest.json").unlink(missing_ok=True)
            db.delete(backup)
            removed += 1
    db.commit()
    return {"removed": removed, "checked_at": now.isoformat()}
