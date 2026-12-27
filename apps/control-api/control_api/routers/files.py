"""DataGuard endpoints: protect, verify, reveal, scan and manifest inspection."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from qs_crypto import CryptoError, run_kat
from qs_schemas import EventType, SecurityEventIn

from ..config import get_settings
from ..db import get_db
from ..deps import Principal, require_permission
from ..models import FileManifest, ProtectedFile, User
from ..serializers import file_out, version_out
from ..services import events as event_service
from ..services import files as file_service

router = APIRouter(prefix="/api/files", tags=["data-protection"])
settings = get_settings()


class TamperRequest(BaseModel):
    mode: str = "ciphertext"


class ScanRequest(BaseModel):
    path: str


@router.get("")
def list_files(
    principal: Principal = Depends(require_permission("files:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(ProtectedFile).order_by(ProtectedFile.created_at.desc())
    if principal.role not in ("admin", "analyst", "auditor"):
        stmt = stmt.where(ProtectedFile.owner_id == principal.id)
    files = db.execute(stmt).scalars().all()
    return {"items": [file_out(f) for f in files], "total": len(files)}


@router.post("", status_code=201)
async def protect_file(
    file: UploadFile = File(...),
    classification: str = Form("internal"),
    description: str = Form(""),
    use_kem: bool = Form(False),
    kem_algorithm: str = Form("ML-KEM-768"),
    principal: Principal = Depends(require_permission("files:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    data = await file.read()
    if not data:
        raise HTTPException(status_code=422, detail="Uploaded file is empty")
    scan = event_service.scan_artifact_bytes(data, file.filename or "upload.bin")
    if scan["infected"]:
        event_service.ingest(
            db,
            SecurityEventIn(
                event_type=EventType.MALWARE_DETECTED,
                severity="critical",
                source="control-api",
                message=f"Malware signature detected in upload '{file.filename}' ({scan['engine']})",
                subject=file.filename,
                user_id=principal.id,
                metadata={"engine": scan["engine"], "matches": scan["matches"], "path": file.filename},
            ),
        )
        raise HTTPException(
            status_code=422,
            detail=f"Upload rejected: {scan['engine']} matched {', '.join(scan['matches'])}",
        )
    try:
        protected, version, manifest = file_service.protect_file(
            db,
            name=file.filename or "upload.bin",
            data=data,
            classification=classification,
            owner_id=principal.id,
            actor_id=principal.id,
            use_kem=use_kem,
            kem_algorithm=kem_algorithm,
            description=description,
        )
    except file_service.FileGuardError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except CryptoError as exc:
        raise HTTPException(status_code=500, detail=f"Cryptographic operation failed: {exc}") from exc
    return {
        "file": file_out(protected, include_versions=True),
        "version": version_out(version),
        "manifest": {
            "id": manifest.id,
            "payload": manifest.payload,
            "signature_b64": manifest.signature_b64,
            "algorithm": manifest.algorithm,
            "key_id": manifest.key_id,
            "payload_sha256": manifest.payload_sha256,
        },
        "scan": scan,
    }


@router.get("/kat")
def kat(principal: Principal = Depends(require_permission("files:read"))) -> dict[str, Any]:
    return run_kat()


@router.get("/{file_id}")
def get_file(
    file_id: str,
    principal: Principal = Depends(require_permission("files:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    protected = _resolve(db, file_id)
    _authorize(principal, protected, write=False)
    return {
        "file": file_out(protected, include_versions=True),
        "envelope": file_service.envelope_summary(max(protected.versions, key=lambda v: v.version))
        if protected.versions
        else None,
    }


@router.post("/{file_id}/verify")
def verify(
    file_id: str,
    principal: Principal = Depends(require_permission("files:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    protected = _resolve(db, file_id)
    _authorize(principal, protected, write=False)
    checks = file_service.verify_file(db, protected, actor_id=principal.id)
    return {"checks": checks, "file": file_out(protected)}


@router.get("/{file_id}/download")
def download(
    file_id: str,
    version: int | None = Query(default=None),
    principal: Principal = Depends(require_permission("files:read")),
    db: Session = Depends(get_db),
) -> Response:
    protected = _resolve(db, file_id)
    _authorize(principal, protected, write=False)
    try:
        data, file_version = file_service.reveal_file(db, protected, version_number=version)
    except (file_service.FileGuardError, CryptoError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    event_service.ingest(
        db,
        SecurityEventIn(
            event_type=EventType.FILE_DECRYPTED,
            severity="info",
            source="control-api",
            message=f"'{protected.name}' v{file_version.version} decrypted for download",
            subject=protected.name,
            user_id=principal.id,
            metadata={"file_id": protected.id, "version": file_version.version},
        ),
    )
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{protected.name}"'},
    )


@router.post("/{file_id}/tamper")
def tamper(
    file_id: str,
    payload: TamperRequest,
    principal: Principal = Depends(require_permission("files:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Controlled tampering for the isolated integrity demonstration."""
    protected = _resolve(db, file_id)
    if principal.role != "admin":
        raise HTTPException(status_code=403, detail="Only an administrator may run the tamper demonstration")
    result = file_service.simulate_tamper(db, protected, actor_id=principal.id, mode=payload.mode)
    return {
        "simulated": True,
        "result": result,
        "next": "Call POST /api/files/{id}/verify to observe tamper detection.",
    }


@router.get("/{file_id}/manifest")
def manifest(
    file_id: str,
    principal: Principal = Depends(require_permission("files:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    protected = _resolve(db, file_id)
    _authorize(principal, protected, write=False)
    items = []
    for version in protected.versions:
        record = db.get(FileManifest, version.manifest_id) if version.manifest_id else None
        if record:
            items.append(file_service.manifest_envelope(version, record))
    return {"items": items}


@router.post("/scan")
def scan_path(
    payload: ScanRequest,
    principal: Principal = Depends(require_permission("files:write")),
) -> dict[str, Any]:
    """Scan a file on the control-plane host with the configured engine (lab use)."""
    from pathlib import Path

    path = Path(payload.path)
    allowed_root = settings.resolved_data_dir()
    try:
        path.resolve().relative_to(allowed_root)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=f"For safety, only files under {allowed_root} may be scanned through this endpoint",
        ) from exc
    if not path.exists():
        raise HTTPException(status_code=404, detail="File not found")
    return event_service.scan_artifact(str(path))


def _resolve(db: Session, file_id: str) -> ProtectedFile:
    protected = db.get(ProtectedFile, file_id)
    if protected is None:
        raise HTTPException(status_code=404, detail="Protected file not found")
    return protected


def _authorize(principal: Principal, protected: ProtectedFile, *, write: bool) -> None:
    if principal.role in ("admin", "analyst", "auditor"):
        return
    if protected.owner_id != principal.id:
        raise HTTPException(status_code=403, detail="You do not have access to this protected file")
