"""QuantumGuard key management endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from qs_crypto import CryptoError, run_kat

from ..db import get_db
from ..deps import Principal, require_permission
from ..models import CryptoKey
from ..serializers import key_out
from ..services import keys as key_service

router = APIRouter(prefix="/api/keys", tags=["cryptography"])

PURPOSES = {
    "signature": ["ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s"],
    "kem": ["ML-KEM-768", "ML-KEM-1024", "X25519-ML-KEM-768"],
    "data-encryption": ["AES-256-GCM"],
}


class KeyCreate(BaseModel):
    purpose: str = Field(description="signature | kem | data-encryption")
    algorithm: str
    owner_type: str = "platform"
    owner_id: str | None = None
    describe: str = ""


class RotateRequest(BaseModel):
    new_algorithm: str | None = None


class RevokeRequest(BaseModel):
    reason: str = "administrative revocation"


@router.get("")
def list_keys(
    purpose: str | None = None,
    status: str | None = None,
    principal: Principal = Depends(require_permission("keys:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(CryptoKey)
    if purpose:
        stmt = stmt.where(CryptoKey.purpose == purpose)
    if status:
        stmt = stmt.where(CryptoKey.status == status)
    keys = db.execute(stmt.order_by(CryptoKey.created_at.desc())).scalars().all()
    return {"items": [key_out(k) for k in keys], "purposes": PURPOSES}


@router.get("/algorithms")
def algorithms(principal: Principal = Depends(require_permission("keys:read"))) -> dict[str, Any]:
    from qs_crypto import algorithms as algorithm_module

    return {"items": algorithm_module.inventory()}


@router.get("/kat")
def known_answer_tests(principal: Principal = Depends(require_permission("keys:read"))) -> dict[str, Any]:
    return run_kat()


@router.post("", status_code=201)
def create_key_endpoint(
    payload: KeyCreate,
    principal: Principal = Depends(require_permission("keys:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if payload.purpose not in PURPOSES:
        raise HTTPException(status_code=422, detail=f"purpose must be one of {list(PURPOSES)}")
    if payload.algorithm not in PURPOSES[payload.purpose]:
        raise HTTPException(
            status_code=422, detail=f"algorithm for {payload.purpose} must be one of {PURPOSES[payload.purpose]}"
        )
    family = "data-encryption" if payload.purpose == "data-encryption" else payload.purpose
    try:
        key = key_service.create_key(
            db,
            purpose=payload.purpose,
            family=family,
            algorithm=payload.algorithm,
            owner_type=payload.owner_type,
            owner_id=payload.owner_id,
            actor_id=principal.id,
            metadata={"description": payload.describe},
        )
    except CryptoError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    db.refresh(key)
    return {"key": key_out(key)}


@router.post("/{key_id}/rotate")
def rotate(
    key_id: str,
    payload: RotateRequest,
    principal: Principal = Depends(require_permission("keys:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    key = key_service.key_by_id(db, key_id)
    if key is None:
        raise HTTPException(status_code=404, detail="Key not found")
    if key.status == "revoked":
        raise HTTPException(status_code=400, detail="Cannot rotate a revoked key")
    try:
        new_key = key_service.rotate_key(db, key, actor_id=principal.id, new_algorithm=payload.new_algorithm)
    except CryptoError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return {"key": key_out(new_key), "rotated_from": key.key_id}


@router.post("/{key_id}/revoke")
def revoke(
    key_id: str,
    payload: RevokeRequest,
    principal: Principal = Depends(require_permission("keys:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    key = key_service.key_by_id(db, key_id)
    if key is None:
        raise HTTPException(status_code=404, detail="Key not found")
    key_service.revoke_key(db, key, actor_id=principal.id, reason=payload.reason)
    db.commit()
    return {"key": key_out(key)}


@router.get("/{key_id}")
def get_key(
    key_id: str,
    principal: Principal = Depends(require_permission("keys:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    key = key_service.key_by_id(db, key_id)
    if key is None:
        raise HTTPException(status_code=404, detail="Key not found")
    return {"key": key_out(key), "public_key_export": key_service.export_public_key(db, key)}
