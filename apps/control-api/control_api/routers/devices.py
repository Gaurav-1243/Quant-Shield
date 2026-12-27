"""RootTrust endpoints: device inventory, enrolment, trust, attestation, revocation."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..db import get_db
from ..deps import Principal, require_permission
from ..models import Device, User
from ..serializers import device_out
from ..services import devices as device_service

router = APIRouter(prefix="/api/devices", tags=["devices"])


class DeviceCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    platform: str = "linux"
    os_version: str = ""
    owner_user_id: str | None = None
    public_key_b64: str | None = None
    signing_algorithm: str = "ML-DSA-65"
    attestation_type: str = "software"
    notes: str = ""
    generate_server_key: bool = Field(
        default=False,
        description="Development software-key mode: the control plane generates the ML-DSA key pair.",
    )


class TrustRequest(BaseModel):
    trust_level: int = Field(default=45, ge=0, le=100)
    note: str = ""


class AttestRequest(BaseModel):
    evidence: dict[str, Any]


class VerifyRequest(BaseModel):
    signature_b64: str


class RevokeRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=200)


@router.get("")
def list_devices(
    status: str | None = Query(default=None),
    q: str | None = Query(default=None),
    principal: Principal = Depends(require_permission("devices:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(Device)
    if status:
        stmt = stmt.where(Device.status == status)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(Device.name.ilike(like), Device.device_uid.ilike(like)))
    devices = db.execute(stmt.order_by(Device.created_at.desc())).scalars().all()
    return {"items": [device_out(d) for d in devices], "total": len(devices)}


@router.get("/mine")
def my_devices(principal: Principal = Depends(require_permission("devices:read")), db: Session = Depends(get_db)) -> dict[str, Any]:
    devices = db.execute(select(Device).where(Device.owner_user_id == principal.id)).scalars().all()
    return {"items": [device_out(d) for d in devices]}


@router.post("", status_code=201)
def register_device(
    payload: DeviceCreate,
    principal: Principal = Depends(require_permission("devices:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if payload.owner_user_id and db.get(User, payload.owner_user_id) is None:
        raise HTTPException(status_code=422, detail="Owner user does not exist")
    if not payload.generate_server_key and not payload.public_key_b64:
        raise HTTPException(
            status_code=422,
            detail="Provide the device public key, or set generate_server_key=true for software-key development mode",
        )
    try:
        device, seed = device_service.register_device(
            db,
            name=payload.name,
            platform=payload.platform,
            os_version=payload.os_version,
            owner_user_id=payload.owner_user_id,
            public_key_b64=payload.public_key_b64,
            signing_algorithm=payload.signing_algorithm,
            attestation_type=payload.attestation_type,
            notes=payload.notes,
            actor_id=principal.id,
            generate_server_key=payload.generate_server_key,
        )
    except device_service.DeviceError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    db.commit()
    db.refresh(device)
    response = {"device": device_out(device, include_credentials=True)}
    if seed:
        response["software_private_key_b64"] = seed
        response["warning"] = (
            "Software-backed development key. It is stored wrapped on the server and returned once for the "
            "demo client; a production deployment must use a TPM or hardware security module."
        )
    return response


@router.get("/{device_id}")
def get_device(
    device_id: str,
    principal: Principal = Depends(require_permission("devices:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _resolve(db, device_id)
    return {"device": device_out(device, include_credentials=True)}


@router.post("/{device_id}/challenge")
def challenge_device(
    device_id: str,
    principal: Principal = Depends(require_permission("devices:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _resolve(db, device_id)
    challenge = device_service.issue_challenge(db, device)
    db.commit()
    return {"device_uid": device.device_uid, "challenge": challenge, "algorithm": device.signing_algorithm}


@router.post("/{device_id}/verify")
def verify_device(
    device_id: str,
    payload: VerifyRequest,
    principal: Principal = Depends(require_permission("devices:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _resolve(db, device_id)
    try:
        ok = device_service.verify_device_key(db, device, payload.signature_b64)
    except device_service.DeviceError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not ok:
        raise HTTPException(status_code=400, detail="Device signature did not verify against its registered key")
    db.commit()
    db.refresh(device)
    return {"verified": True, "device": device_out(device)}


@router.post("/{device_id}/trust")
def trust_device(
    device_id: str,
    payload: TrustRequest,
    principal: Principal = Depends(require_permission("devices:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _resolve(db, device_id)
    try:
        device_service.approve_trust(db, device, trust_level=payload.trust_level, actor_id=principal.id, note=payload.note)
    except device_service.DeviceError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    db.refresh(device)
    return {"device": device_out(device)}


@router.post("/{device_id}/attest")
def attest_device(
    device_id: str,
    payload: AttestRequest,
    principal: Principal = Depends(require_permission("devices:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _resolve(db, device_id)
    device_service.record_attestation(db, device, payload.evidence, actor_id=principal.id)
    db.commit()
    db.refresh(device)
    return {
        "device": device_out(device),
        "note": (
            "Attestation evidence stored. TPM quote signature validation is a documented gap in this build; "
            "software evidence is capped at a lower trust level."
        ),
    }


@router.post("/{device_id}/revoke")
def revoke_device(
    device_id: str,
    payload: RevokeRequest,
    principal: Principal = Depends(require_permission("devices:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _resolve(db, device_id)
    result = device_service.revoke_device(db, device, actor_id=principal.id, reason=payload.reason)
    db.commit()
    db.refresh(device)
    return {"result": result, "device": device_out(device)}


def _resolve(db: Session, device_id: str) -> Device:
    device = db.get(Device, device_id)
    if device is None:
        device = db.execute(select(Device).where(Device.device_uid == device_id)).scalar_one_or_none()
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    return device
