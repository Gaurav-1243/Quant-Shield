"""System health, capability inventory and settings."""

from __future__ import annotations

import platform
import sys
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from qs_crypto import algorithms
from qs_schemas import SEVERITY_ORDER

from ..config import get_settings
from ..db import get_db
from ..deps import Principal, require_permission
from ..models import SystemSetting
from ..permissions import PERMISSIONS, ROLES
from ..security import utcnow
from ..services import dashboard as dashboard_service
from ..services import events as event_service

router = APIRouter(prefix="/api/system", tags=["system"])
settings = get_settings()

COMPONENTS = [
    ("control-plane", "QuantShield Control Platform", "implemented"),
    ("gateway", "QuantShield Gateway", "implemented"),
    ("server-agent", "QuantShield Server Agent (Linux)", "implemented"),
    ("identityguard", "IdentityGuard", "implemented"),
    ("accessguard", "AccessGuard", "implemented"),
    ("roottrust", "RootTrust", "implemented (TPM evidence stored; quote validation is a documented gap)"),
    ("quantumguard", "QuantumGuard", "implemented (ML-KEM, ML-DSA, AES-256-GCM; SLH-DSA optional)"),
    ("dataguard", "DataGuard", "implemented"),
    ("threatguard", "ThreatGuard", "implemented (rules + MAD anomaly + optional Isolation Forest + YARA)"),
    ("recoveryguard", "RecoveryGuard", "implemented"),
    ("admin-dashboard", "Administrative Dashboard", "implemented"),
    ("audit", "Audit and Monitoring", "implemented (hash-chained audit log)"),
]


class SettingUpdate(BaseModel):
    value: Any
    description: str | None = None


@router.get("/health")
def health(db: Session = Depends(get_db)) -> dict[str, Any]:
    from sqlalchemy import text

    database_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:  # pragma: no cover
        database_ok = False
    availability = algorithms.availability()
    return {
        "status": "ok" if database_ok and availability.get("ML-KEM-768", "").startswith("available") else "degraded",
        "time": utcnow().isoformat(),
        "environment": settings.environment,
        "database": database_ok,
        "cryptography": availability,
        "version": "0.9.0",
    }


@router.get("/info")
def info(principal: Principal = Depends(require_permission("dashboard:read"))) -> dict[str, Any]:
    return {
        "product": "QuantShield",
        "version": "0.9.0",
        "environment": settings.environment,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "database": settings.database_url.split("@")[-1],
        "fail_closed": settings.fail_closed,
        "require_gateway_signature": settings.require_gateway_signature,
        "algorithms": algorithms.inventory(),
        "components": [{"id": cid, "name": name, "status": status} for cid, name, status in COMPONENTS],
        "roles": {name: sorted(perms) for name, perms in ROLES.items()},
        "permission_catalog": PERMISSIONS,
        "severity_order": SEVERITY_ORDER,
        "scanner": event_service.scanner_status(),
        "anomaly": event_service.anomaly_status(),
        "limitations": [
            "TPM/remote attestation evidence is stored but quote signatures are not validated in this build.",
            "WebAuthn passkey registration is implemented; passwordless assertion login is experimental.",
            "Rate limiting and WebAuthn challenges are in-process, not distributed.",
            "Backups are hardened by permissions, not by WORM storage.",
            "SLH-DSA depends on an optional provider that the bundled cryptography library does not expose.",
        ],
    }


@router.get("/kat")
def kat(principal: Principal = Depends(require_permission("dashboard:read"))) -> dict[str, Any]:
    return dashboard_service.kat_report()


@router.get("/settings")
def list_settings(
    principal: Principal = Depends(require_permission("settings:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stored = {s.key: {"value": s.value, "description": s.description, "updated_at": s.updated_at.isoformat()} for s in db.execute(select(SystemSetting)).scalars()}
    defaults = {
        "session_ttl_minutes": settings.session_ttl_minutes,
        "max_failed_logins": settings.max_failed_logins,
        "lockout_minutes": settings.lockout_minutes,
        "fail_closed": settings.fail_closed,
        "anomaly_detection_enabled": settings.anomaly_detection_enabled,
        "yara_enabled": settings.yara_enabled,
        "require_gateway_signature": settings.require_gateway_signature,
    }
    return {"runtime": defaults, "stored": stored, "note": "Runtime settings come from environment variables (QS_*)."}


@router.put("/settings/{key}")
def update_setting(
    key: str,
    payload: SettingUpdate,
    principal: Principal = Depends(require_permission("settings:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    setting = db.get(SystemSetting, key)
    if setting is None:
        setting = SystemSetting(key=key, value=payload.value, description=payload.description or "", updated_by=principal.id)
        db.add(setting)
    else:
        setting.value = payload.value
        setting.updated_by = principal.id
        if payload.description:
            setting.description = payload.description
    from ..audit import record as audit_record

    audit_record(
        db,
        actor_type="user",
        actor_id=principal.id,
        action="system.setting.updated",
        resource_type="system_setting",
        resource_id=key,
        details={"value": payload.value},
    )
    db.commit()
    return {"key": key, "value": setting.value, "note": "Stored for auditability; restart-time environment values take precedence."}
