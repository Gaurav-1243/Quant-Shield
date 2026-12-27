"""Dashboard aggregation endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..db import get_db
from ..deps import Principal, require_permission
from ..services import dashboard as dashboard_service

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/overview")
def overview(
    principal: Principal = Depends(require_permission("dashboard:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    data = dashboard_service.overview(db)
    data["viewer"] = {
        "email": principal.user.email,
        "role": principal.role,
        "permissions": sorted(principal.permissions),
    }
    return data


@router.get("/kat")
def kat(principal: Principal = Depends(require_permission("dashboard:read"))) -> dict[str, Any]:
    return dashboard_service.kat_report()
