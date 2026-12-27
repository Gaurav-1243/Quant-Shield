"""IdentityGuard administration: users and roles."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..audit import record as audit_record
from ..db import get_db
from ..deps import Principal, require_permission
from ..models import Role, User
from ..permissions import PERMISSIONS, ROLES, permissions_for_role
from ..security import hash_password, password_policy_errors
from ..serializers import user_out
from ..services import identity as identity_service

router = APIRouter(prefix="/api/users", tags=["users"])


class UserCreate(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=12)
    role: str = "user"
    groups: list[str] = Field(default_factory=list)


class UserUpdate(BaseModel):
    full_name: str | None = None
    role: str | None = None
    status: str | None = None
    groups: list[str] | None = None


class PasswordReset(BaseModel):
    new_password: str = Field(min_length=12)


@router.get("")
def list_users(
    q: str | None = Query(default=None),
    role: str | None = Query(default=None),
    status: str | None = Query(default=None),
    limit: int = Query(default=100, le=500),
    principal: Principal = Depends(require_permission("users:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(User)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(User.email.ilike(like), User.full_name.ilike(like)))
    if role:
        stmt = stmt.where(User.role == role)
    if status:
        stmt = stmt.where(User.status == status)
    users = db.execute(stmt.order_by(User.created_at.desc()).limit(limit)).scalars().all()
    return {"items": [user_out(u) for u in users], "total": len(users)}


@router.post("", status_code=201)
def create_user(
    payload: UserCreate,
    principal: Principal = Depends(require_permission("users:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if payload.role not in ROLES and payload.role not in ("security-admin",):
        raise HTTPException(status_code=422, detail=f"Unknown role '{payload.role}'")
    problems = password_policy_errors(payload.password)
    if problems:
        raise HTTPException(status_code=422, detail=f"Password requires: {', '.join(problems)}")
    email = payload.email.lower()
    if db.execute(select(User).where(User.email == email)).scalar_one_or_none():
        raise HTTPException(status_code=409, detail="A user with that email already exists")
    user = User(
        email=email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role=payload.role,
        status="active",
        groups=payload.groups or [payload.role],
        created_by=principal.id,
        must_change_password=True,
    )
    db.add(user)
    db.flush()
    audit_record(
        db,
        actor_type="user",
        actor_id=principal.id,
        action="identity.user.created",
        resource_type="user",
        resource_id=user.id,
        details={"email": email, "role": payload.role},
    )
    db.commit()
    db.refresh(user)
    return {"user": user_out(user), "permissions": sorted(permissions_for_role(user.role))}


@router.get("/roles")
def list_roles(principal: Principal = Depends(require_permission("users:read"))) -> dict[str, Any]:
    return {
        "items": [
            {
                "name": name,
                "description": description,
                "permissions": sorted(ROLE_PERMISSIONS.get(name, set())),
            }
            for name, description in ROLES.items()
        ],
        "permissions": [{"code": code, "description": desc} for code, desc in PERMISSIONS.items()],
    }


@router.get("/{user_id}")
def get_user(
    user_id: str,
    principal: Principal = Depends(require_permission("users:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    return {"user": user_out(user), "permissions": sorted(permissions_for_role(user.role))}


@router.patch("/{user_id}")
def update_user(
    user_id: str,
    payload: UserUpdate,
    principal: Principal = Depends(require_permission("users:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    changes: dict[str, Any] = {}
    if payload.full_name is not None:
        user.full_name = payload.full_name
        changes["full_name"] = payload.full_name
    if payload.role is not None:
        if payload.role not in ROLES:
            raise HTTPException(status_code=422, detail=f"Unknown role '{payload.role}'")
        if user.id == principal.id and payload.role != principal.role:
            raise HTTPException(status_code=400, detail="You cannot change your own role")
        user.role = payload.role
        changes["role"] = payload.role
    if payload.status is not None:
        if payload.status not in ("active", "disabled", "locked"):
            raise HTTPException(status_code=422, detail="status must be active, disabled or locked")
        if user.id == principal.id and payload.status != "active":
            raise HTTPException(status_code=400, detail="You cannot disable your own account")
        user.status = payload.status
        changes["status"] = payload.status
    if payload.groups is not None:
        user.groups = payload.groups
        changes["groups"] = payload.groups
    db.flush()
    audit_record(
        db,
        actor_type="user",
        actor_id=principal.id,
        action="identity.user.updated",
        resource_type="user",
        resource_id=user.id,
        details=changes,
    )
    db.commit()
    return {"user": user_out(user)}


@router.post("/{user_id}/reset-password")
def reset_password(
    user_id: str,
    payload: PasswordReset,
    principal: Principal = Depends(require_permission("users:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    problems = password_policy_errors(payload.new_password)
    if problems:
        raise HTTPException(status_code=422, detail=f"Password requires: {', '.join(problems)}")
    identity_service.set_password(db, user, payload.new_password, principal.id)
    user.must_change_password = True
    for session in user.sessions:
        if session.revoked_at is None:
            identity_service.revoke_session(db, session, actor_id=principal.id, reason="administrator password reset")
    db.commit()
    return {"status": "password_reset", "user_id": user.id}


@router.post("/{user_id}/disable")
def disable_user(
    user_id: str,
    principal: Principal = Depends(require_permission("users:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    if user.id == principal.id:
        raise HTTPException(status_code=400, detail="You cannot disable your own account")
    user.status = "disabled"
    revoked = 0
    for session in user.sessions:
        if session.revoked_at is None:
            session.revoked_at = session.revoked_at or None
            identity_service.revoke_session(db, session, actor_id=principal.id, reason="account disabled")
            revoked += 1
    audit_record(
        db,
        actor_type="user",
        actor_id=principal.id,
        action="identity.user.disabled",
        resource_type="user",
        resource_id=user.id,
        details={"sessions_revoked": revoked},
    )
    db.commit()
    return {"user": user_out(user), "sessions_revoked": revoked}


@router.post("/{user_id}/enable")
def enable_user(
    user_id: str,
    principal: Principal = Depends(require_permission("users:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    user.status = "active"
    user.failed_login_count = 0
    user.locked_until = None
    db.flush()
    audit_record(
        db,
        actor_type="user",
        actor_id=principal.id,
        action="identity.user.enabled",
        resource_type="user",
        resource_id=user.id,
    )
    db.commit()
    return {"user": user_out(user)}
