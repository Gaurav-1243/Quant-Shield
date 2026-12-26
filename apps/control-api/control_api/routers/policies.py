"""AccessGuard administration: policy CRUD with versioning and decision history."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import record as audit_record
from ..db import get_db
from ..deps import Principal, require_permission
from ..models import AccessPolicy, PolicyDecisionRecord, PolicyVersion, ProtectedResource
from ..serializers import decision_out, policy_out, resource_out
from ..services import events as event_service
from qs_schemas import EventType, SecurityEventIn

router = APIRouter(prefix="/api", tags=["access"])

DECISIONS = ("ALLOW", "DENY", "STEP_UP", "RESTRICT", "QUARANTINE")


class PolicyCreate(BaseModel):
    name: str = Field(min_length=3, max_length=160)
    description: str = ""
    priority: int = Field(default=100, ge=1, le=1000)
    decision: str = "ALLOW"
    resources: list[str] = Field(default_factory=lambda: ["*"])
    actions: list[str] = Field(default_factory=lambda: ["*"])
    roles: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    conditions: dict[str, Any] = Field(default_factory=dict)
    obligations: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True


class PolicyUpdate(PolicyCreate):
    note: str = ""


class ToggleRequest(BaseModel):
    enabled: bool


class ResourceCreate(BaseModel):
    name: str
    identifier: str
    classification: str = "internal"
    sensitivity: str = "standard"
    gateway_route: str | None = None
    allowed_roles: list[str] = Field(default_factory=list)
    description: str = ""


@router.get("/policies")
def list_policies(
    principal: Principal = Depends(require_permission("policies:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policies = db.execute(select(AccessPolicy).order_by(AccessPolicy.priority, AccessPolicy.name)).scalars().all()
    return {"items": [policy_out(p) for p in policies], "decisions": list(DECISIONS)}


@router.post("/policies", status_code=201)
def create_policy(
    payload: PolicyCreate,
    principal: Principal = Depends(require_permission("policies:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if payload.decision not in DECISIONS:
        raise HTTPException(status_code=422, detail=f"decision must be one of {DECISIONS}")
    if db.execute(select(AccessPolicy).where(AccessPolicy.name == payload.name)).scalar_one_or_none():
        raise HTTPException(status_code=409, detail="A policy with that name already exists")
    policy = AccessPolicy(
        name=payload.name,
        description=payload.description,
        priority=payload.priority,
        decision=payload.decision,
        resources=payload.resources,
        actions=payload.actions,
        roles=payload.roles,
        users=payload.users,
        conditions=payload.conditions,
        obligations=payload.obligations,
        enabled=payload.enabled,
        version=1,
        created_by=principal.id,
    )
    db.add(policy)
    db.flush()
    _snapshot(db, policy, principal.id, note="created")
    audit_record(
        db,
        actor_type="user",
        actor_id=principal.id,
        action="policy.created",
        resource_type="access_policy",
        resource_id=policy.id,
        details={"name": policy.name, "decision": policy.decision},
    )
    event_service.ingest(
        db,
        SecurityEventIn(
            event_type=EventType.POLICY_CHANGED,
            severity="medium",
            source="control-api",
            message=f"Policy '{policy.name}' created ({policy.decision})",
            user_id=principal.id,
            metadata={"policy_id": policy.id, "action": "created", "decision": policy.decision},
        ),
    )
    db.commit()
    db.refresh(policy)
    return {"policy": policy_out(policy)}


@router.get("/policies/{policy_id}")
def get_policy(
    policy_id: str,
    principal: Principal = Depends(require_permission("policies:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = db.get(AccessPolicy, policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail="Policy not found")
    versions = db.execute(
        select(PolicyVersion).where(PolicyVersion.policy_id == policy_id).order_by(PolicyVersion.version.desc())
    ).scalars().all()
    return {
        "policy": policy_out(policy),
        "versions": [
            {
                "version": v.version,
                "note": v.note,
                "created_at": v.created_at.isoformat(),
                "created_by": v.created_by,
                "document": v.document,
            }
            for v in versions
        ],
    }


@router.put("/policies/{policy_id}")
def update_policy(
    policy_id: str,
    payload: PolicyUpdate,
    principal: Principal = Depends(require_permission("policies:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = db.get(AccessPolicy, policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail="Policy not found")
    if payload.decision not in DECISIONS:
        raise HTTPException(status_code=422, detail=f"decision must be one of {DECISIONS}")
    policy.name = payload.name
    policy.description = payload.description
    policy.priority = payload.priority
    policy.decision = payload.decision
    policy.resources = payload.resources
    policy.actions = payload.actions
    policy.roles = payload.roles
    policy.users = payload.users
    policy.conditions = payload.conditions
    policy.obligations = payload.obligations
    policy.enabled = payload.enabled
    policy.version += 1
    _snapshot(db, policy, principal.id, note=payload.note or "updated")
    db.flush()
    audit_record(
        db,
        actor_type="user",
        actor_id=principal.id,
        action="policy.updated",
        resource_type="access_policy",
        resource_id=policy.id,
        details={"version": policy.version, "note": payload.note},
    )
    event_service.ingest(
        db,
        SecurityEventIn(
            event_type=EventType.POLICY_CHANGED,
            severity="medium",
            source="control-api",
            message=f"Policy '{policy.name}' updated to version {policy.version}",
            user_id=principal.id,
            metadata={"policy_id": policy.id, "action": "updated", "version": policy.version},
        ),
    )
    db.commit()
    return {"policy": policy_out(policy)}


@router.post("/policies/{policy_id}/toggle")
def toggle_policy(
    policy_id: str,
    payload: ToggleRequest,
    principal: Principal = Depends(require_permission("policies:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = db.get(AccessPolicy, policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail="Policy not found")
    policy.enabled = payload.enabled
    policy.version += 1
    _snapshot(db, policy, principal.id, note=f"{'enabled' if payload.enabled else 'disabled'}")
    audit_record(
        db,
        actor_type="user",
        actor_id=principal.id,
        action="policy.toggled",
        resource_type="access_policy",
        resource_id=policy.id,
        details={"enabled": payload.enabled},
    )
    db.commit()
    return {"policy": policy_out(policy)}


@router.get("/policy-decisions")
def list_decisions(
    decision: str | None = Query(default=None),
    limit: int = Query(default=50, le=500),
    principal: Principal = Depends(require_permission("policies:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(PolicyDecisionRecord)
    if decision:
        stmt = stmt.where(PolicyDecisionRecord.decision == decision.upper())
    records = db.execute(stmt.order_by(PolicyDecisionRecord.evaluated_at.desc()).limit(limit)).scalars().all()
    return {"items": [decision_out(r) for r in records]}


@router.get("/resources")
def list_resources(
    principal: Principal = Depends(require_permission("policies:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    resources = db.execute(select(ProtectedResource).order_by(ProtectedResource.name)).scalars().all()
    return {"items": [resource_out(r) for r in resources]}


@router.post("/resources", status_code=201)
def create_resource(
    payload: ResourceCreate,
    principal: Principal = Depends(require_permission("policies:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if db.execute(
        select(ProtectedResource).where(ProtectedResource.identifier == payload.identifier)
    ).scalar_one_or_none():
        raise HTTPException(status_code=409, detail="A resource with that identifier already exists")
    resource = ProtectedResource(
        name=payload.name,
        identifier=payload.identifier,
        classification=payload.classification,
        sensitivity=payload.sensitivity,
        gateway_route=payload.gateway_route,
        allowed_roles=payload.allowed_roles,
        description=payload.description,
        owner_id=principal.id,
    )
    db.add(resource)
    audit_record(
        db,
        actor_type="user",
        actor_id=principal.id,
        action="resource.created",
        resource_type="protected_resource",
        resource_id=resource.identifier,
        details={"classification": payload.classification},
    )
    db.commit()
    return {"resource": resource_out(resource)}


def _snapshot(db: Session, policy: AccessPolicy, actor_id: str | None, *, note: str) -> None:
    db.add(
        PolicyVersion(
            policy_id=policy.id,
            version=policy.version,
            document={
                "name": policy.name,
                "description": policy.description,
                "priority": policy.priority,
                "decision": policy.decision,
                "resources": policy.resources,
                "actions": policy.actions,
                "roles": policy.roles,
                "users": policy.users,
                "conditions": policy.conditions,
                "obligations": policy.obligations,
                "enabled": policy.enabled,
            },
            note=note,
            created_by=actor_id,
        )
    )
