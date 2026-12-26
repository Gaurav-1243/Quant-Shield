"""Gateway administration and gateway-to-control-plane machine endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from qs_schemas import BatchIngest, DecisionRequest, GatewayHeartbeat

from ..audit import record as audit_record
from ..db import get_db
from ..deps import Principal, client_ip, get_gateway_node, require_permission
from ..models import GatewayNode
from ..security import generate_api_key, utcnow
from ..serializers import event_out, gateway_out
from ..services import access as access_service
from ..services import events as event_service

router = APIRouter(prefix="/api/gateways", tags=["gateway"])
machine = APIRouter(prefix="/api/gateway", tags=["gateway-machine"])


class GatewayCreate(BaseModel):
    node_id: str = Field(min_length=3, max_length=80)
    name: str = Field(min_length=3, max_length=120)
    scopes: list[str] = Field(default_factory=lambda: ["access:decide", "events:write", "heartbeat"])
    routes: list[str] = Field(default_factory=list)


@router.get("")
def list_nodes(
    principal: Principal = Depends(require_permission("gateways:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    nodes = db.execute(select(GatewayNode).order_by(GatewayNode.created_at.desc())).scalars().all()
    return {"items": [gateway_out(n) for n in nodes]}


@router.post("", status_code=201)
def register_node(
    payload: GatewayCreate,
    principal: Principal = Depends(require_permission("gateways:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if db.execute(select(GatewayNode).where(GatewayNode.node_id == payload.node_id)).scalar_one_or_none():
        raise HTTPException(status_code=409, detail="A gateway with that node_id already exists")
    raw_key, digest, prefix = generate_api_key("qsgw")
    node = GatewayNode(
        node_id=payload.node_id,
        name=payload.name,
        api_key_hash=digest,
        api_key_prefix=prefix,
        scopes=payload.scopes,
        status="active",
        version="0.9.0",
        routes=payload.routes,
    )
    db.add(node)
    audit_record(
        db,
        actor_type="user",
        actor_id=principal.id,
        action="gateway.registered",
        resource_type="gateway",
        resource_id=node.node_id,
        details={"scopes": payload.scopes},
    )
    db.commit()
    return {
        "gateway": gateway_out(node),
        "api_key": raw_key,
        "warning": "Store this key in the gateway's environment; it is shown only once.",
    }


@router.post("/{node_id}/revoke")
def revoke_node(
    node_id: str,
    principal: Principal = Depends(require_permission("gateways:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    node = db.execute(select(GatewayNode).where(GatewayNode.node_id == node_id)).scalar_one_or_none()
    if node is None:
        raise HTTPException(status_code=404, detail="Gateway not found")
    node.status = "revoked"
    node.revoked_at = utcnow()
    audit_record(
        db,
        actor_type="user",
        actor_id=principal.id,
        action="gateway.revoked",
        resource_type="gateway",
        resource_id=node.node_id,
    )
    db.commit()
    return {"gateway": gateway_out(node)}


# ---------------------------------------------------------------- machine plane


@machine.post("/decide")
def gateway_decide(
    payload: DecisionRequest,
    request: Request,
    node: GatewayNode = Depends(get_gateway_node),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if "access:decide" not in (node.scopes or []):
        raise HTTPException(status_code=403, detail="Gateway credential lacks the access:decide scope")
    node.last_seen_at = utcnow()
    node.requests_served = (node.requests_served or 0) + 1
    result = access_service.decide(
        db,
        resource=payload.resource,
        action=payload.action,
        session_token=payload.session_token,
        user_id=payload.user_id,
        device_uid=payload.device_uid,
        ip_address=payload.ip_address or client_ip(request),
        gateway_id=node.node_id,
        mfa_verified=payload.mfa_verified,
    )
    if not result["allowed"]:
        node.requests_denied = (node.requests_denied or 0) + 1
    db.commit()
    return result


@machine.post("/events")
def gateway_events(
    payload: BatchIngest,
    node: GatewayNode = Depends(get_gateway_node),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if "events:write" not in (node.scopes or []):
        raise HTTPException(status_code=403, detail="Gateway credential lacks the events:write scope")
    node.last_seen_at = utcnow()
    events = event_service.ingest_many(db, payload.events, source=f"gateway:{node.node_id}")
    return {"ingested": len(events), "ids": [e.id for e in events]}


@machine.post("/heartbeat")
def gateway_heartbeat(
    payload: GatewayHeartbeat,
    node: GatewayNode = Depends(get_gateway_node),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if payload.node_id != node.node_id:
        raise HTTPException(status_code=400, detail="Heartbeat node_id does not match the authenticated gateway")
    node.last_seen_at = utcnow()
    node.version = payload.version
    node.routes = payload.routes
    node.requests_served = payload.requests_served
    node.requests_denied = payload.requests_denied
    db.commit()
    policy_count = len(db.execute(select(GatewayNode)).scalars().all())
    return {
        "acknowledged": True,
        "server_time": utcnow().isoformat(),
        "fail_closed": True,
        "gateway_nodes": policy_count,
    }
