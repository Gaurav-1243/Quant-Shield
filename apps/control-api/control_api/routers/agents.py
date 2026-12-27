"""Server-agent enrolment, heartbeat, FIM and policy-sync endpoints."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from qs_schemas import (
    AgentEnrollmentRequest,
    AgentEnrollmentResponse,
    AgentHeartbeatRequest,
    EventType,
    FimBaselineRequest,
    FimReportRequest,
    InventoryReport,
    ProcessEventRequest,
    SecurityEventIn,
)

from ..audit import record as audit_record
from ..config import get_settings
from ..db import get_db
from ..deps import Principal, get_agent, require_permission
from ..models import (
    AccessPolicy,
    Agent,
    EnrollmentToken,
    FimTarget,
    ProtectedResource,
    SecurityEvent,
)
from ..security import generate_api_key, hash_token, utcnow
from ..serializers import agent_out, event_out
from ..services import events as event_service

router = APIRouter(prefix="/api/agents", tags=["agents"])
settings = get_settings()


class AgentRevoke(BaseModel):
    reason: str = "administrative revocation"


class ScanRequest(BaseModel):
    path: str


@router.get("")
def list_agents(
    principal: Principal = Depends(require_permission("agents:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    agents = db.execute(select(Agent).order_by(Agent.created_at.desc())).scalars().all()
    return {"items": [agent_out(a) for a in agents]}


@router.post("/enroll", response_model=AgentEnrollmentResponse)
def enroll(payload: AgentEnrollmentRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    token_digest = hash_token(payload.enrollment_token)
    token = db.execute(select(EnrollmentToken).where(EnrollmentToken.token_hash == token_digest)).scalar_one_or_none()
    if token is None or token.kind != "agent":
        raise HTTPException(status_code=401, detail="Invalid enrolment token")
    expires = token.expires_at if token.expires_at.tzinfo else token.expires_at.replace(tzinfo=UTC)
    if expires < utcnow():
        raise HTTPException(status_code=401, detail="Enrolment token has expired")
    if token.uses >= token.max_uses:
        raise HTTPException(status_code=401, detail="Enrolment token has been fully used")
    agent_id = f"agent-{payload.hostname}-{hashlib.sha256(payload.public_key_b64.encode()).hexdigest()[:8]}"
    existing = db.execute(select(Agent).where(Agent.agent_id == agent_id)).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail="This host is already enrolled")
    raw_key, digest, prefix = generate_api_key("qsag")
    agent = Agent(
        agent_id=agent_id,
        hostname=payload.hostname,
        os_name=payload.os_name,
        os_version=payload.os_version,
        agent_version=payload.agent_version,
        status="active",
        api_key_hash=digest,
        api_key_prefix=prefix,
        public_key_b64=payload.public_key_b64,
        labels=payload.labels,
        policy_version="1",
    )
    db.add(agent)
    token.uses += 1
    token.used_at = utcnow()
    db.flush()
    audit_record(
        db,
        actor_type="system",
        actor_id=None,
        action="agent.enrolled",
        resource_type="agent",
        resource_id=agent.agent_id,
        details={"hostname": payload.hostname, "os": payload.os_name},
    )
    event_service.ingest(
        db,
        SecurityEventIn(
            event_type=EventType.AGENT_ENROLLED,
            severity="info",
            source="control-api",
            message=f"Server agent enrolled from host '{payload.hostname}'",
            subject=payload.hostname,
            agent_id=agent.agent_id,
            metadata={"os": payload.os_name, "version": payload.agent_version},
        ),
    )
    db.commit()
    return {"agent_id": agent.agent_id, "api_key": raw_key, "policy_version": "1", "heartbeat_interval_seconds": 60}


# --------------------------------------------------------------- machine plane


@router.post("/heartbeat")
def heartbeat(
    payload: AgentHeartbeatRequest,
    agent: Agent = Depends(get_agent),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    agent.last_heartbeat_at = utcnow()
    agent.status = "active"
    agent.policy_version = payload.policy_version or agent.policy_version
    agent.health = payload.health or {}
    if payload.inventory:
        agent.inventory = payload.inventory
    db.commit()
    return {
        "acknowledged": True,
        "server_time": utcnow().isoformat(),
        "policy_version": _policy_version(db),
        "collect_fim": True,
        "heartbeat_interval_seconds": settings.agent_heartbeat_interval_seconds,
    }


@router.post("/inventory")
def inventory(
    payload: InventoryReport,
    agent: Agent = Depends(get_agent),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    agent.inventory = payload.model_dump(mode="json")
    db.commit()
    return {"stored": True}


@router.post("/fim/baseline")
def fim_baseline(
    payload: FimBaselineRequest,
    agent: Agent = Depends(get_agent),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    created = []
    for raw_path in payload.paths:
        path = Path(raw_path)
        if not path.is_file():
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        target = db.execute(
            select(FimTarget).where(FimTarget.agent_id == agent.agent_id, FimTarget.path == raw_path)
        ).scalar_one_or_none()
        if target is None:
            target = FimTarget(agent_id=agent.agent_id, path=raw_path)
            db.add(target)
        target.baseline_sha256 = digest
        target.baseline_size = path.stat().st_size
        target.baseline_at = utcnow()
        target.last_status = "baseline"
        created.append({"path": raw_path, "sha256": digest})
    event_service.ingest(
        db,
        SecurityEventIn(
            event_type=EventType.FIM_BASELINE,
            severity="info",
            source=f"agent:{agent.hostname}",
            message=f"FIM baseline recorded for {len(created)} paths",
            agent_id=agent.agent_id,
            metadata={"paths": [c["path"] for c in created]},
        ),
    )
    db.commit()
    return {"baseline": created}


@router.post("/fim/report")
def fim_report(
    payload: FimReportRequest,
    agent: Agent = Depends(get_agent),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    findings = []
    for change in payload.changes:
        path = change.get("path")
        if not path:
            continue
        target = db.execute(
            select(FimTarget).where(FimTarget.agent_id == agent.agent_id, FimTarget.path == path)
        ).scalar_one_or_none()
        local = Path(path)
        current = hashlib.sha256(local.read_bytes()).hexdigest() if local.is_file() else None
        if target is None:
            continue
        changed = current != target.baseline_sha256
        target.last_checked_at = utcnow()
        target.last_status = "modified" if changed else "unchanged"
        if changed:
            findings.append({"path": path, "expected": target.baseline_sha256, "observed": current})
    if findings:
        event_service.ingest(
            db,
            SecurityEventIn(
                event_type=EventType.FIM_CHANGE,
                severity="high",
                source=f"agent:{agent.hostname}",
                message=f"{len(findings)} monitored file(s) changed on {agent.hostname}",
                agent_id=agent.agent_id,
                metadata={"changes": findings, "suspicious": True},
            ),
        )
    db.commit()
    return {"findings": findings, "checked": len(payload.changes)}


@router.post("/process-events")
def process_events(
    payload: list[ProcessEventRequest],
    agent: Agent = Depends(get_agent),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stored = 0
    for process in payload:
        severity = "high" if process.suspicious else "info"
        event_service.ingest(
            db,
            SecurityEventIn(
                event_type=EventType.PROCESS_EVENT,
                severity=severity,
                source=f"agent:{agent.hostname}",
                message=f"process {process.name} (pid {process.pid})" + (f": {process.reason}" if process.reason else ""),
                agent_id=agent.agent_id,
                metadata={**process.model_dump(), "suspicious": process.suspicious},
            ),
            detect=process.suspicious,
        )
        stored += 1
    return {"stored": stored}


@router.post("/scan")
def scan(
    payload: ScanRequest,
    agent: Agent = Depends(get_agent),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    result = event_service.scan_artifact(payload.path)
    if result["infected"]:
        event_service.ingest(
            db,
            SecurityEventIn(
                event_type=EventType.MALWARE_DETECTED,
                severity="critical",
                source=f"agent:{agent.hostname}",
                message=f"Malware signature detected on {agent.hostname}: {payload.path}",
                agent_id=agent.agent_id,
                metadata={"engine": result["engine"], "matches": result["matches"], "path": payload.path},
            ),
        )
    return result


@router.get("/policy")
def policy_sync(agent: Agent = Depends(get_agent), db: Session = Depends(get_db)) -> dict[str, Any]:
    policies = [
        {
            "id": p.id,
            "name": p.name,
            "priority": p.priority,
            "decision": p.decision,
            "resources": p.resources,
            "actions": p.actions,
            "conditions": p.conditions,
            "obligations": p.obligations,
            "enabled": p.enabled,
        }
        for p in db.execute(select(AccessPolicy).where(AccessPolicy.enabled.is_(True))).scalars()
    ]
    resources = [
        {"identifier": r.identifier, "classification": r.classification, "sensitivity": r.sensitivity}
        for r in db.execute(select(ProtectedResource)).scalars()
    ]
    return {
        "agent_id": agent.agent_id,
        "policy_version": _policy_version(db),
        "policies": policies,
        "resources": resources,
        "enforcement_note": (
            "The agent enforces host-level controls derived from these policies. It never executes arbitrary "
            "remote commands and has no remote shell."
        ),
    }


# ----------------------------------------------------------------- admin plane


@router.post("/{agent_id}/revoke")
def revoke_agent(
    agent_id: str,
    payload: AgentRevoke,
    principal: Principal = Depends(require_permission("agents:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    agent = db.execute(select(Agent).where(Agent.agent_id == agent_id)).scalar_one_or_none()
    if agent is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    agent.status = "revoked"
    agent.revoked_at = utcnow()
    agent.revoked_reason = payload.reason
    audit_record(
        db,
        actor_type="user",
        actor_id=principal.id,
        action="agent.revoked",
        resource_type="agent",
        resource_id=agent.agent_id,
        details={"reason": payload.reason},
    )
    event_service.ingest(
        db,
        SecurityEventIn(
            event_type=EventType.AGENT_REVOKED,
            severity="medium",
            source="control-api",
            message=f"Agent '{agent.hostname}' revoked: {payload.reason}",
            agent_id=agent.agent_id,
            metadata={"reason": payload.reason},
        ),
    )
    db.commit()
    return {"agent": agent_out(agent)}


@router.get("/{agent_id}/fim")
def agent_fim(
    agent_id: str,
    principal: Principal = Depends(require_permission("agents:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    targets = db.execute(select(FimTarget).where(FimTarget.agent_id == agent_id)).scalars().all()
    return {
        "items": [
            {
                "path": t.path,
                "baseline_sha256": t.baseline_sha256,
                "baseline_at": t.baseline_at.isoformat() if t.baseline_at else None,
                "last_checked_at": t.last_checked_at.isoformat() if t.last_checked_at else None,
                "last_status": t.last_status,
            }
            for t in targets
        ]
    }


@router.get("/{agent_id}/events")
def agent_events(
    agent_id: str,
    limit: int = Query(default=50, le=200),
    principal: Principal = Depends(require_permission("agents:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    events = db.execute(
        select(SecurityEvent)
        .where(SecurityEvent.agent_id == agent_id)
        .order_by(SecurityEvent.occurred_at.desc())
        .limit(limit)
    ).scalars().all()
    return {"items": [event_out(e) for e in events]}


def _policy_version(db: Session) -> str:
    policies = db.execute(select(AccessPolicy).where(AccessPolicy.enabled.is_(True))).scalars().all()
    payload = json.dumps(
        sorted(
            [
                {"id": p.id, "version": p.version, "decision": p.decision, "resources": p.resources}
                for p in policies
            ],
            key=lambda item: item["id"],
        ),
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode()).hexdigest()[:16]
