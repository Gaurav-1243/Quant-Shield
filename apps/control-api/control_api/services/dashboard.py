"""Aggregations for the administrative operations dashboard."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from qs_crypto import algorithms, run_kat

from ..audit import verify_chain
from ..config import get_settings
from ..models import (
    Agent,
    Alert,
    AuditLog,
    Backup,
    CryptoKey,
    Device,
    GatewayNode,
    Incident,
    PolicyDecisionRecord,
    ProtectedFile,
    SecurityEvent,
    User,
    UserSession,
)
from ..security import utcnow
from . import events as event_service

settings = get_settings()


def _count(db: Session, model, *where) -> int:
    stmt = select(func.count()).select_from(model)
    for condition in where:
        stmt = stmt.where(condition)
    return int(db.execute(stmt).scalar_one())


def overview(db: Session) -> dict[str, Any]:
    now = utcnow()
    day_ago = now - timedelta(hours=24)
    hour_ago = now - timedelta(hours=1)

    users_total = _count(db, User)
    users_active = _count(db, User, User.status == "active")
    devices_total = _count(db, Device)
    devices_trusted = _count(db, Device, Device.status == "trusted")
    devices_pending = _count(db, Device, Device.status == "pending")
    devices_revoked = _count(db, Device, Device.status == "revoked")
    active_sessions = _count(db, UserSession, UserSession.revoked_at.is_(None), UserSession.expires_at > now)

    events_24h = _count(db, SecurityEvent, SecurityEvent.occurred_at >= day_ago)
    events_1h = _count(db, SecurityEvent, SecurityEvent.occurred_at >= hour_ago)
    critical_alerts = _count(db, Alert, Alert.severity == "critical", Alert.status == "open")
    open_alerts = _count(db, Alert, Alert.status == "open")
    open_incidents = _count(db, Incident, Incident.status.in_(("open", "investigating")))
    denied_24h = _count(
        db,
        PolicyDecisionRecord,
        PolicyDecisionRecord.decision.in_(("DENY", "QUARANTINE")),
        PolicyDecisionRecord.evaluated_at >= day_ago,
    )
    decisions_24h = _count(db, PolicyDecisionRecord, PolicyDecisionRecord.evaluated_at >= day_ago)

    gateways = db.execute(select(GatewayNode)).scalars().all()
    gateway_health = [
        {
            "node_id": g.node_id,
            "name": g.name,
            "status": "healthy"
            if g.status == "active" and g.last_seen_at and (now - _aware(g.last_seen_at)) < timedelta(minutes=10)
            else ("degraded" if g.status == "active" else "revoked"),
            "last_seen_at": g.last_seen_at.isoformat() if g.last_seen_at else None,
            "requests_served": g.requests_served,
            "requests_denied": g.requests_denied,
        }
        for g in gateways
    ]
    agents = db.execute(select(Agent)).scalars().all()
    agent_health = [
        {
            "agent_id": a.agent_id,
            "hostname": a.hostname,
            "status": "healthy"
            if a.status == "active" and a.last_heartbeat_at and (now - _aware(a.last_heartbeat_at)) < timedelta(minutes=5)
            else ("stale" if a.status == "active" else a.status),
            "last_heartbeat_at": a.last_heartbeat_at.isoformat() if a.last_heartbeat_at else None,
            "policy_version": a.policy_version,
        }
        for a in agents
    ]

    files = db.execute(select(ProtectedFile)).scalars().all()
    total_versions = sum(len(f.versions) for f in files)
    tampered = sum(1 for f in files if f.last_integrity_status == "tampered")
    verified = sum(1 for f in files if f.last_integrity_status == "verified")

    recent_backup = db.execute(select(Backup).order_by(Backup.created_at.desc()).limit(1)).scalars().first()
    backups_total = _count(db, Backup)
    keys_active = _count(db, CryptoKey, CryptoKey.status == "active")

    audit_check = verify_chain(db, limit=500)

    series = _event_series(db, hours=24)
    severity_counts = {
        severity: _count(db, Alert, Alert.severity == severity, Alert.status == "open")
        for severity in ("critical", "high", "medium", "low")
    }
    decision_counts = {
        decision: _count(db, PolicyDecisionRecord, PolicyDecisionRecord.decision == decision,
                         PolicyDecisionRecord.evaluated_at >= day_ago)
        for decision in ("ALLOW", "DENY", "STEP_UP", "RESTRICT", "QUARANTINE")
    }

    recent_events = [
        {
            "id": e.id,
            "event_type": e.event_type,
            "severity": e.severity,
            "message": e.message,
            "occurred_at": e.occurred_at.isoformat(),
            "source": e.source,
        }
        for e in db.execute(
            select(SecurityEvent).order_by(SecurityEvent.occurred_at.desc()).limit(12)
        ).scalars()
    ]
    recent_audit = [
        {
            "id": a.id,
            "ts": a.ts.isoformat(),
            "actor_type": a.actor_type,
            "action": a.action,
            "resource_type": a.resource_type,
            "outcome": a.outcome,
        }
        for a in db.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(10)).scalars()
    ]

    crypto_availability = algorithms.availability()

    return {
        "generated_at": now.isoformat(),
        "totals": {
            "users": users_total,
            "users_active": users_active,
            "devices": devices_total,
            "devices_trusted": devices_trusted,
            "devices_pending": devices_pending,
            "devices_revoked": devices_revoked,
            "active_sessions": active_sessions,
            "events_24h": events_24h,
            "events_1h": events_1h,
            "open_alerts": open_alerts,
            "critical_alerts": critical_alerts,
            "open_incidents": open_incidents,
            "denied_24h": denied_24h,
            "decisions_24h": decisions_24h,
            "protected_files": len(files),
            "protected_versions": total_versions,
            "files_tampered": tampered,
            "files_verified": verified,
            "keys_active": keys_active,
            "backups": backups_total,
        },
        "health": {
            "control_plane": {"status": "operational"},
            "database": {"status": "operational", "backend": settings.database_url.split(":")[0]},
            "policy_engine": {"status": "operational"},
            "cryptography": {
                "status": "operational" if crypto_availability.get("ML-KEM-768", "").startswith("available") else "degraded",
                "algorithms": crypto_availability,
            },
            "threat_guard": {"status": "operational", **event_service.anomaly_status()},
            "malware_scanner": event_service.scanner_status(),
            "audit_chain": {"status": "intact" if audit_check["valid"] else "broken", **audit_check},
        },
        "gateways": gateway_health,
        "agents": agent_health,
        "protection": {
            "status": "healthy" if tampered == 0 else "attention-required",
            "tampered": tampered,
            "verified": verified,
            "total": len(files),
        },
        "backup": {
            "status": "configured" if backups_total else "no-backups-yet",
            "last_backup": {
                "id": recent_backup.id,
                "name": recent_backup.name,
                "created_at": recent_backup.created_at.isoformat(),
                "verified_at": recent_backup.verified_at.isoformat() if recent_backup.verified_at else None,
                "status": recent_backup.status,
            }
            if recent_backup
            else None,
        },
        "series": series,
        "alerts_by_severity": severity_counts,
        "decisions_24h": decision_counts,
        "recent_events": recent_events,
        "recent_audit": recent_audit,
    }


def _aware(value):
    from datetime import UTC

    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _event_series(db: Session, *, hours: int = 24) -> list[dict[str, Any]]:
    now = utcnow()
    buckets: list[dict[str, Any]] = []
    for offset in range(hours - 1, -1, -1):
        start = now - timedelta(hours=offset)
        start = start.replace(minute=0, second=0, microsecond=0)
        end = start + timedelta(hours=1)
        total = _count(db, SecurityEvent, SecurityEvent.occurred_at >= start, SecurityEvent.occurred_at < end)
        high = _count(
            db,
            SecurityEvent,
            SecurityEvent.occurred_at >= start,
            SecurityEvent.occurred_at < end,
            SecurityEvent.severity.in_(("high", "critical")),
        )
        buckets.append({"hour": start.isoformat(), "events": total, "high_severity": high})
    return buckets


def kat_report() -> dict[str, Any]:
    return run_kat()
