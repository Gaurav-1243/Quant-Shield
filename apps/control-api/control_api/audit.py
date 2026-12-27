"""Tamper-evident audit log.

Every entry stores the hash of the previous entry and the hash of its own
canonical payload, forming a hash chain. Editing, deleting or reordering rows
breaks :func:`verify_chain`. The chain is also checked on demand from the
administrative API and a failure raises a critical security event.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import AuditLog

GENESIS_HASH = "0" * 64


def canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def compute_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    return hashlib.sha256((prev_hash + canonical(payload)).encode()).hexdigest()


def record(
    db: Session,
    *,
    actor_type: str,
    actor_id: str | None,
    action: str,
    resource_type: str = "",
    resource_id: str | None = None,
    outcome: str = "success",
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
    ts: datetime | None = None,
) -> AuditLog:
    last = db.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(1)).scalar_one_or_none()
    prev_hash = last.entry_hash if last else GENESIS_HASH
    ts = ts or datetime.now(UTC)
    payload = {
        "ts": ts.isoformat(),
        "actor_type": actor_type,
        "actor_id": actor_id,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "outcome": outcome,
        "ip": ip_address,
        "details": details or {},
    }
    entry = AuditLog(
        ts=ts,
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        ip_address=ip_address,
        details=details or {},
        prev_hash=prev_hash,
        entry_hash=compute_hash(prev_hash, payload),
    )
    db.add(entry)
    db.flush()
    return entry


def verify_chain(db: Session, limit: int | None = None) -> dict[str, Any]:
    """Recompute the chain and report the first inconsistency, if any."""
    stmt = select(AuditLog).order_by(AuditLog.id.asc())
    if limit:
        stmt = stmt.limit(limit)
    entries = db.execute(stmt).scalars().all()
    prev = GENESIS_HASH
    for entry in entries:
        payload = {
            "ts": entry.ts.isoformat() if entry.ts.tzinfo else entry.ts.replace(tzinfo=UTC).isoformat(),
            "actor_type": entry.actor_type,
            "actor_id": entry.actor_id,
            "action": entry.action,
            "resource_type": entry.resource_type,
            "resource_id": entry.resource_id,
            "outcome": entry.outcome,
            "ip": entry.ip_address,
            "details": entry.details or {},
        }
        expected = compute_hash(prev, payload)
        if entry.prev_hash != prev or entry.entry_hash != expected:
            return {
                "valid": False,
                "checked": len(entries),
                "first_bad_entry": entry.id,
                "reason": "hash chain mismatch (entry was modified, removed or reordered)",
            }
        prev = entry.entry_hash
    return {"valid": True, "checked": len(entries), "head": prev, "first_bad_entry": None, "reason": None}
