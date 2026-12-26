"""Consistent JSON shapes for API responses."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from .models import (
    Agent,
    Alert,
    AuditLog,
    Backup,
    CryptoKey,
    Device,
    FileVersion,
    GatewayNode,
    Incident,
    ProtectedFile,
    ProtectedResource,
    SecurityEvent,
    User,
    UserSession,
)


def iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.isoformat()


def user_out(user: User, *, include_roles: bool = True) -> dict[str, Any]:
    data = {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "status": user.status,
        "groups": user.groups or [],
        "mfa_enabled": user.mfa_enabled,
        "failed_login_count": user.failed_login_count,
        "locked_until": iso(user.locked_until),
        "last_login_at": iso(user.last_login_at),
        "created_at": iso(user.created_at),
        "updated_at": iso(user.updated_at),
    }
    if include_roles:
        data["role_description"] = None
    return data


def session_out(session: UserSession) -> dict[str, Any]:
    return {
        "id": session.id,
        "user_id": session.user_id,
        "device_id": session.device_id,
        "created_at": iso(session.created_at),
        "expires_at": iso(session.expires_at),
        "last_seen_at": iso(session.last_seen_at),
        "revoked_at": iso(session.revoked_at),
        "mfa_verified": session.mfa_verified,
        "ip_address": session.ip_address,
        "user_agent": session.user_agent,
        "active": session.active,
    }


def device_out(device: Device, *, include_credentials: bool = False) -> dict[str, Any]:
    data = {
        "id": device.id,
        "device_uid": device.device_uid,
        "name": device.name,
        "platform": device.platform,
        "os_version": device.os_version,
        "status": device.status,
        "trust_level": device.trust_level,
        "attestation_type": device.attestation_type,
        "attestation_evidence": device.attestation_evidence or {},
        "signing_algorithm": device.signing_algorithm,
        "key_fingerprint": device.key_fingerprint,
        "has_public_key": bool(device.public_key_b64),
        "owner_user_id": device.owner_user_id,
        "owner_email": device.owner.email if device.owner else None,
        "enrolled_at": iso(device.enrolled_at),
        "last_seen_at": iso(device.last_seen_at),
        "revoked_at": iso(device.revoked_at),
        "revoked_reason": device.revoked_reason,
        "notes": device.notes,
        "created_at": iso(device.created_at),
    }
    if include_credentials:
        data["credentials"] = [
            {
                "id": c.id,
                "type": c.credential_type,
                "fingerprint": c.fingerprint,
                "status": c.status,
                "issued_at": iso(c.issued_at),
                "revoked_at": iso(c.revoked_at),
            }
            for c in device.credentials
        ]
    return data


def key_out(key: CryptoKey) -> dict[str, Any]:
    return {
        "id": key.id,
        "key_id": key.key_id,
        "purpose": key.purpose,
        "algorithm": key.algorithm,
        "status": key.status,
        "version": key.version,
        "owner_type": key.owner_type,
        "owner_id": key.owner_id,
        "public_key_b64": key.public_key_b64,
        "rotated_from": key.rotated_from,
        "rotated_at": iso(key.rotated_at),
        "revoked_at": iso(key.revoked_at),
        "use_count": key.use_count,
        "last_used_at": iso(key.last_used_at),
        "created_at": iso(key.created_at),
        "metadata": key.key_meta or {},
    }


def policy_out(policy) -> dict[str, Any]:
    return {
        "id": policy.id,
        "name": policy.name,
        "description": policy.description,
        "version": policy.version,
        "priority": policy.priority,
        "decision": policy.decision,
        "resources": policy.resources or [],
        "actions": policy.actions or [],
        "roles": policy.roles or [],
        "users": policy.users or [],
        "conditions": policy.conditions or {},
        "obligations": policy.obligations or {},
        "enabled": policy.enabled,
        "created_at": iso(policy.created_at),
        "updated_at": iso(policy.updated_at),
    }


def decision_out(record) -> dict[str, Any]:
    return {
        "id": record.id,
        "user_id": record.user_id,
        "device_id": record.device_id,
        "session_id": record.session_id,
        "resource": record.resource,
        "action": record.action,
        "classification": record.classification,
        "decision": record.decision,
        "reasons": record.reasons or [],
        "obligations": record.obligations or {},
        "risk_score": record.risk_score,
        "matched_policy_id": record.matched_policy_id,
        "latency_ms": record.latency_ms,
        "gateway_id": record.gateway_id,
        "ip_address": record.ip_address,
        "evaluated_at": iso(record.evaluated_at),
    }


def resource_out(resource: ProtectedResource) -> dict[str, Any]:
    return {
        "id": resource.id,
        "name": resource.name,
        "identifier": resource.identifier,
        "classification": resource.classification,
        "sensitivity": resource.sensitivity,
        "gateway_route": resource.gateway_route,
        "allowed_roles": resource.allowed_roles or [],
        "description": resource.description,
        "owner_id": resource.owner_id,
        "created_at": iso(resource.created_at),
    }


def file_out(file: ProtectedFile, *, include_versions: bool = False) -> dict[str, Any]:
    version = file.versions[-1] if file.versions else None
    data = {
        "id": file.id,
        "name": file.name,
        "classification": file.classification,
        "owner_id": file.owner_id,
        "current_version": file.current_version,
        "status": file.status,
        "last_verified_at": iso(file.last_verified_at),
        "last_integrity_status": file.last_integrity_status,
        "description": file.description,
        "created_at": iso(file.created_at),
        "size_bytes": version.size_bytes if version else 0,
        "sha256": version.sha256 if version else None,
        "key_id": version.key_id if version else None,
        "algorithm": version.algorithm if version else None,
        "envelope_mode": version.envelope_mode if version else None,
        "kem_algorithm": version.kem_algorithm if version else None,
        "version_count": len(file.versions),
    }
    if include_versions:
        data["versions"] = [version_out(v) for v in file.versions]
    return data


def version_out(version: FileVersion) -> dict[str, Any]:
    return {
        "id": version.id,
        "version": version.version,
        "size_bytes": version.size_bytes,
        "encrypted_size": version.encrypted_size,
        "sha256": version.sha256,
        "encrypted_sha256": version.encrypted_sha256,
        "storage_path": version.storage_path,
        "key_id": version.key_id,
        "algorithm": version.algorithm,
        "envelope_mode": version.envelope_mode,
        "kem_algorithm": version.kem_algorithm,
        "manifest_id": version.manifest_id,
        "status": version.status,
        "created_at": iso(version.created_at),
        "created_by": version.created_by,
    }


def event_out(event: SecurityEvent) -> dict[str, Any]:
    return {
        "id": event.id,
        "event_type": event.event_type,
        "severity": event.severity,
        "source": event.source,
        "message": event.message,
        "subject": event.subject,
        "user_id": event.user_id,
        "device_id": event.device_id,
        "agent_id": event.agent_id,
        "gateway_id": event.gateway_id,
        "session_id": event.session_id,
        "ip_address": event.ip_address,
        "occurred_at": iso(event.occurred_at),
        "received_at": iso(event.received_at),
        "metadata": event.event_metadata or {},
        "alert_id": event.alert_id,
        "incident_id": event.incident_id,
        "anomaly_score": event.anomaly_score,
    }


def alert_out(alert: Alert) -> dict[str, Any]:
    return {
        "id": alert.id,
        "title": alert.title,
        "severity": alert.severity,
        "status": alert.status,
        "rule": alert.rule,
        "explanation": alert.explanation,
        "risk_score": alert.risk_score,
        "event_id": alert.event_id,
        "incident_id": alert.incident_id,
        "assignee": alert.assignee,
        "tags": alert.tags or [],
        "created_at": iso(alert.created_at),
        "acknowledged_at": iso(alert.acknowledged_at),
        "closed_at": iso(alert.closed_at),
    }


def incident_out(incident: Incident) -> dict[str, Any]:
    return {
        "id": incident.id,
        "title": incident.title,
        "severity": incident.severity,
        "status": incident.status,
        "summary": incident.summary,
        "owner": incident.owner,
        "related_events": incident.related_events or [],
        "containment_actions": incident.containment_actions or [],
        "created_at": iso(incident.created_at),
        "updated_at": iso(incident.updated_at),
        "closed_at": iso(incident.closed_at),
    }


def gateway_out(node: GatewayNode, *, include_key: bool = False) -> dict[str, Any]:
    data = {
        "id": node.id,
        "node_id": node.node_id,
        "name": node.name,
        "api_key_prefix": node.api_key_prefix,
        "scopes": node.scopes or [],
        "status": node.status,
        "version": node.version,
        "routes": node.routes or [],
        "last_seen_at": iso(node.last_seen_at),
        "requests_served": node.requests_served,
        "requests_denied": node.requests_denied,
        "created_at": iso(node.created_at),
        "revoked_at": iso(node.revoked_at),
    }
    return data


def agent_out(agent: Agent) -> dict[str, Any]:
    return {
        "id": agent.id,
        "agent_id": agent.agent_id,
        "hostname": agent.hostname,
        "os_name": agent.os_name,
        "os_version": agent.os_version,
        "agent_version": agent.agent_version,
        "status": agent.status,
        "policy_version": agent.policy_version,
        "health": agent.health or {},
        "inventory": agent.inventory or {},
        "labels": agent.labels or {},
        "api_key_prefix": agent.api_key_prefix,
        "last_heartbeat_at": iso(agent.last_heartbeat_at),
        "created_at": iso(agent.created_at),
        "revoked_at": iso(agent.revoked_at),
        "revoked_reason": agent.revoked_reason,
    }


def backup_out(backup: Backup) -> dict[str, Any]:
    return {
        "id": backup.id,
        "name": backup.name,
        "scope": backup.scope,
        "file_count": backup.file_count,
        "size_bytes": backup.size_bytes,
        "storage_path": backup.storage_path,
        "algorithm": backup.algorithm,
        "key_id": backup.key_id,
        "manifest_sha256": backup.manifest_sha256,
        "signature_algorithm": backup.signature_algorithm,
        "signing_key_id": backup.signing_key_id,
        "status": backup.status,
        "immutable": backup.immutable,
        "retention_until": iso(backup.retention_until),
        "verified_at": iso(backup.verified_at),
        "verification": backup.verification or {},
        "created_at": iso(backup.created_at),
        "created_by": backup.created_by,
    }


def restore_out(restore) -> dict[str, Any]:
    return {
        "id": restore.id,
        "backup_id": restore.backup_id,
        "requested_by": restore.requested_by,
        "approved_by": restore.approved_by,
        "target_path": restore.target_path,
        "status": restore.status,
        "verification": restore.verification or {},
        "started_at": iso(restore.started_at),
        "completed_at": iso(restore.completed_at),
        "note": restore.note,
    }


def audit_out(entry: AuditLog) -> dict[str, Any]:
    return {
        "id": entry.id,
        "ts": iso(entry.ts),
        "actor_type": entry.actor_type,
        "actor_id": entry.actor_id,
        "action": entry.action,
        "resource_type": entry.resource_type,
        "resource_id": entry.resource_id,
        "outcome": entry.outcome,
        "ip_address": entry.ip_address,
        "details": entry.details or {},
        "prev_hash": entry.prev_hash,
        "entry_hash": entry.entry_hash,
    }
