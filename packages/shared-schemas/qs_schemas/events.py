"""Security event schemas shared by the control plane, gateway and agents."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER: dict[str, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class EventType(StrEnum):
    # identity (IdentityGuard)
    LOGIN_SUCCESS = "auth.login.success"
    LOGIN_FAILURE = "auth.login.failure"
    MFA_SUCCESS = "auth.mfa.success"
    MFA_FAILURE = "auth.mfa.failure"
    ACCOUNT_LOCKED = "auth.account.locked"
    SESSION_CREATED = "auth.session.created"
    SESSION_REVOKED = "auth.session.revoked"
    # devices (RootTrust)
    DEVICE_REGISTERED = "device.registered"
    DEVICE_TRUSTED = "device.trusted"
    DEVICE_REVOKED = "device.revoked"
    DEVICE_UNTRUSTED = "device.untrusted"
    DEVICE_ATTESTATION = "device.attestation"
    # access (AccessGuard / gateway)
    ACCESS_ALLOWED = "access.allowed"
    ACCESS_DENIED = "access.denied"
    ACCESS_STEP_UP = "access.step_up"
    ACCESS_RESTRICTED = "access.restricted"
    POLICY_CHANGED = "policy.changed"
    GATEWAY_REQUEST = "gateway.request"
    GATEWAY_ERROR = "gateway.error"
    # data (DataGuard)
    FILE_REGISTERED = "data.file.registered"
    FILE_ENCRYPTED = "data.file.encrypted"
    FILE_DECRYPTED = "data.file.decrypted"
    FILE_INTEGRITY_FAILURE = "data.integrity.failure"
    FILE_INTEGRITY_OK = "data.integrity.ok"
    FILE_VERSION_CREATED = "data.file.version"
    # crypto (QuantumGuard)
    KEY_CREATED = "crypto.key.created"
    KEY_ROTATED = "crypto.key.rotated"
    KEY_REVOKED = "crypto.key.revoked"
    CRYPTO_OPERATION = "crypto.operation"
    # threat (ThreatGuard)
    MALWARE_DETECTED = "threat.malware.detected"
    ANOMALY_DETECTED = "threat.anomaly.detected"
    RULE_TRIGGERED = "threat.rule.triggered"
    # host (server agent)
    AGENT_ENROLLED = "agent.enrolled"
    AGENT_HEARTBEAT = "agent.heartbeat"
    AGENT_REVOKED = "agent.revoked"
    FIM_BASELINE = "agent.fim.baseline"
    FIM_CHANGE = "agent.fim.change"
    PROCESS_EVENT = "agent.process.event"
    # recovery (RecoveryGuard)
    BACKUP_CREATED = "recovery.backup.created"
    BACKUP_VERIFIED = "recovery.backup.verified"
    RESTORE_COMPLETED = "recovery.restore.completed"
    RESTORE_FAILED = "recovery.restore.failed"
    RECOVERY_DRILL = "recovery.drill.completed"
    # audit
    AUDIT_INTEGRITY_FAILURE = "audit.integrity.failure"


class SecurityEventIn(BaseModel):
    """Event envelope accepted from the control plane, gateway or agents."""

    event_type: str
    severity: str = Severity.INFO
    source: str = Field(description="Component that produced the event, e.g. gateway, agent, control-api")
    message: str
    subject: str | None = None
    user_id: str | None = None
    device_id: str | None = None
    agent_id: str | None = None
    gateway_id: str | None = None
    session_id: str | None = None
    ip_address: str | None = None
    occurred_at: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    def normalized_time(self) -> datetime:
        return self.occurred_at or datetime.now(UTC)


class SecurityEventOut(BaseModel):
    id: str
    event_type: str
    severity: str
    source: str
    message: str
    subject: str | None = None
    user_id: str | None = None
    device_id: str | None = None
    agent_id: str | None = None
    gateway_id: str | None = None
    ip_address: str | None = None
    occurred_at: datetime
    metadata: dict[str, Any] = Field(default_factory=dict)
    alert_id: str | None = None
    incident_id: str | None = None
    anomaly_score: float | None = None

    model_config = {"from_attributes": True}


class DetectionResult(BaseModel):
    matched: bool
    rule: str | None = None
    title: str | None = None
    severity: str = Severity.MEDIUM
    explanation: str | None = None
    risk_points: float = 0.0
    tags: list[str] = Field(default_factory=list)


class BatchIngest(BaseModel):
    events: list[SecurityEventIn]
