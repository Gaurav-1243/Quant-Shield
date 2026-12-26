"""Server agent contracts."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class AgentEnrollmentRequest(BaseModel):
    enrollment_token: str
    hostname: str
    os_name: str
    os_version: str
    agent_version: str
    public_key_b64: str = Field(description="ML-DSA-65 public key of the agent identity")
    labels: dict[str, str] = Field(default_factory=dict)


class AgentEnrollmentResponse(BaseModel):
    agent_id: str
    api_key: str = Field(description="Returned once at enrollment; only its hash is stored")
    policy_version: str
    heartbeat_interval_seconds: int = 60


class AgentHeartbeatRequest(BaseModel):
    uptime_seconds: int = 0
    agent_version: str | None = None
    policy_version: str | None = None
    health: dict[str, Any] = Field(default_factory=dict)
    inventory: dict[str, Any] = Field(default_factory=dict)


class InventoryReport(BaseModel):
    hostname: str
    os_name: str
    os_version: str
    kernel: str | None = None
    cpu_count: int | None = None
    memory_mb: int | None = None
    disk: list[dict[str, Any]] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    listening_ports: list[int] = Field(default_factory=list)
    collected_at: datetime | None = None


class FimBaselineRequest(BaseModel):
    paths: list[str]


class FimReportRequest(BaseModel):
    changes: list[dict[str, Any]]
    scanned_paths: list[str] = Field(default_factory=list)


class ProcessEventRequest(BaseModel):
    pid: int
    ppid: int | None = None
    name: str
    command_line: str | None = None
    user: str | None = None
    suspicious: bool = False
    reason: str | None = None
