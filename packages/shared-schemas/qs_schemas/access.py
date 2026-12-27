"""Access decision contracts shared by the gateway and the control plane."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class DecisionRequest(BaseModel):
    user_id: str | None = None
    session_token: str | None = Field(default=None, description="Opaque session token presented by the caller")
    device_uid: str | None = None
    resource: str
    action: str = "read"
    classification: str = "internal"
    ip_address: str | None = None
    gateway_id: str | None = None
    mfa_verified: bool | None = None


class DecisionResponse(BaseModel):
    decision: str
    allowed: bool
    reasons: list[str] = Field(default_factory=list)
    matched_policy_id: str | None = None
    matched_policy_name: str | None = None
    obligations: dict[str, Any] = Field(default_factory=dict)
    risk_score: float = 0.0
    decision_id: str | None = None
    evaluated_policies: int = 0
    session_id: str | None = None
    user_id: str | None = None


class GatewayHeartbeat(BaseModel):
    node_id: str
    version: str
    routes: list[str] = Field(default_factory=list)
    requests_served: int = 0
    requests_denied: int = 0
