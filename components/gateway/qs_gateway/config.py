"""Gateway runtime configuration."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class GatewaySettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="QS_GW_", env_file=".env", extra="ignore")

    gateway_id: str = "gateway-local"
    api_key: str = ""
    control_plane_url: str = "http://127.0.0.1:8000"
    upstream_url: str = "http://127.0.0.1:8090"
    node_name: str = "QuantShield Gateway (local)"
    version: str = "0.9.0"
    listen_host: str = "0.0.0.0"
    listen_port: int = 8080

    # Enforcement
    rate_limit_per_minute: int = 120
    rate_limit_per_session: int = 60
    fail_closed: bool = True
    control_plane_timeout_seconds: float = 5.0
    #: Periodic heartbeat so the console can report gateway health.
    heartbeat_interval_seconds: int = 60
    require_signature: bool = True

    #: Path prefix -> protected resource identifier.
    route_map: dict[str, str] = Field(
        default_factory=lambda: {
            "/docs/handbook": "documents/handbook",
            "/docs/finance-policy": "documents/finance-policy",
            "/finance/quarterly-report": "finance/quarterly-report",
            "/analytics/security-metrics": "analytics/security-metrics",
            "/audit/export": "audit/export",
            "/demo/hello": "demo/hello",
        }
    )

    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"])


def settings() -> GatewaySettings:
    return GatewaySettings()
