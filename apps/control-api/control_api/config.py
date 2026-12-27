"""Control plane configuration (environment based, secure defaults)."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="QS_", env_file=".env", extra="ignore")

    app_name: str = "QuantShield Control Plane"
    environment: str = Field(default="development", description="development | test | production")

    #: SQLite by default for a local MVP; PostgreSQL is supported via
    #: QS_DATABASE_URL=postgresql+psycopg://... (see deploy/docker).
    database_url: str = "sqlite:///./var/quantshield.db"

    #: Directory for protected file storage, backups and runtime state.
    data_dir: Path = Path("./var")

    #: HS256 key for session JWTs. A random per-install key is generated and
    #: persisted when this is unset (development only; set it in production).
    jwt_secret: str | None = None
    jwt_algorithm: str = "HS256"
    session_ttl_minutes: int = 480
    access_token_ttl_minutes: int = 60

    #: Master key used to wrap private key material at rest (generated on first run).
    master_key_file: Path | None = None

    #: Bootstrap administrator (created only when no user exists).
    bootstrap_admin_email: str = "admin@quantshield.example.com"
    bootstrap_admin_password: str = "ChangeMe!QuantShield2026"

    # Login protection
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    login_rate_limit_per_minute: int = 10

    # Gateway / agent authentication
    require_gateway_signature: bool = True
    gateway_request_max_skew_seconds: int = 300
    agent_heartbeat_interval_seconds: int = 60

    # ThreatGuard
    anomaly_detection_enabled: bool = True
    yara_enabled: bool = True
    auto_alert_risk_threshold: float = 40.0

    # CORS for the dashboard dev server
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]

    #: Content-Security-Policy frame-ancestors for every response. The hosted
    #: preview embeds the dashboard in an iframe served from the sandbox domain,
    #: so that domain is allowed by default. Set QS_FRAME_ANCESTORS="'none'" to
    #: forbid framing entirely (recommended when you publish the console behind
    #: your own ingress).
    frame_ancestors: str = "'self' https://*.e2b.app https://*.e2b.dev"

    #: Legacy X-Frame-Options header. Left unset because a value such as DENY
    #: contradicts a wider frame-ancestors list in older browsers; set
    #: QS_FRAME_OPTIONS=DENY for clients that do not understand CSP.
    frame_options: str | None = None

    #: Serve the built dashboard from the API process (single-container preview).
    serve_frontend: bool = True
    frontend_dist: Path = Path(__file__).resolve().parents[3] / "apps" / "admin-dashboard" / "dist"

    #: Fail-closed behaviour when a security dependency is unavailable.
    fail_closed: bool = True

    #: Apply Alembic migrations at start-up (the supported path for real
    #: deployments). Local development and tests keep using create_all().
    run_migrations: bool = False

    def resolved_data_dir(self) -> Path:
        path = Path(os.environ.get("QS_DATA_DIR", self.data_dir)).expanduser().resolve()
        path.mkdir(parents=True, exist_ok=True)
        return path

    def subdir(self, name: str) -> Path:
        path = self.resolved_data_dir() / name
        path.mkdir(parents=True, exist_ok=True)
        return path


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    # Resolve relative SQLite paths against the repository root for predictability.
    return settings
