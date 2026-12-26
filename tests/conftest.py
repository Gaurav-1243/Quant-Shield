"""Shared pytest fixtures.

The test suite runs against a real FastAPI application, a real SQLite database and
the real cryptographic library. No component is mocked at the API boundary; only
external network calls (e.g. the gateway's upstream) are stubbed where noted.
"""

from __future__ import annotations

import os
import tempfile
import uuid
from pathlib import Path
from typing import Any

import pytest

_TMP = Path(tempfile.mkdtemp(prefix="quantshield-tests-"))
os.environ.setdefault("QS_ENVIRONMENT", "test")
os.environ["QS_DATABASE_URL"] = f"sqlite:///{_TMP}/test.db"
os.environ["QS_DATA_DIR"] = str(_TMP / "data")
os.environ["QS_SERVE_FRONTEND"] = "false"
os.environ["QS_ENABLE_DEMO_SEED"] = "true"
os.environ["QS_JWT_SECRET"] = "quantshield-test-only-jwt-secret-0123456789abcdef"
os.environ["QS_REQUIRE_GATEWAY_SIGNATURE"] = "true"
os.environ["QS_LOGIN_RATE_LIMIT_PER_MINUTE"] = "1000"
_TMP.mkdir(parents=True, exist_ok=True)

from fastapi.testclient import TestClient  # noqa: E402

from control_api.db import SessionLocal, create_all, drop_all  # noqa: E402
from control_api.main import create_app  # noqa: E402

ADMIN_EMAIL = "admin@quantshield.example.com"
ADMIN_PASSWORD = "ChangeMe!QuantShield2026"
ADMIN_DEVICE = "dev-admin-workstation"
ANALYST_EMAIL = "analyst@quantshield.example.com"
ANALYST_PASSWORD = "Analyst!QuantShield2026"
RECOVERY_EMAIL = "recovery@quantshield.example.com"
RECOVERY_PASSWORD = "Recovery!QuantShield2026"


@pytest.fixture(scope="session")
def app():
    drop_all()
    create_all()
    application = create_app()
    with TestClient(application) as client:
        yield client


@pytest.fixture
def client(app) -> TestClient:
    return app


@pytest.fixture
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def _login(client: TestClient, email: str, password: str, device_uid: str | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {"email": email, "password": password}
    if device_uid:
        payload["device_uid"] = device_uid
    response = client.post("/api/auth/login", json=payload)
    assert response.status_code == 200, response.text
    return response.json()


def auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def admin_token(client: TestClient) -> str:
    return _login(client, ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_DEVICE)["access_token"]


@pytest.fixture
def admin(client: TestClient, admin_token: str) -> dict[str, str]:
    return auth_headers(admin_token)


@pytest.fixture
def admin_session(client: TestClient) -> dict[str, Any]:
    return _login(client, ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_DEVICE)


@pytest.fixture
def make_user(client: TestClient, admin: dict[str, str]):
    def _make(role: str = "user", password: str = "DemoUser!QuantShield2026") -> dict[str, Any]:
        email = f"user.{uuid.uuid4().hex[:10]}@quantshield.example.com"
        response = client.post(
            "/api/users",
            headers=admin,
            json={"email": email, "full_name": "Test User", "password": password, "role": role},
        )
        assert response.status_code == 201, response.text
        return {"email": email, "password": password, "id": response.json()["user"]["id"]}

    return _make


@pytest.fixture
def make_device(client: TestClient, admin: dict[str, str]):
    def _make(owner_id: str | None, *, name: str = "Test Device", trust: bool = True, trust_level: int = 45) -> dict[str, Any]:
        response = client.post(
            "/api/devices",
            headers=admin,
            json={
                "name": f"{name} {uuid.uuid4().hex[:6]}",
                "platform": "linux",
                "owner_user_id": owner_id,
                "generate_server_key": True,
            },
        )
        assert response.status_code == 201, response.text
        device = response.json()["device"]
        if trust:
            trusted = client.post(
                f"/api/devices/{device['id']}/trust", headers=admin, json={"trust_level": trust_level}
            )
            assert trusted.status_code == 200, trusted.text
            device = trusted.json()["device"]
        return device

    return _make


@pytest.fixture
def make_session(client: TestClient):
    def _make(user: dict[str, Any], device_uid: str | None = None) -> dict[str, Any]:
        return _login(client, user["email"], user["password"], device_uid)

    return _make


@pytest.fixture
def analyst_headers(client: TestClient) -> dict[str, str]:
    session = _login(client, ANALYST_EMAIL, ANALYST_PASSWORD)
    return auth_headers(session["access_token"])


@pytest.fixture
def recovery_headers(client: TestClient) -> dict[str, str]:
    session = _login(client, RECOVERY_EMAIL, RECOVERY_PASSWORD)
    return auth_headers(session["access_token"])


@pytest.fixture
def data_dir() -> Path:
    return Path(os.environ["QS_DATA_DIR"])


@pytest.fixture
def tmp_path_factory_local(tmp_path: Path) -> Path:
    return tmp_path
