"""Gateway enforcement tests (no network: the control-plane client is stubbed)."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from qs_gateway.client import ControlPlaneError
from qs_gateway import main as gateway_main


@pytest.fixture
def gateway_client(monkeypatch) -> TestClient:
    # The gateway's control-plane client is replaced per test, so the app is used
    # without its lifespan (which would open a real control-plane connection).
    monkeypatch.setattr(gateway_main.settings, "api_key", "test-gateway-key")
    monkeypatch.setattr(gateway_main.client, "api_key", "test-gateway-key")
    gateway_main.rate_limits.hits.clear()
    yield TestClient(gateway_main.app)
    gateway_main.rate_limits.hits.clear()


def _decision(decision: str, **kwargs):
    payload = {
        "decision": decision,
        "allowed": decision in ("ALLOW", "RESTRICT"),
        "reasons": [f"test decision {decision}"],
        "obligations": {},
        "risk_score": kwargs.pop("risk_score", 10.0),
        "decision_id": "decision-1",
        **kwargs,
    }
    return payload


def test_gateway_health(gateway_client):
    response = gateway_client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["fail_closed"] is True
    assert "routes" in body


def test_allow_is_proxied(gateway_client):
    class FakeUpstream:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def request(self, method, path, content=None, headers=None):
            class Response:
                status_code = 200
                content = b'{"title": "Employee Handbook"}'
                headers = {"content-type": "application/json"}

            return Response()

    with patch.object(gateway_main.client, "decide", AsyncMock(return_value=_decision("ALLOW"))), patch.object(
        gateway_main.httpx, "AsyncClient", FakeUpstream
    ):
        response = gateway_client.get("/docs/handbook", headers={"X-QS-Session-Token": "s", "X-QS-Device-Id": "d"})
    assert response.status_code == 200
    assert response.headers["x-qs-decision"] == "ALLOW"


def test_deny_blocks_and_never_reaches_upstream(gateway_client):
    called = {"count": 0}

    class FakeUpstream:
        def __init__(self, *args, **kwargs):
            called["count"] += 1

    with patch.object(gateway_main.client, "decide", AsyncMock(return_value=_decision("DENY"))), patch.object(
        gateway_main.httpx, "AsyncClient", FakeUpstream
    ):
        response = gateway_client.get("/docs/handbook", headers={"X-QS-Session-Token": "s"})
    assert response.status_code == 403
    assert response.json()["decision"] == "DENY"
    assert called["count"] == 0


def test_step_up_returns_challenge(gateway_client):
    with patch.object(gateway_main.client, "decide", AsyncMock(return_value=_decision("STEP_UP"))):
        response = gateway_client.get("/finance/quarterly-report")
    assert response.status_code == 401
    assert response.headers["x-qs-step-up"] == "required"


def test_restrict_allows_read_but_blocks_write(gateway_client):
    restrict = _decision("RESTRICT", obligations={"allowed_actions": ["read", "list"]})

    class FakeUpstream:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def request(self, method, path, content=None, headers=None):
            class Response:
                status_code = 200
                content = b"{}"
                headers = {"content-type": "application/json"}

            return Response()

    with patch.object(gateway_main.client, "decide", AsyncMock(return_value=restrict)), patch.object(
        gateway_main.httpx, "AsyncClient", FakeUpstream
    ):
        read = gateway_client.get("/docs/handbook")
        write = gateway_client.post("/docs/handbook", json={"x": 1})
    assert read.status_code == 200
    assert read.headers["x-qs-restricted"] == "true"
    assert write.status_code == 403


def test_quarantine_returns_403(gateway_client):
    with patch.object(gateway_main.client, "decide", AsyncMock(return_value=_decision("QUARANTINE"))):
        response = gateway_client.get("/docs/handbook")
    assert response.status_code == 403
    assert response.headers["x-qs-quarantined"] == "true"


def test_fail_closed_when_control_plane_unavailable(gateway_client):
    with patch.object(
        gateway_main.client, "decide", AsyncMock(side_effect=ControlPlaneError("connection refused"))
    ), patch.object(gateway_main.client, "report_event", AsyncMock()):
        response = gateway_client.get("/docs/handbook")
    assert response.status_code == 503
    assert response.headers["x-qs-fail-closed"] == "true"
    assert response.json()["allowed"] is False


def test_unknown_route_is_denied(gateway_client):
    response = gateway_client.get("/not-a-protected-route")
    assert response.status_code == 404
    assert response.headers["x-qs-decision"] == "DENY"


def test_rate_limit_enforced(gateway_client):
    gateway_main.rate_limits.hits.clear()
    with patch.object(gateway_main.client, "decide", AsyncMock(return_value=_decision("ALLOW"))), patch.object(
        gateway_main.settings, "rate_limit_per_minute", 3
    ):
        statuses = [gateway_client.post("/authorize", json={"resource": "documents/handbook"}).status_code for _ in range(5)]
    assert 429 in statuses
    gateway_main.rate_limits.hits.clear()


def test_landing_page_describes_enforcement_without_secrets(gateway_client):
    before = gateway_main.stats["served"]
    response = gateway_client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    body = response.text
    assert gateway_main.settings.gateway_id in body
    for route in gateway_main.settings.route_map:
        assert route in body
    assert "fail-closed" in body or "fail-closed" in body.lower()
    # The landing page is informational: it never exposes the gateway API key and
    # never reaches the control plane, so it does not count as a served request.
    assert gateway_main.settings.api_key not in body
    assert gateway_main.stats["served"] == before
    assert "frame-ancestors" in response.headers["content-security-policy"]


def test_gateway_cors_allows_preview_origin(gateway_client):
    response = gateway_client.options(
        "/docs/handbook",
        headers={
            "Origin": "https://8080-abc123.e2b.app",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.status_code in (200, 204)
    assert response.headers["access-control-allow-origin"] == "https://8080-abc123.e2b.app"
