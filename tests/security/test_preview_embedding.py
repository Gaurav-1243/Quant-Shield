"""The hosted preview embeds the console in an iframe.

These tests pin the headers that make that possible without opening the console to
framing by arbitrary sites, and keep the CORS allow-list aligned with the sandbox
domains actually used by the preview proxy.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from control_api.main import create_app


def test_framing_allowed_for_sandbox_origins_but_not_everywhere():
    with TestClient(create_app()) as client:
        response = client.get("/api/health")
    policy = response.headers.get("content-security-policy", "")
    assert "frame-ancestors" in policy
    assert "https://*.e2b.app" in policy
    assert "'none'" not in policy
    # A blanket DENY would break the embedded preview.
    assert response.headers.get("x-frame-options") != "DENY"


def test_strict_framing_can_be_configured(monkeypatch):
    from control_api import main as main_module

    monkeypatch.setattr(main_module.settings, "frame_ancestors", "'none'")
    monkeypatch.setattr(main_module.settings, "frame_options", "DENY")
    with TestClient(create_app()) as client:
        response = client.get("/api/health")
    assert response.headers["content-security-policy"] == "frame-ancestors 'none'"
    assert response.headers["x-frame-options"] == "DENY"


def test_cors_preflight_allows_preview_origin():
    with TestClient(create_app()) as client:
        response = client.options(
            "/api/auth/login",
            headers={
                "Origin": "https://8000-abc123.e2b.app",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )
    assert response.status_code in (200, 204)
    assert response.headers["access-control-allow-origin"] == "https://8000-abc123.e2b.app"
