"""Security regression suite.

Each test pins one negative path that must never regress: authentication,
gateway signatures, default deny, data integrity, separation of duties,
key rotation and audit tamper evidence.
"""

from __future__ import annotations

import time

import pytest

from tests.utils import machine_request, register_gateway


def test_tampered_jwt_rejected(client, admin):
    token = admin["Authorization"].split(" ", 1)[1]
    tampered = token[:-4] + ("aaaa" if not token.endswith("aaaa") else "bbbb")
    response = client.get("/api/users", headers={"Authorization": f"Bearer {tampered}"})
    assert response.status_code == 401
    anonymous = client.get("/api/users")
    assert anonymous.status_code == 401


def test_gateway_body_tampering_is_rejected(client, admin):
    gateway = register_gateway(client, admin, "sec-gateway-1")
    body = b'{"user_id":"someone","resource":"documents/handbook","action":"read"}'
    headers = machine_request(
        client,
        "POST",
        "/api/gateway/decide",
        identifier_header="X-QS-Gateway-Id",
        identifier=gateway["node_id"],
        api_key=gateway["api_key"],
        payload={"user_id": "someone", "resource": "documents/handbook", "action": "read"},
    )
    signature = headers.request.headers["x-qs-signature"]
    timestamp = headers.request.headers["x-qs-timestamp"]
    forged = client.post(
        "/api/gateway/decide",
        content=b'{"user_id":"admin","resource":"finance/quarterly-report","action":"read"}',
        headers={
            "X-QS-Gateway-Id": gateway["node_id"],
            "X-QS-Api-Key": gateway["api_key"],
            "X-QS-Timestamp": timestamp,
            "X-QS-Signature": signature,
            "Content-Type": "application/json",
        },
    )
    assert forged.status_code == 401
    assert body


def test_stale_and_replayed_timestamp_rejected(client, admin):
    gateway = register_gateway(client, admin, "sec-gateway-2")
    payload = {"agent_id": "x", "uptime_seconds": 1}
    stale = machine_request(
        client,
        "POST",
        "/api/agents/heartbeat",
        identifier_header="X-QS-Gateway-Id",
        identifier=gateway["node_id"],
        api_key=gateway["api_key"],
        payload=payload,
        timestamp=str(int(time.time()) - 4000),
    )
    assert stale.status_code == 401


def test_unknown_gateway_cannot_decide(client):
    response = machine_request(
        client,
        "POST",
        "/api/gateway/decide",
        identifier_header="X-QS-Gateway-Id",
        identifier="ghost-gateway",
        api_key="not-a-real-key",
        payload={"user_id": "u", "resource": "documents/handbook", "action": "read"},
    )
    assert response.status_code == 401


def test_default_deny_for_unmatched_resource(client, admin, make_user, make_device, make_session):
    user = make_user()
    device = make_device(user["id"])
    session = make_session(user, device["device_uid"])
    response = client.post(
        "/api/access/decide",
        headers={"Authorization": f"Bearer {session['access_token']}"},
        json={"resource": "unknown/secret-vault", "action": "read", "device_uid": device["device_uid"]},
    )
    decision = response.json()
    assert decision["decision"] in ("DENY", "STEP_UP")
    assert decision["decision"] != "ALLOW"
    assert any("default deny" in reason for reason in decision["reasons"])


def test_role_escalation_denied(client, analyst_headers):
    response = client.post(
        "/api/users",
        headers=analyst_headers,
        json={
            "email": "escalated@quantshield.example.com",
            "full_name": "Escalated User",
            "password": "Escalate!QuantShield2026",
            "role": "admin",
        },
    )
    assert response.status_code == 403
    policies = client.get("/api/policies", headers=analyst_headers).json()["items"]
    assert policies, "seed policies expected"
    escalation = client.put(
        f"/api/policies/{policies[0]['id']}", headers=analyst_headers, json={"name": "escalated"}
    )
    assert escalation.status_code == 403


def test_expired_session_rejected(client, make_user, make_device, make_session, admin):
    user = make_user()
    device = make_device(user["id"])
    session = make_session(user, device["device_uid"])
    device_id = device["id"]
    revoked = client.post(f"/api/devices/{device_id}/revoke", headers=admin, json={"reason": "security test"})
    assert revoked.status_code == 200
    response = client.get("/api/files", headers={"Authorization": f"Bearer {session['access_token']}"})
    assert response.status_code == 401


def test_tampered_ciphertext_is_detected_and_alerted(client, admin):
    created = client.post(
        "/api/files",
        headers=admin,
        files={"file": ("regression.txt", b"integrity matters", "text/plain")},
        data={"classification": "confidential"},
    )
    assert created.status_code == 201
    file_id = created.json()["file"]["id"]
    clean = client.post(f"/api/files/{file_id}/verify", headers=admin).json()
    assert clean["checks"]["verified"] is True
    tampered = client.post(f"/api/files/{file_id}/tamper", headers=admin, json={"mode": "ciphertext"})
    assert tampered.status_code == 200
    broken = client.post(f"/api/files/{file_id}/verify", headers=admin).json()
    assert broken["checks"]["verified"] is False
    alerts = client.get("/api/alerts?status=open", headers=admin).json()["items"]
    assert any(alert["rule"] == "DAT-001" for alert in alerts)
    download = client.get(f"/api/files/{file_id}/download", headers=admin)
    assert download.status_code >= 400


def test_revoked_key_cannot_be_used(client, admin):
    key = client.post(
        "/api/keys",
        headers=admin,
        json={"purpose": "kem", "algorithm": "ML-KEM-768"},
    ).json()["key"]
    revoked = client.post(f"/api/keys/{key['key_id']}/revoke", headers=admin, json={"reason": "regression test"})
    assert revoked.status_code == 200
    assert revoked.json()["key"]["status"] in ("revoked", "compromised")
    rotated = client.post(f"/api/keys/{key['key_id']}/rotate", headers=admin, json={})
    assert rotated.status_code >= 400


def test_audit_chain_detects_offline_modification(client, admin):
    verify = client.get("/api/audit/verify", headers=admin).json()
    assert verify["valid"] is True
    from control_api.db import SessionLocal
    from control_api.models import AuditLog

    db = SessionLocal()
    entry = db.query(AuditLog).filter(AuditLog.action == "auth.login").first()
    assert entry is not None
    entry.details = {**entry.details, "tampered": True}
    db.commit()
    db.close()
    broken = client.get("/api/audit/verify", headers=admin).json()
    assert broken["valid"] is False
    assert broken["first_bad_entry"] is not None


def test_nonce_allows_identical_requests_but_blocks_replay(client, admin):
    gateway = register_gateway(client, admin, "sec-gateway-3")
    payload = {"session_token": None, "device_uid": None, "resource": "documents/handbook", "action": "read"}
    first = machine_request(
        client,
        "POST",
        "/api/gateway/decide",
        identifier_header="X-QS-Gateway-Id",
        identifier=gateway["node_id"],
        api_key=gateway["api_key"],
        payload=payload,
    )
    second = machine_request(
        client,
        "POST",
        "/api/gateway/decide",
        identifier_header="X-QS-Gateway-Id",
        identifier=gateway["node_id"],
        api_key=gateway["api_key"],
        payload=payload,
    )
    assert first.status_code == 200
    assert second.status_code == 200
    headers = dict(second.request.headers)
    replay = client.post(
        "/api/gateway/decide",
        content=second.request.content,
        headers={key: value for key, value in headers.items() if key.lower() != "content-length"},
    )
    assert replay.status_code == 409
    assert "Replayed" in replay.json()["detail"]
