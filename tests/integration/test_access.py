"""AccessGuard API tests through the real decision endpoint."""

from __future__ import annotations

from datetime import UTC, datetime

from control_api.models import Alert, SecurityEvent
from tests.conftest import auth_headers


def _raise_risk(dbpytest, user_id: str, score: float) -> None:
    event = SecurityEvent(
        event_type="data.integrity.failure",
        severity="high",
        source="test",
        message="synthetic prior alert for risk scoring test",
        user_id=user_id,
        occurred_at=datetime.now(UTC),
    )
    dbpytest.add(event)
    dbpytest.flush()
    dbpytest.add(
        Alert(
            title="synthetic alert",
            severity="high",
            status="open",
            rule="TEST-001",
            explanation="test fixture alert used to exercise risk escalation",
            risk_score=score,
            event_id=event.id,
        )
    )
    dbpytest.commit()


def test_allow_for_trusted_device(client, admin, make_user, make_device, make_session, db):
    user = make_user()
    device = make_device(user["id"])
    session = make_session(user, device["device_uid"])
    response = client.post(
        "/api/access/decide",
        headers=auth_headers(session["access_token"]),
        json={"resource": "documents/handbook", "action": "read", "device_uid": device["device_uid"]},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["decision"] == "ALLOW"
    assert payload["allowed"] is True
    assert payload["decision_id"]


def test_denied_without_registered_device(client, make_user, make_session):
    user = make_user()
    session = make_session(user)
    response = client.post(
        "/api/access/decide",
        headers=auth_headers(session["access_token"]),
        json={"resource": "documents/handbook", "action": "read"},
    ).json()
    assert response["decision"] == "DENY"
    assert any("default deny" in reason or "unregistered" in reason for reason in response["reasons"])


def test_unregistered_device_identifier_is_denied(client, make_user, make_session):
    user = make_user()
    session = make_session(user)
    response = client.post(
        "/api/access/decide",
        headers=auth_headers(session["access_token"]),
        json={"resource": "documents/handbook", "action": "read", "device_uid": "dev-unknown-1234"},
    ).json()
    assert response["decision"] == "DENY"
    assert any("unregistered" in reason for reason in response["reasons"])


def test_revoked_device_returns_quarantine(client, admin, make_user, make_device, make_session):
    from tests.utils import machine_request, register_gateway

    user = make_user()
    device = make_device(user["id"])
    session = make_session(user, device["device_uid"])
    client.post(f"/api/devices/{device['id']}/revoke", headers=admin, json={"reason": "test"})
    gateway = register_gateway(client, admin, "test-gw-revoked-device")
    response = machine_request(
        client,
        "POST",
        "/api/gateway/decide",
        identifier_header="X-QS-Gateway-Id",
        identifier=gateway["node_id"],
        api_key=gateway["api_key"],
        payload={
            "session_token": session["session_token"],
            "device_uid": device["device_uid"],
            "resource": "documents/handbook",
            "action": "read",
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["decision"] in ("QUARANTINE", "DENY")
    assert body["allowed"] is False


def test_risk_escalates_to_step_up(client, make_user, make_device, make_session, db):
    user = make_user()
    device = make_device(user["id"])
    session = make_session(user, device["device_uid"])
    _raise_risk(db, user["id"], 70.0)
    response = client.post(
        "/api/access/decide",
        headers=auth_headers(session["access_token"]),
        json={"resource": "documents/handbook", "action": "read", "device_uid": device["device_uid"]},
    ).json()
    assert response["decision"] == "STEP_UP"
    assert "mfa" in response["obligations"]["required_factors"]


def test_critical_risk_restricts_to_read_only(client, make_user, make_device, make_session, db):
    user = make_user()
    device = make_device(user["id"])
    session = make_session(user, device["device_uid"])
    _raise_risk(db, user["id"], 95.0)
    response = client.post(
        "/api/access/decide",
        headers=auth_headers(session["access_token"]),
        json={"resource": "documents/handbook", "action": "read", "device_uid": device["device_uid"]},
    ).json()
    assert response["decision"] == "RESTRICT"
    assert response["obligations"]["allowed_actions"] == ["read", "list"]


def test_finance_requires_mfa_and_attestation(client, make_user, make_device, make_session):
    user = make_user()
    device = make_device(user["id"])
    session = make_session(user, device["device_uid"])
    response = client.post(
        "/api/access/decide",
        headers=auth_headers(session["access_token"]),
        json={"resource": "finance/quarterly-report", "action": "read", "device_uid": device["device_uid"]},
    ).json()
    assert response["decision"] == "DENY"


def test_admin_can_simulate_decision(client, admin, make_user, make_device):
    user = make_user()
    device = make_device(user["id"])
    response = client.post(
        "/api/access/simulate",
        headers=admin,
        json={"user_id": user["id"], "device_uid": device["device_uid"], "resource": "documents/handbook"},
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "ALLOW"


def test_decision_history_is_recorded(client, admin):
    response = client.get("/api/policy-decisions?limit=10", headers=admin)
    assert response.status_code == 200
    assert response.json()["items"]
    assert all(item["decision"] in ("ALLOW", "DENY", "STEP_UP", "RESTRICT", "QUARANTINE") for item in response.json()["items"])


def test_policy_versioning(client, admin):
    policies = client.get("/api/policies", headers=admin).json()["items"]
    policy = policies[0]
    before = policy["version"]
    updated = client.put(
        f"/api/policies/{policy['id']}",
        headers=admin,
        json={**{key: policy[key] for key in ("name", "description", "priority", "decision", "resources", "actions", "roles", "users", "conditions", "obligations", "enabled")}, "note": "test update"},
    )
    assert updated.status_code == 200
    assert updated.json()["policy"]["version"] == before + 1
    detail = client.get(f"/api/policies/{policy['id']}", headers=admin).json()
    assert len(detail["versions"]) >= 2
