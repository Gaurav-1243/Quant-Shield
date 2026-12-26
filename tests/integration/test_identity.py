"""IdentityGuard API tests: authentication, lockout, MFA, sessions, RBAC."""

from __future__ import annotations

import pyotp
import pytest

from tests.conftest import ADMIN_DEVICE, ADMIN_EMAIL, ADMIN_PASSWORD, auth_headers


def test_login_success_and_profile(client):
    response = client.post("/api/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD, "device_uid": ADMIN_DEVICE})
    assert response.status_code == 200
    payload = response.json()
    assert payload["session_token"] and payload["access_token"]
    me = client.get("/api/auth/me", headers=auth_headers(payload["access_token"]))
    assert me.status_code == 200
    assert me.json()["user"]["email"] == ADMIN_EMAIL
    assert "users:write" in me.json()["permissions"]


def test_login_wrong_password_rejected(client):
    response = client.post("/api/auth/login", json={"email": ADMIN_EMAIL, "password": "wrong-password"})
    assert response.status_code == 401
    assert "credentials" in response.json()["detail"].lower()


def test_unknown_identity_rejected(client):
    response = client.post("/api/auth/login", json={"email": "nobody@quantshield.example.com", "password": "x"})
    assert response.status_code == 401


def test_session_revocation_blocks_token(client):
    login = client.post("/api/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD, "device_uid": ADMIN_DEVICE}).json()
    headers = auth_headers(login["access_token"])
    assert client.get("/api/auth/me", headers=headers).status_code == 200
    revoked = client.delete(f"/api/auth/sessions/{login['session_id']}", headers=headers)
    assert revoked.status_code == 200
    assert client.get("/api/auth/me", headers=headers).status_code == 401


def test_invalid_token_rejected(client):
    assert client.get("/api/auth/me", headers={"Authorization": "Bearer not-a-token"}).status_code == 401


def test_rbac_blocks_standard_user(client, make_user, make_session):
    user = make_user()
    session = make_session(user)
    headers = auth_headers(session["access_token"])
    assert client.get("/api/users", headers=headers).status_code == 403
    assert client.get("/api/keys", headers=headers).status_code == 403
    assert client.get("/api/dashboard/overview", headers=headers).status_code == 200


def test_mfa_enrolment_and_login(client, make_user):
    user = make_user(password="MfaUser!QuantShield2026")
    session = client.post("/api/auth/login", json={"email": user["email"], "password": user["password"]}).json()
    headers = auth_headers(session["access_token"])
    enrol = client.post("/api/auth/mfa/enroll", headers=headers)
    assert enrol.status_code == 200
    secret = enrol.json()["secret"]
    code = pyotp.TOTP(secret).now()
    confirm = client.post("/api/auth/mfa/confirm", headers=headers, json={"code": code})
    assert confirm.status_code == 200
    # login without code now requires MFA
    first = client.post("/api/auth/login", json={"email": user["email"], "password": user["password"]})
    assert first.status_code == 401
    assert first.json()["detail"].lower().startswith("multi-factor")
    bad = client.post(
        "/api/auth/login", json={"email": user["email"], "password": user["password"], "totp_code": "000000"}
    )
    assert bad.status_code == 401
    good = client.post(
        "/api/auth/login",
        json={"email": user["email"], "password": user["password"], "totp_code": pyotp.TOTP(secret).now()},
    )
    assert good.status_code == 200
    assert good.json()["mfa_verified"] is True


def test_account_lockout_after_repeated_failures(client, make_user):
    user = make_user(password="Lockout!QuantShield2026")
    for _ in range(5):
        client.post("/api/auth/login", json={"email": user["email"], "password": "wrong"})
    locked = client.post("/api/auth/login", json={"email": user["email"], "password": "Lockout!QuantShield2026"})
    assert locked.status_code == 423
    assert "locked" in locked.json()["detail"].lower()


def test_password_policy_enforced(client, make_user):
    user = make_user(password="Policy!QuantShield2026")
    session = client.post("/api/auth/login", json={"email": user["email"], "password": user["password"]}).json()
    headers = auth_headers(session["access_token"])
    weak = client.post(
        "/api/auth/password", headers=headers, json={"current_password": user["password"], "new_password": "short"}
    )
    assert weak.status_code == 422
    wrong_current = client.post(
        "/api/auth/password", headers=headers, json={"current_password": "nope", "new_password": "NewValid!QuantShield2026"}
    )
    assert wrong_current.status_code == 400
    ok = client.post(
        "/api/auth/password",
        headers=headers,
        json={"current_password": user["password"], "new_password": "NewValid!QuantShield2026"},
    )
    assert ok.status_code == 200


def test_disabled_user_cannot_authenticate(client, make_user, admin):
    user = make_user(password="Disable!QuantShield2026")
    assert client.post(f"/api/users/{user['id']}/disable", headers=admin).status_code == 200
    response = client.post("/api/auth/login", json={"email": user["email"], "password": user["password"]})
    assert response.status_code == 403
