"""Device-binding regression suite.

The gateway trusts a device identifier supplied in the request
(``X-QS-Device-Id``). These tests pin the rule that such an identifier is only
honoured when it is the device bound to the authenticated session and owned by
the same user — otherwise any valid password plus a borrowed (or documented)
device identifier would satisfy a "trusted device" policy.
"""

from __future__ import annotations

from tests.conftest import auth_headers


def _decide(client, token: str, *, resource: str = "documents/handbook", device_uid: str | None = None) -> dict:
    payload: dict = {"resource": resource, "action": "read"}
    if device_uid is not None:
        payload["device_uid"] = device_uid
    response = client.post("/api/access/decide", headers=auth_headers(token), json=payload)
    assert response.status_code == 200, response.text
    return response.json()


def test_session_cannot_borrow_another_users_trusted_device(client, make_user, make_device, make_session):
    alice = make_user()
    alice_device = make_device(alice["id"], name="Alice Laptop")

    bob = make_user()
    bob_session = make_session(bob, "bob-unenrolled-machine")

    result = _decide(client, bob_session["access_token"], device_uid=alice_device["device_uid"])

    assert result["allowed"] is False
    assert result["decision"] == "DENY"
    joined = " ".join(result["reasons"]).lower()
    assert "not bound to an enrolled device" in joined or "does not match the device bound" in joined


def test_session_bound_to_one_device_cannot_name_another(
    client, make_user, make_device, make_session
):
    carol = make_user()
    first = make_device(carol["id"], name="Carol Laptop A")
    second = make_device(carol["id"], name="Carol Laptop B")

    session = make_session(carol, first["device_uid"])
    result = _decide(client, session["access_token"], device_uid=second["device_uid"])

    assert result["allowed"] is False
    assert "does not match the device bound" in " ".join(result["reasons"]).lower()


def test_bound_session_with_its_own_trusted_device_is_allowed(client, make_user, make_device, make_session):
    dana = make_user()
    device = make_device(dana["id"], name="Dana Laptop")

    session = make_session(dana, device["device_uid"])
    result = _decide(client, session["access_token"], device_uid=device["device_uid"])

    assert result["allowed"] is True, result["reasons"]


def test_unbound_session_without_device_header_is_still_denied(client, make_user, make_session):
    erin = make_user()
    session = make_session(erin, "erin-unenrolled-machine")

    result = _decide(client, session["access_token"], device_uid=None)

    assert result["allowed"] is False


def test_login_cannot_bind_a_device_owned_by_another_user(client, admin, make_user, make_device, make_session):
    """A password must not be enough to borrow somebody else's enrolled device."""
    owner = make_user()
    owner_device = make_device(owner["id"], name="Owner Laptop")

    attacker = make_user()
    response = client.post(
        "/api/auth/login",
        json={"email": attacker["email"], "password": attacker["password"], "device_uid": owner_device["device_uid"]},
    )

    assert response.status_code == 403, response.text
    assert "not enrolled to this account" in response.text
