"""Device proof-of-possession suite.

A device whose private key never reached the control plane must sign a
server-issued challenge before it can hold a session. These tests pin the accept
path, every rejection path, and single-use semantics — plus the documented
development path where the control plane generated (and therefore already holds)
the key.
"""

from __future__ import annotations

import pytest

from qs_crypto import b64e, generate, sign


@pytest.fixture
def client_key_device(client, admin, make_user):
    """(device, key material, owner) where the caller holds the private key."""
    owner = make_user()
    material = generate("ML-DSA-65")
    response = client.post(
        "/api/devices",
        headers=admin,
        json={
            "name": "Proof Laptop",
            "platform": "linux",
            "owner_user_id": owner["id"],
            "public_key_b64": material.public_b64(),
            "signing_algorithm": "ML-DSA-65",
        },
    )
    assert response.status_code == 201, response.text
    device = response.json()["device"]
    trusted = client.post(f"/api/devices/{device['id']}/trust", headers=admin, json={"trust_level": 45})
    assert trusted.status_code == 200, trusted.text
    return trusted.json()["device"], material, owner


def _challenge(client, device_uid: str) -> str:
    response = client.post("/api/auth/device-challenge", json={"device_uid": device_uid})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["proof_required"] is True
    return body["challenge"]


def _login(client, user, device_uid, challenge=None, signature=None):
    payload = {"email": user["email"], "password": user["password"], "device_uid": device_uid}
    if challenge is not None:
        payload["device_challenge"] = challenge
    if signature is not None:
        payload["device_signature"] = signature
    return client.post("/api/auth/login", json=payload)


def test_signed_challenge_is_accepted(client, client_key_device):
    device, material, owner = client_key_device
    challenge = _challenge(client, device["device_uid"])
    signature = b64e(sign("ML-DSA-65", material.private_seed, challenge.encode()))

    response = _login(client, owner, device["device_uid"], challenge, signature)

    assert response.status_code == 200, response.text
    assert response.json()["device"]["device_uid"] == device["device_uid"]


def test_login_without_proof_is_refused(client, client_key_device):
    device, _material, owner = client_key_device

    response = _login(client, owner, device["device_uid"])

    assert response.status_code == 401
    assert "proof-of-possession" in response.text


def test_signature_from_the_wrong_key_is_refused(client, client_key_device):
    device, _material, owner = client_key_device
    challenge = _challenge(client, device["device_uid"])
    impostor = generate("ML-DSA-65")
    signature = b64e(sign("ML-DSA-65", impostor.private_seed, challenge.encode()))

    response = _login(client, owner, device["device_uid"], challenge, signature)

    assert response.status_code == 401
    assert "not valid" in response.text


def test_signature_over_a_different_challenge_is_refused(client, client_key_device):
    device, material, owner = client_key_device
    challenge = _challenge(client, device["device_uid"])
    signature = b64e(sign("ML-DSA-65", material.private_seed, b"some-other-nonce"))

    response = _login(client, owner, device["device_uid"], challenge, signature)

    assert response.status_code == 401


def test_challenge_cannot_be_replayed(client, client_key_device):
    device, material, owner = client_key_device
    challenge = _challenge(client, device["device_uid"])
    signature = b64e(sign("ML-DSA-65", material.private_seed, challenge.encode()))

    first = _login(client, owner, device["device_uid"], challenge, signature)
    assert first.status_code == 200, first.text

    replay = _login(client, owner, device["device_uid"], challenge, signature)

    assert replay.status_code == 401


def test_server_managed_development_key_still_logs_in(client, admin, make_user, make_device):
    """Documented dev path: the control plane generated the key, so it cannot prove anything."""
    owner = make_user()
    device = make_device(owner["id"], name="Server Key Laptop")

    response = _login(client, owner, device["device_uid"])

    assert response.status_code == 200, response.text


def test_challenge_for_unknown_device_is_404(client):
    response = client.post("/api/auth/device-challenge", json={"device_uid": "dev-does-not-exist"})
    assert response.status_code == 404
