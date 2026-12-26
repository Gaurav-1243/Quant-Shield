"""RootTrust API tests: enrolment, proof of possession, trust ceiling, revocation."""

from __future__ import annotations

import base64

from qs_crypto import b64d, generate, sign


def test_server_generated_software_device(client, admin, make_user):
    user = make_user()
    response = client.post(
        "/api/devices",
        headers=admin,
        json={"name": "Software Device", "owner_user_id": user["id"], "generate_server_key": True},
    )
    assert response.status_code == 201
    payload = response.json()
    assert payload["device"]["status"] == "registered"
    assert "software_private_key_b64" in payload
    assert payload["device"]["attestation_type"] == "software"


def test_client_key_device_requires_proof_of_possession(client, admin, make_user):
    user = make_user()
    material = generate("ML-DSA-65")
    created = client.post(
        "/api/devices",
        headers=admin,
        json={
            "name": "Hardware Device",
            "owner_user_id": user["id"],
            "public_key_b64": material.public_b64(),
            "attestation_type": "tpm2",
        },
    )
    assert created.status_code == 201
    device = created.json()["device"]
    assert device["status"] == "pending"

    challenge = client.post(f"/api/devices/{device['id']}/challenge", headers=admin).json()
    signature = sign("ML-DSA-65", material.private_seed, challenge["challenge"].encode())
    verified = client.post(
        f"/api/devices/{device['id']}/verify",
        headers=admin,
        json={"signature_b64": base64.b64encode(signature).decode()},
    )
    assert verified.status_code == 200
    assert verified.json()["device"]["status"] == "registered"

    bad = client.post(
        f"/api/devices/{device['id']}/challenge", headers=admin
    ).json()
    forged = sign("ML-DSA-65", generate("ML-DSA-65").private_seed, bad["challenge"].encode())
    rejected = client.post(
        f"/api/devices/{device['id']}/verify",
        headers=admin,
        json={"signature_b64": base64.b64encode(forged).decode()},
    )
    assert rejected.status_code == 400


def test_trust_ceiling_for_software_devices(client, admin, make_user):
    user = make_user()
    device = client.post(
        "/api/devices",
        headers=admin,
        json={"name": "Ceiling Device", "owner_user_id": user["id"], "generate_server_key": True},
    ).json()["device"]
    trusted = client.post(f"/api/devices/{device['id']}/trust", headers=admin, json={"trust_level": 100}).json()
    assert trusted["device"]["trust_level"] <= 45


def test_revoked_device_cannot_login(client, admin, make_user):
    user = make_user(password="DeviceUser!QuantShield2026")
    device = client.post(
        "/api/devices",
        headers=admin,
        json={"name": "To Revoke", "owner_user_id": user["id"], "generate_server_key": True},
    ).json()["device"]
    assert client.post(f"/api/devices/{device['id']}/trust", headers=admin, json={"trust_level": 45}).status_code == 200
    revoked = client.post(f"/api/devices/{device['id']}/revoke", headers=admin, json={"reason": "unit test"})
    assert revoked.status_code == 200
    login = client.post(
        "/api/auth/login",
        json={"email": user["email"], "password": user["password"], "device_uid": device["device_uid"]},
    )
    assert login.status_code == 403
    assert "revoked" in login.json()["detail"].lower()


def test_attestation_is_recorded_with_documented_limit(client, admin, make_user):
    user = make_user()
    device = client.post(
        "/api/devices",
        headers=admin,
        json={"name": "Attest Device", "owner_user_id": user["id"], "generate_server_key": True},
    ).json()["device"]
    response = client.post(
        f"/api/devices/{device['id']}/attest",
        headers=admin,
        json={"evidence": {"quote_b64": "not-a-real-quote", "pcr": [0, 1, 2]}},
    )
    assert response.status_code == 200
    assert "documented gap" in response.json()["note"]
