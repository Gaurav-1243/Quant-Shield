"""DataGuard API tests: encryption, verification, tamper detection, malware scanning."""

from __future__ import annotations

from pathlib import Path

import pytest

from qs_threatguard import eicar_bytes
from tests.conftest import auth_headers


def _upload(client, headers, name="payload.txt", data=b"confidential payload", *, use_kem=True, classification="internal"):
    return client.post(
        "/api/files",
        headers=headers,
        files={"file": (name, data, "text/plain")},
        data={"classification": classification, "use_kem": str(use_kem).lower()},
    )


def test_upload_encrypts_and_signs(client, admin):
    response = _upload(client, admin)
    assert response.status_code == 201, response.text
    payload = response.json()
    assert payload["version"]["envelope_mode"] == "kem"
    assert payload["version"]["kem_algorithm"] == "ML-KEM-768"
    assert payload["version"]["algorithm"] == "AES-256-GCM"
    assert payload["manifest"]["algorithm"] == "ML-DSA-65"
    assert payload["file"]["sha256"] == payload["manifest"]["payload"]["sha256"]
    # plaintext must not appear in the stored artifact
    stored = Path(payload["version"]["storage_path"]).read_bytes()
    assert b"confidential payload" not in stored


def test_verify_success(client, admin):
    upload = _upload(client, admin).json()
    checks = client.post(f"/api/files/{upload['file']['id']}/verify", headers=admin).json()["checks"]
    assert checks["verified"] is True
    assert checks["manifest_signature_ok"] is True


def test_tamper_is_detected_and_alerted(client, admin):
    upload = _upload(client, admin).json()
    file_id = upload["file"]["id"]
    path = Path(upload["version"]["storage_path"])
    data = bytearray(path.read_bytes())
    data[-5] ^= 0xFF
    path.write_bytes(bytes(data))
    checks = client.post(f"/api/files/{file_id}/verify", headers=admin).json()["checks"]
    assert checks["verified"] is False
    assert checks["plaintext_hash_ok"] is False
    events = client.get("/api/events?event_type=data.integrity.failure", headers=admin).json()["items"]
    assert events
    alerts = client.get("/api/alerts?status=open", headers=admin).json()["items"]
    assert any(a["rule"] == "DAT-001" for a in alerts)


def test_tamper_endpoint_restricted_to_admin(client, admin, make_user, make_session):
    upload = _upload(client, admin).json()
    user = make_user()
    session = make_session(user)
    response = client.post(
        f"/api/files/{upload['file']['id']}/tamper",
        headers=auth_headers(session["access_token"]),
        json={"mode": "ciphertext"},
    )
    assert response.status_code in (403, 404)


def test_download_reveals_original(client, admin):
    content = b"downloadable protected content"
    upload = _upload(client, admin, name="download.txt", data=content).json()
    response = client.get(f"/api/files/{upload['file']['id']}/download", headers=admin)
    assert response.status_code == 200
    assert response.content == content


def test_eicar_upload_is_rejected(client, admin):
    response = client.post(
        "/api/files",
        headers=admin,
        files={"file": ("eicar.com", eicar_bytes(), "text/plain")},
        data={"classification": "internal"},
    )
    assert response.status_code == 422
    assert "malware" in response.json()["detail"].lower() or "matched" in response.json()["detail"].lower()
    events = client.get("/api/events?event_type=threat.malware.detected", headers=admin).json()["items"]
    assert events
    alerts = client.get("/api/alerts?status=open", headers=admin).json()["items"]
    assert any(a["rule"] == "MAL-001" for a in alerts)


def test_versions_increment(client, admin):
    first = _upload(client, admin, name="versioned.txt", data=b"v1").json()
    second = client.post(
        "/api/files",
        headers=admin,
        files={"file": ("versioned.txt", b"v2 content", "text/plain")},
        data={"classification": "internal"},
    ).json()
    assert second["version"]["version"] == first["version"]["version"] + 1
    assert second["file"]["version_count"] >= 2


def test_manifest_endpoint(client, admin):
    upload = _upload(client, admin).json()
    manifests = client.get(f"/api/files/{upload['file']['id']}/manifest", headers=admin).json()["items"]
    assert manifests
    assert manifests[0]["algorithm"] == "ML-DSA-65"
    assert manifests[0]["payload_sha256"]


def test_standard_user_cannot_read_other_users_file(client, admin, make_user, make_session):
    other = _upload(client, admin, name="private.txt", data=b"admin only").json()
    user = make_user()
    session = make_session(user)
    response = client.get(f"/api/files/{other['file']['id']}", headers=auth_headers(session["access_token"]))
    assert response.status_code == 403


def test_upload_size_limit(client, admin):
    big = b"x" * (17 * 1024 * 1024)
    response = client.post(
        "/api/files",
        headers=admin,
        files={"file": ("big.bin", big, "application/octet-stream")},
        data={"classification": "internal"},
    )
    assert response.status_code == 422
