"""RecoveryGuard API tests: backup, verification, restore approval, drills."""

from __future__ import annotations

import hashlib
from pathlib import Path


def _protect(client, headers, name="recovery-plan.txt", body=b"restore me exactly"):
    response = client.post(
        "/api/files",
        headers=headers,
        files={"file": (name, body, "text/plain")},
        data={"classification": "confidential"},
    )
    assert response.status_code == 201, response.text
    return response.json()["file"], body


def test_backup_verify_and_separation_of_duties(client, admin, recovery_headers, tmp_path: Path):
    file_obj, body = _protect(client, admin)
    created = client.post("/api/backups", headers=admin, json={"name": "nightly-test-backup"})
    assert created.status_code == 201, created.text
    backup = created.json()["backup"]
    assert backup["file_count"] >= 1

    verification = client.post(f"/api/backups/{backup['id']}/verify", headers=admin)
    assert verification.status_code == 200
    assert verification.json()["verification"]["valid"] is True

    target = tmp_path / "restore-target"
    requested = client.post(
        f"/api/backups/{backup['id']}/restore",
        headers=recovery_headers,
        json={"target_path": str(target), "note": "integration test restore"},
    )
    assert requested.status_code == 200, requested.text
    restore = requested.json()["restore"]
    assert restore["status"] == "pending_approval"
    assert "separation of duties" in requested.json()["notice"]

    # The requester cannot self-approve, even with the approve permission.
    self_approval = client.post(f"/api/restores/{restore['id']}/approve", headers=recovery_headers, json={"note": "x"})
    assert self_approval.status_code == 400
    assert "Separation of duties" in self_approval.json()["detail"]

    approved = client.post(f"/api/restores/{restore['id']}/approve", headers=admin, json={"note": "approved by admin"})
    assert approved.status_code == 200, approved.text
    completed = approved.json()["restore"]
    assert completed["status"] == "completed"
    assert completed["verification"]["restored"] is True

    restored = [p for p in Path(target).rglob("*") if p.is_file()]
    assert restored, "restore produced no files"
    digests = {hashlib.sha256(p.read_bytes()).hexdigest() for p in restored}
    # Backups contain the encrypted DataGuard artifacts, so the bytes restored are
    # the ciphertext envelope versions - never the plaintext.
    detail = client.get(f"/api/files/{file_obj['id']}", headers=admin).json()["file"]
    plaintext_digest = hashlib.sha256(body).hexdigest()
    assert detail["versions"][0]["sha256"] == plaintext_digest
    assert plaintext_digest not in digests, "plaintext must never appear in a backup"
    assert len(restored) == backup["file_count"], "restore should reproduce every backed-up artifact"

    # A second approval on the same operation is rejected as already executed.
    again = client.post(f"/api/restores/{restore['id']}/approve", headers=admin, json={"note": "dup"})
    assert again.status_code == 400


def test_recovery_drill_restores_into_disposable_directory(client, admin):
    _protect(client, admin, name="drill-doc.txt")
    backup = client.post("/api/backups", headers=admin, json={"name": "drill-backup"}).json()["backup"]
    drill = client.post(f"/api/backups/{backup['id']}/drill", headers=admin)
    assert drill.status_code == 200, drill.text
    body = drill.json()
    assert body["verification"]["valid"] is True
    assert body["restored"] is True
    assert "drill" in body["target_dir"]


def test_recovery_status_reports_counts(client, admin):
    status = client.get("/api/recovery/status", headers=admin)
    assert status.status_code == 200
    body = status.json()
    assert {"backups", "verified_backups", "pending_restores", "last_drill_at"} <= set(body)


def test_backup_without_artifacts_is_rejected(client, admin, monkeypatch):
    from control_api.services import backups as backup_service

    monkeypatch.setattr(backup_service, "_protected_artifacts", lambda db: [])
    response = client.post("/api/backups", headers=admin, json={"name": "empty-backup"})
    assert response.status_code == 422
    assert "Nothing to back up" in response.json()["detail"]
