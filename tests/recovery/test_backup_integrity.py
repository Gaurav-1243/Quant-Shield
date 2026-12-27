"""RecoveryGuard tamper-resistance tests at component level."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from qs_crypto import generate
from qs_recoveryguard import RecoveryGuard


@pytest.fixture
def artifact(tmp_path: Path):
    engine = RecoveryGuard(tmp_path / "backups")
    kek = bytes(range(32))
    signing = generate("ML-DSA-65")
    source = tmp_path / "documents"
    source.mkdir()
    (source / "payroll.csv").write_text("employee,gross\nA,100\n")
    (source / "policy.md").write_text("# policy\n")
    backup = engine.create_backup(
        backup_id="recovery-1",
        name="recovery integrity",
        sources=list(source.iterdir()),
        kek=kek,
        key_id="backup-key",
        signing_key_id=signing.key_id,
        signing_private_seed=signing.private_seed,
    )
    return engine, kek, signing, backup


def _verify(engine, kek, signing, backup):
    return engine.verify_backup(
        archive_path=backup.archive_path,
        manifest_path=backup.manifest_path,
        kek=kek,
        signing_public_key=signing.public_key,
    )


def test_archives_are_read_only_on_disk(artifact):
    _engine, _kek, _signing, backup = artifact
    mode = Path(backup.archive_path).stat().st_mode & 0o777
    assert mode & 0o222 == 0, f"archive should be read-only, mode={oct(mode)}"
    with pytest.raises(PermissionError):
        Path(backup.archive_path).write_bytes(b"overwrite attempt")


def test_modified_archive_is_detected(artifact):
    engine, kek, signing, backup = artifact
    archive = Path(backup.archive_path)
    archive.chmod(0o644)  # an attacker with filesystem rights can always overwrite
    raw = bytearray(archive.read_bytes())
    raw[len(raw) // 2] ^= 0xFF
    archive.write_bytes(bytes(raw))
    result = _verify(engine, kek, signing, backup)
    assert result["valid"] is False
    assert result["archive_authenticated"] is False
    assert "authenticated" in result["detail"]


def test_modified_manifest_breaks_signature(artifact):
    engine, kek, signing, backup = artifact
    manifest = Path(backup.manifest_path)
    manifest.chmod(0o644)
    envelope = json.loads(manifest.read_text())
    envelope["manifest"]["file_count"] = 999
    manifest.write_text(json.dumps(envelope))
    result = _verify(engine, kek, signing, backup)
    assert result["valid"] is False
    assert result["signature_ok"] is False


def test_wrong_wrapping_key_cannot_decrypt(artifact):
    engine, _kek, signing, backup = artifact
    result = engine.verify_backup(
        archive_path=backup.archive_path,
        manifest_path=backup.manifest_path,
        kek=bytes(32),
        signing_public_key=signing.public_key,
    )
    assert result["valid"] is False
    assert result["archive_authenticated"] is False


def test_restore_refuses_tampered_archive(artifact, tmp_path: Path):
    engine, kek, signing, backup = artifact
    archive = Path(backup.archive_path)
    archive.chmod(0o644)
    raw = bytearray(archive.read_bytes())
    raw[-5] ^= 0x01
    archive.write_bytes(bytes(raw))
    result = engine.restore_backup(
        archive_path=backup.archive_path,
        manifest_path=backup.manifest_path,
        target_dir=tmp_path / "restore",
        kek=kek,
        signing_public_key=signing.public_key,
    )
    assert result["restored"] is False
    assert not (tmp_path / "restore" / "payroll.csv").exists()


def test_manifest_and_archive_are_separate_files(artifact):
    _engine, _kek, _signing, backup = artifact
    archive = Path(backup.archive_path)
    manifest = Path(backup.manifest_path)
    assert archive.exists() and manifest.exists()
    assert archive.read_bytes() != manifest.read_bytes()
    # The manifest never contains plaintext source content.
    assert "employee,gross" not in manifest.read_text()
