"""RecoveryGuard unit tests: backup, verification, restore and tamper handling."""

from __future__ import annotations

from pathlib import Path

import pytest

from qs_crypto import generate
from qs_recoveryguard import RecoveryGuard


@pytest.fixture
def setup(tmp_path: Path):
    engine = RecoveryGuard(tmp_path / "backups")
    kek = bytes(range(32))
    signing = generate("ML-DSA-65")
    source_dir = tmp_path / "source"
    source_dir.mkdir()
    (source_dir / "one.txt").write_text("first file\n")
    (source_dir / "two.txt").write_text("second file\n")
    artifact = engine.create_backup(
        backup_id="b1",
        name="unit backup",
        sources=[source_dir / "one.txt", source_dir / "two.txt"],
        kek=kek,
        key_id="backup-key",
        signing_key_id=signing.key_id,
        signing_private_seed=signing.private_seed,
    )
    return engine, kek, signing, artifact, tmp_path


def test_backup_verification(setup):
    engine, kek, signing, artifact, _ = setup
    result = engine.verify_backup(
        archive_path=artifact.archive_path,
        manifest_path=artifact.manifest_path,
        kek=kek,
        signing_public_key=signing.public_key,
    )
    assert result["valid"] is True
    assert result["signature_ok"] is True


def test_restore_round_trip(setup):
    engine, kek, signing, artifact, tmp_path = setup
    result = engine.restore_backup(
        archive_path=artifact.archive_path,
        manifest_path=artifact.manifest_path,
        target_dir=tmp_path / "restored",
        kek=kek,
        signing_public_key=signing.public_key,
    )
    assert result["restored"] is True
    assert all(f["integrity_ok"] for f in result["files"])
    assert (tmp_path / "restored" / "one.txt").read_text() == "first file\n"


def test_wrong_signing_key_rejected(setup):
    engine, kek, _signing, artifact, _ = setup
    other = generate("ML-DSA-65")
    result = engine.verify_backup(
        archive_path=artifact.archive_path,
        manifest_path=artifact.manifest_path,
        kek=kek,
        signing_public_key=other.public_key,
    )
    assert result["valid"] is False
    assert result["signature_ok"] is False


def test_corrupt_archive_rejected(setup):
    engine, kek, signing, artifact, _ = setup
    path = Path(artifact.archive_path)
    path.chmod(0o600)
    data = bytearray(path.read_bytes())
    data[-20] ^= 0xFF
    path.write_bytes(data)
    result = engine.verify_backup(
        archive_path=artifact.archive_path,
        manifest_path=artifact.manifest_path,
        kek=kek,
        signing_public_key=signing.public_key,
    )
    assert result["valid"] is False
    restore = engine.restore_backup(
        archive_path=artifact.archive_path,
        manifest_path=artifact.manifest_path,
        target_dir=Path(artifact.archive_path).parent / "restore",
        kek=kek,
        signing_public_key=signing.public_key,
    )
    assert restore["restored"] is False


def test_wrong_kek_cannot_open_archive(setup):
    engine, _kek, signing, artifact, _ = setup
    result = engine.verify_backup(
        archive_path=artifact.archive_path,
        manifest_path=artifact.manifest_path,
        kek=b"\x01" * 32,
        signing_public_key=signing.public_key,
    )
    assert result["valid"] is False
    assert result["archive_authenticated"] is False
