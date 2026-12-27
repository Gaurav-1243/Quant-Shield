"""DataGuard unit tests for encryption, manifests and tamper detection."""

from __future__ import annotations

from pathlib import Path

import pytest

from qs_crypto import DecryptionError, generate
from qs_dataguard import DataGuard, tamper_file


@pytest.fixture
def guard(tmp_path: Path) -> DataGuard:
    return DataGuard(tmp_path / "protected")


def test_protect_and_reveal(guard: DataGuard):
    kek = bytes(range(32))
    result = guard.protect_bytes(b"hello world", storage_name="a.qse", aad=b"ctx", kek=kek, key_id="k1")
    assert Path(result.storage_path).exists()
    assert guard.reveal_bytes(result.storage_path, aad=b"ctx", kek=kek) == b"hello world"
    assert guard.verify_ciphertext(result.storage_path, result.ciphertext_sha256)


def test_kem_mode_reveal(guard: DataGuard):
    kem = generate("ML-KEM-768")
    result = guard.protect_bytes(
        b"pqc payload", storage_name="b.qse", aad=b"ctx", key_id=kem.key_id,
        kem_public_key=kem.public_key, kem_algorithm="ML-KEM-768",
    )
    assert result.mode == "kem"
    assert guard.reveal_bytes(result.storage_path, aad=b"ctx", kem_private_seed=kem.private_seed) == b"pqc payload"


def test_wrong_aad_fails(guard: DataGuard):
    kek = bytes(range(32))
    result = guard.protect_bytes(b"payload", storage_name="c.qse", aad=b"ctx", kek=kek, key_id="k1")
    with pytest.raises(DecryptionError):
        guard.reveal_bytes(result.storage_path, aad=b"different", kek=kek)


def test_tamper_detection(guard: DataGuard):
    kek = bytes(range(32))
    result = guard.protect_bytes(b"x" * 4096, storage_name="d.qse", aad=b"ctx", kek=kek, key_id="k1")
    tamper_file(Path(result.storage_path))
    assert guard.verify_ciphertext(result.storage_path, result.ciphertext_sha256) is False
    assert guard.verify_plaintext(result.storage_path, result.plaintext_sha256, aad=b"ctx", kek=kek) is False
    with pytest.raises(DecryptionError):
        guard.reveal_bytes(result.storage_path, aad=b"ctx", kek=kek)


def test_signed_manifest_verification(guard: DataGuard):
    signing = generate("ML-DSA-65")
    kek = bytes(range(32))
    result = guard.protect_bytes(b"manifest content", storage_name="e.qse", aad=b"ctx", kek=kek, key_id="k1")
    payload = guard.build_manifest(
        file_id="f1", name="e.txt", version=1, classification="internal", result=result
    )
    signed = guard.sign_manifest(payload, algorithm="ML-DSA-65", key_id=signing.key_id, private_seed=signing.private_seed)
    verification = guard.verify_manifest(signed, public_key=signing.public_key)
    assert verification["valid"] is True
    signed["payload"]["sha256"] = "0" * 64
    assert guard.verify_manifest(signed, public_key=signing.public_key)["valid"] is False
    other = generate("ML-DSA-65")
    assert guard.verify_manifest(
        {**signed, "payload_sha256": signed["payload_sha256"]}, public_key=other.public_key
    )["valid"] is False
