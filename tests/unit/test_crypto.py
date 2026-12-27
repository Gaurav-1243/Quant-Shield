"""Cryptographic adapter tests: known-answer vectors, interoperability, misuse."""

from __future__ import annotations

import pytest

from qs_crypto import (
    AlgorithmUnavailable,
    CryptoError,
    DecryptionError,
    SignatureVerificationError,
    algorithms,
    decapsulate,
    encapsulate,
    generate,
    generate_hybrid_keypair,
    hybrid_decapsulate,
    hybrid_encapsulate,
    inspect_envelope,
    open_sealed,
    open_with_kem,
    run_kat,
    seal,
    seal_with_kem,
    sign,
    verify,
)


def test_kat_all_pass():
    report = run_kat()
    assert report["passed"] is True
    assert all(check["passed"] for check in report["checks"] if check["passed"] is not None)


def test_fips_203_sizes():
    km = generate("ML-KEM-768")
    assert len(km.public_key) == 1184
    ct, ss = encapsulate("ML-KEM-768", km.public_key)
    assert len(ct) == 1088
    assert len(ss) == 32
    assert decapsulate("ML-KEM-768", km.private_seed, ct) == ss
    km1024 = generate("ML-KEM-1024")
    assert len(km1024.public_key) == 1568


def test_fips_204_signature_and_tamper():
    km = generate("ML-DSA-65")
    message = b"manifest payload"
    signature = sign("ML-DSA-65", km.private_seed, message)
    assert len(signature) == 3309
    verify("ML-DSA-65", km.public_key, signature, message)
    with pytest.raises(SignatureVerificationError):
        verify("ML-DSA-65", km.public_key, signature, message + b"x")


def test_mlkem_is_not_used_as_bulk_cipher():
    spec = algorithms.spec("ML-KEM-768")
    assert spec.usable_for_bulk_data is False
    assert algorithms.spec("AES-256-GCM").usable_for_bulk_data is True


def test_hybrid_requires_both_components():
    km = generate_hybrid_keypair()
    ct, ss = hybrid_encapsulate(km.public_key)
    assert hybrid_decapsulate(km.private_seed, ct) == ss
    # dropping the ML-KEM component must fail (no silent downgrade)
    with pytest.raises(CryptoError):
        hybrid_decapsulate(km.private_seed, ct[: 1 + 32])
    # corrupting the version byte must fail
    with pytest.raises(CryptoError):
        hybrid_decapsulate(km.private_seed, b"\x02" + ct[1:])


def test_kem_envelope_roundtrip_and_aad_binding():
    km = generate("ML-KEM-768")
    blob = seal_with_kem(b"secret", kem_alg="ML-KEM-768", recipient_public_key=km.public_key, key_id=km.key_id, aad=b"ctx")
    assert open_with_kem(blob, km.private_seed, b"ctx") == b"secret"
    with pytest.raises(DecryptionError):
        open_with_kem(blob, km.private_seed, b"other-context")


def test_kek_envelope_rejects_tamper_and_wrong_key():
    kek = bytes(range(32))
    blob = seal(b"payload", kek, "key-1", b"aad")
    assert open_sealed(blob, kek, b"aad") == b"payload"
    with pytest.raises(DecryptionError):
        open_sealed(blob, bytes(32), b"aad")
    tampered = bytearray(blob)
    tampered[-1] ^= 0xFF
    with pytest.raises(DecryptionError):
        open_sealed(bytes(tampered), kek, b"aad")


def test_envelope_header_is_tamper_evident():
    kek = bytes(range(32))
    blob = bytearray(seal(b"payload", kek, "key-1", b"aad"))
    blob[20] ^= 0x55
    with pytest.raises(DecryptionError):
        open_sealed(bytes(blob), kek, b"aad")
    assert inspect_envelope(seal(b"x", kek, "key-1"))["alg"] == "AES-256-GCM"


def test_slhdsa_reports_unavailable_instead_of_faking():
    availability = algorithms.availability()
    if availability["SLH-DSA-SHA2-128s"].startswith("available"):
        pytest.skip("an SLH-DSA provider is installed")
    with pytest.raises(AlgorithmUnavailable):
        generate("SLH-DSA-SHA2-128s")
