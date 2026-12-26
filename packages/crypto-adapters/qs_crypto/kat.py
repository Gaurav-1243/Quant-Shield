"""Known-answer and interoperability checks for the QuantumGuard adapters.

These checks use published test vectors (RFC 5869, NIST GCM example vector for
AES-256) and the FIPS 203/204 parameter sizes. They exist so the platform can
prove at runtime which cryptographic operations the installed library really
performs.
"""

from __future__ import annotations

from typing import Any

from . import algorithms as alg
from .aead import aes_gcm_decrypt, aes_gcm_encrypt, hkdf_sha256, seal, open_sealed, seal_with_kem, open_with_kem
from .errors import CryptoError
from .keys import generate


def _hkdf_rfc5869_case1() -> dict[str, Any]:
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    expected = bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )
    okm = hkdf_sha256(ikm=ikm, length=42, salt=salt, info=info)
    return {
        "name": "RFC 5869 HKDF-SHA256 test case 1",
        "passed": okm == expected,
        "detail": "42-byte OKM matches the published vector",
    }


def _aes_gcm_nist_vector() -> dict[str, Any]:
    """NIST AES-256-GCM known-answer vector: all-zero key and IV, empty plaintext."""
    key = bytes(32)
    nonce = bytes(12)
    expected_tag = bytes.fromhex("530f8afbc74536b9a963b4f1c4cb738b")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    produced = AESGCM(key).encrypt(nonce, b"", None)
    tag_ok = produced == expected_tag
    # The adapter must also round-trip real data and reject tampering.
    k = bytes(range(32))
    n, ct = aes_gcm_encrypt(k, b"quantshield", b"aad")
    round_trip = aes_gcm_decrypt(k, n, ct, b"aad") == b"quantshield"
    tamper_rejected = False
    bad = bytearray(ct)
    bad[0] ^= 0x01
    try:
        aes_gcm_decrypt(k, n, bytes(bad), b"aad")
    except CryptoError:
        tamper_rejected = True
    return {
        "name": "AES-256-GCM NIST tag vector + tamper rejection",
        "passed": tag_ok and round_trip and tamper_rejected,
        "detail": f"tag_match={tag_ok} round_trip={round_trip} tamper_rejected={tamper_rejected}",
    }


def _mlkem_interop() -> dict[str, Any]:
    spec = alg.spec("ML-KEM-768")
    km = generate("ML-KEM-768")
    ct, ss_sender = __import__("qs_crypto.kem", fromlist=["encapsulate"]).encapsulate("ML-KEM-768", km.public_key)
    from .kem import decapsulate

    ss_receiver = decapsulate("ML-KEM-768", km.private_seed, ct)
    sizes_ok = (
        len(km.public_key) == spec.public_key_bytes
        and len(ct) == spec.ciphertext_bytes
        and len(ss_receiver) == spec.shared_secret_bytes
    )
    return {
        "name": "ML-KEM-768 FIPS 203 sizes and shared secret",
        "passed": sizes_ok and ss_sender == ss_receiver,
        "detail": f"ek={len(km.public_key)} ct={len(ct)} ss={len(ss_receiver)} secrets_match={ss_sender == ss_receiver}",
    }


def _mldsa_interop() -> dict[str, Any]:
    from .sign import sign, verify
    from .errors import SignatureVerificationError

    spec = alg.spec("ML-DSA-65")
    km = generate("ML-DSA-65")
    msg = b"QuantShield manifest"
    sig = sign("ML-DSA-65", km.private_seed, msg)
    verify("ML-DSA-65", km.public_key, sig, msg)
    rejected = False
    try:
        verify("ML-DSA-65", km.public_key, sig, b"tampered")
    except SignatureVerificationError:
        rejected = True
    sizes_ok = len(km.public_key) == spec.public_key_bytes and len(sig) == spec.signature_bytes
    return {
        "name": "ML-DSA-65 FIPS 204 sizes, verification and tamper rejection",
        "passed": sizes_ok and rejected,
        "detail": f"pk={len(km.public_key)} sig={len(sig)} tamper_rejected={rejected}",
    }


def _hybrid_interop() -> dict[str, Any]:
    from .kem import generate_hybrid_keypair, hybrid_decapsulate, hybrid_encapsulate

    km = generate_hybrid_keypair()
    ct, ss1 = hybrid_encapsulate(km.public_key)
    ss2 = hybrid_decapsulate(km.private_seed, ct)
    # Downgrade resistance: drop the ML-KEM component and confirm failure.
    downgraded_failed = False
    try:
        hybrid_decapsulate(km.private_seed, ct[: 1 + 32])
    except CryptoError:
        downgraded_failed = True
    return {
        "name": "X25519+ML-KEM-768 hybrid secret agreement and downgrade rejection",
        "passed": ss1 == ss2 and downgraded_failed,
        "detail": f"secrets_match={ss1 == ss2} downgrade_rejected={downgraded_failed}",
    }


def _envelope_interop() -> dict[str, Any]:
    kek = bytes(range(32))
    blob = seal(b"secret payload", kek, "qs-test-key", b"ctx")
    ok = open_sealed(blob, kek, b"ctx") == b"secret payload"
    wrong_aad_failed = False
    try:
        open_sealed(blob, kek, b"other")
    except CryptoError:
        wrong_aad_failed = True
    km = generate("ML-KEM-768")
    kem_blob = seal_with_kem(
        b"pqc payload", kem_alg="ML-KEM-768", recipient_public_key=km.public_key, key_id=km.key_id, aad=b"ctx"
    )
    kem_ok = open_with_kem(kem_blob, km.private_seed, b"ctx") == b"pqc payload"
    return {
        "name": "QuantumGuard envelope (KEK + ML-KEM) round-trip and AAD binding",
        "passed": ok and wrong_aad_failed and kem_ok,
        "detail": f"kek_round_trip={ok} aad_binding={wrong_aad_failed} kem_round_trip={kem_ok}",
    }


def run_kat() -> dict[str, Any]:
    """Execute every known-answer/interop check and return actual results."""
    checks = [
        _hkdf_rfc5869_case1,
        _aes_gcm_nist_vector,
        _mlkem_interop,
        _mldsa_interop,
        _hybrid_interop,
        _envelope_interop,
    ]
    results: list[dict[str, Any]] = []
    for check in checks:
        try:
            results.append(check())
        except Exception as exc:  # pragma: no cover - reported, never swallowed silently
            results.append({"name": check.__name__, "passed": False, "detail": f"error: {exc}"})
    availability = alg.availability()
    results.append(
        {
            "name": "SLH-DSA (FIPS 205) provider availability",
            "passed": None,  # informational: optional capability
            "detail": availability.get("SLH-DSA-SHA2-128s", "unknown"),
        }
    )
    mandatory = [r for r in results if r["passed"] is not None]
    return {
        "passed": all(r["passed"] for r in mandatory),
        "checks": results,
        "availability": availability,
    }
