"""ML-KEM (FIPS 203) and documented hybrid key establishment adapters.

ML-KEM establishes shared secrets only. Bulk data is always encrypted with
AES-256-GCM (see :mod:`qs_crypto.aead`).
"""

from __future__ import annotations

import hashlib
import os

from . import algorithms as alg
from .errors import AlgorithmUnavailable, KeyEstablishmentError
from .keys import KeyMaterial

_KEM_CLASSES = {}


def _classes(algorithm: str):
    from cryptography.hazmat.primitives.asymmetric import mlkem

    table = {
        "ML-KEM-768": (mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey),
        "ML-KEM-1024": (mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey),
    }
    if algorithm not in table:
        raise AlgorithmUnavailable(f"{algorithm} is not an ML-KEM parameter set")
    return table[algorithm]


def generate_kem_keypair(algorithm: str = alg.DEFAULT_KEM) -> KeyMaterial:
    priv_cls, _ = _classes(algorithm)
    key = priv_cls.generate()
    return KeyMaterial(
        algorithm=algorithm,
        public_key=key.public_key().public_bytes_raw(),
        private_seed=key.private_bytes_raw(),
    )


def encapsulate(algorithm: str, public_key: bytes) -> tuple[bytes, bytes]:
    """Return ``(ciphertext, shared_secret)`` for the recipient public key."""
    _, pub_cls = _classes(algorithm)
    try:
        pub = pub_cls.from_public_bytes(public_key)
    except Exception as exc:
        raise KeyEstablishmentError(f"Invalid {algorithm} encapsulation key") from exc
    secret, ciphertext = pub.encapsulate()
    if len(secret) != alg.spec(algorithm).shared_secret_bytes:
        raise KeyEstablishmentError("Unexpected shared-secret length from the provider")
    return ciphertext, secret


def decapsulate(algorithm: str, private_seed: bytes, ciphertext: bytes) -> bytes:
    priv_cls, _ = _classes(algorithm)
    try:
        key = priv_cls.from_seed_bytes(private_seed)
        return key.decapsulate(ciphertext)
    except Exception as exc:
        raise KeyEstablishmentError("ML-KEM decapsulation failed") from exc


# --------------------------------------------------------------------------------------
# Hybrid X25519 + ML-KEM-768 (QuantShield hybrid profile v1)
# --------------------------------------------------------------------------------------

HYBRID_ALG = "X25519-ML-KEM-768"
HYBRID_INFO = b"QuantShield hybrid X25519+ML-KEM-768 v1"
HYBRID_VERSION = 0x01


def generate_hybrid_keypair() -> KeyMaterial:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    kem = generate_kem_keypair(alg.DEFAULT_KEM)
    x_priv = X25519PrivateKey.generate()
    from cryptography.hazmat.primitives import serialization

    x_pub = x_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return KeyMaterial(
        algorithm=HYBRID_ALG,
        public_key=kem.public_key + x_pub,
        private_seed=kem.private_seed + x_priv.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        ),
    )


def _combine(mlkem_ss: bytes, x25519_ss: bytes, transcript: bytes) -> bytes:
    from .aead import hkdf_sha256

    salt = hashlib.sha256(b"QSHYBRID/cnf" + transcript).digest()
    return hkdf_sha256(ikm=mlkem_ss + x25519_ss, length=32, salt=salt, info=HYBRID_INFO)


def hybrid_encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Encapsulate to a hybrid public key (ML-KEM-768 key || X25519 key).

    Both component secrets are mandatory: any malformed public key or component
    failure aborts the operation (no silent downgrade).
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

    if len(public_key) != alg.spec(HYBRID_ALG).public_key_bytes:
        raise KeyEstablishmentError("Invalid hybrid public key length")
    mlkem_pub, x_pub_bytes = public_key[:1184], public_key[1184:]
    kem_ct, kem_ss = encapsulate(alg.DEFAULT_KEM, mlkem_pub)
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    try:
        peer = X25519PublicKey.from_public_bytes(x_pub_bytes)
    except Exception as exc:
        raise KeyEstablishmentError("Invalid X25519 component in hybrid public key") from exc
    x_ss = eph.exchange(peer)
    if x_ss == b"\x00" * 32:
        raise KeyEstablishmentError("X25519 produced a low-order shared secret")
    transcript = kem_ct + eph_pub + mlkem_pub + x_pub_bytes
    ss = _combine(kem_ss, x_ss, transcript)
    return bytes([HYBRID_VERSION]) + eph_pub + kem_ct, ss


def hybrid_decapsulate(private_seed: bytes, ciphertext: bytes) -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

    if len(private_seed) != 96:
        raise KeyEstablishmentError("Invalid hybrid private seed length")
    if len(ciphertext) < 1 + 32:
        raise KeyEstablishmentError("Hybrid ciphertext too short")
    if ciphertext[0] != HYBRID_VERSION:
        raise KeyEstablishmentError("Unsupported hybrid ciphertext version (downgrade attempt?)")
    eph_pub = ciphertext[1:33]
    kem_ct = ciphertext[33:]
    if len(kem_ct) != 1088:
        raise KeyEstablishmentError("Hybrid ciphertext is missing the ML-KEM component")
    kem_seed, x_seed = private_seed[:64], private_seed[64:]
    kem_ss = decapsulate(alg.DEFAULT_KEM, kem_seed, kem_ct)
    x_priv = X25519PrivateKey.from_private_bytes(x_seed)
    try:
        x_ss = x_priv.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    except Exception as exc:
        raise KeyEstablishmentError("X25519 component failed during decapsulation") from exc
    mlkem_pub = _public_from_seed(kem_seed)
    x_pub = x_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    transcript = kem_ct + eph_pub + mlkem_pub + x_pub
    return _combine(kem_ss, x_ss, transcript)


def _public_from_seed(kem_seed: bytes) -> bytes:
    priv_cls, _ = _classes(alg.DEFAULT_KEM)
    return priv_cls.from_seed_bytes(kem_seed).public_key().public_bytes_raw()


def hybrid_public_from_seed(private_seed: bytes) -> bytes:
    return _public_from_seed(private_seed[:64]) + private_seed[64:96]  # pragma: no cover
