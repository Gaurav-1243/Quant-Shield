"""ML-DSA (FIPS 204) signature adapter and optional SLH-DSA (FIPS 205) passthrough."""

from __future__ import annotations

from . import algorithms as alg
from .errors import AlgorithmUnavailable, KeyEstablishmentError, SignatureVerificationError
from .keys import KeyMaterial


def _classes(algorithm: str):
    from cryptography.hazmat.primitives.asymmetric import mldsa

    table = {
        "ML-DSA-44": (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
        "ML-DSA-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
        "ML-DSA-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
    }
    if algorithm not in table:
        raise AlgorithmUnavailable(f"{algorithm} is not an ML-DSA parameter set")
    return table[algorithm]


def generate_signing_keypair(algorithm: str = alg.DEFAULT_SIGNATURE) -> KeyMaterial:
    if algorithm.startswith("SLH-DSA"):
        from .slhdsa import generate_slhdsa_keypair

        return generate_slhdsa_keypair(algorithm)
    priv_cls, _ = _classes(algorithm)
    key = priv_cls.generate()
    return KeyMaterial(
        algorithm=algorithm,
        public_key=key.public_key().public_bytes_raw(),
        private_seed=key.private_bytes_raw(),
    )


def sign(algorithm: str, private_seed: bytes, message: bytes, context: bytes | None = None) -> bytes:
    if algorithm.startswith("SLH-DSA"):
        from .slhdsa import slhdsa_sign

        return slhdsa_sign(algorithm, private_seed, message, context)
    priv_cls, _ = _classes(algorithm)
    try:
        key = priv_cls.from_seed_bytes(private_seed)
        return key.sign(message, context=context)
    except Exception as exc:
        raise KeyEstablishmentError(f"{algorithm} signing failed") from exc


def verify(
    algorithm: str,
    public_key: bytes,
    signature: bytes,
    message: bytes,
    context: bytes | None = None,
) -> None:
    """Verify a signature. Raises :class:`SignatureVerificationError` on failure."""
    if algorithm.startswith("SLH-DSA"):
        from .slhdsa import slhdsa_verify

        slhdsa_verify(algorithm, public_key, signature, message, context)
        return
    _, pub_cls = _classes(algorithm)
    try:
        pub_cls.from_public_bytes(public_key).verify(signature, message, context=context)
    except Exception as exc:
        raise SignatureVerificationError("Signature verification failed") from exc


def verify_or_false(algorithm: str, public_key: bytes, signature: bytes, message: bytes) -> bool:
    try:
        verify(algorithm, public_key, signature, message)
        return True
    except Exception:
        return False
