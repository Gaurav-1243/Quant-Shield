"""Key material helpers shared by the KEM and signature adapters."""

from __future__ import annotations

import base64
import hashlib
import os
from dataclasses import dataclass, field

from . import algorithms as alg
from .errors import AlgorithmUnavailable


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def _slug(algorithm: str) -> str:
    return algorithm.lower().replace("_", "-")


def compute_key_id(algorithm: str, public_key: bytes) -> str:
    """Stable key identifier derived from the algorithm and public key.

    The identifier is a public value; it never contains private key material.
    """
    digest = hashlib.sha256(f"{algorithm}|".encode() + public_key).digest()
    return f"qs-{_slug(algorithm)}-{base64.urlsafe_b64encode(digest[:9]).decode().rstrip('=')}"


@dataclass
class KeyMaterial:
    """A generated key pair.

    ``private_seed`` is the FIPS 203/204 seed form of the private key. It is
    returned to the caller exactly once so the key-management layer can wrap it
    with a key-encryption key before storage. It is never logged.
    """

    algorithm: str
    public_key: bytes
    private_seed: bytes | None
    key_id: str = field(default="")

    def __post_init__(self) -> None:
        if not self.key_id:
            self.key_id = compute_key_id(self.algorithm, self.public_key)

    def public_b64(self) -> str:
        return b64e(self.public_key)

    def seed_b64(self) -> str:
        if self.private_seed is None:
            raise AlgorithmUnavailable(f"{self.algorithm} has no exportable seed material")
        return b64e(self.private_seed)


def generate(algorithm: str) -> KeyMaterial:
    """Generate an asymmetric key pair for a KEM, HMAC-free signature algorithm."""
    spec = alg.spec(algorithm)
    if spec.family == alg.KEM:
        from .kem import generate_kem_keypair

        return generate_kem_keypair(algorithm)
    if spec.family == alg.SIGNATURE:
        from .sign import generate_signing_keypair

        return generate_signing_keypair(algorithm)
    if spec.family == alg.HYBRID:
        from .kem import generate_hybrid_keypair

        return generate_hybrid_keypair()
    raise AlgorithmUnavailable(f"{algorithm} is not an asymmetric algorithm")


def generate_symmetric_key(size: int = 32) -> tuple[str, bytes]:
    """Generate a random symmetric key (AES-256 by default) and its identifier."""
    key = os.urandom(size)
    key_id = f"qs-aes-256-gcm-{base64.urlsafe_b64encode(hashlib.sha256(key).digest()[:9]).decode().rstrip('=')}"
    return key_id, key
