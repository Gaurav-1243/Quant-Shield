"""Algorithm registry for QuantumGuard.

Only standards-based algorithms exposed by the maintained ``cryptography``
library are used. No cryptographic primitive is implemented in this repository.

References
----------
FIPS 203  : ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism)
FIPS 204  : ML-DSA (Module-Lattice-Based Digital Signature Algorithm)
FIPS 205  : SLH-DSA (Stateless Hash-Based Digital Signature Algorithm)
SP 800-38D: AES-GCM
RFC 5869  : HKDF
RFC 7748  : X25519
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

KEM: Final = "kem"
SIGNATURE: Final = "signature"
AEAD: Final = "aead"
HYBRID: Final = "hybrid"


@dataclass(frozen=True)
class AlgorithmSpec:
    name: str
    family: str
    standard: str
    public_key_bytes: int | None = None
    secret_key_seed_bytes: int | None = None
    ciphertext_bytes: int | None = None
    signature_bytes: int | None = None
    shared_secret_bytes: int | None = None
    usable_for_bulk_data: bool = False
    notes: str = ""


REGISTRY: Final[dict[str, AlgorithmSpec]] = {
    s.name: s
    for s in (
        AlgorithmSpec(
            name="ML-KEM-768",
            family=KEM,
            standard="NIST FIPS 203",
            public_key_bytes=1184,
            secret_key_seed_bytes=64,
            ciphertext_bytes=1088,
            shared_secret_bytes=32,
            notes="Default key establishment. Establishes a 32-byte shared secret; never used as a bulk cipher.",
        ),
        AlgorithmSpec(
            name="ML-KEM-1024",
            family=KEM,
            standard="NIST FIPS 203",
            public_key_bytes=1568,
            secret_key_seed_bytes=64,
            ciphertext_bytes=1568,
            shared_secret_bytes=32,
            notes="Higher security category (5) key establishment.",
        ),
        AlgorithmSpec(
            name="ML-DSA-65",
            family=SIGNATURE,
            standard="NIST FIPS 204",
            public_key_bytes=1952,
            secret_key_seed_bytes=32,
            signature_bytes=3309,
            notes="Default signature algorithm for manifests, policies and device identity.",
        ),
        AlgorithmSpec(
            name="ML-DSA-87",
            family=SIGNATURE,
            standard="NIST FIPS 204",
            public_key_bytes=2592,
            secret_key_seed_bytes=32,
            signature_bytes=4627,
            notes="Higher security category (5) signatures.",
        ),
        AlgorithmSpec(
            name="SLH-DSA-SHA2-128s",
            family=SIGNATURE,
            standard="NIST FIPS 205",
            public_key_bytes=32,
            signature_bytes=7856,
            notes="Optional hash-based signature, enabled only when the installed library exposes it.",
        ),
        AlgorithmSpec(
            name="AES-256-GCM",
            family=AEAD,
            standard="NIST SP 800-38D",
            usable_for_bulk_data=True,
            notes="Authenticated encryption for bulk data. 96-bit random nonces, 128-bit tags.",
        ),
        AlgorithmSpec(
            name="X25519-ML-KEM-768",
            family=HYBRID,
            standard="QuantShield hybrid profile v1 (X25519 RFC 7748 + ML-KEM FIPS 203, HKDF RFC 5869 combiner)",
            public_key_bytes=1184 + 32,
            ciphertext_bytes=32 + 1088,
            shared_secret_bytes=32,
            notes=(
                "Documented hybrid mode. Both shares are mandatory and the transcript is bound into the "
                "HKDF salt, so downgrade to a single component fails closed."
            ),
        ),
    )
}

DEFAULT_KEM: Final = "ML-KEM-768"
DEFAULT_SIGNATURE: Final = "ML-DSA-65"


def spec(name: str) -> AlgorithmSpec:
    try:
        return REGISTRY[name]
    except KeyError as exc:
        from .errors import AlgorithmUnavailable

        raise AlgorithmUnavailable(f"Unknown algorithm '{name}'") from exc


def is_available(name: str) -> bool:
    return availability().get(name, "unavailable").startswith("available")


_AVAILABILITY: dict[str, str] | None = None


def _probe() -> dict[str, str]:
    availability: dict[str, str] = {}
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

        mlkem.MLKEM768PrivateKey.generate()
        availability["ML-KEM-768"] = "available"
        mlkem.MLKEM1024PrivateKey.generate()
        availability["ML-KEM-1024"] = "available"
        mldsa.MLDSA65PrivateKey.generate()
        availability["ML-DSA-65"] = "available"
        mldsa.MLDSA87PrivateKey.generate()
        availability["ML-DSA-87"] = "available"
    except Exception as exc:  # pragma: no cover - library variation
        for name in ("ML-KEM-768", "ML-KEM-1024", "ML-DSA-65", "ML-DSA-87"):
            availability.setdefault(name, f"unavailable: {exc}")

    try:
        from .slhdsa import probe_slhdsa

        availability["SLH-DSA-SHA2-128s"] = (
            "available" if probe_slhdsa() else "not exposed by the installed cryptographic provider"
        )
    except Exception as exc:  # pragma: no cover
        availability["SLH-DSA-SHA2-128s"] = f"not exposed by the installed cryptographic provider ({exc})"

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: F401

    availability["AES-256-GCM"] = "available"
    availability["X25519-ML-KEM-768"] = (
        "available" if availability.get("ML-KEM-768") == "available" else "unavailable"
    )
    return availability


def availability() -> dict[str, str]:
    global _AVAILABILITY
    if _AVAILABILITY is None:
        _AVAILABILITY = _probe()
    return dict(_AVAILABILITY)


def inventory() -> list[dict]:
    """Algorithm inventory for the administrative API (real library probes)."""
    avail = availability()
    return [
        {
            "name": s.name,
            "family": s.family,
            "standard": s.standard,
            "public_key_bytes": s.public_key_bytes,
            "ciphertext_bytes": s.ciphertext_bytes,
            "signature_bytes": s.signature_bytes,
            "usable_for_bulk_data": s.usable_for_bulk_data,
            "availability": avail.get(s.name, "unknown"),
            "notes": s.notes,
        }
        for s in REGISTRY.values()
    ]
