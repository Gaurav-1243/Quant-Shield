"""Optional SLH-DSA (FIPS 205) provider.

The python ``cryptography`` API used by QuantShield does not (as of 51.x) expose
SLH-DSA, and we refuse to hand-roll a hash-based signature scheme. This module
therefore probes for an optional provider and reports availability honestly.
When no provider is present, every SLH-DSA operation raises
:class:`~qs_crypto.errors.AlgorithmUnavailable`; the rest of the platform keeps
working with ML-DSA-65, which is the default.
"""

from __future__ import annotations

from .errors import AlgorithmUnavailable

_SUPPORTED = ("SLH-DSA-SHA2-128s",)


def _provider():
    """Return an optional SLH-DSA provider object, or ``None``."""
    try:  # pragma: no cover - optional dependency not installed in CI
        import oqs  # type: ignore

        if hasattr(oqs, "Signature") and "SLH-DSA-SHA2-128s" in oqs.Signature.Signature.supported_sigs():
            return oqs
    except Exception:
        return None
    return None


def probe_slhdsa() -> bool:
    return _provider() is not None


def generate_slhdsa_keypair(algorithm: str):
    raise AlgorithmUnavailable(_message(algorithm))


def slhdsa_sign(algorithm: str, private_seed: bytes, message: bytes, context: bytes | None = None) -> bytes:
    raise AlgorithmUnavailable(_message(algorithm))


def slhdsa_verify(algorithm: str, public_key: bytes, signature: bytes, message: bytes, context=None) -> None:
    raise AlgorithmUnavailable(_message(algorithm))


def _message(algorithm: str) -> str:
    return (
        f"{algorithm} is not available: no SLH-DSA provider is exposed by the installed cryptographic "
        "library. QuantShield does not implement hash-based signatures in-house. Use ML-DSA-65 "
        "(FIPS 204) or install a vetted SLH-DSA provider."
    )
