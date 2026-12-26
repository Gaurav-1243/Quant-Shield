"""QuantumGuard cryptographic adapters (packages/crypto-adapters).

Public API used by the rest of QuantShield. All primitives come from the
maintained ``cryptography`` library; nothing here is a home-made construction.
"""

from . import algorithms
from .aead import (
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    hkdf_sha256,
    inspect_envelope,
    open_sealed,
    open_with_kem,
    seal,
    seal_with_kem,
    sha256_hex,
)
from .errors import (
    AlgorithmUnavailable,
    CryptoError,
    DecryptionError,
    KeyEstablishmentError,
    KeyNotFound,
    KeyStateError,
    SignatureVerificationError,
)
from .kat import run_kat
from .kem import decapsulate, encapsulate, generate_hybrid_keypair, hybrid_decapsulate, hybrid_encapsulate
from .keys import KeyMaterial, b64d, b64e, compute_key_id, generate, generate_symmetric_key
from .sign import sign, verify, verify_or_false

__all__ = [
    "AlgorithmUnavailable",
    "CryptoError",
    "DecryptionError",
    "KeyEstablishmentError",
    "KeyMaterial",
    "KeyNotFound",
    "KeyStateError",
    "SignatureVerificationError",
    "aes_gcm_decrypt",
    "aes_gcm_encrypt",
    "algorithms",
    "b64d",
    "b64e",
    "compute_key_id",
    "decapsulate",
    "encapsulate",
    "generate",
    "generate_hybrid_keypair",
    "generate_symmetric_key",
    "hkdf_sha256",
    "hybrid_decapsulate",
    "hybrid_encapsulate",
    "inspect_envelope",
    "open_sealed",
    "open_with_kem",
    "run_kat",
    "seal",
    "seal_with_kem",
    "sha256_hex",
    "sign",
    "verify",
    "verify_or_false",
]

__version__ = "0.9.0"
