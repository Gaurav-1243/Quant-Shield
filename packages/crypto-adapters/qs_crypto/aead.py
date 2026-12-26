"""Authenticated encryption (AES-256-GCM) and QuantumGuard envelope formats.

Two envelope modes are implemented with standard components only:

``kek`` mode
    A random 256-bit data-encryption key (DEK) encrypts the payload with
    AES-256-GCM. The DEK is wrapped with a key-encryption key (KEK) using
    AES-256-GCM. This is the mode used by DataGuard for stored files.

``kem`` / ``hybrid`` mode
    The DEK is wrapped with a key derived (HKDF-SHA256) from an ML-KEM-768 or
    X25519+ML-KEM-768 shared secret. ML-KEM is used only to establish the secret;
    AES-256-GCM encrypts the bulk data.

Every envelope binds an AAD digest and the key identifier into the header, so a
truncated, reordered or re-keyed envelope fails authentication.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import algorithms as alg
from .errors import DecryptionError, KeyEstablishmentError

MAGIC = b"QSE1"
HEADER_VERSION = 1
NONCE_BYTES = 12
KEY_BYTES = 32
DEK_WRAP_INFO = b"QuantShield DEK wrap v1"
KEM_WRAP_INFO = b"QuantShield KEM-DEK wrap v1"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hkdf_sha256(ikm: bytes, length: int, salt: bytes = b"", info: bytes = b"") -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt or None, info=info).derive(ikm)


def aes_gcm_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    """Return ``(nonce, ciphertext_with_tag)``."""
    if len(key) != KEY_BYTES:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    nonce = os.urandom(NONCE_BYTES)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad or None)


def aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad or None)
    except InvalidTag as exc:
        raise DecryptionError("AES-256-GCM authentication failed (wrong key, tampered data or AAD)") from exc


def constant_time_eq(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


@dataclass(frozen=True)
class EnvelopeHeader:
    version: int
    alg: str
    mode: str
    key_id: str
    kem_alg: str | None
    kem_ciphertext: str | None
    nonce: str
    wrap_nonce: str
    wrapped_dek: str
    aad_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "v": self.version,
            "alg": self.alg,
            "mode": self.mode,
            "key_id": self.key_id,
            "kem_alg": self.kem_alg,
            "kem_ct": self.kem_ciphertext,
            "nonce": self.nonce,
            "wrap_nonce": self.wrap_nonce,
            "wrapped_dek": self.wrapped_dek,
            "aad_sha256": self.aad_sha256,
        }


def _pack(header: dict[str, Any], ciphertext: bytes) -> bytes:
    raw = json.dumps(header, separators=(",", ":"), sort_keys=True).encode()
    return MAGIC + struct.pack(">I", len(raw)) + raw + ciphertext


def _unpack(blob: bytes) -> tuple[dict[str, Any], bytes]:
    if len(blob) < 8 or not blob.startswith(MAGIC):
        raise DecryptionError("Not a QuantShield envelope (bad magic)")
    (length,) = struct.unpack(">I", blob[4:8])
    if 8 + length > len(blob):
        raise DecryptionError("Truncated QuantShield envelope header")
    try:
        header = json.loads(blob[8 : 8 + length])
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise DecryptionError("Corrupt or tampered envelope header") from exc
    if not isinstance(header, dict):
        raise DecryptionError("Corrupt envelope header")
    if header.get("v") != HEADER_VERSION:
        raise DecryptionError(f"Unsupported envelope version {header.get('v')!r}")
    return header, blob[8 + length :]


def inspect_envelope(blob: bytes) -> dict[str, Any]:
    """Return envelope metadata without decrypting (safe for audit/logging)."""
    header, ciphertext = _unpack(blob)
    header = dict(header)
    header["ciphertext_bytes"] = len(ciphertext)
    return header


def seal(plaintext: bytes, key: bytes, key_id: str, aad: bytes = b"") -> bytes:
    """Encrypt with a KEK-wrapped DEK (``kek`` mode)."""
    dek = os.urandom(KEY_BYTES)
    nonce, ciphertext = aes_gcm_encrypt(dek, plaintext, aad)
    wrap_nonce, wrapped = aes_gcm_encrypt(key, dek, DEK_WRAP_INFO + key_id.encode())
    header = EnvelopeHeader(
        version=HEADER_VERSION,
        alg="AES-256-GCM",
        mode="kek",
        key_id=key_id,
        kem_alg=None,
        kem_ciphertext=None,
        nonce=nonce.hex(),
        wrap_nonce=wrap_nonce.hex(),
        wrapped_dek=wrapped.hex(),
        aad_sha256=sha256_hex(aad),
    )
    return _pack(header.to_dict(), ciphertext)


def open_sealed(blob: bytes, key: bytes, aad: bytes = b"") -> bytes:
    header, ciphertext = _unpack(blob)
    if header.get("mode") != "kek":
        raise DecryptionError(f"Envelope mode {header.get('mode')!r} requires a KEM key, not a KEK")
    if not constant_time_eq(bytes.fromhex(header["aad_sha256"]), bytes.fromhex(sha256_hex(aad))):
        raise DecryptionError("Envelope AAD does not match the requested context")
    dek = aes_gcm_decrypt(
        key,
        bytes.fromhex(header["wrap_nonce"]),
        bytes.fromhex(header["wrapped_dek"]),
        DEK_WRAP_INFO + header["key_id"].encode(),
    )
    return aes_gcm_decrypt(dek, bytes.fromhex(header["nonce"]), ciphertext, aad)


def _kem_wrap(secret: bytes, dek: bytes, key_id: str) -> tuple[bytes, bytes]:
    kek = hkdf_sha256(ikm=secret, length=KEY_BYTES, salt=sha256_hex(key_id.encode()).encode()[:16], info=KEM_WRAP_INFO)
    return aes_gcm_encrypt(kek, dek, key_id.encode())


def _kem_unwrap(secret: bytes, wrap_nonce: bytes, wrapped: bytes, key_id: str) -> bytes:
    kek = hkdf_sha256(ikm=secret, length=KEY_BYTES, salt=sha256_hex(key_id.encode()).encode()[:16], info=KEM_WRAP_INFO)
    return aes_gcm_decrypt(kek, wrap_nonce, wrapped, key_id.encode())


def seal_with_kem(
    plaintext: bytes,
    *,
    kem_alg: str,
    recipient_public_key: bytes,
    key_id: str,
    aad: bytes = b"",
) -> bytes:
    """Encrypt with a DEK wrapped by an ML-KEM-derived key (``kem`` mode)."""
    from . import kem as kem_mod

    if kem_alg == "X25519-ML-KEM-768":
        kem_ct, secret = kem_mod.hybrid_encapsulate(recipient_public_key)
        mode = "hybrid"
    else:
        kem_ct, secret = kem_mod.encapsulate(kem_alg, recipient_public_key)
        mode = "kem"
    dek = os.urandom(KEY_BYTES)
    nonce, ciphertext = aes_gcm_encrypt(dek, plaintext, aad)
    wrap_nonce, wrapped = _kem_wrap(secret, dek, key_id)
    header = EnvelopeHeader(
        version=HEADER_VERSION,
        alg="AES-256-GCM",
        mode=mode,
        key_id=key_id,
        kem_alg=kem_alg,
        kem_ciphertext=kem_ct.hex(),
        nonce=nonce.hex(),
        wrap_nonce=wrap_nonce.hex(),
        wrapped_dek=wrapped.hex(),
        aad_sha256=sha256_hex(aad),
    )
    return _pack(header.to_dict(), ciphertext)


def open_with_kem(blob: bytes, private_seed: bytes, aad: bytes = b"") -> bytes:
    from . import kem as kem_mod

    header, ciphertext = _unpack(blob)
    mode = header.get("mode")
    if mode not in ("kem", "hybrid"):
        raise DecryptionError(f"Envelope mode {mode!r} is not a KEM envelope")
    if not constant_time_eq(bytes.fromhex(header["aad_sha256"]), bytes.fromhex(sha256_hex(aad))):
        raise DecryptionError("Envelope AAD does not match the requested context")
    kem_ct = bytes.fromhex(header["kem_ct"])
    try:
        if mode == "hybrid":
            secret = kem_mod.hybrid_decapsulate(private_seed, kem_ct)
        else:
            secret = kem_mod.decapsulate(header["kem_alg"], private_seed, kem_ct)
    except KeyEstablishmentError as exc:
        raise DecryptionError(str(exc)) from exc
    dek = _kem_unwrap(secret, bytes.fromhex(header["wrap_nonce"]), bytes.fromhex(header["wrapped_dek"]), header["key_id"])
    return aes_gcm_decrypt(dek, bytes.fromhex(header["nonce"]), ciphertext, aad)


def seal_bytes_for_key(plaintext: bytes, key: bytes, key_id: str, aad: bytes = b"") -> bytes:
    return seal(plaintext, key, key_id, aad)


def algorithm_summary() -> dict[str, str]:
    return alg.availability()
