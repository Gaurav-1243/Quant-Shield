"""DataGuard: protection, integrity and manifest signing for stored artifacts.

The module is deliberately free of database knowledge so it can be unit tested
and reused by the server agent. It relies on QuantumGuard (``qs_crypto``) for
every cryptographic operation:

* payloads are encrypted with AES-256-GCM under a random DEK,
* the DEK is wrapped either by a key-encryption key or by an ML-KEM secret,
* each version is described by a canonical manifest that is signed with ML-DSA.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from qs_crypto import (
    CryptoError,
    DecryptionError,
    SignatureVerificationError,
    inspect_envelope,
    open_sealed,
    open_with_kem,
    seal,
    seal_with_kem,
    sha256_hex,
    sign,
    verify,
)

MANIFEST_VERSION = 1


def canonical_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass
class ProtectResult:
    storage_path: str
    plaintext_sha256: str
    ciphertext_sha256: str
    plaintext_bytes: int
    ciphertext_bytes: int
    key_id: str
    mode: str
    kem_algorithm: str | None = None
    envelope: dict[str, Any] = field(default_factory=dict)


class DataGuard:
    """Encrypt, store, retrieve and verify protected artifacts."""

    def __init__(self, storage_dir: Path) -> None:
        self.storage_dir = Path(storage_dir)
        self.storage_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ storage

    def protect_bytes(
        self,
        data: bytes,
        *,
        storage_name: str,
        aad: bytes,
        kek: bytes | None = None,
        key_id: str = "",
        kem_public_key: bytes | None = None,
        kem_algorithm: str | None = None,
    ) -> ProtectResult:
        if kem_public_key is not None:
            blob = seal_with_kem(
                data,
                kem_alg=kem_algorithm or "ML-KEM-768",
                recipient_public_key=kem_public_key,
                key_id=key_id,
                aad=aad,
            )
            mode, living_kem = "kem", kem_algorithm or "ML-KEM-768"
            if mode == "kem" and living_kem == "X25519-ML-KEM-768":
                mode = "hybrid"
        else:
            if kek is None:
                raise ValueError("A key-encryption key or a KEM public key is required")
            blob = seal(data, kek, key_id, aad)
            mode, living_kem = "kek", None
        path = self.storage_dir / storage_name
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_bytes(blob)
        os.replace(tmp, path)
        try:
            path.chmod(0o600)
        except OSError:  # pragma: no cover - Windows
            pass
        return ProtectResult(
            storage_path=str(path),
            plaintext_sha256=sha256_hex(data),
            ciphertext_sha256=sha256_hex(blob),
            plaintext_bytes=len(data),
            ciphertext_bytes=len(blob),
            key_id=key_id,
            mode=mode,
            kem_algorithm=living_kem,
            envelope=inspect_envelope(blob),
        )

    def read_encrypted(self, storage_path: str | Path) -> bytes:
        path = Path(storage_path)
        if not path.exists():
            raise DecryptionError(f"Protected artifact '{path.name}' is missing from storage")
        return path.read_bytes()

    def reveal_bytes(
        self,
        storage_path: str | Path,
        *,
        aad: bytes,
        kek: bytes | None = None,
        kem_private_seed: bytes | None = None,
    ) -> bytes:
        blob = self.read_encrypted(storage_path)
        header = inspect_envelope(blob)
        if header["mode"] == "kek":
            if kek is None:
                raise DecryptionError("A key-encryption key is required for this envelope")
            return open_sealed(blob, kek, aad)
        if kem_private_seed is None:
            raise DecryptionError("A KEM private key is required for this envelope")
        return open_with_kem(blob, kem_private_seed, aad)

    # ------------------------------------------------------------------ integrity

    def verify_ciphertext(self, storage_path: str | Path, expected_sha256: str) -> bool:
        try:
            return sha256_file(Path(storage_path)) == expected_sha256
        except FileNotFoundError:
            return False

    def verify_plaintext(self, storage_path: str | Path, expected_sha256: str, **reveal_kwargs: Any) -> bool:
        try:
            return sha256_hex(self.reveal_bytes(storage_path, **reveal_kwargs)) == expected_sha256
        except CryptoError:
            return False

    # ------------------------------------------------------------------- manifest

    def build_manifest(
        self,
        *,
        file_id: str,
        name: str,
        version: int,
        classification: str,
        result: ProtectResult,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {
            "manifest_version": MANIFEST_VERSION,
            "file_id": file_id,
            "name": name,
            "version": version,
            "classification": classification,
            "sha256": result.plaintext_sha256,
            "ciphertext_sha256": result.ciphertext_sha256,
            "size_bytes": result.plaintext_bytes,
            "encrypted_size": result.ciphertext_bytes,
            "encryption": {
                "algorithm": result.envelope.get("alg", "AES-256-GCM"),
                "mode": result.mode,
                "kem_algorithm": result.kem_algorithm,
                "key_id": result.key_id,
            },
            "created_at": datetime.now(UTC).isoformat(),
            **(extra or {}),
        }

    def sign_manifest(
        self, payload: dict[str, Any], *, algorithm: str, key_id: str, private_seed: bytes
    ) -> dict[str, Any]:
        message = canonical_bytes(payload)
        signature = sign(algorithm, private_seed, message)
        return {
            "payload": payload,
            "payload_sha256": sha256_hex(message),
            "signature_b64": __import__("base64").b64encode(signature).decode(),
            "algorithm": algorithm,
            "key_id": key_id,
            "signed_at": datetime.now(UTC).isoformat(),
        }

    def verify_manifest(
        self, signed: dict[str, Any], *, public_key: bytes, signature_b64: str | None = None
    ) -> dict[str, Any]:
        payload = signed["payload"]
        message = canonical_bytes(payload)
        digest_ok = sha256_hex(message) == signed.get("payload_sha256")
        signature = __import__("base64").b64decode(signature_b64 or signed["signature_b64"])
        try:
            verify(signed["algorithm"], public_key, signature, message)
            signature_ok = True
            error = None
        except SignatureVerificationError as exc:
            signature_ok = False
            error = str(exc)
        return {
            "valid": digest_ok and signature_ok,
            "digest_ok": digest_ok,
            "signature_ok": signature_ok,
            "algorithm": signed["algorithm"],
            "key_id": signed.get("key_id"),
            "error": error,
        }


def tamper_file(path: Path, replacement: bytes | None = None) -> None:
    """Controlled tampering helper used only by isolated demonstrations and tests."""
    original = path.read_bytes()
    mutated = bytearray(original)
    if not mutated:
        raise ValueError("cannot tamper an empty file")
    # Flip a byte in the ciphertext body (the last quarter), not in the envelope header,
    # so the demonstration exercises authenticated-decryption failure rather than parsing.
    mutated[max(0, (len(mutated) * 3) // 4)] ^= 0xFF
    path.write_bytes(replacement if replacement is not None else bytes(mutated))
