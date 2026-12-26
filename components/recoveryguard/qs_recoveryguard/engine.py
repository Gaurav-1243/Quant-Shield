"""RecoveryGuard: isolated encrypted backups with signed manifests.

Backup format (``*.qsb``)
    A tar archive of the selected files, encrypted with a fresh AES-256-GCM data
    key that is wrapped by a dedicated backup key-encryption key. A JSON manifest
    (file list, hashes, sizes, backup id) is written next to the archive and
    signed with ML-DSA.

Restores are verified twice: the manifest signature is checked, and every
restored file is hashed and compared with the manifest before the operation is
reported as successful.

Limitations (documented, not hidden)
    * The local MVP stores backups in a separate directory with read-only file
      permissions. That is not WORM storage and not ransomware-proof; an attacker
      with full filesystem/root control can delete both copies.
    * A production deployment must place the archive in retention-locked object
      storage in a separate administrative domain.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import tarfile
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from qs_crypto import (
    CryptoError,
    DecryptionError,
    SignatureVerificationError,
    open_sealed,
    seal,
    sha256_hex,
    sign,
    verify,
)

MANIFEST_SUFFIX = ".manifest.json"


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()


@dataclass
class BackupArtifact:
    backup_id: str
    name: str
    archive_path: str
    manifest_path: str
    manifest: dict[str, Any]
    signature_b64: str
    manifest_sha256: str
    size_bytes: int
    file_count: int
    key_id: str
    algorithm: str = "AES-256-GCM"
    signature_algorithm: str = "ML-DSA-65"
    signing_key_id: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


class RecoveryGuard:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ backups

    def create_backup(
        self,
        *,
        backup_id: str,
        name: str,
        sources: list[Path],
        kek: bytes,
        key_id: str,
        signing_key_id: str,
        signing_private_seed: bytes,
        signature_algorithm: str = "ML-DSA-65",
        retention_days: int = 30,
    ) -> BackupArtifact:
        files = [Path(p) for p in sources if Path(p).is_file()]
        if not files:
            raise FileNotFoundError("No source files were found to back up")

        buffer = io.BytesIO()
        entries: list[dict[str, Any]] = []
        with tarfile.open(fileobj=buffer, mode="w") as tar:
            for path in files:
                arcname = path.name
                tar.add(path, arcname=arcname)
                entries.append(
                    {
                        "name": arcname,
                        "size_bytes": path.stat().st_size,
                        "sha256": _sha256_file(path),
                        "source": str(path),
                    }
                )
        archive_bytes = buffer.getvalue()

        manifest = {
            "manifest_version": 1,
            "backup_id": backup_id,
            "name": name,
            "created_at": datetime.now(UTC).isoformat(),
            "retention_until": (datetime.now(UTC) + timedelta(days=retention_days)).isoformat(),
            "file_count": len(entries),
            "total_bytes": sum(e["size_bytes"] for e in entries),
            "archive_sha256": sha256_hex(archive_bytes),
            "files": entries,
            "encryption": {"algorithm": "AES-256-GCM", "key_id": key_id, "mode": "kek"},
        }
        manifest_bytes = _canonical(manifest)
        archive_path = self.root / f"{backup_id}.qsb"
        encrypted = seal(archive_bytes, kek, key_id, aad=manifest_bytes)
        archive_path.write_bytes(encrypted)
        manifest_path = self.root / f"{backup_id}{MANIFEST_SUFFIX}"
        signature = sign(signature_algorithm, signing_private_seed, manifest_bytes)
        signature_b64 = base64.b64encode(signature).decode()
        manifest_path.write_text(
            json.dumps(
                {
                    "manifest": manifest,
                    "manifest_sha256": sha256_hex(manifest_bytes),
                    "signature_b64": signature_b64,
                    "signature_algorithm": signature_algorithm,
                    "signing_key_id": signing_key_id,
                },
                indent=2,
                sort_keys=True,
            )
        )
        for path in (archive_path, manifest_path):
            try:
                path.chmod(0o440)  # read-only for owner and group (local hardening)
            except OSError:  # pragma: no cover - Windows
                pass
        return BackupArtifact(
            backup_id=backup_id,
            name=name,
            archive_path=str(archive_path),
            manifest_path=str(manifest_path),
            manifest=manifest,
            signature_b64=signature_b64,
            manifest_sha256=sha256_hex(manifest_bytes),
            size_bytes=len(encrypted),
            file_count=len(entries),
            key_id=key_id,
            signature_algorithm=signature_algorithm,
            signing_key_id=signing_key_id,
        )

    # ----------------------------------------------------------------- verify

    def verify_backup(
        self,
        *,
        archive_path: str | Path,
        manifest_path: str | Path,
        kek: bytes,
        signing_public_key: bytes,
    ) -> dict[str, Any]:
        archive_path, manifest_path = Path(archive_path), Path(manifest_path)
        if not archive_path.exists():
            return {"valid": False, "error": "backup archive is missing", "files_verified": 0}
        if not manifest_path.exists():
            return {"valid": False, "error": "backup manifest is missing", "files_verified": 0}
        envelope = json.loads(manifest_path.read_text())
        manifest = envelope["manifest"]
        manifest_bytes = _canonical(manifest)
        digest_ok = sha256_hex(manifest_bytes) == envelope["manifest_sha256"]
        try:
            verify(
                envelope["signature_algorithm"],
                signing_public_key,
                base64.b64decode(envelope["signature_b64"]),
                manifest_bytes,
            )
            signature_ok, signature_error = True, None
        except SignatureVerificationError as exc:
            signature_ok, signature_error = False, str(exc)

        archive_ok = sha256_hex(archive_path.read_bytes()) is not None  # existence/read check
        encryption_ok = False
        detail = ""
        try:
            plaintext = open_sealed(archive_path.read_bytes(), kek, aad=manifest_bytes)
            encryption_ok = sha256_hex(plaintext) == manifest["archive_sha256"]
            if not encryption_ok:
                detail = "decrypted archive hash does not match the signed manifest"
        except CryptoError as exc:
            detail = f"archive could not be authenticated: {exc}"

        valid = bool(digest_ok and signature_ok and encryption_ok and archive_ok)
        return {
            "valid": valid,
            "manifest_digest_ok": digest_ok,
            "signature_ok": signature_ok,
            "signature_error": signature_error,
            "archive_authenticated": encryption_ok,
            "file_count": manifest.get("file_count", 0),
            "detail": detail or ("archive and manifest verified" if valid else "verification failed"),
            "verified_at": datetime.now(UTC).isoformat(),
        }

    # ----------------------------------------------------------------- restore

    def restore_backup(
        self,
        *,
        archive_path: str | Path,
        manifest_path: str | Path,
        target_dir: str | Path,
        kek: bytes,
        signing_public_key: bytes,
    ) -> dict[str, Any]:
        verification = self.verify_backup(
            archive_path=archive_path,
            manifest_path=manifest_path,
            kek=kek,
            signing_public_key=signing_public_key,
        )
        if not verification["valid"]:
            return {"restored": False, "verification": verification, "files": []}

        envelope = json.loads(Path(manifest_path).read_text())
        manifest = envelope["manifest"]
        manifest_bytes = _canonical(manifest)
        try:
            plaintext = open_sealed(Path(archive_path).read_bytes(), kek, aad=manifest_bytes)
        except (DecryptionError, CryptoError) as exc:  # pragma: no cover - guarded by verify
            return {"restored": False, "verification": verification, "error": str(exc), "files": []}

        target = Path(target_dir)
        target.mkdir(parents=True, exist_ok=True)
        restored: list[dict[str, Any]] = []
        with tarfile.open(fileobj=io.BytesIO(plaintext), mode="r") as tar:
            for member in tar.getmembers():
                if not member.isfile():
                    continue
                extracted = tar.extractfile(member)
                if extracted is None:  # pragma: no cover - defensive
                    continue
                data = extracted.read()
                out_path = target / Path(member.name).name
                out_path.write_bytes(data)
                expected = next((f for f in manifest["files"] if f["name"] == out_path.name), None)
                digest_ok = expected is not None and sha256_hex(data) == expected["sha256"]
                size_ok = expected is not None and len(data) == expected["size_bytes"]
                restored.append(
                    {
                        "name": out_path.name,
                        "path": str(out_path),
                        "size_bytes": len(data),
                        "sha256": sha256_hex(data),
                        "expected_sha256": expected["sha256"] if expected else None,
                        "integrity_ok": digest_ok and size_ok,
                    }
                )
        all_ok = all(r["integrity_ok"] for r in restored) and len(restored) == manifest["file_count"]
        return {
            "restored": all_ok,
            "verification": verification,
            "files": restored,
            "target_dir": str(target),
            "restored_at": datetime.now(UTC).isoformat(),
        }

    # ------------------------------------------------------------------ drills

    def recovery_drill(self, backup_id: str, *, drill_root: Path) -> dict[str, Any]:
        """Return metadata about stored artifacts for a recovery exercise."""
        archive = self.root / f"{backup_id}.qsb"
        manifest = self.root / f"{backup_id}{MANIFEST_SUFFIX}"
        return {
            "backup_id": backup_id,
            "archive_present": archive.exists(),
            "manifest_present": manifest.exists(),
            "archive_bytes": archive.stat().st_size if archive.exists() else 0,
            "drill_root": str(drill_root),
        }


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()
