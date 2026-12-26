"""DataGuard service: encrypted file protection, integrity verification, manifests."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from qs_crypto import CryptoError, DecryptionError, b64e, inspect_envelope, sha256_hex
from qs_dataguard import DataGuard, ProtectResult, canonical_bytes, tamper_file
from qs_schemas import EventType, SecurityEventIn

from ..config import get_settings
from ..audit import record as audit_record
from ..models import FileManifest, FileVersion, ProtectedFile, new_id
from ..security import utcnow
from . import events as event_service
from . import keys as key_service

settings = get_settings()

MAX_UPLOAD_BYTES = 16 * 1024 * 1024  # keeps the local MVP resource-conscious


class FileGuardError(Exception):
    pass


def _guard() -> DataGuard:
    return DataGuard(settings.subdir("protected"))


def _aad(file_id: str, version: int, name: str, classification: str) -> bytes:
    return canonical_bytes(
        {"file_id": file_id, "version": version, "name": name, "classification": classification}
    )


def protect_file(
    db: Session,
    *,
    name: str,
    data: bytes,
    classification: str,
    owner_id: str | None,
    actor_id: str | None,
    use_kem: bool = False,
    kem_algorithm: str = "ML-KEM-768",
    description: str = "",
) -> tuple[ProtectedFile, FileVersion, FileManifest]:
    if len(data) > MAX_UPLOAD_BYTES:
        raise FileGuardError(f"File exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB laboratory limit")

    file = db.execute(
        select(ProtectedFile).where(ProtectedFile.name == name, ProtectedFile.owner_id == owner_id)
    ).scalar_one_or_none()
    if file is None:
        file = ProtectedFile(
            name=name,
            classification=classification,
            owner_id=owner_id,
            current_version=1,
            description=description,
            status="protected",
        )
        db.add(file)
        db.flush()
        version_number = 1
    else:
        version_number = max((v.version for v in file.versions), default=0) + 1
        file.current_version = version_number

    aad = _aad(file.id, version_number, name, classification)
    storage_name = f"{file.id}_v{version_number}.qse"
    guard = _guard()

    if use_kem:
        kem_key = key_service.active_key(db, "file-kem")
        result = guard.protect_bytes(
            data,
            storage_name=storage_name,
            aad=aad,
            key_id=kem_key.key_id,
            kem_public_key=key_service.public_material(kem_key),
            kem_algorithm=kem_algorithm,
        )
    else:
        kek = key_service.active_key(db, "data-encryption")
        result = guard.protect_bytes(
            data,
            storage_name=storage_name,
            aad=aad,
            kek=key_service.private_material(kek),
            key_id=kek.key_id,
        )

    signing_key = key_service.active_key(db, "manifest-signing")
    payload = guard.build_manifest(
        file_id=file.id,
        name=name,
        version=version_number,
        classification=classification,
        result=result,
        extra={"owner_id": owner_id, "protected_by": "QuantShield DataGuard"},
    )
    signed = guard.sign_manifest(
        payload,
        algorithm=signing_key.algorithm,
        key_id=signing_key.key_id,
        private_seed=key_service.private_material(signing_key),
    )
    manifest = FileManifest(
        file_version_id=None,
        payload=signed["payload"],
        payload_sha256=signed["payload_sha256"],
        signature_b64=signed["signature_b64"],
        algorithm=signed["algorithm"],
        key_id=signed["key_id"],
    )
    db.add(manifest)
    db.flush()

    version = FileVersion(
        file_id=file.id,
        version=version_number,
        size_bytes=result.plaintext_bytes,
        encrypted_size=result.ciphertext_bytes,
        sha256=result.plaintext_sha256,
        encrypted_sha256=result.ciphertext_sha256,
        storage_path=result.storage_path,
        key_id=result.key_id,
        algorithm=result.envelope.get("alg", "AES-256-GCM"),
        envelope_mode=result.mode,
        kem_algorithm=result.kem_algorithm,
        manifest_id=manifest.id,
        created_by=actor_id,
    )
    db.add(version)
    db.flush()
    manifest.file_version_id = version.id
    file.last_integrity_status = "verified"
    file.last_verified_at = utcnow()
    db.flush()

    audit_record(
        db,
        actor_type="user" if actor_id else "system",
        actor_id=actor_id,
        action="data.file.protected",
        resource_type="protected_file",
        resource_id=file.id,
        details={
            "name": name,
            "version": version_number,
            "algorithm": version.algorithm,
            "mode": version.envelope_mode,
            "sha256": version.sha256,
            "key_id": version.key_id,
        },
    )
    event_service.ingest(
        db,
        SecurityEventIn(
            event_type=EventType.FILE_ENCRYPTED,
            severity="info",
            source="control-api",
            message=f"Protected '{name}' v{version_number} with {version.algorithm} ({version.envelope_mode} envelope)",
            subject=name,
            user_id=owner_id,
            metadata={
                "file_id": file.id,
                "version": version_number,
                "algorithm": version.algorithm,
                "mode": version.envelope_mode,
                "sha256": version.sha256,
                "size_bytes": version.size_bytes,
                "manifest_signed_by": manifest.key_id,
            },
        ),
    )
    db.commit()
    db.refresh(file)
    return file, version, manifest


def _reveal_kwargs(db: Session, version: FileVersion) -> dict[str, Any]:
    try:
        key = key_service.usable_key_by_id(db, version.key_id)
    except CryptoError as exc:
        raise FileGuardError(str(exc)) from exc
    if version.envelope_mode in ("kem", "hybrid"):
        return {"kem_private_seed": key_service.private_material(key)}
    return {"kek": key_service.private_material(key)}


def verify_file(
    db: Session,
    file: ProtectedFile,
    *,
    actor_id: str | None,
    emit: bool = True,
) -> dict[str, Any]:
    guard = _guard()
    version = max(file.versions, key=lambda v: v.version)
    aad = _aad(file.id, version.version, file.name, file.classification)
    manifest = db.get(FileManifest, version.manifest_id) if version.manifest_id else None
    signing_key = key_service.key_by_id(db, manifest.key_id) if manifest else None

    checks: dict[str, Any] = {
        "file_id": file.id,
        "file_name": file.name,
        "version": version.version,
        "ciphertext_present": Path(version.storage_path).exists(),
        "ciphertext_hash_ok": guard.verify_ciphertext(version.storage_path, version.encrypted_sha256),
        "manifest_present": manifest is not None,
    }
    signature_ok = False
    signature_error = None
    if manifest and signing_key:
        verification = guard.verify_manifest(
            {"payload": manifest.payload, "payload_sha256": manifest.payload_sha256,
             "signature_b64": manifest.signature_b64, "algorithm": manifest.algorithm,
             "key_id": manifest.key_id},
            public_key=key_service.public_material(signing_key),
        )
        signature_ok = verification["valid"]
        signature_error = verification["error"]
    checks["manifest_signature_ok"] = signature_ok
    checks["signature_error"] = signature_error

    plaintext_ok = False
    decrypt_error = None
    try:
        plaintext = guard.reveal_bytes(version.storage_path, aad=aad, **_reveal_kwargs(db, version))
        plaintext_ok = sha256_hex(plaintext) == version.sha256
        if not plaintext_ok:
            decrypt_error = "decrypted content hash does not match the signed manifest"
    except (CryptoError, DecryptionError, FileGuardError) as exc:
        decrypt_error = str(exc)
    checks["plaintext_hash_ok"] = plaintext_ok
    checks["decrypt_error"] = decrypt_error
    checks["verified"] = all(
        [checks["ciphertext_present"], checks["ciphertext_hash_ok"], signature_ok, plaintext_ok]
    )
    checks["checked_at"] = utcnow().isoformat()

    file.last_verified_at = utcnow()
    file.last_integrity_status = "verified" if checks["verified"] else "tampered"
    if manifest and signature_ok:
        manifest.verified_at = utcnow()
        manifest.status = "valid"
    if emit:
        reason = None
        if not checks["ciphertext_hash_ok"]:
            reason = "encrypted artifact hash mismatch (storage tampering or truncation)"
        elif not plaintext_ok:
            reason = decrypt_error or "plaintext hash mismatch"
        elif not signature_ok:
            reason = signature_error or "manifest signature invalid"
        event_service.ingest(
            db,
            SecurityEventIn(
                event_type=EventType.FILE_INTEGRITY_OK if checks["verified"] else EventType.FILE_INTEGRITY_FAILURE,
                severity="info" if checks["verified"] else "high",
                source="control-api",
                message=(
                    f"Integrity verified for '{file.name}' v{version.version}"
                    if checks["verified"]
                    else f"Integrity failure detected for '{file.name}' v{version.version}: {reason}"
                ),
                subject=file.name,
                user_id=actor_id,
                metadata={
                    "file_id": file.id,
                    "version": version.version,
                    "reason": reason,
                    "checks": {k: v for k, v in checks.items() if isinstance(v, (bool, str, int, type(None)))},
                },
            ),
        )
    db.commit()
    return checks


def reveal_file(db: Session, file: ProtectedFile, *, version_number: int | None = None) -> tuple[bytes, FileVersion]:
    guard = _guard()
    versions = sorted(file.versions, key=lambda v: v.version)
    if not versions:
        raise FileGuardError("File has no stored versions")
    version = versions[-1] if version_number is None else next(
        (v for v in versions if v.version == version_number), None
    )
    if version is None:
        raise FileGuardError(f"Version {version_number} does not exist")
    aad = _aad(file.id, version.version, file.name, file.classification)
    blob = guard.reveal_bytes(version.storage_path, aad=aad, **_reveal_kwargs(db, version))
    return blob, version


def simulate_tamper(db: Session, file: ProtectedFile, *, actor_id: str | None, mode: str = "ciphertext") -> dict[str, Any]:
    """Isolated, explicit tampering used only by the controlled demonstration."""
    version = max(file.versions, key=lambda v: v.version)
    path = Path(version.storage_path)
    if mode == "truncate":
        original = path.read_bytes()
        path.write_bytes(original[: max(8, len(original) // 2)])
    else:
        tamper_file(path)
    audit_record(
        db,
        actor_type="user" if actor_id else "system",
        actor_id=actor_id,
        action="data.tamper.simulated",
        resource_type="protected_file",
        resource_id=file.id,
        outcome="simulated",
        details={"mode": mode, "purpose": "controlled integrity demonstration"},
    )
    db.commit()
    return {"file_id": file.id, "version": version.version, "mode": mode, "path": str(path)}


def versions_for(db: Session, file_id: str) -> list[FileVersion]:
    return list(
        db.execute(select(FileVersion).where(FileVersion.file_id == file_id).order_by(FileVersion.version)).scalars()
    )


def manifest_envelope(version: FileVersion, manifest: FileManifest) -> dict[str, Any]:
    return {
        "manifest_id": manifest.id,
        "payload": manifest.payload,
        "payload_sha256": manifest.payload_sha256,
        "signature_b64": manifest.signature_b64,
        "algorithm": manifest.algorithm,
        "key_id": manifest.key_id,
        "signed_at": manifest.signed_at.isoformat() if manifest.signed_at else None,
        "verified_at": manifest.verified_at.isoformat() if manifest.verified_at else None,
        "status": manifest.status,
        "file_version": version.version,
    }


def envelope_summary(version: FileVersion) -> dict[str, Any]:
    try:
        blob = Path(version.storage_path).read_bytes()
        return inspect_envelope(blob)
    except FileNotFoundError:
        return {"error": "artifact missing"}
