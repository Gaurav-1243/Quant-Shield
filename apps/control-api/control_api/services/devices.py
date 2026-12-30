"""RootTrust service: device enrolment, trust, attestation and revocation."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from qs_crypto import b64d, b64e, generate, verify
from qs_schemas import EventType, SecurityEventIn

from ..audit import record as audit_record
from ..models import Device, DeviceCredential, UserSession, new_id
from ..security import unwrap_secret, utcnow, wrap_secret
from . import events as event_service

CHALLENGE_TTL_MINUTES = 10
SOFTWARE_TRUST_CEILING = 45


class DeviceError(Exception):
    pass


def register_device(
    db: Session,
    *,
    name: str,
    platform: str,
    os_version: str,
    owner_user_id: str | None,
    public_key_b64: str | None,
    signing_algorithm: str,
    attestation_type: str,
    notes: str,
    actor_id: str | None,
    generate_server_key: bool = False,
) -> tuple[Device, str | None]:
    """Create a device record.

    Returns ``(device, software_private_seed_b64)``. The seed is only returned in
    development software-key mode so the dashboard/demo can act as the device; it
    is wrapped for storage and never logged.
    """
    device_uid = f"dev-{new_id()[:8]}"
    seed_b64: str | None = None
    if generate_server_key:
        material = generate(signing_algorithm)
        public_key_b64 = material.public_b64()
        seed_b64 = material.seed_b64()
        wrapped = wrap_secret(material.private_seed or b"")
        attestation_type = "software"
    elif public_key_b64:
        try:
            b64d(public_key_b64)
        except Exception as exc:
            raise DeviceError("public_key_b64 is not valid base64") from exc
        wrapped = None
    else:
        raise DeviceError("Provide a device public key or request a software-backed key")

    challenge = secrets.token_urlsafe(24)
    device = Device(
        device_uid=device_uid,
        name=name,
        platform=platform,
        os_version=os_version,
        owner_user_id=owner_user_id,
        status="pending" if wrapped is None else "registered",
        trust_level=20 if wrapped is None else 25,
        attestation_type=attestation_type,
        attestation_evidence={
            "mode": "software-development" if wrapped else "client-provided-key",
            "challenge": challenge,
            "challenge_issued_at": utcnow().isoformat(),
            "wrapped_private": wrapped,
            "tpm": {"available": attestation_type == "tpm2", "note": "TPM interface present; evidence validation is a lab stub"},
        },
        public_key_b64=public_key_b64 or "",
        signing_algorithm=signing_algorithm,
        key_fingerprint=(public_key_b64 or "")[:16],
        enrolled_at=utcnow(),
        created_by=actor_id,
        notes=notes,
    )
    db.add(device)
    db.flush()
    db.add(
        DeviceCredential(
            device_id=device.id,
            credential_type=signing_algorithm.lower(),
            fingerprint=device.key_fingerprint,
            serial=f"qsdev-{device_uid}",
            issued_at=utcnow(),
            expires_at=utcnow() + timedelta(days=365),
        )
    )
    audit_record(
        db,
        actor_type="user" if actor_id else "system",
        actor_id=actor_id,
        action="device.registered",
        resource_type="device",
        resource_id=device.device_uid,
        details={"name": name, "mode": device.attestation_evidence["mode"], "owner": owner_user_id},
    )
    event_service.ingest(
        db,
        SecurityEventIn(
            event_type=EventType.DEVICE_REGISTERED,
            severity="info",
            source="control-api",
            message=f"Device '{name}' registered ({device.attestation_evidence['mode']})",
            subject=name,
            device_id=device.id,
            user_id=owner_user_id,
            metadata={"device_uid": device_uid, "status": device.status},
        ),
    )
    return device, seed_b64


def issue_challenge(db: Session, device: Device) -> str:
    challenge = secrets.token_urlsafe(24)
    evidence = dict(device.attestation_evidence or {})
    evidence["challenge"] = challenge
    evidence["challenge_issued_at"] = utcnow().isoformat()
    device.attestation_evidence = evidence
    db.flush()
    return challenge


def verify_device_key(db: Session, device: Device, signature_b64: str) -> bool:
    """Prove possession of the device private key (ML-DSA over the challenge)."""
    evidence = device.attestation_evidence or {}
    challenge = evidence.get("challenge")
    issued = evidence.get("challenge_issued_at")
    if not challenge or not issued:
        raise DeviceError("No active challenge; request one first")
    issued_at = datetime.fromisoformat(issued)
    if issued_at.tzinfo is None:
        issued_at = issued_at.replace(tzinfo=UTC)
    if utcnow() - issued_at > timedelta(minutes=CHALLENGE_TTL_MINUTES):
        raise DeviceError("Challenge expired; request a new one")
    if not device.public_key_b64:
        raise DeviceError("Device has no registered public key")
    try:
        verify(device.signing_algorithm, b64d(device.public_key_b64), b64d(signature_b64), challenge.encode())
    except Exception:
        return False
    device.status = "registered" if device.status in ("pending",) else device.status
    device.trust_level = max(device.trust_level, 40)
    device.last_seen_at = utcnow()
    evidence["challenge"] = None
    device.attestation_evidence = evidence
    for credential in device.credentials:
        credential.status = "active"
    db.flush()
    audit_record(
        db,
        actor_type="device",
        actor_id=device.device_uid,
        action="device.key.verified",
        resource_type="device",
        resource_id=device.device_uid,
        details={"algorithm": device.signing_algorithm},
    )
    return True


def holds_own_key(device: Device) -> bool:
    """True when the private key lives on the device, not in the control plane.

    ``register_device`` records the mode it used. A client-provided key means the
    control plane only ever saw the public half, so possession of the private key
    is something the device has to *prove*; a server-generated development key is
    stored wrapped in the database and cannot prove anything beyond a password.
    """
    evidence = device.attestation_evidence or {}
    return evidence.get("mode") == "client-provided-key" and bool(device.public_key_b64)


def issue_login_challenge(db: Session, device: Device) -> dict[str, Any]:
    """Issue (or re-issue) the challenge a device signs to start a session."""
    if device.status == "revoked":
        raise DeviceError("Cannot issue a challenge for a revoked device")
    if not device.public_key_b64:
        raise DeviceError("Device has no registered public key")
    challenge = issue_challenge(db, device)
    return {
        "device_uid": device.device_uid,
        "challenge": challenge,
        "algorithm": device.signing_algorithm,
        "expires_in_seconds": CHALLENGE_TTL_MINUTES * 60,
        "proof_required": holds_own_key(device),
    }


def verify_login_proof(
    db: Session,
    device: Device,
    *,
    challenge: str | None,
    signature_b64: str | None,
) -> bool:
    """Verify a device signature over the outstanding challenge, and consume it.

    Single use: a successful proof clears the challenge, so a captured
    (challenge, signature) pair cannot be replayed into a second session.
    """
    evidence = dict(device.attestation_evidence or {})
    expected = evidence.get("challenge")
    issued = evidence.get("challenge_issued_at")
    if not expected or not issued:
        return False
    if not challenge or not challenge == expected:
        return False
    issued_at = datetime.fromisoformat(issued)
    if issued_at.tzinfo is None:
        issued_at = issued_at.replace(tzinfo=UTC)
    if utcnow() - issued_at > timedelta(minutes=CHALLENGE_TTL_MINUTES):
        return False
    if not signature_b64 or not device.public_key_b64:
        return False
    try:
        verify(device.signing_algorithm, b64d(device.public_key_b64), b64d(signature_b64), expected.encode())
    except Exception:
        return False
    evidence["challenge"] = None
    evidence["challenge_consumed_at"] = utcnow().isoformat()
    evidence["last_proof_algorithm"] = device.signing_algorithm
    device.attestation_evidence = evidence
    device.last_seen_at = utcnow()
    db.flush()
    audit_record(
        db,
        actor_type="device",
        actor_id=device.device_uid,
        action="device.proof.verified",
        resource_type="device",
        resource_id=device.device_uid,
        details={"algorithm": device.signing_algorithm, "purpose": "login"},
    )
    return True


def approve_trust(db: Session, device: Device, *, trust_level: int, actor_id: str, note: str = "") -> Device:
    if device.status == "revoked":
        raise DeviceError("Cannot trust a revoked device")
    ceiling = 100 if device.attestation_type == "tpm2" else SOFTWARE_TRUST_CEILING if device.attestation_type == "software" else 70
    device.trust_level = max(0, min(trust_level, ceiling))
    device.status = "trusted"
    device.attestation_evidence = {
        **(device.attestation_evidence or {}),
        "approved_by": actor_id,
        "approved_at": utcnow().isoformat(),
        "approval_note": note,
        "trust_ceiling": ceiling,
    }
    db.flush()
    audit_record(
        db,
        actor_type="user",
        actor_id=actor_id,
        action="device.trusted",
        resource_type="device",
        resource_id=device.device_uid,
        details={"trust_level": device.trust_level, "attestation": device.attestation_type},
    )
    event_service.ingest(
        db,
        SecurityEventIn(
            event_type=EventType.DEVICE_TRUSTED,
            severity="info",
            source="control-api",
            message=f"Device '{device.name}' marked trusted at level {device.trust_level}",
            subject=device.name,
            device_id=device.id,
            metadata={"trust_level": device.trust_level, "note": note},
        ),
    )
    return device


def record_attestation(db: Session, device: Device, evidence: dict[str, Any], *, actor_id: str | None) -> Device:
    """Accept attestation evidence.

    No TPM quote signature is validated in this build: the endpoint stores the
    evidence, caps software evidence at a lower trust level and records that the
    verification is a lab stub. This limitation is intentional and documented.
    """
    device.attestation_evidence = {**(device.attestation_evidence or {}), "attestation": evidence}
    if device.attestation_type == "tpm2" and evidence.get("quote_b64"):
        device.trust_level = min(100, max(device.trust_level, 70))
    elif device.attestation_type == "tpm2":
        device.trust_level = min(SOFTWARE_TRUST_CEILING, device.trust_level)
    device.last_seen_at = utcnow()
    db.flush()
    audit_record(
        db,
        actor_type="user" if actor_id else "device",
        actor_id=actor_id,
        action="device.attestation.recorded",
        resource_type="device",
        resource_id=device.device_uid,
        details={"attestation_type": device.attestation_type, "trust_level": device.trust_level},
    )
    event_service.ingest(
        db,
        SecurityEventIn(
            event_type=EventType.DEVICE_ATTESTATION,
            severity="info",
            source="control-api",
            message=f"Attestation evidence recorded for '{device.name}'",
            subject=device.name,
            device_id=device.id,
            metadata={"trust_level": device.trust_level, "validated": evidence.get("quote_b64") is not None},
        ),
    )
    return device


def revoke_device(db: Session, device: Device, *, actor_id: str | None, reason: str) -> dict[str, Any]:
    device.status = "revoked"
    device.revoked_at = utcnow()
    device.revoked_reason = reason
    device.trust_level = 0
    for credential in device.credentials:
        credential.status = "revoked"
        credential.revoked_at = utcnow()
    revoked_sessions = 0
    for session in db.execute(
        select(UserSession).where(UserSession.device_id == device.id, UserSession.revoked_at.is_(None))
    ).scalars():
        session.revoked_at = utcnow()
        session.revoked_reason = f"device revoked: {reason}"
        revoked_sessions += 1
    db.flush()
    audit_record(
        db,
        actor_type="user" if actor_id else "system",
        actor_id=actor_id,
        action="device.revoked",
        resource_type="device",
        resource_id=device.device_uid,
        details={"reason": reason, "sessions_revoked": revoked_sessions},
    )
    event_service.ingest(
        db,
        SecurityEventIn(
            event_type=EventType.DEVICE_REVOKED,
            severity="high",
            source="control-api",
            message=f"Device '{device.name}' revoked: {reason}",
            subject=device.name,
            device_id=device.id,
            user_id=device.owner_user_id,
            metadata={"reason": reason, "sessions_revoked": revoked_sessions},
        ),
    )
    return {"device_id": device.device_uid, "sessions_revoked": revoked_sessions, "status": device.status}


def software_seed_for_demo(db: Session, device: Device) -> str | None:
    """Return the wrapped software seed (development helper for demos only)."""
    evidence = device.attestation_evidence or {}
    wrapped = evidence.get("wrapped_private")
    if not wrapped:
        return None
    return b64e(unwrap_secret(wrapped))
