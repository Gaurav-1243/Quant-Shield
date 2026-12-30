"""IdentityGuard service: authentication, MFA, sessions and lockout."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from qs_schemas import EventType, SecurityEventIn

from ..audit import record as audit_record
from ..config import get_settings
from ..models import Device, User, UserSession
from ..security import (
    create_access_token,
    generate_session_token,
    hash_password,
    hash_token,
    login_limiter,
    session_expiry,
    utcnow,
    verify_password,
    verify_totp,
)
from . import devices as device_service
from . import events as event_service

settings = get_settings()


class AuthError(Exception):
    def __init__(self, message: str, *, reason: str = "invalid_credentials", status_code: int = 401):
        super().__init__(message)
        self.reason = reason
        self.status_code = status_code


def authenticate(
    db: Session,
    *,
    email: str,
    password: str,
    totp_code: str | None = None,
    device_uid: str | None = None,
    device_challenge: str | None = None,
    device_signature: str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    email = email.strip().lower()
    if not login_limiter.allow(f"login:{ip_address or 'unknown'}", settings.login_rate_limit_per_minute):
        raise AuthError("Too many authentication attempts from this source", reason="rate_limited", status_code=429)

    user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
    if user is None:
        event_service.ingest(
            db,
            SecurityEventIn(
                event_type=EventType.LOGIN_FAILURE,
                severity="low",
                source="control-api",
                message=f"Failed login for unknown identity '{email}'",
                subject=email,
                ip_address=ip_address,
                metadata={"reason": "unknown_identity"},
            ),
        )
        raise AuthError("Invalid credentials")

    if user.locked_until and user.locked_until.replace(tzinfo=user.locked_until.tzinfo) > utcnow():
        event_service.ingest(
            db,
            SecurityEventIn(
                event_type=EventType.LOGIN_FAILURE,
                severity="medium",
                source="control-api",
                message=f"Login attempt against locked account {email}",
                subject=email,
                user_id=user.id,
                ip_address=ip_address,
                metadata={"reason": "locked"},
            ),
        )
        raise AuthError("Account is temporarily locked", reason="locked", status_code=423)

    if user.status != "active":
        raise AuthError("Identity is disabled", reason="disabled", status_code=403)

    if not verify_password(password, user.password_hash):
        user.failed_login_count += 1
        locked = False
        if user.failed_login_count >= settings.max_failed_logins:
            user.locked_until = utcnow() + timedelta(minutes=settings.lockout_minutes)
            user.failed_login_count = 0
            locked = True
        db.flush()
        event_service.ingest(
            db,
            SecurityEventIn(
                event_type=EventType.ACCOUNT_LOCKED if locked else EventType.LOGIN_FAILURE,
                severity="medium" if locked else "low",
                source="control-api",
                message=(
                    f"Account {email} locked after {settings.max_failed_logins} failed attempts"
                    if locked
                    else f"Failed password authentication for {email}"
                ),
                subject=email,
                user_id=user.id,
                ip_address=ip_address,
                metadata={"locked": locked, "failed_count": user.failed_login_count},
            ),
        )
        raise AuthError("Invalid credentials")

    if user.mfa_enabled:
        if not totp_code:
            raise AuthError("Multi-factor authentication code required", reason="mfa_required", status_code=401)
        if not user.mfa_secret_wrapped:
            raise AuthError("MFA is misconfigured for this identity", reason="mfa_misconfigured", status_code=409)
        from ..security import unwrap_secret

        if not verify_totp(unwrap_secret(user.mfa_secret_wrapped).decode(), totp_code):
            event_service.ingest(
                db,
                SecurityEventIn(
                    event_type=EventType.MFA_FAILURE,
                    severity="medium",
                    source="control-api",
                    message=f"Invalid MFA code for {email}",
                    subject=email,
                    user_id=user.id,
                    ip_address=ip_address,
                    metadata={"reason": "invalid_totp"},
                ),
            )
            raise AuthError("Invalid multi-factor authentication code", reason="invalid_mfa")

    device: Device | None = None
    device_proof = "none (no device)"
    if device_uid:
        device = db.execute(select(Device).where(Device.device_uid == device_uid)).scalar_one_or_none()
        if device and device.status == "revoked":
            event_service.ingest(
                db,
                SecurityEventIn(
                    event_type=EventType.ACCESS_DENIED,
                    severity="high",
                    source="control-api",
                    message=f"Authentication attempted from revoked device '{device.name}'",
                    subject=email,
                    user_id=user.id,
                    device_id=device.id,
                    ip_address=ip_address,
                    metadata={"device_status": "revoked", "device_registered": True},
                ),
            )
            raise AuthError("Device credential has been revoked", reason="device_revoked", status_code=403)
        if device and device.owner_user_id and device.owner_user_id != user.id:
            # A device enrolled to somebody else can never bind this identity's session.
            event_service.ingest(
                db,
                SecurityEventIn(
                    event_type=EventType.LOGIN_FAILURE,
                    severity="high",
                    source="control-api",
                    message=f"Login for {email} attempted to bind device '{device.name}' owned by another identity",
                    subject=email,
                    user_id=user.id,
                    device_id=device.id,
                    ip_address=ip_address,
                    metadata={"reason": "device_owner_mismatch", "device_registered": True},
                ),
            )
            raise AuthError("Device is not enrolled to this account", reason="device_owner_mismatch", status_code=403)
        if device and device_service.holds_own_key(device):
            # The private key never left the device, so the password alone cannot
            # stand in for it: the device signs the challenge it requested.
            if not device_signature:
                event_service.ingest(
                    db,
                    SecurityEventIn(
                        event_type=EventType.LOGIN_FAILURE,
                        severity="high",
                        source="control-api",
                        message=f"Login for {email} omitted the device proof required by '{device.name}'",
                        subject=email,
                        user_id=user.id,
                        device_id=device.id,
                        ip_address=ip_address,
                        metadata={"reason": "device_proof_missing"},
                    ),
                )
                raise AuthError(
                    "Device proof-of-possession required: sign the challenge first",
                    reason="device_proof_required",
                    status_code=401,
                )
            if not device_service.verify_login_proof(
                db, device, challenge=device_challenge, signature_b64=device_signature
            ):
                event_service.ingest(
                    db,
                    SecurityEventIn(
                        event_type=EventType.LOGIN_FAILURE,
                        severity="critical",
                        source="control-api",
                        message=f"Invalid device signature for '{device.name}' during login of {email}",
                        subject=email,
                        user_id=user.id,
                        device_id=device.id,
                        ip_address=ip_address,
                        metadata={"reason": "device_proof_invalid", "algorithm": device.signing_algorithm},
                    ),
                )
                raise AuthError("Device signature is not valid", reason="device_proof_invalid", status_code=401)
            device_proof = device.signing_algorithm
        elif device is not None:
            device_proof = "none (server-managed development key)"
        else:
            device_proof = "none (no device)"

    raw_token, token_digest = generate_session_token()
    expires_at = session_expiry()
    session = UserSession(
        user_id=user.id,
        token_hash=token_digest,
        device_id=device.id if device else None,
        expires_at=expires_at,
        mfa_verified=bool(user.mfa_enabled),
        ip_address=ip_address,
        user_agent=(user_agent or "")[:255],
    )
    db.add(session)
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = utcnow()
    db.flush()
    login_limiter.reset(f"login:{ip_address or 'unknown'}")
    access_token = create_access_token(
        user_id=user.id,
        session_id=session.id,
        role=user.role,
        expires_at=min(expires_at, utcnow() + timedelta(minutes=settings.access_token_ttl_minutes)),
    )
    audit_record(
        db,
        actor_type="user",
        actor_id=user.id,
        action="auth.login",
        resource_type="session",
        resource_id=session.id,
        ip_address=ip_address,
        details={
            "mfa": user.mfa_enabled,
            "device": device.device_uid if device else None,
            "device_proof": device_proof,
        },
    )
    event_service.ingest(
        db,
        SecurityEventIn(
            event_type=EventType.LOGIN_SUCCESS,
            severity="info",
            source="control-api",
            message=f"{email} authenticated" + (" with MFA" if user.mfa_enabled else ""),
            subject=email,
            user_id=user.id,
            device_id=device.id if device else None,
            session_id=session.id,
            ip_address=ip_address,
            metadata={
                "mfa": user.mfa_enabled,
                "device_status": device.status if device else "unregistered",
                "device_registered": device is not None,
            },
        ),
    )
    db.commit()
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_at": min(expires_at, utcnow() + timedelta(minutes=settings.access_token_ttl_minutes)),
        "session_id": session.id,
        "session_token": raw_token,
        "mfa_verified": session.mfa_verified,
        "user": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
            "mfa_enabled": user.mfa_enabled,
        },
        "device": {"id": device.id, "device_uid": device.device_uid, "status": device.status} if device else None,
    }


def revoke_session(db: Session, session: UserSession, *, actor_id: str | None, reason: str = "manual") -> None:
    session.revoked_at = utcnow()
    session.revoked_reason = reason
    db.flush()
    audit_record(
        db,
        actor_type="user" if actor_id else "system",
        actor_id=actor_id,
        action="auth.session.revoked",
        resource_type="session",
        resource_id=session.id,
        details={"reason": reason},
    )
    event_service.ingest(
        db,
        SecurityEventIn(
            event_type=EventType.SESSION_REVOKED,
            severity="low",
            source="control-api",
            message=f"Session revoked ({reason})",
            user_id=session.user_id,
            session_id=session.id,
            metadata={"reason": reason},
        ),
    )


def logout(db: Session, *, session_token: str, actor_id: str | None) -> bool:
    session = db.execute(
        select(UserSession).where(UserSession.token_hash == hash_token(session_token))
    ).scalar_one_or_none()
    if session is None:
        return False
    revoke_session(db, session, actor_id=actor_id, reason="logout")
    db.commit()
    return True


def enable_mfa(db: Session, user: User) -> dict[str, str]:
    from ..security import new_totp_secret, totp_provisioning_uri, wrap_secret

    secret = new_totp_secret()
    user.mfa_secret_wrapped = wrap_secret(secret.encode())
    db.flush()
    return {"secret": secret, "provisioning_uri": totp_provisioning_uri(secret, user.email)}


def confirm_mfa(db: Session, user: User, code: str) -> bool:
    from ..security import unwrap_secret

    if not user.mfa_secret_wrapped:
        raise AuthError("MFA enrolment has not been started", reason="mfa_not_started", status_code=409)
    if not verify_totp(unwrap_secret(user.mfa_secret_wrapped).decode(), code):
        return False
    user.mfa_enabled = True
    db.flush()
    audit_record(
        db,
        actor_type="user",
        actor_id=user.id,
        action="auth.mfa.enabled",
        resource_type="user",
        resource_id=user.id,
    )
    return True


def disable_mfa(db: Session, user: User, actor_id: str | None) -> None:
    user.mfa_enabled = False
    user.mfa_secret_wrapped = None
    db.flush()
    audit_record(
        db,
        actor_type="user" if actor_id else "system",
        actor_id=actor_id,
        action="auth.mfa.disabled",
        resource_type="user",
        resource_id=user.id,
    )


def set_password(db: Session, user: User, new_password: str, actor_id: str | None) -> None:
    user.password_hash = hash_password(new_password)
    user.must_change_password = False
    db.flush()
    audit_record(
        db,
        actor_type="user" if actor_id else "system",
        actor_id=actor_id,
        action="auth.password.changed",
        resource_type="user",
        resource_id=user.id,
    )
