"""IdentityGuard endpoints: authentication, sessions, MFA and passkeys."""

from __future__ import annotations

import base64
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..deps import Principal, client_ip, get_current_principal
from ..models import Device, PasskeyCredential, User, UserSession
from ..permissions import permissions_for_role
from ..serializers import session_out, user_out
from ..security import login_limiter
from ..services import identity as identity_service
from ..services import keys as key_service

router = APIRouter(prefix="/api/auth", tags=["identity"])
settings = get_settings()

# WebAuthn challenges are short-lived and kept in-process. A multi-instance
# deployment must store them in shared state; that limitation is documented.
_CHALLENGES: dict[str, tuple[str, float]] = {}
CHALLENGE_TTL = 300


class LoginRequest(BaseModel):
    email: str
    password: str
    totp_code: str | None = None
    device_uid: str | None = None
    device_challenge: str | None = Field(
        default=None, description="Challenge issued by POST /api/auth/device-challenge."
    )
    device_signature: str | None = Field(
        default=None, description="Base64 ML-DSA signature over the challenge, made by the device key."
    )


class DeviceChallengeRequest(BaseModel):
    device_uid: str


class LogoutRequest(BaseModel):
    session_token: str | None = None


class MfaConfirm(BaseModel):
    code: str


class PasswordChange(BaseModel):
    current_password: str
    new_password: str


class PasskeyRegisterVerify(BaseModel):
    credential: dict[str, Any]
    name: str = "passkey"


@router.post("/device-challenge")
def device_challenge(payload: DeviceChallengeRequest, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Hand a device the nonce it must sign to authenticate.

    Unauthenticated by design — a device needs this before it has a session — but
    rate limited per source, single use, and useless without the private key.
    """
    from ..services import devices as device_service

    source = client_ip(request)
    if not login_limiter.allow(f"device-challenge:{source or 'unknown'}", settings.login_rate_limit_per_minute):
        raise HTTPException(status_code=429, detail="Too many challenge requests from this source")
    device = db.execute(select(Device).where(Device.device_uid == payload.device_uid)).scalar_one_or_none()
    if device is None:
        raise HTTPException(status_code=404, detail="Unknown device")
    try:
        return device_service.issue_login_challenge(db, device)
    except device_service.DeviceError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    finally:
        db.commit()


@router.post("/login")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        result = identity_service.authenticate(
            db,
            email=payload.email,
            password=payload.password,
            totp_code=payload.totp_code,
            device_uid=payload.device_uid,
            device_challenge=payload.device_challenge,
            device_signature=payload.device_signature,
            ip_address=client_ip(request),
            user_agent=request.headers.get("user-agent"),
        )
    except identity_service.AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    result["permissions"] = sorted(permissions_for_role(result["user"]["role"]))
    return result


@router.post("/logout")
def logout(
    payload: LogoutRequest,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    token = payload.session_token
    if token:
        identity_service.logout(db, session_token=token, actor_id=principal.id)
    else:
        identity_service.revoke_session(db, principal.session, actor_id=principal.id, reason="logout")
        db.commit()
    return {"status": "logged_out"}


@router.get("/me")
def me(principal: Principal = Depends(get_current_principal)) -> dict[str, Any]:
    return {
        "user": user_out(principal.user),
        "session": session_out(principal.session),
        "role": principal.role,
        "permissions": sorted(principal.permissions),
    }


@router.get("/sessions")
def my_sessions(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)) -> dict[str, Any]:
    sessions = db.execute(
        select(UserSession).where(UserSession.user_id == principal.id).order_by(UserSession.created_at.desc())
    ).scalars()
    return {"items": [session_out(s) for s in sessions]}


@router.delete("/sessions/{session_id}")
def revoke_my_session(
    session_id: str,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    session = db.get(UserSession, session_id)
    if session is None or session.user_id != principal.id:
        raise HTTPException(status_code=404, detail="Session not found")
    identity_service.revoke_session(db, session, actor_id=principal.id, reason="user revoked session")
    db.commit()
    return {"session": session_out(session)}


@router.post("/mfa/enroll")
def enroll_mfa(
    principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)
) -> dict[str, str]:
    user = db.get(User, principal.id)
    result = identity_service.enable_mfa(db, user)
    db.commit()
    return result


@router.post("/mfa/confirm")
def confirm_mfa(
    payload: MfaConfirm, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)
) -> dict[str, Any]:
    user = db.get(User, principal.id)
    if not identity_service.confirm_mfa(db, user, payload.code):
        raise HTTPException(status_code=400, detail="Invalid TOTP code")
    principal.session.mfa_verified = True
    db.commit()
    return {"mfa_enabled": True, "session_mfa_verified": True}


@router.post("/mfa/disable")
def disable_mfa(
    principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)
) -> dict[str, Any]:
    user = db.get(User, principal.id)
    identity_service.disable_mfa(db, user, actor_id=principal.id)
    db.commit()
    return {"mfa_enabled": False}


@router.post("/password")
def change_password(
    payload: PasswordChange,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    from ..security import password_policy_errors, verify_password

    user = db.get(User, principal.id)
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    problems = password_policy_errors(payload.new_password)
    if problems:
        raise HTTPException(status_code=422, detail=f"Password requires: {', '.join(problems)}")
    identity_service.set_password(db, user, payload.new_password, principal.id)
    db.commit()
    return {"status": "password_changed"}


# ------------------------------------------------------------------ passkeys (WebAuthn)


def _rp() -> tuple[str, str]:
    rp_id = settings.cors_origins[0].split("//")[-1].split(":")[0] if settings.cors_origins else "localhost"
    return rp_id, settings.cors_origins[0] if settings.cors_origins else "http://localhost"


@router.post("/passkeys/options")
def passkey_registration_options(
    principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)
) -> dict[str, Any]:
    try:
        from webauthn import generate_registration_options
        from webauthn.helpers import options_to_json_dict
    except Exception as exc:  # pragma: no cover - optional dependency
        raise HTTPException(status_code=503, detail=f"WebAuthn support unavailable: {exc}") from exc
    rp_id, _origin = _rp()
    options = generate_registration_options(
        rp_id=rp_id,
        rp_name="QuantShield",
        user_id=principal.id.encode(),
        user_name=principal.user.email,
        user_display_name=principal.user.full_name,
    )
    _CHALLENGES[f"register:{principal.id}"] = (base64.b64encode(options.challenge).decode(), time.time())
    return options_to_json_dict(options)


@router.post("/passkeys/register")
def passkey_register(
    payload: PasskeyRegisterVerify,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        from webauthn import verify_registration_response
    except Exception as exc:  # pragma: no cover
        raise HTTPException(status_code=503, detail=f"WebAuthn support unavailable: {exc}") from exc
    entry = _CHALLENGES.get(f"register:{principal.id}")
    if not entry or time.time() - entry[1] > CHALLENGE_TTL:
        raise HTTPException(status_code=400, detail="Registration challenge missing or expired")
    rp_id, origin = _rp()
    try:
        verification = verify_registration_response(
            credential=payload.credential,
            expected_challenge=base64.b64decode(entry[0]),
            expected_rp_id=rp_id,
            expected_origin=origin,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Passkey registration rejected: {exc}") from exc
    credential = PasskeyCredential(
        user_id=principal.id,
        name=payload.name,
        credential_id=base64.b64encode(verification.credential_id).decode(),
        public_key_b64=base64.b64encode(verification.credential_public_key).decode(),
        sign_count=verification.sign_count,
        transports=[],
    )
    db.add(credential)
    db.commit()
    _CHALLENGES.pop(f"register:{principal.id}", None)
    return {"status": "registered", "credential_id": credential.credential_id}


@router.get("/passkeys")
def list_passkeys(
    principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)
) -> dict[str, Any]:
    items = db.execute(select(PasskeyCredential).where(PasskeyCredential.user_id == principal.id)).scalars()
    return {
        "items": [
            {
                "id": c.id,
                "name": c.name,
                "created_at": c.created_at.isoformat(),
                "last_used_at": c.last_used_at.isoformat() if c.last_used_at else None,
            }
            for c in items
        ],
        "note": "Passkey registration is implemented; assertion-based passwordless login is experimental.",
    }


@router.delete("/passkeys/{passkey_id}")
def delete_passkey(
    passkey_id: str,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    credential = db.get(PasskeyCredential, passkey_id)
    if credential is None or credential.user_id != principal.id:
        raise HTTPException(status_code=404, detail="Passkey not found")
    db.delete(credential)
    db.commit()
    return {"status": "deleted"}
