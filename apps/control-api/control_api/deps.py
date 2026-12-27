"""Authentication and authorization dependencies for the control plane API."""

from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass
from datetime import UTC, datetime

from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .models import Agent, GatewayNode, User, UserSession
from .permissions import normalize_role, permissions_for_role
from .security import decode_access_token, hash_token, verify_api_key

settings = get_settings()
bearer_scheme = HTTPBearer(auto_error=False)


@dataclass
class Principal:
    user: User
    session: UserSession
    role: str
    permissions: set[str]

    def has(self, permission: str) -> bool:
        return permission in self.permissions

    @property
    def id(self) -> str:
        return self.user.id


def client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> Principal:
    if credentials is None:
        raise _unauthorized("Authentication required")
    try:
        claims = decode_access_token(credentials.credentials)
    except Exception as exc:
        raise _unauthorized("Invalid or expired token") from exc

    session = db.get(UserSession, claims.get("sid"))
    if session is None or not session.active:
        raise _unauthorized("Session is inactive, expired or revoked")
    user = db.get(User, session.user_id)
    if user is None or user.status != "active":
        raise _unauthorized("Identity is not active")

    now = datetime.now(UTC)
    session.last_seen_at = now
    db.commit()
    return Principal(
        user=user,
        session=session,
        role=normalize_role(user.role),
        permissions=permissions_for_role(user.role),
    )


def require_permission(permission: str):
    def dependency(principal: Principal = Depends(get_current_principal)) -> Principal:
        if not principal.has(permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{principal.role}' lacks permission '{permission}'",
            )
        return principal

    return dependency


# ------------------------------------------------------------------ machine auth


def _replay_cache() -> dict[str, float]:
    return _REPLAY


_REPLAY: dict[str, float] = {}


def _check_replay(key: str, ttl: int = 300) -> None:
    now = time.time()
    for k, ts in list(_REPLAY.items()):
        if now - ts > ttl:
            _REPLAY.pop(k, None)
    if key in _REPLAY:
        raise HTTPException(status_code=409, detail="Replayed signed request rejected")
    _REPLAY[key] = now


def _verify_signature(request: Request, body: bytes, digest: str, node_label: str) -> None:
    timestamp = request.headers.get("x-qs-timestamp")
    signature = request.headers.get("x-qs-signature")
    if not timestamp or not signature:
        raise HTTPException(status_code=401, detail=f"{node_label} must sign its requests")
    try:
        ts_value = int(timestamp)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="Invalid request timestamp") from exc
    if abs(time.time() - ts_value) > settings.gateway_request_max_skew_seconds:
        raise HTTPException(status_code=401, detail="Signed request timestamp outside the permitted window")
    nonce = request.headers.get("x-qs-nonce", "")
    body_digest = hashlib.sha256(body).hexdigest()
    if nonce:
        message = f"{timestamp}\n{request.method}\n{request.url.path}\n{nonce}\n{body_digest}".encode()
    else:  # legacy clients without a nonce: the signature itself is the replay key
        message = f"{timestamp}\n{request.method}\n{request.url.path}\n{body_digest}".encode()
    expected = hmac.new(bytes.fromhex(digest), message, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise HTTPException(status_code=401, detail="Request signature verification failed")
    # A per-request nonce keeps two legitimate identical calls in the same second
    # from being mistaken for a replay, while a replayed nonce is still rejected.
    _check_replay(f"{digest[:16]}:{nonce or timestamp}:{signature[:24]}")


async def get_gateway_node(
    request: Request,
    db: Session = Depends(get_db),
    x_qs_gateway_id: str | None = Header(default=None),
    x_qs_api_key: str | None = Header(default=None),
) -> GatewayNode:
    if not x_qs_gateway_id or not x_qs_api_key:
        raise HTTPException(status_code=401, detail="Gateway credentials are required")
    node = db.execute(select(GatewayNode).where(GatewayNode.node_id == x_qs_gateway_id)).scalar_one_or_none()
    if node is None or not verify_api_key(x_qs_api_key, node.api_key_hash):
        raise HTTPException(status_code=401, detail="Unknown gateway or invalid API key")
    if node.status != "active" or node.revoked_at is not None:
        raise HTTPException(status_code=403, detail="Gateway node is revoked")
    body = await request.body()
    if settings.require_gateway_signature:
        _verify_signature(request, body, node.api_key_hash, "Gateway")
    return node


async def get_agent(
    request: Request,
    db: Session = Depends(get_db),
    x_qs_agent_id: str | None = Header(default=None),
    x_qs_api_key: str | None = Header(default=None),
) -> Agent:
    if not x_qs_agent_id or not x_qs_api_key:
        raise HTTPException(status_code=401, detail="Agent credentials are required")
    agent = db.execute(select(Agent).where(Agent.agent_id == x_qs_agent_id)).scalar_one_or_none()
    if agent is None or not verify_api_key(x_qs_api_key, agent.api_key_hash):
        raise HTTPException(status_code=401, detail="Unknown agent or invalid API key")
    if agent.status == "revoked" or agent.revoked_at is not None:
        raise HTTPException(status_code=403, detail="Agent has been revoked")
    body = await request.body()
    if settings.require_gateway_signature:
        _verify_signature(request, body, agent.api_key_hash, "Agent")
    return agent


def require_role(*roles: str):
    normalized = {normalize_role(r) for r in roles}

    def dependency(principal: Principal = Depends(get_current_principal)) -> Principal:
        if principal.role not in normalized:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"This operation requires one of the roles: {sorted(normalized)}",
            )
        return principal

    return dependency


def principal_is_admin(principal: Principal) -> bool:
    return principal.role == "admin"


__all__ = [
    "Principal",
    "client_ip",
    "get_agent",
    "get_current_principal",
    "get_gateway_node",
    "hash_token",
    "principal_is_admin",
    "require_permission",
    "require_role",
]
