"""Credential handling for IdentityGuard and cryptographic key custody.

* Passwords: Argon2id (``argon2-cffi``).
* Session tokens: 256-bit random bearer tokens; only SHA-256 digests are stored.
* JWTs: short-lived HS256 tokens that reference a server-side session record, so
  revocation is immediate (the session row is the source of truth).
* TOTP: RFC 6238 via ``pyotp``.
* Machine credentials: random API keys, stored as digests, compared in constant time.
* Key custody: private key seeds are wrapped with AES-256-GCM under a master key
  that lives outside the database (``QS_MASTER_KEY`` or ``var/master.key``).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from qs_crypto import CryptoError, open_sealed, seal

from .config import get_settings

settings = get_settings()

_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16)
MASTER_KEY_ID = "qs-master-key"

_PASSWORD_RULES = (
    (re.compile(r".{12,}"), "at least 12 characters"),
    (re.compile(r"[A-Z]"), "an uppercase letter"),
    (re.compile(r"[a-z]"), "a lowercase letter"),
    (re.compile(r"\d"), "a digit"),
    (re.compile(r"[^A-Za-z0-9]"), "a symbol"),
)


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False
    except Exception:
        return False


def password_policy_errors(password: str) -> list[str]:
    return [msg for pattern, msg in _PASSWORD_RULES if not pattern.search(password)]


def password_needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(password_hash)
    except Exception:
        return True


# --------------------------------------------------------------------------- tokens


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def generate_session_token() -> tuple[str, str]:
    raw = secrets.token_urlsafe(32)
    return raw, hash_token(raw)


def create_access_token(*, user_id: str, session_id: str, role: str, expires_at: datetime) -> str:
    payload: dict[str, Any] = {
        "sub": user_id,
        "sid": session_id,
        "role": role,
        "iat": int(datetime.now(UTC).timestamp()),
        "exp": int(expires_at.timestamp()),
        "iss": "quantshield-control-plane",
        "typ": "access",
    }
    return jwt.encode(payload, _jwt_secret(), algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict[str, Any]:
    return jwt.decode(
        token,
        _jwt_secret(),
        algorithms=[settings.jwt_algorithm],
        issuer="quantshield-control-plane",
        options={"require": ["exp", "sub", "sid"]},
    )


def _jwt_secret() -> str:
    if settings.jwt_secret:
        return settings.jwt_secret
    path = settings.resolved_data_dir() / "jwt_secret.key"
    if path.exists():
        return path.read_text().strip()
    secret = secrets.token_urlsafe(48)
    path.write_text(secret)
    try:
        path.chmod(0o600)
    except OSError:  # pragma: no cover - Windows
        pass
    return secret


# ------------------------------------------------------------------------- MFA


def new_totp_secret() -> str:
    return pyotp.random_base32()


def totp_provisioning_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name="QuantShield")


def verify_totp(secret: str, code: str) -> bool:
    if not code:
        return False
    return pyotp.TOTP(secret).verify(code.strip(), valid_window=1)


# ------------------------------------------------------------------ API keys


def generate_api_key(prefix: str = "qs") -> tuple[str, str, str]:
    """Return ``(raw_key, digest, display_prefix)``. Only the digest is stored."""
    raw = f"{prefix}_{secrets.token_urlsafe(32)}"
    return raw, hash_token(raw), raw[:12]


def verify_api_key(raw: str, stored_digest: str) -> bool:
    return hmac.compare_digest(hash_token(raw), stored_digest)


# --------------------------------------------------------------- master key


def _master_key() -> bytes:
    env = os.environ.get("QS_MASTER_KEY")
    if env:
        return hashlib.sha256(env.encode()).digest()
    path = Path(settings.master_key_file) if settings.master_key_file else settings.resolved_data_dir() / "master.key"
    if path.exists():
        return bytes.fromhex(path.read_text().strip())
    key = secrets.token_bytes(32)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(key.hex())
    try:
        path.chmod(0o600)
    except OSError:  # pragma: no cover - Windows
        pass
    return key


def wrap_secret(raw: bytes) -> str:
    """Wrap private key material (or a TOTP seed) for storage in the database."""
    envelope = seal(raw, _master_key(), MASTER_KEY_ID, aad=b"quantshield-key-custody")
    return base64.b64encode(envelope).decode()


def unwrap_secret(blob: str) -> bytes:
    try:
        return open_sealed(base64.b64decode(blob), _master_key(), aad=b"quantshield-key-custody")
    except CryptoError as exc:  # pragma: no cover - corruption path
        raise CryptoError("Stored secret could not be unwrapped with the configured master key") from exc


# ------------------------------------------------------------ rate limiting


class RateLimiter:
    """Small in-process sliding-window limiter.

    Used for login throttling and for gateway request limits. A multi-instance
    deployment should back this with Redis; that limitation is documented.
    """

    def __init__(self) -> None:
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window_seconds: float = 60.0) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = [t for t in self._hits.get(key, []) if now - t < window_seconds]
            if len(hits) >= limit:
                self._hits[key] = hits
                return False
            hits.append(now)
            self._hits[key] = hits
            return True

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)


login_limiter = RateLimiter()
decision_limiter = RateLimiter()


def utcnow() -> datetime:
    return datetime.now(UTC)


def haversine_placeholder() -> None:  # pragma: no cover - no geo-IP in this MVP
    return None


def session_expiry(ttl_minutes: int | None = None) -> datetime:
    return utcnow() + timedelta(minutes=ttl_minutes or settings.session_ttl_minutes)
