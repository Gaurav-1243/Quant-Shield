"""Signed update verification interface.

Updates are delivered as a JSON manifest plus an ML-DSA signature over the
manifest's canonical JSON. The agent refuses to apply an update whose signature
does not verify against the configured release public key. Actual installation is
deliberately out of scope for this build (documented).
"""

from __future__ import annotations

import base64
import json
from typing import Any

from qs_crypto import SignatureVerificationError, b64d, verify


def canonical(manifest: dict[str, Any]) -> bytes:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()


def verify_update(manifest: dict[str, Any], signature_b64: str, public_key_b64: str, algorithm: str) -> dict[str, Any]:
    try:
        verify(algorithm, b64d(public_key_b64), base64.b64decode(signature_b64), canonical(manifest))
        verified, error = True, None
    except SignatureVerificationError as exc:
        verified, error = False, str(exc)
    return {
        "verified": verified,
        "algorithm": algorithm,
        "manifest_version": manifest.get("version"),
        "applied": False,
        "error": error,
        "note": "Signature verification only; automatic package installation is not implemented.",
    }
