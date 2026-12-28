"""Signed client for the gateway -> control-plane interface.

Protocol (see README -> "Gateway status page" and the architecture notes in the
project documentation package; this module is the normative implementation):

* transport: HTTPS in production (HTTP on loopback for local development)
* credentials: ``X-QS-Gateway-Id`` and ``X-QS-Api-Key`` (gateway-scoped key)
* integrity: ``X-QS-Timestamp`` (unix seconds) and ``X-QS-Signature`` where

      signature = HMAC-SHA256(key = sha256_hex(api_key), message)

  and message is::

      timestamp + "\\n" + METHOD + "\\n" + PATH + "\\n" + sha256_hex(body)

  The control plane rejects timestamps outside a 300 s window, replayed
  signatures, unknown gateways and revoked gateway credentials.
* recovery: the gateway fails closed (503) if the control plane is unreachable
  and no cached ALLOW exists. A decision is never cached across requests.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from typing import Any

import httpx


class ControlPlaneError(Exception):
    pass


class ControlPlaneClient:
    def __init__(self, base_url: str, gateway_id: str, api_key: str, timeout: float = 5.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.gateway_id = gateway_id
        self.api_key = api_key
        self.timeout = timeout
        self._digest = hashlib.sha256(api_key.encode()).hexdigest()
        self._client = httpx.AsyncClient(base_url=self.base_url, timeout=timeout)

    def _headers(self, method: str, path: str, body: bytes) -> dict[str, str]:
        timestamp = str(int(time.time()))
        nonce = uuid.uuid4().hex
        message = f"{timestamp}\n{method}\n{path}\n{nonce}\n{hashlib.sha256(body).hexdigest()}".encode()
        signature = hmac.new(bytes.fromhex(self._digest), message, hashlib.sha256).hexdigest()
        return {
            "X-QS-Gateway-Id": self.gateway_id,
            "X-QS-Api-Key": self.api_key,
            "X-QS-Timestamp": timestamp,
            "X-QS-Nonce": nonce,
            "X-QS-Signature": signature,
            "Content-Type": "application/json",
        }

    async def post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(payload, separators=(",", ":")).encode()
        headers = self._headers("POST", path, body)
        try:
            response = await self._client.post(path, content=body, headers=headers)
        except httpx.HTTPError as exc:
            raise ControlPlaneError(f"control plane unreachable: {exc}") from exc
        if response.status_code >= 400:
            raise ControlPlaneError(f"control plane returned {response.status_code}: {response.text[:300]}")
        return response.json()

    async def get(self, path: str) -> dict[str, Any]:
        headers = self._headers("GET", path, b"")
        try:
            response = await self._client.get(path, headers=headers)
        except httpx.HTTPError as exc:
            raise ControlPlaneError(f"control plane unreachable: {exc}") from exc
        if response.status_code >= 400:
            raise ControlPlaneError(f"control plane returned {response.status_code}")
        return response.json()

    async def decide(
        self,
        *,
        session_token: str | None,
        device_uid: str | None,
        resource: str,
        action: str,
        ip_address: str | None,
    ) -> dict[str, Any]:
        return await self.post(
            "/api/gateway/decide",
            {
                "session_token": session_token,
                "device_uid": device_uid,
                "resource": resource,
                "action": action,
                "ip_address": ip_address,
                "gateway_id": self.gateway_id,
            },
        )

    async def report_event(self, event: dict[str, Any]) -> None:
        await self.post("/api/gateway/events", {"events": [event]})

    async def heartbeat(self, routes: list[str], served: int, denied: int) -> dict[str, Any]:
        return await self.post(
            "/api/gateway/heartbeat",
            {
                "node_id": self.gateway_id,
                "version": "0.9.0",
                "routes": routes,
                "requests_served": served,
                "requests_denied": denied,
            },
        )

    async def aclose(self) -> None:
        await self._client.aclose()
