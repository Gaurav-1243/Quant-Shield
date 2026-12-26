"""Signed client used by the server agent to talk to the control plane."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from typing import Any

import httpx


class AgentError(Exception):
    pass


class AgentClient:
    def __init__(self, base_url: str, agent_id: str, api_key: str, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.agent_id = agent_id
        self.api_key = api_key
        self._digest = hashlib.sha256(api_key.encode()).hexdigest()
        self._client = httpx.Client(base_url=self.base_url, timeout=timeout)

    def _headers(self, method: str, path: str, body: bytes) -> dict[str, str]:
        timestamp = str(int(time.time()))
        nonce = uuid.uuid4().hex
        message = f"{timestamp}\n{method}\n{path}\n{nonce}\n{hashlib.sha256(body).hexdigest()}".encode()
        signature = hmac.new(bytes.fromhex(self._digest), message, hashlib.sha256).hexdigest()
        return {
            "X-QS-Agent-Id": self.agent_id,
            "X-QS-Api-Key": self.api_key,
            "X-QS-Timestamp": timestamp,
            "X-QS-Nonce": nonce,
            "X-QS-Signature": signature,
            "Content-Type": "application/json",
        }

    def _request(self, method: str, path: str, payload: Any | None = None) -> Any:
        body = b"" if payload is None else json.dumps(payload, separators=(",", ":")).encode()
        headers = self._headers(method, path, body)
        try:
            response = self._client.request(method, path, content=body or None, headers=headers)
        except httpx.HTTPError as exc:
            raise AgentError(f"control plane unreachable: {exc}") from exc
        if response.status_code >= 400:
            raise AgentError(f"{method} {path} failed ({response.status_code}): {response.text[:300]}")
        return response.json()

    # ------------------------------------------------------------------ operations

    def enroll(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/agents/enroll", payload)

    def heartbeat(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/agents/heartbeat", payload)

    def inventory(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/agents/inventory", payload)

    def fim_baseline(self, paths: list[str]) -> dict[str, Any]:
        return self._request("POST", "/api/agents/fim/baseline", {"paths": paths})

    def fim_report(self, changes: list[dict[str, Any]], scanned: list[str]) -> dict[str, Any]:
        return self._request("POST", "/api/agents/fim/report", {"changes": changes, "scanned_paths": scanned})

    def process_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        return self._request("POST", "/api/agents/process-events", events)

    def policy(self) -> dict[str, Any]:
        return self._request("GET", "/api/agents/policy")

    def scan(self, path: str) -> dict[str, Any]:
        return self._request("POST", "/api/agents/scan", {"path": path})

    def close(self) -> None:
        self._client.close()
