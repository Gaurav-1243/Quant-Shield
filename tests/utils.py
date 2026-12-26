"""Test helpers for signed machine requests and machine credentials."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from typing import Any

from fastapi.testclient import TestClient


def sign_headers(
    api_key: str,
    method: str,
    path: str,
    body: bytes,
    *,
    header_names: tuple[str, str, str, str] | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    id_header, key_header, ts_header, sig_header = header_names or (
        "X-QS-Gateway-Id",
        "X-QS-Api-Key",
        "X-QS-Timestamp",
        "X-QS-Signature",
    )
    timestamp = str(int(time.time()))
    nonce = nonce or uuid.uuid4().hex
    digest = hashlib.sha256(api_key.encode()).hexdigest()
    message = f"{timestamp}\n{method}\n{path}\n{nonce}\n{hashlib.sha256(body).hexdigest()}".encode()
    signature = hmac.new(bytes.fromhex(digest), message, hashlib.sha256).hexdigest()
    return {
        ts_header: timestamp,
        sig_header: signature,
        key_header: api_key,
        "X-QS-Nonce": nonce,
    }


def machine_request(
    client: TestClient,
    method: str,
    path: str,
    *,
    identifier_header: str,
    identifier: str,
    api_key: str,
    payload: Any | None = None,
    ts_header: str = "X-QS-Timestamp",
    sig_header: str = "X-QS-Signature",
    key_header: str = "X-QS-Api-Key",
    tamper_signature: bool = False,
    timestamp: str | None = None,
    nonce: str | None = None,
):
    body = b"" if payload is None else json.dumps(payload, separators=(",", ":")).encode()
    timestamp = timestamp or str(int(time.time()))
    nonce = nonce or uuid.uuid4().hex
    digest = hashlib.sha256(api_key.encode()).hexdigest()
    message = f"{timestamp}\n{method}\n{path}\n{nonce}\n{hashlib.sha256(body).hexdigest()}".encode()
    signature = hmac.new(bytes.fromhex(digest), message, hashlib.sha256).hexdigest()
    if tamper_signature:
        signature = ("0" * 8) + signature[8:]
    headers = {
        identifier_header: identifier,
        key_header: api_key,
        ts_header: timestamp,
        sig_header: signature,
        "X-QS-Nonce": nonce,
        "Content-Type": "application/json",
    }
    return client.request(method, path, content=body or None, headers=headers)


def register_gateway(client: TestClient, admin_headers: dict[str, str], node_id: str) -> dict[str, Any]:
    response = client.post(
        "/api/gateways",
        headers=admin_headers,
        json={"node_id": node_id, "name": f"test gateway {node_id}", "scopes": ["access:decide", "events:write", "heartbeat"]},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    gateway = body.get("gateway", body)
    return {**gateway, "api_key": body["api_key"]}
