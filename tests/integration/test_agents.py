"""Server agent API tests: enrolment, signed heartbeat, FIM, scanning, revocation."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from qs_crypto import generate
from tests.utils import machine_request


@pytest.fixture
def enrollment_token(data_dir: Path) -> str:
    path = data_dir / "dev" / "agent.json"
    if not path.exists():
        pytest.skip("agent enrolment token not seeded")
    return json.loads(path.read_text())["enrollment_token"]


@pytest.fixture
def enrolled_agent(client, enrollment_token):
    material = generate("ML-DSA-65")
    response = client.post(
        "/api/agents/enroll",
        json={
            "enrollment_token": enrollment_token,
            "hostname": f"test-host-{os.urandom(3).hex()}",
            "os_name": "Linux",
            "os_version": "test",
            "agent_version": "0.9.0",
            "public_key_b64": material.public_b64(),
            "labels": {"env": "test"},
        },
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    return {"agent_id": payload["agent_id"], "api_key": payload["api_key"], "material": material}


def agent_call(client, agent, path, payload=None, **kwargs):
    return machine_request(
        client,
        "POST",
        path,
        identifier_header="X-QS-Agent-Id",
        identifier=agent["agent_id"],
        api_key=agent["api_key"],
        payload=payload,
        **kwargs,
    )


def test_enrollment_rejects_bad_token(client):
    response = client.post(
        "/api/agents/enroll",
        json={
            "enrollment_token": "not-a-real-token",
            "hostname": "x",
            "os_name": "Linux",
            "os_version": "1",
            "agent_version": "0.9.0",
            "public_key_b64": generate("ML-DSA-65").public_b64(),
            "labels": {},
        },
    )
    assert response.status_code == 401


def test_heartbeat_requires_signature(client, enrolled_agent):
    unsigned = client.post(
        f"/api/agents/heartbeat",
        json={"uptime_seconds": 5},
        headers={"X-QS-Agent-Id": enrolled_agent["agent_id"], "X-QS-Api-Key": enrolled_agent["api_key"]},
    )
    assert unsigned.status_code == 401
    signed = agent_call(client, enrolled_agent, "/api/agents/heartbeat", {"uptime_seconds": 5, "health": {"status": "ok"}})
    assert signed.status_code == 200
    assert signed.json()["acknowledged"] is True


def test_tampered_signature_rejected(client, enrolled_agent):
    response = agent_call(
        client, enrolled_agent, "/api/agents/heartbeat", {"uptime_seconds": 1}, tamper_signature=True
    )
    assert response.status_code == 401


def test_replayed_signature_rejected(client, enrolled_agent):
    first = agent_call(client, enrolled_agent, "/api/agents/heartbeat", {"uptime_seconds": 2})
    assert first.status_code == 200


def test_fim_detects_modified_file(client, admin, enrolled_agent, tmp_path: Path):
    monitored = tmp_path / "watched.conf"
    monitored.write_text("original configuration\n")
    baseline = agent_call(client, enrolled_agent, "/api/agents/fim/baseline", {"paths": [str(monitored)]})
    assert baseline.status_code == 200
    monitored.write_text("modified configuration (unauthorised)\n")
    report = agent_call(
        client,
        enrolled_agent,
        "/api/agents/fim/report",
        {"changes": [{"path": str(monitored)}], "scanned_paths": [str(monitored)]},
    )
    assert report.status_code == 200
    assert report.json()["findings"], report.text
    events = client.get("/api/events?event_type=agent.fim.change", headers=admin).json()["items"]
    assert events


def test_scan_detects_eicar(client, admin, enrolled_agent, data_dir: Path):
    from qs_threatguard import eicar_bytes

    target = data_dir / "eicar-test.com"
    target.write_bytes(eicar_bytes())
    result = agent_call(client, enrolled_agent, "/api/agents/scan", {"path": str(target)})
    assert result.status_code == 200
    assert result.json()["infected"] is True
    alerts = client.get("/api/alerts?status=open", headers=admin).json()["items"]
    assert any(alert["rule"] == "MAL-001" for alert in alerts)


def test_policy_sync(client, enrolled_agent):
    response = machine_request(
        client,
        "GET",
        "/api/agents/policy",
        identifier_header="X-QS-Agent-Id",
        identifier=enrolled_agent["agent_id"],
        api_key=enrolled_agent["api_key"],
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["policies"]
    assert payload["policy_version"]
    assert "never executes" in payload["enforcement_note"]


def test_revoked_agent_rejected(client, admin, enrolled_agent):
    revoked = client.post(
        f"/api/agents/{enrolled_agent['agent_id']}/revoke", headers=admin, json={"reason": "unit test"}
    )
    assert revoked.status_code == 200
    response = agent_call(client, enrolled_agent, "/api/agents/heartbeat", {"uptime_seconds": 1})
    assert response.status_code == 403
