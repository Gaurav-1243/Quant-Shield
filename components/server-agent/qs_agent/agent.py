"""Linux server agent runtime."""

from __future__ import annotations

import logging
import platform
import time
from pathlib import Path
from typing import Any

from qs_crypto import b64e, generate

from .client import AgentClient, AgentError
from .config import AgentState, default_state_path
from .fim import capture, compare
from .inventory import collect
from .processes import observe, suspicious

logger = logging.getLogger("quantshield.agent")


def enroll(
    control_plane_url: str,
    enrollment_token: str,
    *,
    labels: dict[str, str] | None = None,
    state_path: Path | None = None,
) -> AgentState:
    state_path = state_path or default_state_path()
    material = generate("ML-DSA-65")
    provisional = AgentClient(control_plane_url, agent_id="enrolment", api_key=enrollment_token)
    try:
        response = provisional.enroll(
            {
                "enrollment_token": enrollment_token,
                "hostname": platform.node() or "unknown-host",
                "os_name": platform.system(),
                "os_version": platform.version(),
                "agent_version": "0.9.0",
                "public_key_b64": material.public_b64(),
                "labels": labels or {},
            }
        )
    finally:
        provisional.close()
    state = AgentState(
        agent_id=response["agent_id"],
        api_key=response["api_key"],
        control_plane_url=control_plane_url,
        policy_version=response.get("policy_version", "1"),
    )
    state.save(state_path)
    return state


def run_once(state: AgentState, *, collect_processes: bool = True, do_fim: bool = True) -> dict[str, Any]:
    client = AgentClient(state.control_plane_url, state.agent_id, state.api_key)
    result: dict[str, Any] = {"agent_id": state.agent_id}
    try:
        inventory = collect()
        client.inventory(
            {
                "hostname": inventory["hostname"],
                "os_name": inventory["os_name"],
                "os_version": inventory["os_version"],
                "kernel": inventory["kernel"],
                "cpu_count": inventory["cpu_count"],
                "memory_mb": inventory["memory_mb"],
                "disk": inventory["disk"],
                "services": inventory["services"],
                "listening_ports": inventory["listening_ports"],
            }
        )
        heartbeat = client.heartbeat(
            {
                "uptime_seconds": int(time.monotonic()),
                "agent_version": "0.9.0",
                "policy_version": state.policy_version,
                "health": {"status": "ok", "fim_paths": len(state.watch_paths)},
                "inventory": {"listening_ports": inventory["listening_ports"]},
            }
        )
        result["heartbeat"] = heartbeat
        state.policy_version = heartbeat.get("policy_version", state.policy_version)
        state.save(default_state_path())

        if do_fim:
            existing = client.fim_baseline([]) if False else None  # baseline is explicit
            entries = capture(state.watch_paths)
            if entries:
                client.fim_baseline(state.watch_paths)
                result["fim_baseline_paths"] = len(entries)

        if collect_processes:
            observed = observe()
            suspicious_events = suspicious(observed)
            if suspicious_events:
                client.process_events(suspicious_events)
            result["processes_observed"] = len(observed)
            result["suspicious_processes"] = len(suspicious_events)

        policy = client.policy()
        result["policy_version"] = policy.get("policy_version")
        result["policies"] = len(policy.get("policies", []))
    except AgentError as exc:
        result["error"] = str(exc)
    finally:
        client.close()
    return result


def check_fim(state: AgentState) -> dict[str, Any]:
    """Compare watched paths against the baseline stored locally on first run."""
    baseline_path = default_state_path().with_name("fim_baseline.json")
    import json

    client = AgentClient(state.control_plane_url, state.agent_id, state.api_key)
    try:
        current = {entry.path: entry.sha256 for entry in capture(state.watch_paths)}
        if not baseline_path.exists():
            baseline_path.write_text(json.dumps(current, indent=2))
            client.fim_report([], state.watch_paths)
            return {"initialised": True, "paths": len(current)}
        baseline = json.loads(baseline_path.read_text())
        changes = compare(baseline, state.watch_paths)
        if changes:
            client.fim_report(changes, state.watch_paths)
        return {"changes": changes}
    finally:
        client.close()


def run_loop(state: AgentState, *, interval: int = 60, iterations: int | None = None) -> None:
    count = 0
    while iterations is None or count < iterations:
        result = run_once(state)
        if result.get("error"):
            logger.warning("agent cycle failed: %s", result["error"])
        else:
            logger.info(
                "heartbeat ok: policy=%s processes=%s suspicious=%s",
                result.get("policy_version"),
                result.get("processes_observed"),
                result.get("suspicious_processes"),
            )
        count += 1
        if iterations is None or count < iterations:
            time.sleep(interval)
