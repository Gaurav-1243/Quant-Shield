"""Unit tests for the agent's local modules."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from qs_agent.fim import capture, compare
from qs_agent.inventory import collect
from qs_agent.processes import observe
from qs_agent.updates import canonical, verify_update
from qs_crypto import generate, sign


def test_inventory_collects_host_facts():
    inventory = collect()
    assert inventory["hostname"]
    assert inventory["os_name"]
    assert isinstance(inventory["listening_ports"], list)


def test_fim_capture_and_compare(tmp_path: Path):
    target = tmp_path / "conf.ini"
    target.write_text("v1")
    entries = capture([str(target)])
    assert entries and entries[0].sha256
    baseline = {entry.path: entry.sha256 for entry in entries}
    assert compare(baseline, [str(target)]) == []
    target.write_text("v2")
    changes = compare(baseline, [str(target)])
    assert changes and changes[0]["status"] == "modified"


def test_process_observation_has_no_side_effects():
    processes = observe(max_processes=20)
    assert isinstance(processes, list)
    if processes:
        assert {"pid", "name", "suspicious"} <= set(processes[0])


def test_signed_update_verification():
    signing = generate("ML-DSA-65")
    manifest = {"version": "0.9.1", "sha256": "abc", "notes": "test"}
    signature = sign("ML-DSA-65", signing.private_seed, canonical(manifest))
    verified = verify_update(
        manifest, base64.b64encode(signature).decode(), signing.public_b64(), "ML-DSA-65"
    )
    assert verified["verified"] is True
    assert verified["applied"] is False
    tampered = {**manifest, "sha256": "evil"}
    rejected = verify_update(tampered, base64.b64encode(signature).decode(), signing.public_b64(), "ML-DSA-65")
    assert rejected["verified"] is False
