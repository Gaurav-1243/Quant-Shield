"""ThreatGuard rule and anomaly tests."""

from __future__ import annotations

from datetime import UTC, datetime

from qs_threatguard import AnomalyEngine, EventView, ThreatContext, evaluate, eicar_bytes, default_scanner
from qs_threatguard.anomaly import features_from_window


def view(event_type: str, **kwargs) -> EventView:
    return EventView(event_type=event_type, message=kwargs.pop("message", "test event"), **kwargs)


def test_authentication_failure_burst():
    detections = evaluate(
        view("auth.login.failure", ip_address="203.0.113.9"),
        ThreatContext(failures_by_ip=6),
    )
    assert any(d.rule == "AUTH-001" for d in detections)
    assert all(d.explanation for d in detections)


def test_password_spraying_across_accounts():
    detections = evaluate(
        view("auth.login.failure", ip_address="203.0.113.9"),
        ThreatContext(failures_by_ip=6, distinct_users_by_ip=5),
    )
    assert {d.rule for d in detections} >= {"AUTH-001", "AUTH-002"}


def test_no_false_positive_below_threshold():
    detections = evaluate(view("auth.login.failure"), ThreatContext(failures_by_ip=2))
    assert detections == []


def test_revoked_device_access_is_critical():
    detections = evaluate(
        view("access.denied", ip_address="198.51.100.4"),
        ThreatContext(device_status="revoked", device_registered=True),
    )
    critical = [d for d in detections if d.rule == "DEV-002"]
    assert critical and critical[0].severity == "critical"


def test_unregistered_device_detection():
    detections = evaluate(view("access.denied"), ThreatContext(device_registered=False))
    assert any(d.rule == "DEV-001" for d in detections)


def test_integrity_failure_detection():
    detections = evaluate(
        view("data.integrity.failure", metadata={"reason": "ciphertext hash mismatch"}),
        ThreatContext(),
    )
    assert detections and detections[0].rule == "DAT-001"


def test_malware_detection_rule():
    detections = evaluate(
        view("threat.malware.detected", metadata={"engine": "yara", "path": "/tmp/eicar.com"}),
        ThreatContext(),
    )
    assert detections and detections[0].severity == "critical"


def test_off_hours_login_low_severity():
    night = datetime(2026, 1, 1, 2, 0, tzinfo=UTC)
    detections = evaluate(view("auth.login.success", occurred_at=night), ThreatContext())
    assert any(d.rule == "AUTH-004" and d.severity == "low" for d in detections)


def test_policy_change_by_non_admin():
    detections = evaluate(
        view("policy.changed", user_id="u1"),
        ThreatContext(actor_role="user"),
    )
    assert any(d.rule == "ACC-002" for d in detections)


def test_anomaly_engine_learns_then_detects():
    engine = AnomalyEngine()
    baseline = features_from_window(
        total_events=6, distinct_types=3, failures=0, high_severity=0, hour_local=10, distinct_sources=2
    )
    for _ in range(20):
        engine.evaluate(baseline)
    spike = features_from_window(
        total_events=120, distinct_types=9, failures=80, high_severity=25, hour_local=3, distinct_sources=9
    )
    result = engine.evaluate(spike)
    assert result.score > 50
    assert result.method in ("statistical-mad", "isolation-forest")
    payload = result.as_dict()
    assert payload["features"]


def test_eicar_is_detected_by_scanner():
    scanner = default_scanner()
    result = scanner.scan_bytes(eicar_bytes(), "eicar.com")
    assert result.infected is True
    assert any("EICAR" in match for match in result.matches)
    clean = scanner.scan_bytes(b"an ordinary quarterly report", "report.txt")
    assert clean.infected is False
