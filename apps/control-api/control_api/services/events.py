"""ThreatGuard service: normalisation, detection, alerting and incidents."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from qs_schemas import SEVERITY_ORDER, EventType, SecurityEventIn, Severity
from qs_threatguard import AnomalyEngine, EventView, ThreatContext, default_scanner, evaluate

from ..models import Alert, Incident, SecurityEvent, User
from ..security import utcnow

_anomaly = AnomalyEngine()
_scanner = default_scanner()

#: Window used for burst/aggregation counters.
WINDOW_MINUTES = 10
ALERT_DEDUPE_MINUTES = 15


def _count_events(
    db: Session,
    *,
    event_type: str,
    since: datetime,
    ip_address: str | None = None,
    user_id: str | None = None,
    session_id: str | None = None,
) -> int:
    stmt = select(func.count(SecurityEvent.id)).where(
        SecurityEvent.event_type == event_type, SecurityEvent.occurred_at >= since
    )
    if ip_address is not None:
        stmt = stmt.where(SecurityEvent.ip_address == ip_address)
    if user_id is not None:
        stmt = stmt.where(SecurityEvent.user_id == user_id)
    if session_id is not None:
        stmt = stmt.where(SecurityEvent.session_id == session_id)
    return int(db.execute(stmt).scalar_one())


def _distinct_users_for_ip(db: Session, ip: str, since: datetime) -> int:
    stmt = (
        select(func.count(func.distinct(SecurityEvent.user_id)))
        .where(
            SecurityEvent.event_type == EventType.LOGIN_FAILURE,
            SecurityEvent.occurred_at >= since,
            SecurityEvent.ip_address == ip,
            SecurityEvent.user_id.is_not(None),
        )
    )
    return int(db.execute(stmt).scalar_one())


def threat_context(db: Session, event: SecurityEventIn, *, since: datetime | None = None) -> ThreatContext:
    since = since or utcnow() - timedelta(minutes=WINDOW_MINUTES)
    ip = event.ip_address
    actor_role = None
    if event.user_id:
        user = db.get(User, event.user_id)
        actor_role = user.role if user else None
    device_status = event.metadata.get("device_status") if event.metadata else None
    return ThreatContext(
        failures_by_ip=_count_events(db, event_type=EventType.LOGIN_FAILURE, since=since, ip_address=ip) if ip else 0,
        failures_by_user=(
            _count_events(db, event_type=EventType.LOGIN_FAILURE, since=since, user_id=event.user_id)
            if event.user_id
            else 0
        ),
        distinct_users_by_ip=_distinct_users_for_ip(db, ip, since) if ip else 0,
        denials_by_session=(
            _count_events(db, event_type=EventType.ACCESS_DENIED, since=since, session_id=event.session_id)
            if event.session_id
            else 0
        ),
        device_status=device_status,
        device_registered=bool(event.metadata.get("device_registered", True)),
        actor_role=actor_role,
    )


def _feature_window(db: Session, event: SecurityEventIn) -> list[float]:
    since = utcnow() - timedelta(minutes=15)
    subject_events = db.execute(
        select(SecurityEvent).where(SecurityEvent.occurred_at >= since).order_by(SecurityEvent.occurred_at.desc()).limit(200)
    ).scalars().all()
    total = len(subject_events)
    distinct_types = len({e.event_type for e in subject_events})
    failures = sum(1 for e in subject_events if e.event_type == EventType.LOGIN_FAILURE)
    high = sum(1 for e in subject_events if SEVERITY_ORDER.get(e.severity, 0) >= 3)
    sources = len({e.ip_address for e in subject_events if e.ip_address})
    from qs_threatguard.anomaly import features_from_window

    return features_from_window(
        total_events=total,
        distinct_types=distinct_types,
        failures=failures,
        high_severity=high,
        hour_local=event.normalized_time().astimezone().hour,
        distinct_sources=sources,
    )


def _open_duplicate_alert(db: Session, *, rule: str, subject: str | None, since: datetime) -> Alert | None:
    stmt = select(Alert).where(Alert.rule == rule, Alert.status == "open", Alert.created_at >= since)
    if subject:
        stmt = stmt.where(Alert.title.contains(subject))
    return db.execute(stmt).scalars().first()


def _escalate_incident(db: Session, *, alert: Alert, event: SecurityEvent) -> Incident:
    since = utcnow() - timedelta(minutes=30)
    existing = db.execute(
        select(Incident).where(Incident.status.in_(("open", "investigating")), Incident.created_at >= since)
    ).scalars().first()
    if existing:
        existing.related_events = [*(existing.related_events or []), event.id][-50:]
        if SEVERITY_ORDER.get(alert.severity, 0) > SEVERITY_ORDER.get(existing.severity, 0):
            existing.severity = alert.severity
        db.flush()
        return existing
    incident = Incident(
        title=f"Incident: {alert.title}",
        severity=alert.severity,
        status="open",
        summary=alert.explanation,
        related_events=[event.id],
        containment_actions=[],
    )
    db.add(incident)
    db.flush()
    return incident


def ingest(
    db: Session,
    payload: SecurityEventIn,
    *,
    source: str | None = None,
    detect: bool = True,
) -> SecurityEvent:
    """Store a normalised event, run detections and raise alerts/incidents."""
    event = SecurityEvent(
        event_type=str(payload.event_type),
        severity=str(payload.severity) if str(payload.severity) in SEVERITY_ORDER else Severity.INFO,
        source=source or payload.source,
        message=payload.message[:1000],
        subject=payload.subject,
        user_id=payload.user_id,
        device_id=payload.device_id,
        agent_id=payload.agent_id,
        gateway_id=payload.gateway_id,
        session_id=payload.session_id,
        ip_address=payload.ip_address,
        occurred_at=payload.normalized_time(),
        received_at=utcnow(),
        event_metadata=payload.metadata or {},
        processed=not detect,
    )
    db.add(event)
    db.flush()

    if not detect:
        db.commit()
        return event

    view = EventView(
        event_type=event.event_type,
        severity=event.severity,
        source=event.source,
        message=event.message,
        subject=event.subject,
        user_id=event.user_id,
        device_id=event.device_id,
        agent_id=event.agent_id,
        gateway_id=event.gateway_id,
        session_id=event.session_id,
        ip_address=event.ip_address,
        metadata=event.event_metadata or {},
        occurred_at=event.occurred_at,
    )
    ctx = threat_context(db, payload)
    detections = evaluate(view, ctx)

    anomaly_score = 0.0
    anomaly_payload: dict[str, Any] = {}
    try:
        result = _anomaly.evaluate(_feature_window(db, payload))
        anomaly_score = result.score
        anomaly_payload = result.as_dict()
    except Exception as exc:  # pragma: no cover - analytics must never drop events
        anomaly_payload = {"error": str(exc)}

    event.anomaly_score = round(anomaly_score, 2)
    if detections:
        worst = max(detections, key=lambda d: SEVERITY_ORDER.get(d.severity, 0))
        if SEVERITY_ORDER.get(worst.severity, 0) > SEVERITY_ORDER.get(event.severity, 0):
            event.severity = worst.severity

    risk = min(100.0, sum(d.risk_points for d in detections) + anomaly_score * 0.3)
    event.event_metadata = {
        **(event.event_metadata or {}),
        "detections": [d.as_dict() for d in detections],
        "anomaly": anomaly_payload,
        "risk_score": round(risk, 2),
    }

    alerts: list[Alert] = []
    for detection in detections:
        duplicate = _open_duplicate_alert(
            db,
            rule=detection.rule,
            subject=event.subject or event.user_id,
            since=utcnow() - timedelta(minutes=ALERT_DEDUPE_MINUTES),
        )
        if duplicate:
            duplicate.risk_score = min(100.0, max(duplicate.risk_score, risk))
            alerts.append(duplicate)
            continue
        alert = Alert(
            title=f"{detection.title} [{detection.rule}]"
            + (f" — {event.subject or event.user_id}" if (event.subject or event.user_id) else ""),
            severity=detection.severity,
            status="open",
            rule=detection.rule,
            explanation=detection.explanation,
            risk_score=min(100.0, risk),
            event_id=event.id,
            tags=list(detection.tags),
        )
        db.add(alert)
        db.flush()
        alerts.append(alert)

    if anomaly_score >= 85.0 and not alerts:
        alert = Alert(
            title=f"Behavioural anomaly detected (score {anomaly_score:.0f})",
            severity="low" if anomaly_score < 95.0 else "medium",
            status="open",
            rule="ANOM-001",
            explanation=(
                anomaly_payload.get("note", "Anomaly detector flagged this event stream.")
                + " Advisory signal for analyst review; not treated as proof of compromise."
            ),
            risk_score=min(45.0, anomaly_score * 0.45),
            event_id=event.id,
            tags=["anomaly"],
        )
        db.add(alert)
        db.flush()
        alerts.append(alert)

    if alerts:
        event.alert_id = alerts[0].id
        critical = [a for a in alerts if a.severity == "critical"]
        highest = max(alerts, key=lambda a: SEVERITY_ORDER.get(a.severity, 0))
        if critical or risk >= 80.0:
            incident = _escalate_incident(db, alert=highest, event=event)
            event.incident_id = incident.id
            for alert in alerts:
                alert.incident_id = incident.id

    event.processed = True
    db.commit()
    db.refresh(event)
    return event


def ingest_many(db: Session, payloads: list[SecurityEventIn], *, source: str | None = None) -> list[SecurityEvent]:
    return [ingest(db, p, source=source) for p in payloads]


def scan_artifact_bytes(data: bytes, name: str = "upload.bin") -> dict[str, Any]:
    """Scan in-memory content (upload path) with the configured engine."""
    return _scanner.scan_bytes(data, name).as_dict()


def scan_artifact(path: str, *, agent_id: str | None = None) -> dict[str, Any]:
    """Scan a file with the configured engine and return the result (no DB side effects)."""
    result = _scanner.scan_file(path)
    return result.as_dict()


def scanner_status() -> dict[str, Any]:
    return _scanner.status


def anomaly_status() -> dict[str, Any]:
    return {
        "statistical_samples": _anomaly.statistical.samples,
        "forest_samples": _anomaly.forest.samples,
        "forest_available": _anomaly.forest.available,
        "features": list(__import__("qs_threatguard").FEATURE_NAMES),
        "notes": (
            "Scores are computed from telemetry observed by this deployment. No synthetic training set is "
            "shipped and no detection rate is claimed."
        ),
    }
