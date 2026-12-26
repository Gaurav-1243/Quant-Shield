"""AccessGuard policy engine tests."""

from __future__ import annotations

import pytest

from qs_policy import (
    AccessRequest,
    Context,
    Decision,
    DeviceContext,
    PolicyCondition,
    PolicyRule,
    Subject,
    action_allowed_under_obligations,
    evaluate,
)

ADMIN = Subject(user_id="u1", email="admin@example.com", role="admin", status="active", mfa_verified=True)
USER = Subject(user_id="u2", email="user@example.com", role="user", status="active", mfa_verified=False)
TRUSTED = DeviceContext(device_id="d1", status="trusted", trust_level=60, attested=True, key_valid=True)
PENDING = DeviceContext(device_id="d2", status="pending", trust_level=10)
REVOKED = DeviceContext(device_id="d3", status="revoked", trust_level=0, revoked=True)

README_POLICY = PolicyRule(
    id="p-read",
    name="users read documents",
    priority=30,
    decision="ALLOW",
    resources=("documents/*",),
    actions=("read", "list"),
    roles=("user",),
    conditions=PolicyCondition(device_statuses=("trusted",), max_risk_score=55),
)


def request_for(subject=USER, device=TRUSTED, resource="documents/handbook", action="read", risk=0.0, session_valid=True):
    subject = Subject(**{**subject.__dict__, "session_valid": session_valid})
    return AccessRequest(
        subject=subject,
        device=device,
        resource=resource,
        action=action,
        classification="internal",
        context=Context(risk_score=risk, ip_address="10.0.0.5"),
    )


def test_allow_matching_rule():
    decision = evaluate(request_for(), [README_POLICY])
    assert decision.decision is Decision.ALLOW
    assert decision.matched_policy_id == "p-read"


def test_default_deny_without_matching_policy():
    decision = evaluate(request_for(resource="finance/report"), [README_POLICY])
    assert decision.decision is Decision.DENY
    assert any("default deny" in reason for reason in decision.reasons)


def test_unregistered_device_is_denied():
    decision = evaluate(request_for(device=PENDING), [README_POLICY])
    assert decision.decision is Decision.DENY
    assert any("device status" in reason for reason in decision.reasons)


def test_revoked_device_is_quarantined_before_policy():
    decision = evaluate(request_for(device=REVOKED), [README_POLICY])
    assert decision.decision is Decision.QUARANTINE
    assert decision.obligations["revoke_sessions"] is True


def test_disabled_identity_denied():
    disabled = Subject(user_id="u3", email="x@example.com", role="user", status="disabled")
    decision = evaluate(request_for(subject=disabled), [README_POLICY])
    assert decision.decision is Decision.DENY
    assert "disabled" in decision.reasons[0]


def test_invalid_session_denied():
    decision = evaluate(request_for(session_valid=False), [README_POLICY])
    assert decision.decision is Decision.DENY
    assert "session" in decision.reasons[0]


def test_high_risk_triggers_step_up():
    decision = evaluate(request_for(risk=70.0), [README_POLICY])
    assert decision.decision is Decision.STEP_UP
    assert "mfa" in decision.obligations["required_factors"]


def test_critical_risk_forces_read_only():
    decision = evaluate(request_for(risk=90.0), [README_POLICY])
    assert decision.decision is Decision.RESTRICT
    assert action_allowed_under_obligations("read", decision.obligations)
    assert not action_allowed_under_obligations("write", decision.obligations)


def test_mfa_condition_and_attestation_condition():
    write_policy = PolicyRule(
        id="p-write",
        name="users write documents",
        priority=40,
        decision="ALLOW",
        resources=("documents/*",),
        actions=("write",),
        roles=("user",),
        conditions=PolicyCondition(device_statuses=("trusted",), require_mfa=True, require_attested_device=True),
    )
    denied = evaluate(request_for(action="write"), [write_policy])
    assert denied.decision is Decision.DENY
    assert any("multi-factor" in reason for reason in denied.reasons)
    mfa_subject = Subject(user_id="u2", email="user@example.com", role="user", status="active", mfa_verified=True)
    allowed = evaluate(request_for(subject=mfa_subject, action="write"), [write_policy])
    assert allowed.decision is Decision.ALLOW
    software_device = DeviceContext(device_id="d4", status="trusted", trust_level=40, attested=False, key_valid=True)
    blocked = evaluate(request_for(subject=mfa_subject, device=software_device, action="write"), [write_policy])
    assert blocked.decision is Decision.DENY
    assert any("attestation" in reason for reason in blocked.reasons)


def test_priority_order_and_role_scoping():
    deny_low = PolicyRule(id="p-deny", name="deny all users", priority=5, decision="DENY", roles=("user",))
    decision = evaluate(request_for(), [README_POLICY, deny_low])
    assert decision.decision is Decision.DENY
    assert decision.matched_policy_id == "p-deny"
    admin_decision = evaluate(request_for(subject=ADMIN), [README_POLICY, deny_low])
    assert admin_decision.decision is Decision.DENY  # no admin policy, default deny


def test_ip_network_condition():
    policy = PolicyRule(
        id="p-ip",
        name="office only",
        priority=10,
        decision="ALLOW",
        resources=("documents/*",),
        actions=("read",),
        conditions=PolicyCondition(allowed_ip_cidrs=("10.0.0.0/24",)),
    )
    assert evaluate(request_for(), [policy]).decision is Decision.ALLOW
    outside = AccessRequest(
        subject=USER, device=TRUSTED, resource="documents/handbook", action="read",
        context=Context(ip_address="192.168.1.10"),
    )
    assert evaluate(outside, [policy]).decision is Decision.DENY


def test_quarantined_device_restricted():
    quarantined = DeviceContext(device_id="d5", status="quarantined", trust_level=10)
    decision = evaluate(request_for(device=quarantined), [README_POLICY])
    assert decision.decision is Decision.RESTRICT
