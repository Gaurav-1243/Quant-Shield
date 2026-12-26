"""Deterministic Zero Trust policy decision engine (AccessGuard).

Order of evaluation
-------------------
1. Identity and session preconditions (fails closed, never overridable).
2. Device trust preconditions: revocation and quarantine are terminal.
3. Policy rules, highest priority first; first fully-satisfied rule wins.
4. Risk escalation: high risk raises STEP_UP, critical risk forces RESTRICT.
5. Default deny when no rule applies.

Nothing in this engine is decorative: the API and the gateway use the returned
decision to allow or block real requests.
"""

from __future__ import annotations

from .models import (
    AccessDecision,
    AccessRequest,
    Decision,
    DeviceStatus,
    PolicyRule,
    UserStatus,
)

RISK_STEP_UP_THRESHOLD = 60.0
RISK_RESTRICT_THRESHOLD = 85.0
_ACTION_ORDER = {"read": 1, "list": 1, "write": 2, "update": 2, "delete": 3, "admin": 4, "*": 9}


def _precondition_decision(req: AccessRequest) -> AccessDecision | None:
    subj, dev = req.subject, req.device
    if subj.status in (UserStatus.DISABLED, "disabled"):
        return AccessDecision(Decision.DENY, ["identity is disabled"], risk_score=req.context.risk_score)
    if subj.status in (UserStatus.LOCKED, "locked"):
        return AccessDecision(Decision.DENY, ["identity is locked after failed authentication"], risk_score=req.context.risk_score)
    if not subj.session_valid:
        return AccessDecision(Decision.DENY, ["session is expired or revoked"], risk_score=req.context.risk_score)
    if dev.revoked or dev.status in (DeviceStatus.REVOKED, "revoked"):
        return AccessDecision(
            Decision.QUARANTINE,
            ["device credential has been revoked", "request rejected before resource authorization"],
            obligations={"revoke_sessions": True},
            risk_score=max(req.context.risk_score, 90.0),
        )
    if dev.status in (DeviceStatus.QUARANTINED, "quarantined"):
        return AccessDecision(
            Decision.RESTRICT,
            ["device is quarantined", "only remediation actions are permitted"],
            obligations={"allowed_actions": ["status", "remediate"]},
            risk_score=req.context.risk_score,
        )
    return None


def evaluate(req: AccessRequest, policies: list[PolicyRule]) -> AccessDecision:
    pre = _precondition_decision(req)
    if pre is not None:
        return pre

    reasons: list[str] = []
    evaluated = 0
    risk_blocked_rule: PolicyRule | None = None
    for rule in sorted(policies, key=lambda p: (p.priority, p.id)):
        if not rule.matches(req):
            continue
        evaluated += 1
        failures = rule.condition_failures(req)
        if failures:
            reasons.extend(f"policy '{rule.name}' skipped: {f}" for f in failures)
            if not rule.condition_failures(req, ignore_risk=True):
                # The only unmet condition is the risk ceiling: escalate instead of
                # silently failing closed, so the caller can complete step-up.
                risk_blocked_rule = risk_blocked_rule or rule
            continue
        decision = Decision(rule.decision)
        reasons.insert(0, f"matched policy '{rule.name}' (priority {rule.priority})")
        result = AccessDecision(
            decision,
            reasons,
            matched_policy_id=rule.id,
            matched_policy_name=rule.name,
            obligations=dict(rule.obligations),
            risk_score=req.context.risk_score,
            evaluated_policies=evaluated,
        )
        return _apply_risk_escalation(result, req)

    if risk_blocked_rule is not None:
        escalated = _apply_risk_escalation(
            AccessDecision(
                Decision.ALLOW,
                reasons,
                matched_policy_id=risk_blocked_rule.id,
                matched_policy_name=risk_blocked_rule.name,
                obligations=dict(risk_blocked_rule.obligations),
                risk_score=req.context.risk_score,
                evaluated_policies=evaluated,
            ),
            req,
        )
        if escalated.decision is not Decision.ALLOW:
            return escalated

    reasons.insert(0, "no policy permits this request (default deny)")
    return AccessDecision(Decision.DENY, reasons, risk_score=req.context.risk_score, evaluated_policies=evaluated)


def _apply_risk_escalation(result: AccessDecision, req: AccessRequest) -> AccessDecision:
    risk = req.context.risk_score
    if risk >= RISK_RESTRICT_THRESHOLD and result.decision is not Decision.QUARANTINE:
        return AccessDecision(
            Decision.RESTRICT,
            [f"risk score {risk:.1f} is critical: access restricted to read-only", *result.reasons],
            matched_policy_id=result.matched_policy_id,
            matched_policy_name=result.matched_policy_name,
            obligations={**result.obligations, "allowed_actions": ["read", "list"]},
            risk_score=risk,
            evaluated_policies=result.evaluated_policies,
        )
    if risk >= RISK_STEP_UP_THRESHOLD and result.decision is Decision.ALLOW:
        return AccessDecision(
            Decision.STEP_UP,
            [f"risk score {risk:.1f} requires step-up authentication", *result.reasons],
            matched_policy_id=result.matched_policy_id,
            matched_policy_name=result.matched_policy_name,
            obligations={**result.obligations, "required_factors": ["mfa", "manager_approval"]},
            risk_score=risk,
            evaluated_policies=result.evaluated_policies,
        )
    return result


def action_allowed_under_obligations(action: str, obligations: dict) -> bool:
    """Enforcement helper used by the gateway for RESTRICT decisions."""
    allowed = obligations.get("allowed_actions")
    if not allowed:
        return True
    return action in allowed or _ACTION_ORDER.get(action, 9) <= max(_ACTION_ORDER.get(a, 0) for a in allowed)


def policy_from_record(record) -> PolicyRule:
    """Build a :class:`PolicyRule` from a stored policy document.

    ``record`` is any object exposing ``id``, ``name``, ``priority``,
    ``decision``, ``resources``, ``actions``, ``roles``, ``users``,
    ``conditions``, ``obligations`` and ``enabled``.
    """
    from .models import PolicyCondition

    cond = record.conditions or {}
    conditions = PolicyCondition(
        min_device_trust=cond.get("min_device_trust"),
        device_statuses=tuple(cond.get("device_statuses", ())),
        require_attested_device=bool(cond.get("require_attested_device", False)),
        require_mfa=bool(cond.get("require_mfa", False)),
        max_risk_score=cond.get("max_risk_score"),
        allowed_ip_cidrs=tuple(cond.get("allowed_ip_cidrs", ())),
        classifications=tuple(cond.get("classifications", ())),
    )
    return PolicyRule(
        id=str(record.id),
        name=record.name,
        priority=int(record.priority),
        decision=str(record.decision),
        resources=tuple(record.resources or ("*",)),
        actions=tuple(record.actions or ("*",)),
        roles=tuple(record.roles or ()),
        users=tuple(record.users or ()),
        conditions=conditions,
        obligations=dict(record.obligations or {}),
        enabled=bool(record.enabled),
    )
