"""Idempotent bootstrap of roles, accounts, policies, resources and dev credentials."""

from __future__ import annotations

import json
import secrets
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from qs_crypto import b64e, generate

from .audit import record as audit_record
from .config import get_settings
from .models import (
    AccessPolicy,
    Agent,
    CryptoKey,
    Device,
    DeviceCredential,
    EnrollmentToken,
    GatewayNode,
    Permission,
    PolicyVersion,
    ProtectedResource,
    Role,
    RolePermission,
    User,
)
from .permissions import PERMISSIONS, ROLES, ROLE_PERMISSIONS
from .security import generate_api_key, hash_password, utcnow, wrap_secret
from .services import keys as key_service

settings = get_settings()

DEMO_USERS = [
    ("admin@quantshield.example.com", "QuantShield Administrator", "admin", "ChangeMe!QuantShield2026"),
    ("analyst@quantshield.example.com", "Yashraj Analyst", "analyst", "Analyst!QuantShield2026"),
    ("priya@quantshield.example.com", "Priya Sharma", "user", "Priya!QuantShield2026"),
    ("recovery@quantshield.example.com", "Danny Recovery Operator", "recovery-operator", "Recovery!QuantShield2026"),
]

DEMO_POLICIES: list[dict[str, Any]] = [
    {
        "name": "Admins: full access from managed devices",
        "description": "Administrators may use any action from a registered device with a minimum trust score.",
        "priority": 10,
        "decision": "ALLOW",
        "resources": ["*"],
        "actions": ["*"],
        "roles": ["admin"],
        "conditions": {"device_statuses": ["trusted", "registered"], "min_device_trust": 30},
        "obligations": {"session_max_minutes": 480},
    },
    {
        "name": "Analysts: read security analytics and audit",
        "description": "Analysts read analytics and audit evidence from managed devices.",
        "priority": 20,
        "decision": "ALLOW",
        "resources": ["analytics/*", "audit/*"],
        "actions": ["read", "list"],
        "roles": ["analyst"],
        "conditions": {"device_statuses": ["trusted", "registered"], "min_device_trust": 30, "max_risk_score": 70},
        "obligations": {},
    },
    {
        "name": "Standard users: read internal documents",
        "description": "Document reads require a trusted device and acceptable risk.",
        "priority": 30,
        "decision": "ALLOW",
        "resources": ["documents/*"],
        "actions": ["read", "list"],
        "roles": ["user"],
        "conditions": {
            "device_statuses": ["trusted"],
            "max_risk_score": 55,
        },
        "obligations": {"watermark": True},
    },
    {
        "name": "Standard users: write documents with MFA",
        "description": "Writes additionally require verified MFA in the session.",
        "priority": 40,
        "decision": "ALLOW",
        "resources": ["documents/*"],
        "actions": ["write", "update"],
        "roles": ["user"],
        "conditions": {
            "device_statuses": ["trusted"],
            "require_attested_device": True,
            "require_mfa": True,
            "max_risk_score": 40,
        },
        "obligations": {"audit_detail": "full"},
    },
    {
        "name": "Finance records: administrators with MFA",
        "description": "Confidential finance data requires an attested device and verified MFA.",
        "priority": 50,
        "decision": "ALLOW",
        "resources": ["finance/*"],
        "actions": ["read", "list"],
        "roles": ["admin"],
        "conditions": {
            "device_statuses": ["trusted"],
            "require_attested_device": True,
            "require_mfa": True,
            "classifications": ["confidential"],
            "max_risk_score": 50,
        },
        "obligations": {"notify": ["security-team"]},
    },
    {
        "name": "Enrolment endpoints: step-up for new devices",
        "description": "Devices that are still pending must complete step-up before enrolment actions.",
        "priority": 60,
        "decision": "STEP_UP",
        "resources": ["enrollment/*"],
        "actions": ["*"],
        "roles": [],
        "conditions": {"device_statuses": ["pending", "registered"]},
        "obligations": {"required_factors": ["device_attestation"]},
    },
    {
        "name": "Quarantined devices: remediation only",
        "description": "Quarantined devices may only run remediation actions.",
        "priority": 70,
        "decision": "RESTRICT",
        "resources": ["*"],
        "actions": ["*"],
        "roles": [],
        "conditions": {"device_statuses": ["quarantined"]},
        "obligations": {"allowed_actions": ["status", "remediate"]},
    },
]

DEMO_RESOURCES = [
    ("Employee Handbook", "documents/handbook", "internal", "standard", "/docs/handbook", ["user", "admin"]),
    ("Finance Policy", "documents/finance-policy", "internal", "standard", "/docs/finance-policy", ["admin"]),
    ("Quarterly Financial Report", "finance/quarterly-report", "confidential", "high", "/finance/quarterly-report", ["admin"]),
    ("Security Metrics", "analytics/security-metrics", "restricted", "high", "/analytics/security-metrics", ["analyst", "admin"]),
    ("Audit Export", "audit/export", "restricted", "high", "/audit/export", ["analyst", "admin"]),
    ("Public Demo Endpoint", "demo/hello", "public", "low", "/demo/hello", ["user", "analyst", "admin"]),
]


def seed_roles_and_permissions(db: Session) -> None:
    for code, description in PERMISSIONS.items():
        if not db.execute(select(Permission).where(Permission.code == code)).scalar_one_or_none():
            db.add(Permission(code=code, description=description))
    db.flush()
    permissions = {p.code: p for p in db.execute(select(Permission)).scalars()}
    for role_name, description in ROLES.items():
        role = db.execute(select(Role).where(Role.name == role_name)).scalar_one_or_none()
        if role is None:
            role = Role(name=role_name, description=description, is_system=True)
            db.add(role)
            db.flush()
        existing = {link.permission_id for link in db.execute(select(RolePermission).where(RolePermission.role_id == role.id)).scalars()}
        for code in ROLE_PERMISSIONS.get(role_name, set()):
            permission = permissions.get(code)
            if permission and permission.id not in existing:
                db.add(RolePermission(role_id=role.id, permission_id=permission.id))
    db.commit()


def seed_admin(db: Session) -> User:
    email = settings.bootstrap_admin_email.lower()
    user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
    if user:
        return user
    user = User(
        email=email,
        full_name="QuantShield Administrator",
        password_hash=hash_password(settings.bootstrap_admin_password),
        role="admin",
        status="active",
        groups=["platform-admins"],
        must_change_password=True,
    )
    db.add(user)
    db.flush()
    audit_record(
        db,
        actor_type="system",
        actor_id=None,
        action="identity.bootstrap.admin",
        resource_type="user",
        resource_id=user.id,
        details={"email": email},
    )
    db.commit()
    return user


def seed_demo_users(db: Session) -> dict[str, User]:
    users: dict[str, User] = {}
    for email, full_name, role, password in DEMO_USERS:
        user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
        if user is None:
            user = User(
                email=email,
                full_name=full_name,
                password_hash=hash_password(password),
                role=role,
                status="active",
                groups=[role],
                must_change_password=False,
            )
            db.add(user)
            db.flush()
        users[role if role != "admin" else "admin"] = user
    db.commit()
    return users


def seed_resources(db: Session, admin: User) -> None:
    for name, identifier, classification, sensitivity, route, roles in DEMO_RESOURCES:
        existing = db.execute(
            select(ProtectedResource).where(ProtectedResource.identifier == identifier)
        ).scalar_one_or_none()
        if existing is None:
            db.add(
                ProtectedResource(
                    name=name,
                    identifier=identifier,
                    classification=classification,
                    sensitivity=sensitivity,
                    gateway_route=route,
                    allowed_roles=roles,
                    owner_id=admin.id,
                    description=f"Demo resource protected by the QuantShield Gateway ({classification}).",
                )
            )
    db.commit()


def seed_policies(db: Session, admin: User) -> None:
    for definition in DEMO_POLICIES:
        existing = db.execute(
            select(AccessPolicy).where(AccessPolicy.name == definition["name"])
        ).scalar_one_or_none()
        if existing:
            continue
        policy = AccessPolicy(
            name=definition["name"],
            description=definition["description"],
            version=1,
            priority=definition["priority"],
            decision=definition["decision"],
            resources=definition["resources"],
            actions=definition["actions"],
            roles=definition["roles"],
            users=[],
            conditions=definition["conditions"],
            obligations=definition["obligations"],
            enabled=True,
            created_by=admin.id,
        )
        db.add(policy)
        db.flush()
        db.add(
            PolicyVersion(
                policy_id=policy.id,
                version=1,
                document={
                    "name": policy.name,
                    "priority": policy.priority,
                    "decision": policy.decision,
                    "resources": policy.resources,
                    "actions": policy.actions,
                    "roles": policy.roles,
                    "conditions": policy.conditions,
                    "obligations": policy.obligations,
                },
                note="initial seed policy",
                created_by=admin.id,
            )
        )
    db.commit()


def seed_admin_device(db: Session, admin: User) -> Device:
    existing = db.execute(
        select(Device).where(Device.device_uid == "dev-admin-workstation")
    ).scalar_one_or_none()
    if existing:
        return existing
    material = generate("ML-DSA-65")
    device = Device(
        device_uid="dev-admin-workstation",
        name="Admin Workstation",
        platform="linux",
        os_version="Ubuntu 24.04 (WSL2)",
        owner_user_id=admin.id,
        status="trusted",
        trust_level=45,
        attestation_type="software",
        attestation_evidence={
            "mode": "software-development",
            "wrapped_private": wrap_secret(material.private_seed or b""),
            "approved_by": admin.id,
            "approved_at": utcnow().isoformat(),
            "note": "Seeded software-backed development device; no TPM quote is validated.",
        },
        public_key_b64=material.public_b64(),
        signing_algorithm="ML-DSA-65",
        key_fingerprint=material.public_b64()[:16],
        enrolled_at=utcnow(),
        created_by=admin.id,
        notes="Seeded development workstation for the administrator (software key mode).",
    )
    db.add(device)
    db.flush()
    db.add(
        DeviceCredential(
            device_id=device.id,
            credential_type="ml-dsa-65",
            fingerprint=device.key_fingerprint,
            serial="qsdev-admin-workstation",
            issued_at=utcnow(),
            expires_at=utcnow() + timedelta(days=365),
        )
    )
    db.commit()
    return device


def seed_gateway_node(db: Session, admin: User) -> dict[str, Any]:
    credentials_path = settings.subdir("dev") / "gateway.json"
    node = db.execute(select(GatewayNode).where(GatewayNode.node_id == "gateway-local")).scalar_one_or_none()
    if node is None:
        raw_key, digest, prefix = generate_api_key("qsgw")
        node = GatewayNode(
            node_id="gateway-local",
            name="Local development gateway",
            api_key_hash=digest,
            api_key_prefix=prefix,
            scopes=["access:decide", "events:write", "heartbeat"],
            status="active",
            version="0.9.0",
            routes=["/docs/handbook", "/docs/finance-policy", "/finance/quarterly-report", "/analytics/security-metrics"],
        )
        db.add(node)
        db.commit()
        credentials_path.write_text(
            json.dumps(
                {
                    "gateway_id": node.node_id,
                    "api_key": raw_key,
                    "control_plane_url": "http://127.0.0.1:8000",
                    "upstream_url": "http://127.0.0.1:8090",
                    "notes": "Local development credentials. Never commit this file.",
                },
                indent=2,
            )
        )
        try:
            credentials_path.chmod(0o600)
        except OSError:  # pragma: no cover - Windows
            pass
        return {"gateway_id": node.node_id, "api_key": raw_key, "path": str(credentials_path)}
    return {"gateway_id": node.node_id, "api_key": None, "path": str(credentials_path)}


def seed_agent_token(db: Session, admin: User) -> dict[str, Any]:
    path = settings.subdir("dev") / "agent.json"
    existing = db.execute(
        select(EnrollmentToken).where(EnrollmentToken.kind == "agent", EnrollmentToken.label == "lab-agent")
    ).scalars().first()
    token = f"qs-enroll-{secrets.token_urlsafe(18)}"
    if existing is None:
        from .security import hash_token

        record = EnrollmentToken(
            token_hash=hash_token(token),
            token_prefix=token[:14],
            kind="agent",
            label="lab-agent",
            created_by=admin.id,
            expires_at=utcnow() + timedelta(days=7),
            max_uses=10,
        )
        db.add(record)
        db.commit()
    else:
        from .security import hash_token

        token = f"qs-enroll-{secrets.token_urlsafe(18)}"
        existing.token_hash = hash_token(token)
        existing.expires_at = utcnow() + timedelta(days=7)
        existing.uses = 0
        db.commit()
    payload = {
        "enrollment_token": token,
        "control_plane_url": "http://127.0.0.1:8000",
        "notes": "Local development enrolment token for the Linux server agent.",
    }
    path.write_text(json.dumps(payload, indent=2))
    try:
        path.chmod(0o600)
    except OSError:  # pragma: no cover - Windows
        pass
    return {"enrollment_token": token, "path": str(path)}


def bootstrap(db: Session, *, seed_demo: bool | None = None) -> dict[str, Any]:
    """Ensure the platform is usable. Safe to run on every start."""
    seed_roles_and_permissions(db)
    admin = seed_admin(db)
    key_service.ensure_platform_keys(db)
    summary: dict[str, Any] = {"admin_email": admin.email, "demo_seeded": False}

    demo = settings.environment != "production" if seed_demo is None else seed_demo
    if demo:
        users = seed_demo_users(db)
        seed_resources(db, admin)
        seed_policies(db, admin)
        seed_admin_device(db, admin)
        gateway = seed_gateway_node(db, admin)
        agent_token = seed_agent_token(db, admin)
        summary.update(
            {
                "demo_seeded": True,
                "demo_users": [u[0] for u in DEMO_USERS],
                "gateway_credentials": gateway["path"],
                "agent_credentials": agent_token["path"],
                "gateway_api_key": gateway.get("api_key"),
            }
        )
    return summary


def bootstrap_summary(db: Session) -> dict[str, int]:
    from sqlalchemy import func

    return {
        "users": int(db.execute(select(func.count(User.id))).scalar_one()),
        "devices": int(db.execute(select(func.count(Device.id))).scalar_one()),
        "policies": int(db.execute(select(func.count(AccessPolicy.id))).scalar_one()),
        "resources": int(db.execute(select(func.count(ProtectedResource.id))).scalar_one()),
        "keys": int(db.execute(select(func.count(CryptoKey.id))).scalar_one()),
        "agents": int(db.execute(select(func.count(Agent.id))).scalar_one()),
    }
