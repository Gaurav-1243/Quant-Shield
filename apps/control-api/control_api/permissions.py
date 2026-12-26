"""Role and permission catalog (RBAC) with least-privilege defaults."""

from __future__ import annotations

from typing import Final

PERMISSIONS: Final[dict[str, str]] = {
    "users:read": "View users and roles",
    "users:write": "Create, update, disable users",
    "devices:read": "View device inventory and trust records",
    "devices:write": "Enrol, trust and revoke devices",
    "policies:read": "View access policies and decisions",
    "policies:write": "Create and version access policies",
    "keys:read": "View cryptographic key metadata",
    "keys:write": "Generate, rotate and revoke keys",
    "files:read": "View protected file metadata",
    "files:write": "Protect, verify and reveal files",
    "events:read": "View security events",
    "alerts:read": "View alerts",
    "alerts:write": "Acknowledge and close alerts",
    "incidents:read": "View incidents",
    "incidents:write": "Create and update incidents",
    "agents:read": "View server agents",
    "agents:write": "Enrol, revoke agents and run FIM",
    "gateways:read": "View gateway nodes",
    "gateways:write": "Register and revoke gateway nodes",
    "backups:read": "View backups",
    "backups:write": "Create and verify backups",
    "recovery:execute": "Restore data from a verified backup",
    "recovery:approve": "Approve a restore request",
    "audit:read": "View and verify the audit log",
    "settings:read": "View system settings",
    "settings:write": "Change system settings",
    "dashboard:read": "View the operations dashboard",
}

ROLE_PERMISSIONS: Final[dict[str, set[str]]] = {
    "admin": set(PERMISSIONS),
    "analyst": {
        "users:read",
        "devices:read",
        "policies:read",
        "keys:read",
        "files:read",
        "events:read",
        "alerts:read",
        "alerts:write",
        "incidents:read",
        "incidents:write",
        "agents:read",
        "gateways:read",
        "backups:read",
        "audit:read",
        "dashboard:read",
    },
    "user": {
        "files:read",
        "files:write",
        "events:read",
        "dashboard:read",
        "devices:read",
    },
    "recovery-operator": {
        "backups:read",
        "backups:write",
        "recovery:execute",
        "recovery:approve",
        "audit:read",
        "events:read",
        "dashboard:read",
    },
    "auditor": {"audit:read", "events:read", "policies:read", "dashboard:read", "backups:read"},
}

ROLES: Final[dict[str, str]] = {
    "admin": "Security administrator with full platform control",
    "analyst": "Security analyst: triage alerts and incidents, read-only elsewhere",
    "user": "Standard user of protected resources",
    "recovery-operator": "Recovery domain operator, separated from production administration",
    "auditor": "Read-only assurance role for audit evidence",
}

ROLE_ALIASES = {"security-admin": "admin", "security-analyst": "analyst", "standard-user": "user"}


def normalize_role(role: str) -> str:
    return ROLE_ALIASES.get(role, role)


def permissions_for_role(role: str) -> set[str]:
    return ROLE_PERMISSIONS.get(normalize_role(role), set())


def has_permission(role: str, permission: str) -> bool:
    return permission in permissions_for_role(role)
