"""Idempotent RBAC role and permission seeding."""

from app.extensions import db
from app.models.rbac import Permission, Role

DEFAULT_PERMISSIONS = {
    "profile:read": "Read own user profile",
    "profile:write": "Update own user profile and password",
    "mfa:manage": "Enroll, verify, and disable own MFA",
    "users:read": "View user accounts",
    "users:write": "Create, update, and deactivate user accounts",
    "roles:read": "View roles and permissions",
    "roles:write": "Create roles and assign permissions",
    "audit:read": "Query security audit logs",
    "sources:read": "View authorized log sources",
    "sources:write": "Create, update, and deactivate log sources",
    "logs:ingest": "Submit log batches and upload log files",
    "logs:read": "View normalized security logs",
    "alerts:read": "View security alerts",
    "alerts:triage": "Acknowledge, assign, and triage security alerts",
    "rules:read": "View detection rules and results",
    "rules:write": "Create, update, and delete detection rules",
    "risk:read": "View risk assessments and monitoring dashboards",
    "incidents:read": "View security incidents",
    "incidents:write": "Create, assign, and manage security incidents",
    "investigations:read": "View investigations and evidence",
    "investigations:write": "Create and update investigations, findings, and evidence",
    "investigations:internal_notes": "View and author internal investigation notes",
    "cases:read": "View security cases",
    "cases:write": "Create, assign, and manage security cases",
    "cases:internal_comments": "View and author internal case comments",
    "sla:read": "View SLA policies and tracking status",
    "sla:write": "Create and update SLA policies",
    "notifications:read": "View own notifications and preferences",
    "notifications:write": "Manage own notification read state and preferences",
    "ml:read": "View ML models, evaluations, and anomaly results",
    "ml:write": "Train, configure, and run ML anomaly models",
    "ti:read": "View threat intelligence feeds, IOCs, and matches",
    "ti:write": "Manage threat intelligence feeds, IOCs, and sync jobs",
    "ai:read": "View AI assistant sessions and grounded responses",
    "ai:write": "Query AI Security Assistant and generate summaries",
    "ai:admin": "Configure AI provider settings",
    "vuln:read": "View vulnerability inventory and asset associations",
    "vuln:write": "Create, import, update, and triage vulnerabilities",
    "remediation:read": "View remediation tasks, asset risk profiles, and risk acceptances",
    "remediation:write": "Create, assign, and update remediation tasks and risk requests",
    "remediation:approve": "Approve risk acceptances and verify remediation closures",
    "compliance:read": "View compliance frameworks, controls, assessments, and gaps",
    "compliance:write": "Manage compliance controls, assessments, evidence, and gaps",
    "reports:read": "View and export enterprise reports and schedules",
    "reports:write": "Generate and schedule enterprise reports",
    "integrations:read": "View enterprise integrations, webhooks, and execution health",
    "integrations:write": "Configure webhooks and trigger integration syncs",
    "integrations:admin": "Manage sensitive enterprise integration credentials and configs",
}

ROLE_PERMISSION_MATRIX = {
    "admin": list(DEFAULT_PERMISSIONS.keys()),
    "security_engineer": [
        "profile:read",
        "profile:write",
        "mfa:manage",
        "sources:read",
        "sources:write",
        "logs:ingest",
        "logs:read",
        "alerts:read",
        "alerts:triage",
        "rules:read",
        "rules:write",
        "risk:read",
        "incidents:read",
        "incidents:write",
        "investigations:read",
        "investigations:write",
        "investigations:internal_notes",
        "cases:read",
        "cases:write",
        "cases:internal_comments",
        "sla:read",
        "sla:write",
        "notifications:read",
        "notifications:write",
        "ml:read",
        "ml:write",
        "ti:read",
        "ti:write",
        "ai:read",
        "ai:write",
        "roles:read",
        "vuln:read",
        "vuln:write",
        "remediation:read",
        "remediation:write",
        "remediation:approve",
        "compliance:read",
        "compliance:write",
        "reports:read",
        "reports:write",
        "integrations:read",
        "integrations:write",
    ],
    "security_analyst": [
        "profile:read",
        "profile:write",
        "mfa:manage",
        "sources:read",
        "logs:ingest",
        "logs:read",
        "alerts:read",
        "alerts:triage",
        "rules:read",
        "risk:read",
        "incidents:read",
        "incidents:write",
        "investigations:read",
        "investigations:write",
        "investigations:internal_notes",
        "cases:read",
        "cases:write",
        "cases:internal_comments",
        "sla:read",
        "notifications:read",
        "notifications:write",
        "ml:read",
        "ti:read",
        "ai:read",
        "ai:write",
        "vuln:read",
        "vuln:write",
        "remediation:read",
        "remediation:write",
        "compliance:read",
        "reports:read",
        "reports:write",
        "integrations:read",
    ],
    "viewer": [
        "profile:read",
        "profile:write",
        "mfa:manage",
        "sources:read",
        "logs:read",
        "alerts:read",
        "rules:read",
        "risk:read",
        "incidents:read",
        "investigations:read",
        "cases:read",
        "sla:read",
        "notifications:read",
        "notifications:write",
        "ml:read",
        "ti:read",
        "ai:read",
        "vuln:read",
        "remediation:read",
        "compliance:read",
        "reports:read",
        "integrations:read",
    ],
}

ROLE_DESCRIPTIONS = {
    "admin": "Full platform, user, RBAC, and audit administration",
    "security_engineer": "Detection engineering, rule tuning, and SOC operations",
    "security_analyst": "SOC monitoring, alert triage, and investigation",
    "viewer": "Read-only monitoring access",
}


def seed_rbac() -> None:
    """Create default permissions and system roles if they do not exist."""
    perm_map: dict[str, Permission] = {}
    for code, desc in DEFAULT_PERMISSIONS.items():
        perm = Permission.query.filter_by(code=code).first()
        if not perm:
            perm = Permission(code=code, description=desc)
            db.session.add(perm)
        perm_map[code] = perm

    db.session.flush()

    for role_name, perm_codes in ROLE_PERMISSION_MATRIX.items():
        role = Role.query.filter_by(name=role_name).first()
        if not role:
            role = Role(
                name=role_name,
                description=ROLE_DESCRIPTIONS.get(role_name, ""),
                is_system=True,
            )
            db.session.add(role)
        role.permissions = [perm_map[code] for code in perm_codes]

    db.session.commit()
