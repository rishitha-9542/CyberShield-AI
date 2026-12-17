"""Idempotent seeding of predefined defensive detection rules."""

from app.extensions import db
from app.models.detection import DetectionRule

PREDEFINED_RULES = [
    {
        "name": "SSH Brute Force Threshold",
        "description": (
            "Detects repeated failed SSH authentication attempts from a single source IP."
        ),
        "category": "authentication",
        "severity": "high",
        "rule_type": "threshold",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110",
        "confidence": 85,
        "condition_json": {
            "logic": "AND",
            "conditions": [
                {"field": "event_category", "operator": "eq", "value": "authentication"},
                {"field": "event_action", "operator": "eq", "value": "login_failed"},
            ],
            "threshold": {"count": 5, "window_minutes": 10, "group_by": ["source_ip"]},
        },
    },
    {
        "name": "Windows Account Deletion",
        "description": "Flags Windows Security Event 4726 account deletion activity.",
        "category": "account_management",
        "severity": "high",
        "rule_type": "match",
        "mitre_tactic": "Impact",
        "mitre_technique": "T1531",
        "confidence": 80,
        "condition_json": {
            "logic": "AND",
            "conditions": [
                {"field": "event_category", "operator": "eq", "value": "account_management"},
                {"field": "event_action", "operator": "eq", "value": "user_account_deleted"},
            ],
        },
    },
    {
        "name": "Critical Severity Network Event",
        "description": "Surfaces critical-severity network or firewall security events.",
        "category": "network",
        "severity": "critical",
        "rule_type": "match",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1190",
        "confidence": 90,
        "condition_json": {
            "logic": "AND",
            "conditions": [
                {"field": "event_category", "operator": "in", "value": ["network", "system"]},
                {"field": "severity", "operator": "eq", "value": "critical"},
            ],
        },
    },
    {
        "name": "Brute Force Followed by Successful Login",
        "description": "Correlates a failed login followed by a successful login from the same IP.",
        "category": "correlation",
        "severity": "critical",
        "rule_type": "correlation",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110.001",
        "confidence": 90,
        "condition_json": {
            "logic": "AND",
            "conditions": [
                {"field": "event_category", "operator": "eq", "value": "authentication"},
            ],
            "correlation": {
                "sequence_actions": ["login_failed", "login_success"],
                "window_minutes": 15,
                "group_by": ["source_ip"],
            },
        },
    },
]


def seed_default_detection_rules() -> None:
    """Insert predefined defensive detection rules if absent."""
    created = False
    for rule_def in PREDEFINED_RULES:
        if not DetectionRule.query.filter_by(name=rule_def["name"]).first():
            db.session.add(DetectionRule(is_system=True, is_enabled=True, **rule_def))
            created = True
    if created:
        db.session.commit()
