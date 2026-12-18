"""Tests for GET /api/v1/rules/summary."""

from datetime import timedelta

from app.extensions import db
from app.models.detection import DetectionRule
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import create_jwt_token


def test_rules_summary_requires_auth_and_aggregates(app, client):
    """Ensure rules summary enforces auth and aggregates rule inventory."""
    unauth = client.get("/api/v1/rules/summary")
    assert unauth.status_code == 401

    with app.app_context():
        admin_role = Role.query.filter_by(name="admin").first()
        user = User(
            email="rules-summary@cybershield.local",
            username="rules_summary_admin",
            password_hash="hashed",
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.flush()

        db.session.add_all(
            [
                DetectionRule(
                    name="Custom SSH Brute Force",
                    category="authentication",
                    severity="high",
                    rule_type="threshold",
                    is_enabled=True,
                    is_system=False,
                    condition_json={"field": "event_action", "operator": "equals", "value": "fail"},
                    created_by=user.id,
                ),
                DetectionRule(
                    name="Disabled Info Rule",
                    category="network",
                    severity="low",
                    rule_type="match",
                    is_enabled=False,
                    is_system=True,
                    condition_json={"field": "event_action", "operator": "equals", "value": "scan"},
                    created_by=user.id,
                ),
            ]
        )
        db.session.commit()
        token, _, _ = create_jwt_token(
            user_id=user.id,
            token_type="access",
            expires_delta=timedelta(minutes=15),
        )

    resp = client.get(
        "/api/v1/rules/summary",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.get_json()["data"]
    assert data["total_rules"] == 2
    assert data["enabled_rules"] == 1
    assert data["disabled_rules"] == 1
    assert data["system_rules"] == 1
    assert data["custom_rules"] == 1
    assert data["by_severity"] == {"high": 1, "low": 1}
    assert data["by_category"] == {"authentication": 1, "network": 1}
    assert data["by_rule_type"] == {"threshold": 1, "match": 1}
    assert data["total_detection_results"] == 0
