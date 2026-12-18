"""Tests for GET /api/v1/sla/breaches/breakdown."""

from datetime import datetime, timedelta, timezone

from app.extensions import db
from app.models.rbac import Role
from app.models.soc import SlaPolicy, SlaTracking
from app.models.user import User
from app.utils.security import create_jwt_token


def test_sla_breaches_breakdown_requires_auth_and_aggregates(app, client):
    """Ensure SLA breach breakdown enforces auth and groups by priority and resource."""
    unauth = client.get("/api/v1/sla/breaches/breakdown")
    assert unauth.status_code == 401

    with app.app_context():
        admin_role = Role.query.filter_by(name="admin").first()
        user = User(
            email="sla-breakdown@cybershield.local",
            username="sla_breakdown_admin",
            password_hash="hashed",
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.flush()

        policy = SlaPolicy(
            name="P1 Critical SLA",
            priority="p1",
            response_minutes=15,
            resolution_minutes=120,
            is_active=True,
        )
        db.session.add(policy)
        db.session.flush()

        now = datetime.now(timezone.utc)
        db.session.add_all(
            [
                SlaTracking(
                    policy_id=policy.id,
                    resource_type="security_incident",
                    resource_id=101,
                    priority="p1",
                    response_due_at=now - timedelta(minutes=30),
                    resolution_due_at=now + timedelta(minutes=60),
                    is_response_breached=True,
                    is_resolution_breached=False,
                ),
                SlaTracking(
                    policy_id=policy.id,
                    resource_type="security_case",
                    resource_id=202,
                    priority="p1",
                    response_due_at=now + timedelta(minutes=30),
                    resolution_due_at=now + timedelta(minutes=120),
                    is_response_breached=False,
                    is_resolution_breached=False,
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
        "/api/v1/sla/breaches/breakdown",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.get_json()["data"]
    assert data["active_policies"] == 1
    assert data["total_tracked"] == 2
    assert data["response_breaches"] == 1
    assert data["resolution_breaches"] == 0
    assert data["by_priority"] == {"p1": {"total": 2, "breached": 1}}
    assert data["by_resource_type"] == {
        "security_incident": {"total": 1, "breached": 1},
        "security_case": {"total": 1, "breached": 0},
    }
