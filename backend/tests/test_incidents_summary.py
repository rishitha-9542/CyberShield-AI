"""Tests for GET /api/v1/incidents/summary."""

from datetime import timedelta

from app.extensions import db
from app.models.rbac import Role
from app.models.soc import SecurityIncident
from app.models.user import User
from app.utils.security import create_jwt_token


def test_incidents_summary_requires_auth_and_aggregates(app, client):
    """Ensure summary endpoint enforces auth and returns RBAC-scoped incident counts."""
    unauth = client.get("/api/v1/incidents/summary")
    assert unauth.status_code == 401

    with app.app_context():
        admin_role = Role.query.filter_by(name="admin").first()
        user = User(
            email="inc-summary@cybershield.local",
            username="inc_summary_admin",
            password_hash="hashed",
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.flush()

        db.session.add_all(
            [
                SecurityIncident(
                    incident_ref="INC-SUM-001",
                    title="Brute force attempt",
                    category="authentication",
                    severity="high",
                    priority="p1",
                    status="new",
                    created_by=user.id,
                    assigned_to=None,
                ),
                SecurityIncident(
                    incident_ref="INC-SUM-002",
                    title="Resolved alert",
                    category="network",
                    severity="medium",
                    priority="p2",
                    status="resolved",
                    created_by=user.id,
                    assigned_to=user.id,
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
        "/api/v1/incidents/summary",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.get_json()["data"]
    assert data["total_incidents"] == 2
    assert data["open_incidents"] == 1
    assert data["unassigned_open_incidents"] == 1
    assert data["by_status"] == {"new": 1, "resolved": 1}
    assert data["by_severity"] == {"high": 1, "medium": 1}
    assert data["by_priority"] == {"p1": 1, "p2": 1}
