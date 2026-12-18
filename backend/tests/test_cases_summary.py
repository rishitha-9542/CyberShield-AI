"""Tests for GET /api/v1/cases/summary."""

from datetime import datetime, timedelta, timezone

from app.extensions import db
from app.models.rbac import Role
from app.models.soc import SecurityCase
from app.models.user import User
from app.utils.security import create_jwt_token


def test_cases_summary_requires_auth_and_aggregates(app, client):
    """Ensure cases summary enforces auth and returns backlog/overdue counts."""
    unauth = client.get("/api/v1/cases/summary")
    assert unauth.status_code == 401

    with app.app_context():
        admin_role = Role.query.filter_by(name="admin").first()
        user = User(
            email="cases-summary@cybershield.local",
            username="cases_summary_admin",
            password_hash="hashed",
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.flush()

        now = datetime.now(timezone.utc)
        db.session.add_all(
            [
                SecurityCase(
                    case_ref="CASE-SUM-001",
                    title="Overdue unassigned case",
                    severity="high",
                    priority="p1",
                    status="open",
                    owner_id=None,
                    due_at=now - timedelta(hours=2),
                    created_by=user.id,
                ),
                SecurityCase(
                    case_ref="CASE-SUM-002",
                    title="Closed case",
                    severity="low",
                    priority="p3",
                    status="closed",
                    owner_id=user.id,
                    due_at=now - timedelta(hours=5),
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
        "/api/v1/cases/summary",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.get_json()["data"]
    assert data["total_cases"] == 2
    assert data["open_cases"] == 1
    assert data["unassigned_open_cases"] == 1
    assert data["overdue_cases"] == 1
    assert data["by_status"] == {"open": 1, "closed": 1}
    assert data["by_severity"] == {"high": 1, "low": 1}
    assert data["by_priority"] == {"p1": 1, "p3": 1}
