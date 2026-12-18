"""Tests for GET /api/v1/remediation/summary."""

from datetime import datetime, timedelta, timezone

from app.extensions import db
from app.models.rbac import Role
from app.models.remediation import RemediationTask
from app.models.user import User
from app.utils.security import create_jwt_token


def test_remediation_summary_requires_auth_and_aggregates(app, client):
    """Ensure remediation summary enforces auth and returns posture counts."""
    unauth = client.get("/api/v1/remediation/summary")
    assert unauth.status_code == 401

    with app.app_context():
        admin_role = Role.query.filter_by(name="admin").first()
        user = User(
            email="rem-summary@cybershield.local",
            username="rem_summary_admin",
            password_hash="hashed",
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.flush()

        now = datetime.now(timezone.utc)
        db.session.add_all(
            [
                RemediationTask(
                    title="Patch OpenSSL on gateway",
                    priority="critical",
                    status="open",
                    owner_id=None,
                    due_date=now - timedelta(days=1),
                    created_by_id=user.id,
                ),
                RemediationTask(
                    title="Rotate SSH host keys",
                    priority="medium",
                    status="verified",
                    owner_id=user.id,
                    due_date=now - timedelta(days=3),
                    verification_evidence="Verified via ssh-audit",
                    verified_at=now,
                    created_by_id=user.id,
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
        "/api/v1/remediation/summary",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.get_json()["data"]
    assert data["total_tasks"] == 2
    assert data["open_tasks"] == 1
    assert data["overdue_tasks"] == 1
    assert data["unassigned_open_tasks"] == 1
    assert data["by_status"] == {"open": 1, "verified": 1}
    assert data["by_priority"] == {"critical": 1, "medium": 1}
