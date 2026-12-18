"""Tests for GET /api/v1/notifications/summary."""

from datetime import timedelta

from app.extensions import db
from app.models.rbac import Role
from app.models.soc import Notification
from app.models.user import User
from app.utils.security import create_jwt_token


def test_notifications_summary_requires_auth_and_aggregates(app, client):
    """Ensure notifications summary enforces auth and scopes to current user."""
    unauth = client.get("/api/v1/notifications/summary")
    assert unauth.status_code == 401

    with app.app_context():
        admin_role = Role.query.filter_by(name="admin").first()
        user = User(
            email="notif-summary@cybershield.local",
            username="notif_summary_admin",
            password_hash="hashed",
            is_active=True,
        )
        other = User(
            email="notif-other@cybershield.local",
            username="notif_summary_other",
            password_hash="hashed",
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add_all([user, other])
        db.session.flush()

        db.session.add_all(
            [
                Notification(
                    user_id=user.id,
                    event_type="incident.assigned",
                    title="Incident assigned",
                    message="You were assigned INC-1",
                    resource_type="security_incident",
                    resource_id=1,
                    dedup_key="notif-sum-1",
                    is_read=False,
                ),
                Notification(
                    user_id=user.id,
                    event_type="sla.breached",
                    title="SLA breached",
                    message="Case SLA breached",
                    resource_type="security_case",
                    resource_id=2,
                    dedup_key="notif-sum-2",
                    is_read=True,
                ),
                Notification(
                    user_id=other.id,
                    event_type="incident.assigned",
                    title="Other user notification",
                    message="Should not be counted",
                    resource_type="security_incident",
                    resource_id=3,
                    dedup_key="notif-sum-3",
                    is_read=False,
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
        "/api/v1/notifications/summary",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.get_json()["data"]
    assert data["total_notifications"] == 2
    assert data["unread_count"] == 1
    assert data["read_count"] == 1
    assert data["unread_by_event_type"] == {"incident.assigned": 1}
    assert data["by_resource_type"] == {"security_incident": 1, "security_case": 1}
